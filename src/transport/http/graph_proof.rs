use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::storage::{snapshot::OwnedSnapshot, StorageEngine};
use crate::types::{encode_sha256_hex, validate_key, MembusError, StoredRecord};

use super::pressure::ReadCost;

pub(super) const CAPABILITY: &str = "graph-plan/1";
pub(super) const SHAPE: &str = "json-pointers/1";
pub(super) const MAX_HEADS: usize = 64;
pub(super) const MAX_FIELDS: usize = 16;
pub(super) const MAX_STORED_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_PROOF_BYTES: usize = 1024 * 1024;

pub(super) fn invalid(message: &str) -> MembusError {
    MembusError::InvalidArgument(message.to_owned())
}

pub(super) fn require_capability(capability: &str) -> Result<(), MembusError> {
    if capability != CAPABILITY {
        return Err(invalid("unsupported graph plan capability"));
    }
    Ok(())
}

pub(super) fn bound(value: usize, max: usize) -> Result<(), MembusError> {
    if !(1..=max).contains(&value) {
        return Err(invalid("graph plan limit is out of range"));
    }
    Ok(())
}

pub(super) fn digest(raw: &[u8]) -> String {
    encode_sha256_hex(&Sha256::digest(raw).into())
}

pub(super) fn key(encoded: &str) -> Result<Vec<u8>, MembusError> {
    let key = STANDARD
        .decode(encoded)
        .map_err(|_| invalid("invalid graph plan base64 key"))?;
    validate_key(&key)?;
    Ok(key)
}

pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>, MembusError> {
    serde_json::to_vec(value).map_err(|_| MembusError::Protocol("encode graph proof".to_owned()))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cut {
    pub(super) storage_epoch: u64,
    pub(super) rocksdb_seq: u64,
    pub(super) snapshot_seq: u64,
}

pub(super) struct GraphSnapshot {
    pub(super) inner: OwnedSnapshot,
    pub(super) cut: Cut,
}

pub(super) fn snapshot(storage: &dyn StorageEngine) -> Result<GraphSnapshot, MembusError> {
    let rocksdb_seq = storage.rocksdb_latest_sequence();
    let snapshot = storage.open_snapshot()?;
    if rocksdb_seq != storage.rocksdb_latest_sequence() {
        return Err(MembusError::TxConflict(
            "graph snapshot advanced".to_owned(),
        ));
    }
    let cut = Cut {
        storage_epoch: storage.epoch(),
        rocksdb_seq,
        snapshot_seq: snapshot.snapshot_seq(),
    };
    Ok(GraphSnapshot {
        inner: snapshot,
        cut,
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Predicate {
    pointer: String,
    equals: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Projection {
    pub(super) fields: Vec<String>,
    pub(super) filter: Option<Predicate>,
}

impl Projection {
    pub(super) fn validate(&self) -> Result<(), MembusError> {
        bound(self.fields.len(), MAX_FIELDS)?;
        let unique: BTreeSet<_> = self.fields.iter().collect();
        if unique.len() != self.fields.len() {
            return Err(invalid("duplicate graph projection pointer"));
        }
        for pointer in unique
            .into_iter()
            .chain(self.filter.iter().map(|p| &p.pointer))
        {
            if !pointer.starts_with('/')
                || pointer.len() > 256
                || pointer
                    .split('~')
                    .skip(1)
                    .any(|s| !s.starts_with(['0', '1']))
            {
                return Err(invalid("invalid graph JSON pointer"));
            }
        }
        Ok(())
    }

    pub(super) fn project(
        &self,
        key: &[u8],
        occurrence: Option<(u64, &[u8])>,
        budget: &mut ProofBudget,
    ) -> Result<Option<Proof>, MembusError> {
        let mut proof = Proof {
            key_b64: STANDARD.encode(key),
            version: None,
            value_sha256: None,
            fields: BTreeMap::new(),
        };
        if let Some((version, raw)) = occurrence {
            budget.decode(raw.len())?;
            let value: Value = serde_json::from_slice(raw)
                .map_err(|_| invalid("graph projection requires JSON values"))?;
            if self
                .filter
                .as_ref()
                .is_some_and(|p| value.pointer(&p.pointer) != Some(&p.equals))
            {
                return Ok(None);
            }
            proof.version = Some(version);
            proof.value_sha256 = Some(digest(raw));
            // Charge each field before copying it, including overlapping projections.
            let mut field_bytes = 0;
            for pointer in &self.fields {
                if let Some(field) = value.pointer(pointer) {
                    field_bytes += encode(pointer)?.len() + encode(field)?.len() + 2;
                    budget.check_proof(field_bytes)?;
                    proof.fields.insert(pointer.clone(), field.clone());
                }
            }
        } else if self.filter.is_some() {
            return Ok(None);
        }
        budget.add_proof(encode(&proof)?.len())?;
        Ok(Some(proof))
    }
}

#[derive(Serialize)]
pub(super) struct Proof {
    pub(super) key_b64: String,
    pub(super) version: Option<u64>,
    pub(super) value_sha256: Option<String>,
    fields: BTreeMap<String, Value>,
}

pub(super) struct ProofBudget {
    pub(super) cost: ReadCost,
    max_stored_bytes: usize,
    max_proof_bytes: usize,
}

impl ProofBudget {
    pub(super) fn new(max_stored_bytes: usize, max_proof_bytes: usize) -> Self {
        Self {
            cost: ReadCost::default(),
            max_stored_bytes,
            max_proof_bytes,
        }
    }

    pub(super) fn read(&mut self, record: Option<&StoredRecord>) -> Result<(), MembusError> {
        self.cost.reads += 1;
        if let Some(record) = record {
            self.store(record.key.len() + record.value.len())?;
        }
        Ok(())
    }

    pub(super) fn store(&mut self, bytes: usize) -> Result<(), MembusError> {
        self.cost.stored_bytes += bytes;
        if self.cost.stored_bytes > self.max_stored_bytes {
            return Err(invalid("graph stored byte budget exceeded"));
        }
        Ok(())
    }

    fn decode(&mut self, bytes: usize) -> Result<(), MembusError> {
        self.cost.decoded_bytes += bytes;
        if self.cost.decoded_bytes > self.max_stored_bytes {
            return Err(invalid("graph decoded byte budget exceeded"));
        }
        Ok(())
    }

    fn check_proof(&self, bytes: usize) -> Result<(), MembusError> {
        if self.cost.proof_bytes + bytes > self.max_proof_bytes {
            return Err(invalid("graph proof byte budget exceeded"));
        }
        Ok(())
    }

    fn add_proof(&mut self, bytes: usize) -> Result<(), MembusError> {
        self.check_proof(bytes)?;
        self.cost.proof_bytes += bytes;
        Ok(())
    }
}
