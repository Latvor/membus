use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use rocksdb::{BoundColumnFamily, ErrorKind, OptimisticTransactionDB, ReadOptions, Transaction};

use crate::index::{
    decode_edge_suffix, encode_edge_key, encode_ordered_key, validate_index_mutations,
    ReversePostings, EDGE_DIR_FORWARD, EDGE_DIR_REVERSE,
};
use crate::storage::rocksdb_kv::helpers::{
    decode_ordered_index_version, extract_ordered_index_id, ordered_index_version_key,
};
use crate::types::{IndexMutations, MembusError};

fn map_tx_err(err: rocksdb::Error) -> MembusError {
    match err.kind() {
        ErrorKind::Busy | ErrorKind::TryAgain => MembusError::TxConflict(err.into_string()),
        ErrorKind::Corruption => MembusError::Corruption(err.into_string()),
        ErrorKind::InvalidArgument => MembusError::InvalidArgument(err.into_string()),
        _ => MembusError::Storage(err.into_string()),
    }
}

/// Column-family handles for applying secondary index mutations inside a RocksDB transaction.
pub(crate) struct IndexCfHandles<'a> {
    pub(crate) ord: &'a Arc<BoundColumnFamily<'a>>,
    pub(crate) edge: &'a Arc<BoundColumnFamily<'a>>,
    pub(crate) rev: &'a Arc<BoundColumnFamily<'a>>,
    pub(crate) meta: &'a Arc<BoundColumnFamily<'a>>,
}

/// Target record identity for secondary index mutation application.
pub(crate) struct IndexTarget<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) pk: &'a [u8],
    pub(crate) enc_pk: &'a [u8],
}

pub(crate) fn validate_and_estimate_indexes(
    muts: &IndexMutations,
    max_value_bytes: usize,
) -> Result<usize, MembusError> {
    validate_index_mutations(muts, max_value_bytes)?;
    let ord_bytes: usize = muts
        .ordered
        .iter()
        .map(|o| o.index_id.len() + o.sort_key.len() + o.summary.len() + 16)
        .sum();
    let edge_bytes: usize = muts
        .edges
        .iter()
        .map(|e| {
            (e.index_id.len()
                + e.src_id.len()
                + e.rel_label.len()
                + e.dst_id.len()
                + e.meta.len()
                + 24)
                * 2
        })
        .sum();
    Ok(ord_bytes.saturating_add(edge_bytes))
}

type PostingPairs<'a> = BTreeMap<Vec<u8>, (Vec<u8>, &'a [u8])>;

fn desired_postings<'a>(target: &IndexTarget<'_>, indexes: &'a IndexMutations) -> PostingPairs<'a> {
    let mut pairs = BTreeMap::new();
    for edge in &indexes.edges {
        let forward = encode_edge_key(
            target.namespace,
            &edge.index_id,
            EDGE_DIR_FORWARD,
            &edge.src_id,
            &edge.rel_label,
            &edge.dst_id,
            target.pk,
        );
        let reverse = encode_edge_key(
            target.namespace,
            &edge.index_id,
            EDGE_DIR_REVERSE,
            &edge.dst_id,
            &edge.rel_label,
            &edge.src_id,
            target.pk,
        );
        // Repeated identities have always used the last submitted value.
        pairs.insert(forward, (reverse, edge.meta.as_slice()));
    }
    pairs
}

fn bad_inventory() -> MembusError {
    MembusError::Corruption("invalid graph posting inventory for owner".to_owned())
}

fn reverse_key(target: &IndexTarget<'_>, forward: &[u8]) -> Result<Vec<u8>, MembusError> {
    // The sorted arrays are scoped by namespace, index, direction and encoded owner.
    let ns = target.namespace.as_bytes();
    let tail = forward
        .strip_prefix(&(ns.len() as u32).to_be_bytes())
        .and_then(|key| key.strip_prefix(ns))
        .ok_or_else(bad_inventory)?;
    let len = u32::from_be_bytes(
        tail.get(..4)
            .ok_or_else(bad_inventory)?
            .try_into()
            .map_err(|_| bad_inventory())?,
    ) as usize;
    let index_id = std::str::from_utf8(tail.get(4..4 + len).ok_or_else(bad_inventory)?)
        .map_err(|_| bad_inventory())?;
    crate::index::validate_index_id(index_id).map_err(|_| bad_inventory())?;
    let suffix = tail
        .get(4 + len..)
        .and_then(|rest| rest.strip_prefix(&[EDGE_DIR_FORWARD]));
    let (src, rel, dst, owner) = decode_edge_suffix(suffix.ok_or_else(bad_inventory)?)?;
    if owner != target.pk {
        return Err(bad_inventory());
    }
    Ok(encode_edge_key(
        target.namespace,
        index_id,
        EDGE_DIR_REVERSE,
        &dst,
        &rel,
        &src,
        &owner,
    ))
}

type PostingDelta<'a> = (Vec<Vec<u8>>, Vec<&'a [u8]>);

fn posting_delta<'a, F>(
    target: &IndexTarget<'_>,
    prev: &'a ReversePostings,
    old_pin: bool,
    desired: &'a PostingPairs<'_>,
    new_pin: bool,
    mut read: F,
) -> Result<PostingDelta<'a>, MembusError>
where
    F: FnMut(&[u8], &[u8]) -> Result<Vec<u8>, MembusError>,
{
    let mut keys: HashSet<&[u8]> = prev.edge_keys.iter().map(Vec::as_slice).collect();
    if keys.len() != prev.edge_keys.len() || (old_pin && keys.is_empty()) {
        return Err(bad_inventory());
    }
    let mut deletes = Vec::new();
    let mut puts = Vec::new();
    for forward in &prev.edge_keys {
        if !keys.contains(forward.as_slice()) {
            continue;
        }
        // Legacy inventories list each forward key before its reverse key. New inventories
        // keep that property and order the pairs by forward key.
        let reverse = reverse_key(target, forward)?;
        keys.remove(forward.as_slice());
        if !keys.remove(reverse.as_slice()) {
            return Err(bad_inventory());
        }
        let previous = read(forward, &reverse)?;
        if old_pin && !previous.is_empty() {
            return Err(bad_inventory());
        }
        match desired.get(forward) {
            None => {
                deletes.push(forward.clone());
                deletes.push(reverse);
            }
            Some((_, meta)) if previous.as_slice() != physical_meta(meta, new_pin) => {
                puts.push(forward.as_slice());
            }
            Some(_) => {}
        }
    }
    let old: HashSet<_> = prev.edge_keys.iter().map(Vec::as_slice).collect();
    puts.extend(
        desired
            .keys()
            .filter(|key| !old.contains(key.as_slice()))
            .map(Vec::as_slice),
    );
    Ok((deletes, puts))
}

fn physical_meta(meta: &[u8], factored: bool) -> &[u8] {
    if factored {
        &[]
    } else {
        meta
    }
}

pub(crate) fn apply_index_mutations_in_tx(
    tx: &Transaction<'_, OptimisticTransactionDB>,
    read_opts: &ReadOptions,
    cfs: &IndexCfHandles<'_>,
    target: &IndexTarget<'_>,
    new_indexes: Option<&IndexMutations>,
    owner_factoring: bool,
) -> Result<(), MembusError> {
    let prev_raw = tx
        .get_pinned_for_update_cf_opt(cfs.rev, target.enc_pk, true, read_opts)
        .map_err(map_tx_err)?;
    let old_raw = prev_raw.as_deref();
    let prev = old_raw
        .map(ReversePostings::decode)
        .transpose()?
        .unwrap_or_default();
    let old_pin = old_raw
        .map(ReversePostings::split_owner_pin)
        .transpose()?
        .and_then(|(pin, _)| pin);
    let empty = IndexMutations::default();
    let muts = new_indexes.unwrap_or(&empty);
    let desired = desired_postings(target, muts);
    // Replication and log entries still carry the full inline image. With the opt-in
    // `owner_factoring`, local storage can share identical metadata without interpreting any
    // of the producer's bytes; otherwise it keeps the legacy inline layout.
    let pin = desired
        .values()
        .next()
        .map(|(_, meta)| *meta)
        .filter(|meta| {
            owner_factoring
                && desired.len() > 1
                && !meta.is_empty()
                && desired.values().all(|(_, candidate)| candidate == meta)
        });
    let (deletes, puts) = posting_delta(
        target,
        &prev,
        old_pin.is_some(),
        &desired,
        pin.is_some(),
        |fwd, rev| {
            let forward = tx
                .get_pinned_cf_opt(cfs.edge, fwd, read_opts)
                .map_err(map_tx_err)?
                .ok_or_else(bad_inventory)?;
            let reverse = tx
                .get_pinned_cf_opt(cfs.edge, rev, read_opts)
                .map_err(map_tx_err)?
                .ok_or_else(bad_inventory)?;
            if forward.as_ref() != reverse.as_ref() {
                return Err(bad_inventory());
            }
            Ok(forward.to_vec())
        },
    )?;
    let mut manifest = ReversePostings::default();
    let mut touched_ordered_indexes: BTreeSet<String> = BTreeSet::new();
    for old_ord in &prev.ord_keys {
        touched_ordered_indexes.insert(
            extract_ordered_index_id(target.namespace, old_ord)?.to_owned(),
        );
        tx.delete_cf(cfs.ord, old_ord).map_err(map_tx_err)?;
    }
    let mut seen = HashSet::with_capacity(muts.ordered.len());
    for ord in &muts.ordered {
        touched_ordered_indexes.insert(ord.index_id.clone());
        let key = encode_ordered_key(target.namespace, &ord.index_id, &ord.sort_key, target.pk);
        tx.put_cf(cfs.ord, &key, &ord.summary).map_err(map_tx_err)?;
        if seen.insert(key.clone()) {
            manifest.ord_keys.push(key);
        }
    }
    for index_id in &touched_ordered_indexes {
        let ver_key = ordered_index_version_key(target.namespace, index_id);
        let cur = decode_ordered_index_version(
            tx.get_pinned_for_update_cf_opt(cfs.meta, &ver_key, true, read_opts)
                .map_err(map_tx_err)?
                .as_deref(),
        )?;
        let next = cur.checked_add(1).ok_or_else(|| {
            MembusError::Storage(format!(
                "ordered index version overflow for '{}:{}'",
                target.namespace, index_id
            ))
        })?;
        tx.put_cf(cfs.meta, &ver_key, next.to_be_bytes())
            .map_err(map_tx_err)?;
    }
    for key in deletes {
        tx.delete_cf(cfs.edge, &key).map_err(map_tx_err)?;
    }
    for fwd in puts {
        let (rev, meta) = &desired[fwd];
        let meta = physical_meta(meta, pin.is_some());
        tx.put_cf(cfs.edge, fwd, meta).map_err(map_tx_err)?;
        tx.put_cf(cfs.edge, rev, meta).map_err(map_tx_err)?;
    }
    for (forward, (reverse, _)) in &desired {
        manifest.edge_keys.push(forward.clone());
        manifest.edge_keys.push(reverse.clone());
    }
    if manifest.is_empty() {
        if old_raw.is_some() {
            tx.delete_cf(cfs.rev, target.enc_pk).map_err(map_tx_err)?;
        }
    } else {
        let next = manifest.encode_with_owner_pin(pin);
        if old_raw != Some(next.as_slice()) {
            tx.put_cf(cfs.rev, target.enc_pk, next)
                .map_err(map_tx_err)?;
        }
    }
    Ok(())
}

/// Resolve factored metadata against the same snapshot and cache one header per visible owner.
pub(super) struct GraphMetadata<'a> {
    snapshot: &'a crate::storage::OwnedSnapshot,
    manifests: Arc<BoundColumnFamily<'a>>,
    namespace: &'a str,
    pins: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

impl<'a> GraphMetadata<'a> {
    pub(super) fn new(
        storage: &'a super::state::RocksDbStorage,
        snapshot: &'a crate::storage::OwnedSnapshot,
        namespace: &'a str,
    ) -> Result<Self, MembusError> {
        use crate::storage::constants::CF_IDX_REV;
        Ok(Self {
            snapshot,
            manifests: storage.cf(CF_IDX_REV)?,
            namespace,
            pins: HashMap::new(),
        })
    }

    pub(super) fn resolve<'b>(
        &'b mut self,
        owner: &[u8],
        inline: &'b [u8],
    ) -> Result<&'b [u8], MembusError> {
        if !inline.is_empty() {
            return Ok(inline);
        }
        if !self.pins.contains_key(owner) {
            let key = crate::storage::codec::encode_kv_key(self.namespace, owner);
            let manifest = self
                .snapshot
                .inner()
                .get_pinned_cf(&self.manifests, key)
                .map_err(map_tx_err)?
                .ok_or_else(bad_inventory)?;
            let (pin, _) = ReversePostings::split_owner_pin(&manifest)?;
            self.pins.insert(owner.to_vec(), pin.map(<[u8]>::to_vec));
        }
        Ok(self.pins[owner].as_deref().unwrap_or(inline))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::NeighborQueryOptions;
    use crate::storage::{
        NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine, CF_IDX_EDGE, CF_IDX_ORD,
        CF_IDX_REV, CF_META,
    };
    use crate::types::{
        Ack, ExpectedVersion, GraphEdgeEntry, IndexedMutation, MutationOp, ReplicatedDelta,
        ReplicationStamp, WriteMutation,
    };

    #[test]
    fn changing_one_edge_and_its_owner_pin_stages_five_index_operations() {
        let dir = tempfile::tempdir().unwrap();
        let storage = RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .unwrap();
        let cfs = IndexCfHandles {
            edge: &storage.cf(CF_IDX_EDGE).unwrap(),
            ord: &storage.cf(CF_IDX_ORD).unwrap(),
            rev: &storage.cf(CF_IDX_REV).unwrap(),
            meta: &storage.cf(CF_META).unwrap(),
        };
        let key = crate::storage::codec::encode_kv_key("graph", b"owner");
        let target = IndexTarget {
            namespace: "graph",
            pk: b"owner",
            enc_pk: &key,
        };
        let indexes = |revision: u8, last: &[u8]| IndexMutations {
            ordered: Vec::new(),
            edges: (0..100)
                .map(|i| format!("stable-{i:03}").into_bytes())
                .chain(std::iter::once(last.to_vec()))
                .map(|dst_id| GraphEdgeEntry {
                    index_id: "links".to_owned(),
                    src_id: b"source".to_vec(),
                    dst_id,
                    rel_label: b"rel".to_vec(),
                    meta: vec![revision; 8],
                })
                .collect(),
        };
        let apply = |indexes: &IndexMutations| {
            let tx = storage.db.transaction();
            apply_index_mutations_in_tx(
                &tx,
                &ReadOptions::default(),
                &cfs,
                &target,
                Some(indexes),
                true,
            )
            .unwrap();
            tx.commit().unwrap();
        };
        apply(&indexes(1, b"old"));
        let original = storage.open_snapshot().unwrap();
        let before = storage.rocksdb_latest_sequence();
        apply(&indexes(2, b"new"));
        assert_eq!(storage.rocksdb_latest_sequence() - before, 5);
        let current = storage.open_snapshot().unwrap();
        for (snapshot, revision, destination) in [(&original, 1, b"old"), (&current, 2, b"new")] {
            let page = storage
                .query_neighbors(
                    snapshot,
                    "graph",
                    "links",
                    b"source",
                    &NeighborQueryOptions::default(),
                )
                .unwrap();
            assert_eq!(page.edges.len(), 101);
            assert!(page.edges.iter().all(|edge| edge.meta == vec![revision; 8]));
            assert!(page.edges.iter().any(|edge| edge.dst_id == destination));
        }
        let before = storage.rocksdb_latest_sequence();
        apply(&indexes(3, b"new"));
        assert_eq!(storage.rocksdb_latest_sequence() - before, 1);
        apply(&indexes(3, b"new"));
        assert_eq!(storage.rocksdb_latest_sequence() - before, 1);
    }

    const NS: &str = "graph";

    fn open_store(dir: &std::path::Path, graph_owner_factoring: bool) -> RocksDbStorage {
        let config = StorageConfig {
            graph_owner_factoring,
            ..StorageConfig::default()
        };
        RocksDbStorage::open(dir, config, Arc::new(NoopPublisher)).unwrap()
    }

    fn shared_meta_edges(meta: &[u8]) -> IndexMutations {
        IndexMutations {
            ordered: Vec::new(),
            edges: [b"a".as_slice(), b"b", b"c"]
                .into_iter()
                .map(|dst| GraphEdgeEntry {
                    index_id: "links".to_owned(),
                    src_id: b"source".to_vec(),
                    rel_label: b"rel".to_vec(),
                    dst_id: dst.to_vec(),
                    meta: meta.to_vec(),
                })
                .collect(),
        }
    }

    /// The stored owner manifest and the stored value of every edge key it lists.
    fn stored_owner(storage: &RocksDbStorage, owner: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let key = crate::storage::codec::encode_kv_key(NS, owner);
        let manifest = storage
            .db
            .get_cf(&storage.cf(CF_IDX_REV).unwrap(), key)
            .unwrap()
            .expect("owner manifest");
        let edge_cf = storage.cf(CF_IDX_EDGE).unwrap();
        let values = ReversePostings::decode(&manifest)
            .unwrap()
            .edge_keys
            .iter()
            .map(|edge| storage.db.get_cf(&edge_cf, edge).unwrap().expect("edge"))
            .collect();
        (manifest, values)
    }

    /// The layout the pre-66889251 decoder reads: an untagged `ReversePostings::encode()`
    /// manifest and the full metadata inline on both postings of every edge.
    fn assert_legacy_inline(storage: &RocksDbStorage, owner: &[u8], meta: &[u8]) {
        let (manifest, values) = stored_owner(storage, owner);
        assert_ne!(manifest[..4], u32::MAX.to_be_bytes());
        assert_eq!(ReversePostings::split_owner_pin(&manifest).unwrap().0, None);
        let decoded = ReversePostings::decode(&manifest).unwrap();
        assert_eq!(manifest, decoded.encode());
        assert_eq!(values.len(), 6);
        assert!(values.iter().all(|value| value == meta));
    }

    fn assert_factored(storage: &RocksDbStorage, owner: &[u8], meta: &[u8]) {
        let (manifest, values) = stored_owner(storage, owner);
        assert_eq!(manifest[..4], u32::MAX.to_be_bytes());
        assert_eq!(
            ReversePostings::split_owner_pin(&manifest).unwrap().0,
            Some(meta)
        );
        assert_eq!(values.len(), 6);
        assert!(values.iter().all(Vec::is_empty));
    }

    fn neighbor_metas(storage: &RocksDbStorage) -> Vec<(Vec<u8>, Vec<u8>)> {
        let snapshot = storage.open_snapshot().unwrap();
        let page = storage
            .query_neighbors(
                &snapshot,
                NS,
                "links",
                b"source",
                &NeighborQueryOptions::default(),
            )
            .unwrap();
        page.edges
            .into_iter()
            .map(|edge| (edge.dst_id, edge.meta))
            .collect()
    }

    fn put_owner(storage: &RocksDbStorage, owner: &[u8], indexes: &IndexMutations) {
        storage
            .put_indexed(
                NS,
                owner,
                b"value",
                Ack::Fast,
                ExpectedVersion::Any,
                Some(indexes),
                None,
            )
            .unwrap();
    }

    #[test]
    fn default_put_tx_and_replicated_apply_store_the_legacy_inline_layout() {
        use sha2::{Digest, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let storage = open_store(dir.path(), false);
        assert!(!StorageConfig::default().graph_owner_factoring);
        let indexes = shared_meta_edges(b"shared-meta");

        put_owner(&storage, b"put-owner", &indexes);
        storage
            .commit_indexed_tx(
                &[],
                &[IndexedMutation {
                    mutation: WriteMutation {
                        namespace: NS.to_owned(),
                        key: b"tx-owner".to_vec(),
                        op: MutationOp::Put {
                            value: b"value".to_vec(),
                        },
                    },
                    indexes: Some(indexes.clone()),
                    search_op: None,
                }],
                Ack::Fast,
            )
            .unwrap();
        let applied = storage
            .apply_replicated_delta(
                "local",
                &ReplicatedDelta {
                    stamp: ReplicationStamp {
                        timestamp_ms: u64::MAX / 2,
                        origin_node_id: "peer".to_owned(),
                        origin_seq: 1,
                        value_sha256: Sha256::digest(b"value").into(),
                    },
                    namespace: NS.to_owned(),
                    key: b"replica-owner".to_vec(),
                    op: MutationOp::Put {
                        value: b"value".to_vec(),
                    },
                    preserve_indexes: false,
                    indexes: Some(indexes.clone()),
                    search_op: None,
                    idempotency_receipt: None,
                },
                Ack::Fast,
            )
            .unwrap();
        assert!(applied.applied);

        for owner in [b"put-owner".as_slice(), b"tx-owner", b"replica-owner"] {
            assert_legacy_inline(&storage, owner, b"shared-meta");
        }
    }

    #[test]
    fn explicit_owner_pin_expanded_per_edge_is_stored_inline_by_default() {
        // PUT /v2/index/graph/owner copies owner_pin into every edge's meta before storage
        // (graph_write.rs), so the storage gate alone decides whether it is factored.
        let dir = tempfile::tempdir().unwrap();
        let storage = open_store(dir.path(), false);
        put_owner(&storage, b"pinned-owner", &shared_meta_edges(b"owner-pin"));
        assert_legacy_inline(&storage, b"pinned-owner", b"owner-pin");
        let metas = neighbor_metas(&storage);
        assert_eq!(metas.len(), 3);
        assert!(metas.iter().all(|(_, meta)| meta == b"owner-pin"));
    }

    #[test]
    fn opt_in_store_factors_shared_metadata_on_the_put_route() {
        let dir = tempfile::tempdir().unwrap();
        let storage = open_store(dir.path(), true);
        put_owner(&storage, b"put-owner", &shared_meta_edges(b"shared-meta"));
        assert_factored(&storage, b"put-owner", b"shared-meta");
        let metas = neighbor_metas(&storage);
        assert_eq!(metas.len(), 3);
        assert!(metas.iter().all(|(_, meta)| meta == b"shared-meta"));
    }

    #[test]
    fn rewriting_a_factored_owner_with_the_flag_off_restores_the_inline_layout() {
        let dir = tempfile::tempdir().unwrap();
        let storage = open_store(dir.path(), false);
        let cfs = IndexCfHandles {
            edge: &storage.cf(CF_IDX_EDGE).unwrap(),
            ord: &storage.cf(CF_IDX_ORD).unwrap(),
            rev: &storage.cf(CF_IDX_REV).unwrap(),
            meta: &storage.cf(CF_META).unwrap(),
        };
        let key = crate::storage::codec::encode_kv_key(NS, b"owner");
        let target = IndexTarget {
            namespace: NS,
            pk: b"owner",
            enc_pk: &key,
        };
        let indexes = shared_meta_edges(b"shared-meta");
        let apply = |owner_factoring: bool| {
            let tx = storage.db.transaction();
            apply_index_mutations_in_tx(
                &tx,
                &ReadOptions::default(),
                &cfs,
                &target,
                Some(&indexes),
                owner_factoring,
            )
            .unwrap();
            tx.commit().unwrap();
        };

        apply(true);
        assert_factored(&storage, b"owner", b"shared-meta");
        let factored = neighbor_metas(&storage);
        assert_eq!(factored.len(), 3);

        apply(false);
        assert_legacy_inline(&storage, b"owner", b"shared-meta");
        assert_eq!(neighbor_metas(&storage), factored);
    }
}
