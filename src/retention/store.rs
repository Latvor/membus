use std::{collections::HashSet, fs, path::Path, sync::Arc};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    storage::{
        NoopPublisher, OwnedSnapshot, RocksDbStorage, StorageConfig, StorageEngine,
        META_KEY_RESTORE_LINEAGE,
    },
    types::{
        Ack, ExpectedVersion, MutationOp, ScanOptions, StoredRecord, VersionGuard, WriteMutation,
    },
};

use super::{
    protocol::{self, Operation, Receipt, Recover, Recovered, Version, Write},
    Error, OpenMode, Release, Stream,
};

const NS: &str = "append-only-retention";
const MARKER: &[u8] = b"M";
const CHUNK: usize = 8 * 1024 * 1024;

pub(super) struct Store {
    db: RocksDbStorage,
    marker: Marker,
    scopes: HashSet<Vec<u8>>,
    #[cfg(test)]
    pub(super) fault: std::cell::Cell<Option<Fault>>,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Barrier,
    BeforeCommit,
    AfterCommit,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    edition: String,
    identity: [u8; 32],
    epoch: u64,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    stream: Stream,
    attempt: Vec<u8>,
}

struct History {
    mapping: Option<(Mapping, u64)>,
    tip: Option<Receipt>,
    selected: Option<Selected>,
}

struct Selected {
    receipt: Receipt,
    previous: Option<Receipt>,
    payload: Vec<u8>,
}

impl Store {
    pub fn open(
        path: &Path,
        identity: [u8; 32],
        mode: OpenMode,
        scopes: &HashSet<Vec<u8>>,
    ) -> Result<Self, Error> {
        let expected = match mode {
            OpenMode::Initialize => {
                fs::create_dir(path).map_err(|_| Error::Unavailable)?;
                None
            }
            OpenMode::Reopen {
                continuity: Some(version),
            } => {
                // The generic opener can create a database. Only an existing
                // private RocksDB directory is eligible for the reopen path.
                if version.epoch == 0
                    || version.seq == 0
                    || !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
                    || !fs::symlink_metadata(path.join("CURRENT")).is_ok_and(|m| m.is_file())
                {
                    return Err(Error::Unavailable);
                }
                Some(version)
            }
            OpenMode::Reopen { continuity: None } => return Err(Error::Unavailable),
        };
        let db = RocksDbStorage::open(
            path,
            StorageConfig {
                bg_sync_interval: None,
                #[cfg(test)]
                max_idempotency_entries: 2,
                ..StorageConfig::default()
            },
            Arc::new(NoopPublisher),
        )
        .map_err(|_| Error::Unavailable)?;
        let epoch = db.epoch();
        let store = Self {
            db,
            marker: Marker {
                edition: protocol::EDITION.into(),
                identity,
                epoch,
            },
            scopes: scopes.clone(),
            #[cfg(test)]
            fault: std::cell::Cell::new(None),
        };
        if let Some(version) = expected {
            if epoch != version.epoch || store.db.latest_seq() < version.seq {
                return Err(Error::Unavailable);
            }
        } else {
            let mut rows = vec![(MARKER.to_vec(), serialize(&store.marker)?)];
            rows.extend(
                scopes
                    .iter()
                    .map(|scope| (key(b'S', &[scope]), scope.clone())),
            );
            store.create(Vec::new(), rows)?;
        }
        let cut = store.cut()?;
        let marker = cut.required(MARKER)?;
        for scope in scopes {
            let row = cut.required(&key(b'S', &[scope]))?;
            if row.value != *scope || row.meta.version != marker.meta.version {
                return Err(Error::Unavailable);
            }
            store.expiry(&cut, scope)?;
        }
        Ok(store)
    }

    pub fn position(&self) -> Result<Version, Error> {
        let cut = self.cut()?;
        Ok(cut.version(cut.snapshot.snapshot_seq()))
    }

    fn cut(&self) -> Result<Cut<'_>, Error> {
        #[cfg(test)]
        self.fail(Fault::Barrier)?;
        self.db.flush_wal(true).map_err(|_| Error::Unavailable)?;
        let snapshot = self.db.open_snapshot().map_err(|_| Error::Unavailable)?;
        if self
            .db
            .meta_get_in_snapshot(&snapshot, META_KEY_RESTORE_LINEAGE)
            .map_err(|_| Error::Unavailable)?
            .is_some()
        {
            return Err(Error::Unavailable);
        }
        let cut = Cut {
            store: self,
            snapshot,
        };
        let row = cut.required(MARKER)?;
        if self.db.epoch() != self.marker.epoch || parse::<Marker>(&row.value)? != self.marker {
            return Err(Error::Unavailable);
        }
        Ok(cut)
    }

    fn expiry(&self, cut: &Cut<'_>, scope: &[u8]) -> Result<Option<Release>, Error> {
        let release = match (
            cut.get(&key(b'X', &[scope]))?,
            cut.get(&key(b'Y', &[scope]))?,
        ) {
            (None, None) => return Ok(None),
            (Some(row), Some(witness))
                if row.meta.version == witness.meta.version && row.value == witness.value =>
            {
                row
            }
            _ => return Err(Error::Unavailable),
        };
        let release: Release = parse(&release.value)?;
        if release.scope != scope
            || release.edition != protocol::EDITION
            || release.effective_utc_ms == 0
            || release.record_id.is_empty()
            || release.record_id.len() > 1024
            || release.record_sha256 == [0; 32]
        {
            return Err(Error::Unavailable);
        }
        Ok(Some(release))
    }

    fn scope_guards(&self, cut: &Cut<'_>, scope: &[u8]) -> Result<Vec<VersionGuard>, Error> {
        if !self.scopes.contains(scope) {
            return Err(Error::Forbidden);
        }
        let marker = cut.required(MARKER)?;
        let scope_key = key(b'S', &[scope]);
        let row = cut.required(&scope_key)?;
        if row.value != scope || row.meta.version != marker.meta.version {
            return Err(Error::Unavailable);
        }
        Ok(vec![
            guard(
                MARKER.to_vec(),
                ExpectedVersion::Version(marker.meta.version),
            ),
            guard(scope_key, ExpectedVersion::Version(row.meta.version)),
        ])
    }

    pub fn release(&self, release: &Release) -> Result<(), Error> {
        let cut = self.cut()?;
        let guards = self.scope_guards(&cut, &release.scope)?;
        if self.expiry(&cut, &release.scope)?.is_some() {
            return Err(Error::Expired);
        }
        let bytes = serialize(release)?;
        self.create(
            guards,
            vec![
                (key(b'X', &[&release.scope]), bytes.clone()),
                (key(b'Y', &[&release.scope]), bytes),
            ],
        )?;
        if self.expiry(&self.cut()?, &release.scope)?.is_none() {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    pub fn write(&self, input: Write) -> Result<Receipt, Error> {
        let scope = &input.stream.scope;
        let cut = self.cut()?;
        let mut guards = self.scope_guards(&cut, scope)?;
        if self.expiry(&cut, scope)?.is_some() {
            return Err(Error::Expired);
        }
        guards.push(guard(key(b'X', &[scope]), ExpectedVersion::Absent));
        guards.push(guard(key(b'Y', &[scope]), ExpectedVersion::Absent));
        let history = cut.history(&input.stream, input.sequence)?;
        let mut expected = Receipt::from_write(&input);
        if let Some(selected) = history.selected {
            expected.durable_version = selected.receipt.durable_version;
            if selected.receipt != expected
                || selected.previous != input.previous
                || selected.payload != input.payload
            {
                return Err(Error::Conflict);
            }
            return Ok(selected.receipt);
        }

        let mut rows = Vec::new();
        let fwd = stream_key(b'F', &input.stream);
        let rev = key(b'R', &[scope, &input.attempt]);
        let prefix = stream_key(b'H', &input.stream);
        match (history.mapping, history.tip) {
            (None, None) if input.operation == Operation::Open => {
                if cut.get(&rev)?.is_some() {
                    return Err(Error::Conflict);
                }
                let bytes = serialize(&Mapping {
                    stream: input.stream.clone(),
                    attempt: input.attempt.clone(),
                })?;
                rows.push((fwd, bytes.clone()));
                rows.push((rev, bytes));
            }
            (Some((mapping, version)), Some(tip)) => {
                if mapping.attempt != input.attempt
                    || tip.operation == Operation::Close
                    || tip.sequence.checked_add(1) != Some(input.sequence)
                    || input.previous.as_ref() != Some(&tip)
                    || !reservation_extends(&tip, &expected)
                {
                    return Err(Error::Conflict);
                }
                guards.push(guard(fwd, ExpectedVersion::Version(version)));
                guards.push(guard(rev, ExpectedVersion::Version(version)));
                for suffix in [0, 1] {
                    guards.push(guard(
                        event_key(&prefix, tip.sequence, suffix),
                        ExpectedVersion::Version(tip.durable_version.seq),
                    ));
                }
            }
            _ => return Err(Error::Conflict),
        }

        // Both witnesses have independent keys and are immutable. The zero
        // version placeholder is verified on read and replaced by row metadata.
        let bytes = serialize(&expected)?;
        rows.push((event_key(&prefix, input.sequence, 0), bytes.clone()));
        rows.push((event_key(&prefix, input.sequence, 1), bytes));
        for (index, chunk) in chunks(&input.payload).enumerate() {
            rows.push((
                event_key(&prefix, input.sequence, 2 + index as u8),
                chunk.to_vec(),
            ));
        }
        drop(cut);
        let committed = self.create(guards, rows)?;
        #[cfg(test)]
        self.fail(Fault::AfterCommit)?;

        let readback = self
            .cut()?
            .history(&input.stream, input.sequence)?
            .selected
            .ok_or(Error::Unavailable)?;
        expected.durable_version = committed;
        if readback.receipt != expected
            || readback.previous != input.previous
            || readback.payload != input.payload
        {
            return Err(Error::Unavailable);
        }
        Ok(readback.receipt)
    }

    pub fn recover(&self, input: Recover) -> Result<Recovered, Error> {
        let cut = self.cut()?;
        self.scope_guards(&cut, &input.stream.scope)?;
        if self.expiry(&cut, &input.stream.scope)?.is_some() {
            return Err(Error::Expired);
        }
        let history = cut.history(&input.stream, input.sequence)?;
        let Some(tip) = history.tip else {
            if input.sequence != 0 {
                return Err(Error::Conflict);
            }
            return Ok(Recovered {
                state: "absent",
                tip: None,
                receipt: None,
                payload: None,
            });
        };
        if input.tip.as_ref().is_some_and(|expected| expected != &tip) {
            return Err(Error::Conflict);
        }
        let selected = history.selected.ok_or(Error::Conflict)?;
        Ok(Recovered {
            state: if tip.operation == Operation::Close {
                "closed"
            } else {
                "partial"
            },
            tip: Some(tip),
            receipt: Some(selected.receipt),
            payload: Some(STANDARD.encode(selected.payload)),
        })
    }

    fn create(
        &self,
        mut guards: Vec<VersionGuard>,
        rows: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<Version, Error> {
        let mutations: Vec<_> = rows
            .into_iter()
            .map(|(key, value)| {
                guards.push(guard(key.clone(), ExpectedVersion::Absent));
                WriteMutation {
                    namespace: NS.into(),
                    key,
                    op: MutationOp::Put { value },
                }
            })
            .collect();
        #[cfg(test)]
        self.fail(Fault::BeforeCommit)?;
        let result = self
            .db
            .commit_tx(&guards, &mutations, Ack::Flush)
            .map_err(|_| Error::Unavailable)?;
        if result.epoch != self.marker.epoch
            || result.seq == 0
            || result.versions.len() != mutations.len()
            || result.versions.iter().any(|&version| version != result.seq)
        {
            return Err(Error::Unavailable);
        }
        Ok(Version {
            epoch: result.epoch,
            seq: result.seq,
        })
    }

    #[cfg(test)]
    fn fail(&self, stage: Fault) -> Result<(), Error> {
        if self.fault.get() == Some(stage) {
            self.fault.set(None);
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn damage(&self, key: Vec<u8>, value: Option<Vec<u8>>) {
        let op = value.map_or(MutationOp::Remove, |value| MutationOp::Put { value });
        self.db
            .commit_tx(
                &[],
                &[WriteMutation {
                    namespace: NS.into(),
                    key,
                    op,
                }],
                Ack::Flush,
            )
            .unwrap();
    }

    #[cfg(test)]
    pub(super) fn exercise_ordinary_receipt_pruning(&self) {
        use crate::types::{IdempotencyContext, IndexedMutation};

        let mut first = None;
        for number in 0..5u8 {
            let namespace = "synthetic-ordinary";
            let context = IdempotencyContext {
                scope_namespace: namespace.into(),
                principal_id: None,
                is_tx: true,
                key: format!("synthetic-{number}"),
                request_fingerprint_sha256: [number; 32],
            };
            let mutation = IndexedMutation {
                mutation: WriteMutation {
                    namespace: namespace.into(),
                    key: vec![number],
                    op: MutationOp::Put {
                        value: vec![number],
                    },
                },
                indexes: None,
                search_op: None,
            };
            let (_, replayed) = self
                .db
                .commit_indexed_tx_idempotent(&[], &[mutation], Ack::Flush, Some(&context))
                .unwrap();
            assert!(!replayed);
            if number == 0 {
                assert!(self
                    .db
                    .lookup_idempotent_commit(&context, Ack::Flush)
                    .unwrap()
                    .is_some());
                first = Some(context);
            }
        }
        assert!(self
            .db
            .lookup_idempotent_commit(&first.unwrap(), Ack::Flush)
            .unwrap()
            .is_none());
    }

    #[cfg(test)]
    pub(super) fn inspect(&self, key: &[u8]) -> Option<StoredRecord> {
        self.cut().unwrap().get(key).unwrap()
    }
}

struct Cut<'a> {
    store: &'a Store,
    snapshot: OwnedSnapshot,
}

impl Cut<'_> {
    fn version(&self, seq: u64) -> Version {
        Version {
            epoch: self.store.marker.epoch,
            seq,
        }
    }

    fn check_row(&self, row: &StoredRecord) -> Result<(), Error> {
        if row.meta.version == 0
            || row.meta.version > self.snapshot.snapshot_seq()
            || row.meta.flags != 0
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<StoredRecord>, Error> {
        let row = self
            .store
            .db
            .get_in_snapshot(&self.snapshot, NS, key)
            .map_err(|_| Error::Unavailable)?;
        if let Some(row) = &row {
            self.check_row(row)?;
        }
        Ok(row)
    }

    fn required(&self, key: &[u8]) -> Result<StoredRecord, Error> {
        self.get(key)?.ok_or(Error::Unavailable)
    }

    fn check_mappings(&self, stream: &Stream) -> Result<Option<(Mapping, u64)>, Error> {
        let mut selected = None;
        for (tag, inverse) in [(b'F', b'R'), (b'R', b'F')] {
            let mut rows = Rows::new(self, key(tag, &[&stream.scope]));
            while let Some(row) = rows.next()? {
                let mapping: Mapping = parse(&row.value)?;
                mapping.stream.validate().map_err(|_| Error::Unavailable)?;
                protocol::identity(&mapping.attempt).map_err(|_| Error::Unavailable)?;
                if mapping.stream.scope != stream.scope {
                    return Err(Error::Unavailable);
                }
                let fwd = stream_key(b'F', &mapping.stream);
                let rev = key(b'R', &[&stream.scope, &mapping.attempt]);
                let (own, other) = if inverse == b'R' {
                    (fwd, rev)
                } else {
                    (rev, fwd)
                };
                if row.key != own {
                    return Err(Error::Unavailable);
                }
                let other = self.required(&other)?;
                if row.value != other.value || row.meta.version != other.meta.version {
                    return Err(Error::Unavailable);
                }
                if tag == b'F' && &mapping.stream == stream {
                    selected = Some((mapping, row.meta.version));
                }
            }
        }
        Ok(selected)
    }

    fn history(&self, stream: &Stream, select: u64) -> Result<History, Error> {
        let mapping = self.check_mappings(stream)?;
        let prefix = stream_key(b'H', stream);
        let mut rows = Rows::new(self, prefix.clone());
        let mut tip: Option<Receipt> = None;
        let mut selected = None;
        let mut sequence = 0u64;
        if let Some((mapping, opened_version)) = &mapping {
            while let Some(progress) = rows.next()? {
                let version = progress.meta.version;
                if progress.key != event_key(&prefix, sequence, 0)
                    || (sequence == 0 && version != *opened_version)
                    || tip
                        .as_ref()
                        .is_some_and(|prior| prior.operation == Operation::Close)
                {
                    return Err(Error::Unavailable);
                }
                let stored = rows.expect(&event_key(&prefix, sequence, 1), version)?;
                if progress.value != stored.value {
                    return Err(Error::Unavailable);
                }
                let mut receipt: Receipt = parse(&stored.value)?;
                if receipt.durable_version != (Version { epoch: 0, seq: 0 }) {
                    return Err(Error::Unavailable);
                }
                receipt.durable_version = self.version(version);
                let (identity, attempt) = receipt.validate().map_err(|_| Error::Unavailable)?;
                if &identity != stream
                    || attempt != mapping.attempt
                    || receipt.sequence != sequence
                    || receipt.prior_version != tip.as_ref().map(|p| p.durable_version)
                    || tip
                        .as_ref()
                        .is_some_and(|p| !reservation_extends(p, &receipt))
                {
                    return Err(Error::Unavailable);
                }

                let length = receipt.length as usize;
                let mut hash = Sha256::new();
                let mut payload = Vec::new();
                if sequence == select {
                    payload
                        .try_reserve_exact(length)
                        .map_err(|_| Error::Unavailable)?;
                }
                for index in 0..length.max(1).div_ceil(CHUNK) {
                    let original =
                        rows.expect(&event_key(&prefix, sequence, 2 + index as u8), version)?;
                    if original.value.len() != (length - index * CHUNK).min(CHUNK) {
                        return Err(Error::Unavailable);
                    }
                    hash.update(&original.value);
                    if sequence == select {
                        payload.extend_from_slice(&original.value);
                    }
                }
                if crate::types::encode_sha256_hex(&hash.finalize().into()) != receipt.sha256 {
                    return Err(Error::Unavailable);
                }
                if sequence == select {
                    selected = Some(Selected {
                        receipt: receipt.clone(),
                        previous: tip.clone(),
                        payload,
                    });
                }
                tip = Some(receipt);
                sequence = sequence.checked_add(1).ok_or(Error::Unavailable)?;
            }
            if tip.is_none() {
                return Err(Error::Unavailable);
            }
        } else if rows.next()?.is_some() {
            return Err(Error::Unavailable);
        }
        Ok(History {
            mapping,
            tip,
            selected,
        })
    }
}

// Scan the actual record CF, including unexpected rows, at the same snapshot
// as the mapping, scope and point reads. A nonadvancing or partial page fails.
struct Rows<'a, 'db> {
    cut: &'a Cut<'db>,
    prefix: Vec<u8>,
    cursor: Option<Vec<u8>>,
    pending: std::vec::IntoIter<StoredRecord>,
    done: bool,
}

impl<'a, 'db> Rows<'a, 'db> {
    fn new(cut: &'a Cut<'db>, prefix: Vec<u8>) -> Self {
        Self {
            cut,
            prefix,
            cursor: None,
            pending: Vec::new().into_iter(),
            done: false,
        }
    }

    fn next(&mut self) -> Result<Option<StoredRecord>, Error> {
        if self.pending.len() == 0 && !self.done {
            let page = self
                .cut
                .store
                .db
                .scan_prefix(
                    &self.cut.snapshot,
                    NS,
                    &self.prefix,
                    &ScanOptions {
                        after_key: self.cursor.clone(),
                        limit: 64,
                        max_bytes: CHUNK + 65536,
                    },
                )
                .map_err(|_| Error::Unavailable)?;
            if page.snapshot_seq != self.cut.snapshot.snapshot_seq()
                || page.truncated != page.next_cursor.is_some()
            {
                return Err(Error::Unavailable);
            }
            let mut prior = self.cursor.as_deref();
            for row in &page.records {
                self.cut.check_row(row)?;
                if !row.key.starts_with(&self.prefix)
                    || prior.is_some_and(|key| key >= &row.key[..])
                {
                    return Err(Error::Unavailable);
                }
                prior = Some(&row.key);
            }
            if page.truncated && (page.records.is_empty() || page.next_cursor.as_deref() != prior) {
                return Err(Error::Unavailable);
            }
            self.cursor = page.next_cursor;
            self.done = !page.truncated;
            self.pending = page.records.into_iter();
        }
        Ok(self.pending.next())
    }

    fn expect(&mut self, key: &[u8], version: u64) -> Result<StoredRecord, Error> {
        self.next()?
            .filter(|row| row.key == key && row.meta.version == version)
            .ok_or(Error::Unavailable)
    }
}

fn reservation_extends(previous: &Receipt, next: &Receipt) -> bool {
    previous.reservation.is_none() || previous.reservation == next.reservation
}

fn chunks(payload: &[u8]) -> impl Iterator<Item = &[u8]> {
    payload
        .chunks(CHUNK)
        .chain(payload.is_empty().then_some(payload))
}

fn guard(key: Vec<u8>, expected: ExpectedVersion) -> VersionGuard {
    VersionGuard {
        namespace: NS.into(),
        key,
        expected,
    }
}

fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::Unavailable)
}

fn parse<T: DeserializeOwned>(value: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(value).map_err(|_| Error::Unavailable)
}

pub(super) fn key(tag: u8, components: &[&[u8]]) -> Vec<u8> {
    let mut key = vec![tag];
    for component in components {
        // Components have already passed the 1 KiB identity bound.
        key.extend((component.len() as u16).to_be_bytes());
        key.extend(*component);
    }
    key
}

pub(super) fn stream_key(tag: u8, stream: &Stream) -> Vec<u8> {
    key(tag, &[&stream.scope, &stream.request, &stream.leg])
}

pub(super) fn event_key(prefix: &[u8], sequence: u64, suffix: u8) -> Vec<u8> {
    let mut key = prefix.to_vec();
    key.extend(sequence.to_be_bytes());
    key.push(suffix);
    key
}
