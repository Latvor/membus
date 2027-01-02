use std::sync::Arc;

use rocksdb::{
    BoundColumnFamily, OptimisticTransactionDB, OptimisticTransactionOptions, ReadOptions,
    Transaction, WriteOptions,
};
use sha2::{Digest, Sha256};

use crate::storage::codec::{
    decode_record_parts, encode_kv_key, encode_log_entry_v4, encode_log_entry_v5, encode_log_seq,
    encode_record, RECORD_FLAG_COLD_REF,
};
use crate::storage::constants::{
    encode_prefixed_key, CF_IDX_EDGE, CF_IDX_ORD, CF_IDX_REV, CF_KV, CF_LOG, CF_META,
};
use crate::storage::mesh_replication::{
    validate_replication_node_id, META_PREFIX_MESH_LOCAL_LWW, META_PREFIX_MESH_LWW,
    META_PREFIX_MESH_SEARCH_SEEN, META_PREFIX_MESH_TOMB,
};
use crate::storage::metadata::{validate_encoded_idempotency_key, StoredIdempotencyRecord};
use crate::storage::rocksdb_kv::helpers::{
    encode_idempotency_ord_key, estimate_search_op_bytes, map_tx_err, stage_key_directory_delete,
    stage_key_directory_put, verify_expected_version,
};
use crate::storage::rocksdb_kv::index_apply::{
    apply_index_mutations_in_tx, validate_and_estimate_indexes, IndexCfHandles, IndexTarget,
};
use crate::storage::rocksdb_kv::state::{LocalNodeIdentityHistory, RocksDbStorage};
use crate::types::{
    sanitize_search_log_op, validate_key, validate_namespace, validate_value, Ack, ApplyOutcome,
    CommitResult, ExpectedVersion, LogMutationDelta, MembusError, MutationOp,
    ReplicatedApplyResult, ReplicatedDelta, ReplicatedIdempotencyReceipt, ReplicationStamp,
    SearchLogOp, SignalEvent, SignalKind,
};

/// Upper ceiling for replicated timestamps so local `HlcClock::tick()` always retains headroom
/// without saturating at `u64::MAX`.
const MAX_REPLICATED_TIMESTAMP_MS: u64 = u64::MAX - 1_000_000;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct StoredLwwRecord {
    local_applied_seq: u64,
    stamp: ReplicationStamp,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct StoredLocalLwwRecord {
    applied_seq: u64,
    logical_seq: u64,
    ts_ms: u64,
    value_sha256: [u8; 32],
}

/// Parameters for an atomic hot/cold tier swap preserving logical LWW stamp and indexes.
pub(crate) struct TierSwapReq<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) key: &'a [u8],
    pub(crate) new_value: &'a [u8],
    pub(crate) set_cold_flag: bool,
    pub(crate) logical_value_sha256: [u8; 32],
    pub(crate) ack: Ack,
    pub(crate) expected: ExpectedVersion,
}

struct ValidatedReplicatedDelta {
    sanitized_search_op: Option<SearchLogOp>,
    estimated_bytes: usize,
}

struct ReplicatedKeySet {
    enc_key: Vec<u8>,
    lww_key: Vec<u8>,
    local_lww_key: Vec<u8>,
    tomb_key: Vec<u8>,
}

struct ReplicatedWriteCfs<'a> {
    kv: &'a Arc<BoundColumnFamily<'a>>,
    meta: &'a Arc<BoundColumnFamily<'a>>,
    log: &'a Arc<BoundColumnFamily<'a>>,
}

struct LwwLineageUpdate<'a> {
    lww_key: &'a [u8],
    local_lww_key: &'a [u8],
    old_meta: &'a crate::types::RecordMeta,
    prev_lww: Option<StoredLwwRecord>,
    prev_local_lww: Option<StoredLocalLwwRecord>,
    seq: u64,
    logical_value_sha256: [u8; 32],
}

enum ReplicatedClockGuard<'a> {
    /// Incoming stamp is already <= both `hlc.current()` and persisted `hlc_reserved_through`:
    /// safe to commit concurrently with other replicated deltas and local writes without writing
    /// `META_KEY_HLC_FLOOR`.
    Shared(parking_lot::RwLockReadGuard<'a, u64>),
    /// Incoming stamp advances the local clock or persisted floor: hold exclusive lock so floor
    /// update and mutation commit atomically before any local tick observes the commit.
    Exclusive(parking_lot::RwLockWriteGuard<'a, u64>),
}

impl RocksDbStorage {
    pub(crate) fn tier_swap_record_impl(
        &self,
        req: TierSwapReq<'_>,
    ) -> Result<CommitResult, MembusError> {
        validate_namespace(req.namespace)?;
        validate_key(req.key)?;
        validate_value(req.new_value, self.config.max_value_bytes)?;

        let estimated_bytes = req
            .namespace
            .len()
            .saturating_add(req.key.len())
            .saturating_add(req.new_value.len())
            .saturating_add(128);
        let _permit = self.admission.try_acquire(estimated_bytes)?;

        let kv_cf = self.cf(CF_KV)?;
        let log_cf = self.cf(CF_LOG)?;
        let meta_cf = self.cf(CF_META)?;
        let enc_key = encode_kv_key(req.namespace, req.key);
        let lww_key = encode_prefixed_key(META_PREFIX_MESH_LWW, &enc_key);
        let local_lww_key = encode_prefixed_key(META_PREFIX_MESH_LOCAL_LWW, &enc_key);

        let mut write_opts = WriteOptions::default();
        write_opts.set_sync(req.ack == Ack::Flush);
        let mut tx_opts = OptimisticTransactionOptions::default();
        tx_opts.set_snapshot(true);

        let tx = self.db.transaction_opt(&write_opts, &tx_opts);
        let (old_meta, prev_lww, prev_local_lww) = read_tier_swap_state(
            &tx,
            &kv_cf,
            &meta_cf,
            &enc_key,
            &lww_key,
            &local_lww_key,
            &req,
        )?;

        let new_flags = if req.set_cold_flag {
            old_meta.flags | RECORD_FLAG_COLD_REF
        } else {
            old_meta.flags & !RECORD_FLAG_COLD_REF
        };

        let ticket = self.sequencer.reserve();
        let seq = ticket.seq();

        let encoded_val = encode_record(seq, new_flags, old_meta.ts_ms, req.new_value);
        tx.put_cf(&kv_cf, &enc_key, &encoded_val)
            .map_err(map_tx_err)?;
        stage_key_directory_put(&tx, &meta_cf, &enc_key)?;

        preserve_lww_lineage(
            &tx,
            &meta_cf,
            LwwLineageUpdate {
                lww_key: &lww_key,
                local_lww_key: &local_lww_key,
                old_meta: &old_meta,
                prev_lww,
                prev_local_lww,
                seq,
                logical_value_sha256: req.logical_value_sha256,
            },
        )?;

        let delta = LogMutationDelta {
            namespace: req.namespace.to_owned(),
            key: req.key.to_vec(),
            op: MutationOp::Put {
                value: req.new_value.to_vec(),
            },
            flags: new_flags,
            preserve_indexes: true,
            is_tier_swap: true,
            indexes: None,
            search_op: None,
            origin_stamp: None,
        };
        let encoded_log = encode_log_entry_v4(
            self.epoch,
            seq,
            old_meta.ts_ms,
            false,
            &[],
            &[],
            &[delta],
            None,
        );
        tx.put_cf(&log_cf, encode_log_seq(seq), &encoded_log)
            .map_err(map_tx_err)?;

        tx.commit().map_err(map_tx_err)?;
        ticket.commit(Vec::new());

        Ok(CommitResult {
            seq,
            epoch: self.epoch,
            versions: vec![seq],
        })
    }

    // Keep the floor and winning mutation atomic whenever the replicated stamp advances
    // the local HLC or persisted floor. When the stamp is already at or below both, a
    // shared guard avoids false serialization and `META_KEY_HLC_FLOOR` write conflicts.
    fn acquire_replicated_clock_guard(&self, stamp_ms: u64) -> ReplicatedClockGuard<'_> {
        let read = self.hlc_reserved_through.read();
        if stamp_ms <= self.hlc.current() && stamp_ms <= *read {
            return ReplicatedClockGuard::Shared(read);
        }
        drop(read);
        ReplicatedClockGuard::Exclusive(self.hlc_reserved_through.write())
    }

    fn commit_replicated(
        &self,
        tx: Transaction<'_, OptimisticTransactionDB>,
        stamp_ms: u64,
        clock: ReplicatedClockGuard<'_>,
    ) -> Result<(), MembusError> {
        match clock {
            ReplicatedClockGuard::Shared(_read) => {
                tx.commit().map_err(map_tx_err)?;
                Ok(())
            }
            ReplicatedClockGuard::Exclusive(mut reserved) => {
                let floor = self.hlc.current().max(stamp_ms);
                let meta_cf = self.cf(CF_META)?;
                tx.put_cf(
                    &meta_cf,
                    super::helpers::META_KEY_HLC_FLOOR,
                    floor.to_be_bytes(),
                )
                .map_err(map_tx_err)?;
                tx.commit().map_err(map_tx_err)?;
                // This transaction replaced the floor. Discard any unused local
                // reservation before allowing the next local tick.
                *reserved = floor;
                self.hlc.observe(floor);
                Ok(())
            }
        }
    }

    pub(crate) fn apply_replicated_delta_impl(
        &self,
        local_node_id: &str,
        delta: &ReplicatedDelta,
        ack: Ack,
    ) -> Result<ReplicatedApplyResult, MembusError> {
        validate_replication_node_id(local_node_id, "local_node_id")?;
        validate_replication_node_id(&delta.stamp.origin_node_id, "origin_node_id")?;
        if self.is_local_origin_stamp_impl(local_node_id, &delta.stamp) {
            return Ok(ReplicatedApplyResult {
                applied: false,
                local_seq: None,
                outcome: Some(ApplyOutcome::Echo),
            });
        }
        let validated = self.validate_replicated_delta(delta)?;
        let _permit = self.admission.try_acquire(validated.estimated_bytes)?;

        let kv_cf = self.cf(CF_KV)?;
        let log_cf = self.cf(CF_LOG)?;
        let meta_cf = self.cf(CF_META)?;
        let idx_ord_cf = self.cf(CF_IDX_ORD)?;
        let idx_edge_cf = self.cf(CF_IDX_EDGE)?;
        let idx_rev_cf = self.cf(CF_IDX_REV)?;
        let keys = build_replicated_keys(&delta.namespace, &delta.key);

        let mut write_opts = WriteOptions::default();
        write_opts.set_sync(ack == Ack::Flush);
        let mut tx_opts = OptimisticTransactionOptions::default();
        tx_opts.set_snapshot(true);

        let mut ord_index_ids: Vec<String> = Vec::new();
        if !(delta.preserve_indexes && matches!(&delta.op, MutationOp::Put { .. })) {
            if let Some(idx) = &delta.indexes {
                for ord in &idx.ordered {
                    if !ord_index_ids.iter().any(|id| id == &ord.index_id) {
                        ord_index_ids.push(ord.index_id.clone());
                    }
                }
            }
            for existing in self.existing_ordered_index_ids(&delta.namespace, &keys.enc_key) {
                if !ord_index_ids.iter().any(|id| id == &existing) {
                    ord_index_ids.push(existing);
                }
            }
        }

        for _ in 0..32 {
            let _ord_stripe_guards = if ord_index_ids.is_empty() {
                Vec::new()
            } else {
                self.lock_ordered_index_stripes(
                    ord_index_ids
                        .iter()
                        .map(|id| (delta.namespace.as_str(), id.as_str())),
                )
            };
            // Lock before taking the snapshot so another writer cannot invalidate
            // the floor key. Release before ticket settlement (including on error).
            let ticket;
            let clock = self.acquire_replicated_clock_guard(delta.stamp.timestamp_ms);
            let tx = self.db.transaction_opt(&write_opts, &tx_opts);
            let (lww_ord, same_origin_superseded, install_receipt) = {
                let tx_snap = tx.snapshot();
                let mut read_opts = ReadOptions::default();
                read_opts.set_snapshot(&tx_snap);

                let node_history = self.local_node_history.read().clone();
                let current_stamp = resolve_current_lww_stamp(
                    &tx,
                    &read_opts,
                    &kv_cf,
                    &meta_cf,
                    &keys,
                    local_node_id,
                    &node_history,
                )?;
                let receipt_needed = check_replicated_receipt_in_tx(
                    &tx,
                    &meta_cf,
                    &read_opts,
                    delta.idempotency_receipt.as_deref(),
                )?;
                let ord = current_stamp
                    .as_ref()
                    .map_or(std::cmp::Ordering::Greater, |cur| delta.stamp.cmp_lww(cur));
                let superseded = current_stamp.as_ref().is_some_and(|cur| {
                    ord == std::cmp::Ordering::Less
                        && cur.origin_node_id == delta.stamp.origin_node_id
                        && cur.origin_seq > delta.stamp.origin_seq
                        && cur.timestamp_ms >= delta.stamp.timestamp_ms
                });
                let won = ord == std::cmp::Ordering::Greater;
                if won && !(delta.preserve_indexes && matches!(&delta.op, MutationOp::Put { .. })) {
                    let applied_indexes = match &delta.op {
                        MutationOp::Put { .. } => delta.indexes.as_ref(),
                        MutationOp::Remove => None,
                    };
                    let idx_cfs = IndexCfHandles {
                        ord: &idx_ord_cf,
                        edge: &idx_edge_cf,
                        rev: &idx_rev_cf,
                        meta: &meta_cf,
                    };
                    let target = IndexTarget {
                        namespace: &delta.namespace,
                        pk: &delta.key,
                        enc_pk: &keys.enc_key,
                    };
                    apply_index_mutations_in_tx(
                        &tx,
                        &read_opts,
                        &idx_cfs,
                        &target,
                        applied_indexes,
                        self.config.graph_owner_factoring,
                    )?;
                }
                (ord, superseded, receipt_needed)
            };
            if lww_ord != std::cmp::Ordering::Greater {
                drop(clock);
                if install_receipt {
                    if let Some(receipt) = delta.idempotency_receipt.as_deref() {
                        let ord_ticket = self.sequencer.reserve();
                        let ord_seq = ord_ticket.seq();
                        stage_replicated_idempotency_receipt(&tx, &meta_cf, receipt, ord_seq)?;
                        match tx.commit().map_err(map_tx_err) {
                            Ok(()) => {
                                ord_ticket.commit(Vec::new());
                                self.record_idempotency_commit(true);
                            }
                            Err(MembusError::TxConflict(_)) => continue,
                            Err(err) => return Err(err),
                        }
                    }
                }
                let outcome = match lww_ord {
                    std::cmp::Ordering::Equal => ApplyOutcome::Duplicate,
                    std::cmp::Ordering::Less if same_origin_superseded => ApplyOutcome::Superseded,
                    std::cmp::Ordering::Less => ApplyOutcome::Stale,
                    std::cmp::Ordering::Greater => unreachable!(),
                };
                return Ok(ReplicatedApplyResult {
                    applied: false,
                    local_seq: None,
                    outcome: Some(outcome),
                });
            }

            ticket = self.sequencer.reserve();
            let seq = ticket.seq();
            let write_cfs = ReplicatedWriteCfs {
                kv: &kv_cf,
                meta: &meta_cf,
                log: &log_cf,
            };
            let events = self.stage_replicated_delta_writes(
                &tx,
                &write_cfs,
                &keys,
                delta,
                &validated.sanitized_search_op,
                seq,
                install_receipt,
            )?;

            match self.commit_replicated(tx, delta.stamp.timestamp_ms, clock) {
                Ok(()) => {
                    drop(_ord_stripe_guards);
                    ticket.commit(events);
                    self.record_idempotency_commit(install_receipt);
                    return Ok(ReplicatedApplyResult {
                        applied: true,
                        local_seq: Some(seq),
                        outcome: Some(ApplyOutcome::Applied),
                    });
                }
                Err(MembusError::TxConflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }

        Err(MembusError::Busy {
            retry_after_ms: self.config.admission.retry_after_ms,
            reason: "replicated delta exceeded optimistic retry limit under contention".to_owned(),
        })
    }

    pub(crate) fn append_replicated_search_ops_impl(
        &self,
        origin_stamp: &ReplicationStamp,
        ops: &[SearchLogOp],
        ack: Ack,
    ) -> Result<ReplicatedApplyResult, MembusError> {
        validate_replication_node_id(&origin_stamp.origin_node_id, "origin_node_id")?;
        if origin_stamp.timestamp_ms >= MAX_REPLICATED_TIMESTAMP_MS {
            return Err(MembusError::InvalidArgument(
                "replicated search ops timestamp_ms exceeds safe HLC ceiling".to_owned(),
            ));
        }
        if ops.is_empty() {
            return Ok(ReplicatedApplyResult {
                applied: false,
                local_seq: None,
                outcome: Some(ApplyOutcome::Duplicate),
            });
        }
        let dedup_key = encode_prefixed_key(
            META_PREFIX_MESH_SEARCH_SEEN,
            format!(
                "{}:{}:{}:{}",
                origin_stamp.origin_node_id.len(),
                origin_stamp.origin_node_id,
                origin_stamp.origin_seq,
                origin_stamp.timestamp_ms
            )
            .as_bytes(),
        );
        let mut sanitized = Vec::with_capacity(ops.len());
        let mut total_bytes = 64usize.saturating_add(dedup_key.len());
        for op in ops {
            let s = sanitize_search_log_op(op)?;
            total_bytes = total_bytes.saturating_add(estimate_search_op_bytes(&s));
            sanitized.push(s);
        }
        if total_bytes > self.config.max_value_bytes {
            return Err(MembusError::InvalidArgument(format!(
                "replicated search ops size {total_bytes} exceeds max_value_bytes {}",
                self.config.max_value_bytes
            )));
        }
        let _permit = self.admission.try_acquire(total_bytes)?;

        let log_cf = self.cf(CF_LOG)?;
        let meta_cf = self.cf(CF_META)?;

        let mut wo = WriteOptions::default();
        wo.set_sync(ack == Ack::Flush);
        let mut tx_opts = OptimisticTransactionOptions::default();
        tx_opts.set_snapshot(true);

        for attempt in 0..16 {
            // Lock before taking the snapshot so another writer cannot invalidate
            // the floor key. Release before ticket settlement (including on error).
            let ticket;
            let clock = self.acquire_replicated_clock_guard(origin_stamp.timestamp_ms);
            let tx = self.db.transaction_opt(&wo, &tx_opts);
            {
                let tx_snap = tx.snapshot();
                let mut read_opts = ReadOptions::default();
                read_opts.set_snapshot(&tx_snap);
                if tx
                    .get_pinned_for_update_cf_opt(&meta_cf, &dedup_key, true, &read_opts)
                    .map_err(map_tx_err)?
                    .is_some()
                {
                    return Ok(ReplicatedApplyResult {
                        applied: false,
                        local_seq: None,
                        outcome: Some(ApplyOutcome::Duplicate),
                    });
                }
            }
            ticket = self.sequencer.reserve();
            let seq = ticket.seq();
            tx.put_cf(&meta_cf, &dedup_key, seq.to_be_bytes())
                .map_err(map_tx_err)?;
            let encoded_log = encode_log_entry_v4(
                self.epoch,
                seq,
                origin_stamp.timestamp_ms,
                true,
                &[],
                &sanitized,
                &[],
                Some(origin_stamp),
            );
            tx.put_cf(&log_cf, encode_log_seq(seq), &encoded_log)
                .map_err(map_tx_err)?;

            match self.commit_replicated(tx, origin_stamp.timestamp_ms, clock) {
                Ok(()) => {
                    ticket.commit(Vec::new());
                    return Ok(ReplicatedApplyResult {
                        applied: true,
                        local_seq: Some(seq),
                        outcome: Some(ApplyOutcome::Applied),
                    });
                }
                Err(MembusError::TxConflict(_)) if attempt + 1 < 16 => continue,
                Err(err) => return Err(err),
            }
        }

        Err(MembusError::TxConflict(
            "replicated search ops exceeded optimistic retry limit".to_owned(),
        ))
    }

    fn validate_replicated_delta(
        &self,
        delta: &ReplicatedDelta,
    ) -> Result<ValidatedReplicatedDelta, MembusError> {
        validate_namespace(&delta.namespace)?;
        validate_key(&delta.key)?;
        if delta.stamp.timestamp_ms >= MAX_REPLICATED_TIMESTAMP_MS {
            return Err(MembusError::InvalidArgument(
                "replicated delta timestamp_ms exceeds safe HLC ceiling".to_owned(),
            ));
        }
        let index_bytes = match &delta.indexes {
            Some(idx_muts) => validate_and_estimate_indexes(idx_muts, self.config.max_value_bytes)?,
            None => 0,
        };
        let sanitized_search_op = match &delta.search_op {
            Some(op) => Some(sanitize_search_log_op(op)?),
            None => None,
        };
        let payload_bytes = match &delta.op {
            MutationOp::Put { value } => {
                validate_value(value, self.config.max_value_bytes)?;
                let actual_hash: [u8; 32] = Sha256::digest(value).into();
                if actual_hash != delta.stamp.value_sha256 {
                    return Err(MembusError::Corruption(
                        "replicated delta value_sha256 mismatch".to_owned(),
                    ));
                }
                value.len()
            }
            MutationOp::Remove => {
                if delta.stamp.value_sha256 != [0u8; 32] {
                    return Err(MembusError::Corruption(
                        "replicated remove delta must carry zero value_sha256".to_owned(),
                    ));
                }
                0
            }
        };
        let receipt_bytes = match &delta.idempotency_receipt {
            Some(receipt) => {
                validate_replicated_idempotency_receipt(receipt, self.config.max_value_bytes)?
            }
            None => 0,
        };
        let estimated_bytes = delta
            .namespace
            .len()
            .saturating_add(delta.key.len())
            .saturating_add(payload_bytes)
            .saturating_add(index_bytes)
            .saturating_add(
                sanitized_search_op
                    .as_ref()
                    .map_or(0, estimate_search_op_bytes),
            )
            .saturating_add(receipt_bytes)
            .saturating_add(128);
        Ok(ValidatedReplicatedDelta {
            sanitized_search_op,
            estimated_bytes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_replicated_delta_writes(
        &self,
        tx: &Transaction<'_, OptimisticTransactionDB>,
        cfs: &ReplicatedWriteCfs<'_>,
        keys: &ReplicatedKeySet,
        delta: &ReplicatedDelta,
        sanitized_search_op: &Option<SearchLogOp>,
        seq: u64,
        install_receipt: bool,
    ) -> Result<Vec<SignalEvent>, MembusError> {
        let ts_ms = delta.stamp.timestamp_ms;
        let (kind, value_hint) = match &delta.op {
            MutationOp::Put { value } => {
                let encoded_val = encode_record(seq, 0, ts_ms, value);
                tx.put_cf(cfs.kv, &keys.enc_key, &encoded_val)
                    .map_err(map_tx_err)?;
                stage_key_directory_put(tx, cfs.meta, &keys.enc_key)?;
                (SignalKind::Put, self.build_value_hint(value))
            }
            MutationOp::Remove => {
                tx.delete_cf(cfs.kv, &keys.enc_key).map_err(map_tx_err)?;
                stage_key_directory_delete(tx, cfs.meta, &keys.enc_key)?;
                (SignalKind::Delete, None)
            }
        };

        let lww_val = serde_json::to_vec(&StoredLwwRecord {
            local_applied_seq: seq,
            stamp: delta.stamp.clone(),
        })
        .map_err(|err| MembusError::Storage(format!("encode mesh lww record failed: {err}")))?;
        tx.put_cf(cfs.meta, &keys.lww_key, &lww_val)
            .map_err(map_tx_err)?;
        // Remove superseded local lineage / tombstone records so CF_META does not accumulate stale stamps.
        tx.delete_cf(cfs.meta, &keys.local_lww_key)
            .map_err(map_tx_err)?;
        tx.delete_cf(cfs.meta, &keys.tomb_key).map_err(map_tx_err)?;

        let events = vec![SignalEvent {
            seq,
            epoch: self.epoch,
            namespace: delta.namespace.clone(),
            key: delta.key.clone(),
            version: seq,
            kind,
            value_hint,
        }];
        let log_delta = LogMutationDelta {
            namespace: delta.namespace.clone(),
            key: delta.key.clone(),
            op: delta.op.clone(),
            flags: 0,
            preserve_indexes: delta.preserve_indexes && matches!(&delta.op, MutationOp::Put { .. }),
            is_tier_swap: false,
            indexes: match &delta.op {
                MutationOp::Put { .. } => delta.indexes.clone(),
                MutationOp::Remove => None,
            },
            search_op: sanitized_search_op.clone(),
            origin_stamp: Some(delta.stamp.clone()),
        };
        let encoded_log = encode_log_entry_v5(
            self.epoch,
            seq,
            ts_ms,
            true,
            &events,
            &[],
            &[log_delta],
            None,
            delta.idempotency_receipt.as_deref(),
        );
        tx.put_cf(cfs.log, encode_log_seq(seq), &encoded_log)
            .map_err(map_tx_err)?;
        if install_receipt {
            if let Some(receipt) = delta.idempotency_receipt.as_deref() {
                stage_replicated_idempotency_receipt(tx, cfs.meta, receipt, seq)?;
            }
        }
        Ok(events)
    }
}

fn build_replicated_keys(namespace: &str, key: &[u8]) -> ReplicatedKeySet {
    let enc_key = encode_kv_key(namespace, key);
    let lww_key = encode_prefixed_key(META_PREFIX_MESH_LWW, &enc_key);
    let local_lww_key = encode_prefixed_key(META_PREFIX_MESH_LOCAL_LWW, &enc_key);
    let tomb_key = encode_prefixed_key(META_PREFIX_MESH_TOMB, &enc_key);
    ReplicatedKeySet {
        enc_key,
        lww_key,
        local_lww_key,
        tomb_key,
    }
}

fn read_tier_swap_state(
    tx: &Transaction<'_, OptimisticTransactionDB>,
    kv_cf: &Arc<BoundColumnFamily<'_>>,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
    enc_key: &[u8],
    lww_key: &[u8],
    local_lww_key: &[u8],
    req: &TierSwapReq<'_>,
) -> Result<
    (
        crate::types::RecordMeta,
        Option<StoredLwwRecord>,
        Option<StoredLocalLwwRecord>,
    ),
    MembusError,
> {
    let tx_snap = tx.snapshot();
    let mut read_opts = ReadOptions::default();
    read_opts.set_snapshot(&tx_snap);

    let current = tx
        .get_pinned_for_update_cf_opt(kv_cf, enc_key, true, &read_opts)
        .map_err(map_tx_err)?;
    let Some(raw) = current else {
        verify_expected_version(req.namespace, req.key, req.expected, None)?;
        return Err(MembusError::NotFound(
            "tier_swap_record target key does not exist".to_owned(),
        ));
    };
    let (meta, _old_val) = decode_record_parts(raw.as_ref())?;
    verify_expected_version(req.namespace, req.key, req.expected, Some(meta.version))?;

    let lww = tx
        .get_pinned_for_update_cf_opt(meta_cf, lww_key, true, &read_opts)
        .map_err(map_tx_err)?
        .map(|r| {
            serde_json::from_slice::<StoredLwwRecord>(r.as_ref())
                .map_err(|err| MembusError::Corruption(format!("corrupt mesh lww record: {err}")))
        })
        .transpose()?;
    let local_lww = tx
        .get_pinned_for_update_cf_opt(meta_cf, local_lww_key, true, &read_opts)
        .map_err(map_tx_err)?
        .map(|r| {
            serde_json::from_slice::<StoredLocalLwwRecord>(r.as_ref()).map_err(|err| {
                MembusError::Corruption(format!("corrupt mesh local_lww record: {err}"))
            })
        })
        .transpose()?;
    Ok((meta, lww, local_lww))
}

fn preserve_lww_lineage(
    tx: &Transaction<'_, OptimisticTransactionDB>,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
    update: LwwLineageUpdate<'_>,
) -> Result<(), MembusError> {
    if let Some(mut stored) = update
        .prev_lww
        .filter(|r| r.local_applied_seq == update.old_meta.version)
    {
        stored.local_applied_seq = update.seq;
        let bytes = serde_json::to_vec(&stored)
            .map_err(|err| MembusError::Storage(format!("encode mesh lww record failed: {err}")))?;
        tx.put_cf(meta_cf, update.lww_key, &bytes)
            .map_err(map_tx_err)?;
    } else {
        let next_local_lww = match update
            .prev_local_lww
            .filter(|r| r.applied_seq == update.old_meta.version)
        {
            Some(mut existing) => {
                existing.applied_seq = update.seq;
                existing
            }
            None => StoredLocalLwwRecord {
                applied_seq: update.seq,
                logical_seq: update.old_meta.version,
                ts_ms: update.old_meta.ts_ms,
                value_sha256: update.logical_value_sha256,
            },
        };
        let bytes = serde_json::to_vec(&next_local_lww).map_err(|err| {
            MembusError::Storage(format!("encode mesh local_lww record failed: {err}"))
        })?;
        tx.put_cf(meta_cf, update.local_lww_key, &bytes)
            .map_err(map_tx_err)?;
    }
    Ok(())
}

fn resolve_current_lww_stamp(
    tx: &Transaction<'_, OptimisticTransactionDB>,
    read_opts: &ReadOptions,
    kv_cf: &Arc<BoundColumnFamily<'_>>,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
    keys: &ReplicatedKeySet,
    local_node_id: &str,
    node_history: &LocalNodeIdentityHistory,
) -> Result<Option<ReplicationStamp>, MembusError> {
    let kv_raw = tx
        .get_pinned_for_update_cf_opt(kv_cf, &keys.enc_key, true, read_opts)
        .map_err(map_tx_err)?;
    let lww_raw = tx
        .get_pinned_for_update_cf_opt(meta_cf, &keys.lww_key, true, read_opts)
        .map_err(map_tx_err)?;
    let local_lww_raw = tx
        .get_pinned_for_update_cf_opt(meta_cf, &keys.local_lww_key, true, read_opts)
        .map_err(map_tx_err)?;
    let tomb_raw = tx
        .get_pinned_for_update_cf_opt(meta_cf, &keys.tomb_key, true, read_opts)
        .map_err(map_tx_err)?;

    let mut current_local_seq = 0u64;
    let mut current_stamp: Option<ReplicationStamp> = None;

    if let Some(raw) = lww_raw {
        let stored: StoredLwwRecord = serde_json::from_slice(raw.as_ref())
            .map_err(|err| MembusError::Corruption(format!("corrupt mesh lww record: {err}")))?;
        current_local_seq = stored.local_applied_seq;
        current_stamp = Some(stored.stamp);
    }

    let local_lww_parsed = match local_lww_raw {
        Some(raw) => Some(
            serde_json::from_slice::<StoredLocalLwwRecord>(raw.as_ref()).map_err(|err| {
                MembusError::Corruption(format!("corrupt mesh local_lww record: {err}"))
            })?,
        ),
        None => None,
    };

    if let Some(raw) = kv_raw {
        let (meta, val) = decode_record_parts(raw.as_ref())?;
        if meta.version > current_local_seq {
            current_local_seq = meta.version;
            if let Some(local_lww) = local_lww_parsed.filter(|r| r.applied_seq == meta.version) {
                current_stamp = Some(ReplicationStamp {
                    timestamp_ms: local_lww.ts_ms,
                    origin_node_id: node_history
                        .origin_node_id_for_local_seq(local_lww.logical_seq, local_node_id),
                    origin_seq: local_lww.logical_seq,
                    value_sha256: local_lww.value_sha256,
                });
            } else {
                current_stamp = Some(ReplicationStamp {
                    timestamp_ms: meta.ts_ms,
                    origin_node_id: node_history
                        .origin_node_id_for_local_seq(meta.version, local_node_id),
                    origin_seq: meta.version,
                    value_sha256: Sha256::digest(val).into(),
                });
            }
        }
    }

    if let Some(raw) = tomb_raw {
        let bytes = raw.as_ref();
        if bytes.len() != 16 {
            return Err(MembusError::Corruption(
                "corrupt mesh tombstone metadata".to_owned(),
            ));
        }
        let tomb_seq = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let tomb_ts = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        if tomb_seq > current_local_seq {
            current_stamp = Some(ReplicationStamp {
                timestamp_ms: tomb_ts,
                origin_node_id: node_history.origin_node_id_for_local_seq(tomb_seq, local_node_id),
                origin_seq: tomb_seq,
                value_sha256: [0u8; 32],
            });
        }
    }

    Ok(current_stamp)
}

fn validate_replicated_idempotency_receipt(
    receipt: &ReplicatedIdempotencyReceipt,
    max_value_bytes: usize,
) -> Result<usize, MembusError> {
    validate_encoded_idempotency_key(&receipt.lookup_key)?;
    if receipt.committed_seq == 0 || receipt.committed_version == 0 {
        return Err(MembusError::InvalidArgument(
            "replicated idempotency receipt committed_seq and committed_version must be >= 1"
                .to_owned(),
        ));
    }
    if receipt.committed_versions.is_empty() || receipt.committed_versions.len() > 1024 {
        return Err(MembusError::InvalidArgument(
            "replicated idempotency receipt committed_versions count must be 1..=1024".to_owned(),
        ));
    }
    let mut bytes = receipt
        .lookup_key
        .len()
        .saturating_add(receipt.committed_versions.len().saturating_mul(8))
        .saturating_add(128);
    if let Some(ar) = &receipt.atomic_result {
        let actual_len = ar.actual.as_ref().map_or(0, Vec::len);
        let value_len = ar.value.as_ref().map_or(0, Vec::len);
        if actual_len > max_value_bytes || value_len > max_value_bytes {
            return Err(MembusError::InvalidArgument(
                "replicated idempotency atomic_result exceeds max_value_bytes".to_owned(),
            ));
        }
        bytes = bytes.saturating_add(actual_len).saturating_add(value_len);
    }
    Ok(bytes)
}

fn check_replicated_receipt_in_tx(
    tx: &Transaction<'_, OptimisticTransactionDB>,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
    read_opts: &ReadOptions,
    receipt: Option<&ReplicatedIdempotencyReceipt>,
) -> Result<bool, MembusError> {
    let Some(receipt) = receipt else {
        return Ok(false);
    };
    let Some(existing_raw) = tx
        .get_pinned_for_update_cf_opt(meta_cf, &receipt.lookup_key, true, read_opts)
        .map_err(map_tx_err)?
    else {
        return Ok(true);
    };
    let existing: StoredIdempotencyRecord =
        serde_json::from_slice(existing_raw.as_ref()).map_err(|err| {
            MembusError::Corruption(format!("corrupt stored idempotency record: {err}"))
        })?;
    if existing.request_fingerprint_sha256 != receipt.request_fingerprint_sha256 {
        return Err(MembusError::IdempotencyConflict(format!(
            "replicated idempotency key conflicts with existing committed payload (seq {})",
            existing.committed_seq
        )));
    }
    Ok(false)
}

fn stage_replicated_idempotency_receipt(
    tx: &Transaction<'_, OptimisticTransactionDB>,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
    receipt: &ReplicatedIdempotencyReceipt,
    local_ord_seq: u64,
) -> Result<(), MembusError> {
    let rec = StoredIdempotencyRecord {
        request_fingerprint_sha256: receipt.request_fingerprint_sha256,
        atomic_result: receipt.atomic_result.clone(),
        committed_seq: receipt.committed_seq,
        committed_epoch: receipt.committed_epoch,
        committed_version: receipt.committed_version,
        committed_versions: receipt.committed_versions.clone(),
        retention_ord_seq: Some(local_ord_seq),
    };
    let rec_bytes = serde_json::to_vec(&rec).map_err(|err| {
        MembusError::Storage(format!(
            "encode replicated idempotency record failed: {err}"
        ))
    })?;
    tx.put_cf(meta_cf, &receipt.lookup_key, &rec_bytes)
        .map_err(map_tx_err)?;
    tx.put_cf(
        meta_cf,
        encode_idempotency_ord_key(local_ord_seq),
        &receipt.lookup_key,
    )
    .map_err(map_tx_err)?;
    Ok(())
}
