use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use rocksdb::{
    BoundColumnFamily, Direction, IteratorMode, OptimisticTransactionDB,
    OptimisticTransactionOptions, ReadOptions, Transaction, WriteBatchWithTransaction,
    WriteOptions,
};

use crate::index::validate_index_id;
use crate::storage::codec::{
    decode_record_parts, encode_kv_key, encode_log_entry_v5, encode_log_seq, encode_record,
};
use crate::storage::constants::{
    encode_prefixed_key, CF_IDX_EDGE, CF_IDX_ORD, CF_IDX_REV, CF_KV, CF_LEASE, CF_LOG, CF_META,
};
use crate::storage::mesh_replication::META_PREFIX_MESH_TOMB;
use crate::storage::metadata::{
    decode_idempotency_record, encode_idempotency_key, validate_idempotency_context,
    StoredIdempotencyRecord,
};
use crate::storage::rocksdb_kv::helpers::{
    decode_ordered_index_version, encode_idempotency_ord_key, estimate_search_op_bytes,
    map_rocksdb_err, map_tx_err, ordered_index_version_key, stage_key_directory_delete,
    stage_key_directory_put, verify_expected_version, verify_lease_guard_bytes,
    META_PREFIX_IDEM_ORD,
};
use crate::storage::rocksdb_kv::index_apply::{
    apply_index_mutations_in_tx, validate_and_estimate_indexes, IndexCfHandles, IndexTarget,
};
use crate::storage::rocksdb_kv::state::RocksDbStorage;
use crate::types::{
    sanitize_search_log_op, validate_key, validate_namespace, validate_value, Ack, AtomicKvOp,
    AtomicKvResult, CommitResult, ExpectedVersion, IdempotencyContext, IndexMutations,
    IndexedMutation, LeaseGuard, LogMutationDelta, MembusError, MutationOp,
    OrderedIndexVersionGuard, ReplicatedIdempotencyReceipt, SearchLogOp, SignalEvent, SignalKind,
    VersionGuard,
};

/// Parameters for a single-key transactional mutation.
pub(crate) struct SingleMutationReq<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) key: &'a [u8],
    pub(crate) op: MutationOp,
    pub(crate) flags: u8,
    pub(crate) preserve_indexes: bool,
    pub(crate) ack: Ack,
    pub(crate) expected: ExpectedVersion,
    pub(crate) indexes: Option<&'a IndexMutations>,
    pub(crate) search_op: Option<&'a SearchLogOp>,
    pub(crate) idempotency: Option<&'a IdempotencyContext>,
    pub(crate) lease_guard: Option<&'a LeaseGuard>,
}

struct ValidatedSingleMutation {
    sanitized_search_op: Option<SearchLogOp>,
    estimated_bytes: usize,
}

struct ValidatedTxBatch {
    sanitized_per_mutation: Vec<Option<SearchLogOp>>,
    total_bytes: usize,
}

struct KvStageCtx<'a> {
    tx: &'a Transaction<'a, OptimisticTransactionDB>,
    kv_cf: &'a Arc<BoundColumnFamily<'a>>,
    log_cf: &'a Arc<BoundColumnFamily<'a>>,
    meta_cf: &'a Arc<BoundColumnFamily<'a>>,
    flags: u8,
    seq: u64,
    ts_ms: u64,
}

struct StagedTxBatch {
    events: Vec<SignalEvent>,
    versions: Vec<u64>,
    delta_mutations: Vec<LogMutationDelta>,
}

impl RocksDbStorage {
    pub(crate) fn execute_single_mutation(
        &self,
        req: SingleMutationReq<'_>,
    ) -> Result<(CommitResult, bool), MembusError> {
        let validated = self.validate_single_mutation(&req)?;
        let _permit = self.admission.try_acquire(validated.estimated_bytes)?;

        let kv_cf = self.cf(CF_KV)?;
        let log_cf = self.cf(CF_LOG)?;
        let lease_cf = if req.lease_guard.is_some() {
            Some(self.cf(CF_LEASE)?)
        } else {
            None
        };
        let meta_cf = self.cf(CF_META)?;
        let idx_cfs_owned = if !req.preserve_indexes {
            Some((
                self.cf(CF_IDX_ORD)?,
                self.cf(CF_IDX_EDGE)?,
                self.cf(CF_IDX_REV)?,
            ))
        } else {
            None
        };
        let enc_key = encode_kv_key(req.namespace, req.key);
        let idem_lookup_key = req.idempotency.map(encode_idempotency_key);
        let encoded_lease_key = req
            .lease_guard
            .map(|lg| encode_kv_key(&lg.namespace, lg.resource.as_bytes()));

        let mut write_opts = WriteOptions::default();
        write_opts.set_sync(req.ack == Ack::Flush);
        let mut tx_opts = OptimisticTransactionOptions::default();
        tx_opts.set_snapshot(true);

        let needs_check = !matches!(req.expected, ExpectedVersion::Any);
        let mut ord_index_ids: Vec<String> = Vec::new();
        if !req.preserve_indexes {
            if let Some(idx) = req.indexes {
                for ord in &idx.ordered {
                    if !ord_index_ids.iter().any(|id| id == &ord.index_id) {
                        ord_index_ids.push(ord.index_id.clone());
                    }
                }
            }
            for existing in self.existing_ordered_index_ids(req.namespace, &enc_key) {
                if !ord_index_ids.iter().any(|id| id == &existing) {
                    ord_index_ids.push(existing);
                }
            }
        }
        let touches_ordered = !ord_index_ids.is_empty()
            || (!req.preserve_indexes
                && (matches!(&req.op, MutationOp::Remove)
                    || req.indexes.is_some_and(|i| !i.ordered.is_empty())));
        let max_attempts = if !needs_check || req.idempotency.is_some() || touches_ordered {
            32
        } else {
            1
        };

        let key_guard = self.lock_kv(&enc_key);
        for _ in 0..max_attempts {
            let _lease_stripe_guard = encoded_lease_key
                .as_deref()
                .map(|k| self.lock_lease_stripe(k));
            let _ord_stripe_guards = if ord_index_ids.is_empty() {
                Vec::new()
            } else {
                self.lock_ordered_index_stripes(
                    ord_index_ids
                        .iter()
                        .map(|id| (req.namespace, id.as_str())),
                )
            };
            let tx = self.db.transaction_opt(&write_opts, &tx_opts);
            {
                let tx_snap = tx.snapshot();
                let mut read_opts = ReadOptions::default();
                read_opts.set_snapshot(&tx_snap);

                if let Some(replayed) = self.check_idempotency_in_tx(
                    &tx,
                    &meta_cf,
                    &read_opts,
                    req.idempotency,
                    idem_lookup_key.as_deref(),
                    req.ack,
                )? {
                    _permit.record_replay();
                    return Ok((replayed.into_commit(), true));
                }

                if let (Some(lg), Some(enc_lk), Some(lease_cf)) = (
                    req.lease_guard,
                    encoded_lease_key.as_deref(),
                    lease_cf.as_ref(),
                ) {
                    let lease_now_ms = self.monotonic_now_ms_impl();
                    let current_lease = tx
                        .get_pinned_for_update_cf_opt(lease_cf, enc_lk, true, &read_opts)
                        .map_err(map_tx_err)?;
                    verify_lease_guard_bytes(current_lease.as_deref(), lg, lease_now_ms)?;
                }

                if needs_check {
                    let current = tx
                        .get_pinned_for_update_cf_opt(&kv_cf, &enc_key, true, &read_opts)
                        .map_err(map_tx_err)?;
                    let actual_version = match current {
                        Some(raw) => Some(decode_record_parts(raw.as_ref())?.0.version),
                        None => None,
                    };
                    verify_expected_version(req.namespace, req.key, req.expected, actual_version)?;
                }

                // Stage secondary index reads/writes BEFORE reserving a PublishSequencer ticket
                // so slow graph/ordered index maintenance never holds a sequence hole open.
                if let Some((idx_ord_cf, idx_edge_cf, idx_rev_cf)) = idx_cfs_owned.as_ref() {
                    let applied_indexes = match &req.op {
                        MutationOp::Put { .. } => req.indexes,
                        MutationOp::Remove => None,
                    };
                    let idx_cfs = IndexCfHandles {
                        ord: idx_ord_cf,
                        edge: idx_edge_cf,
                        rev: idx_rev_cf,
                        meta: &meta_cf,
                    };
                    let target = IndexTarget {
                        namespace: req.namespace,
                        pk: req.key,
                        enc_pk: &enc_key,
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
            }

            let ts_ms = self.durable_tick()?;
            let ticket = self.sequencer.reserve();
            let seq = ticket.seq();

            let write_ctx = KvStageCtx {
                tx: &tx,
                kv_cf: &kv_cf,
                log_cf: &log_cf,
                meta_cf: &meta_cf,
                flags: req.flags,
                seq,
                ts_ms,
            };
            let receipt = build_replicated_receipt(
                req.idempotency.zip(idem_lookup_key.as_deref()),
                self.epoch,
                seq,
                vec![seq],
                None,
            );
            let events = self.stage_single_write(
                &write_ctx,
                &enc_key,
                &req,
                validated.sanitized_search_op.clone(),
                receipt.as_ref(),
            )?;
            self.stage_idempotency_record(
                &tx,
                &meta_cf,
                req.idempotency.zip(idem_lookup_key.as_deref()),
                seq,
                vec![seq],
                None,
            )?;

            match tx.commit().map_err(map_tx_err) {
                Ok(()) => {
                    drop(_ord_stripe_guards);
                    drop(_lease_stripe_guard);
                    drop(key_guard);
                    self.remember_timestamp(seq, ts_ms);
                    ticket.commit(events);
                    self.record_idempotency_commit(req.idempotency.is_some());
                    return Ok((
                        CommitResult {
                            seq,
                            epoch: self.epoch,
                            versions: vec![seq],
                        },
                        false,
                    ));
                }
                Err(MembusError::TxConflict(_)) if max_attempts > 1 => {
                    if !req.preserve_indexes {
                        for existing in self.existing_ordered_index_ids(req.namespace, &enc_key) {
                            if !ord_index_ids.iter().any(|id| id == &existing) {
                                ord_index_ids.push(existing);
                            }
                        }
                    }
                    continue;
                }
                Err(err) => return Err(err),
            }
        }

        Err(MembusError::Busy {
            retry_after_ms: self.config.admission.retry_after_ms,
            reason: "concurrent transactional modifications exceeded optimistic retry limit"
                .to_owned(),
        })
    }

    fn stage_single_write(
        &self,
        ctx: &KvStageCtx<'_>,
        enc_key: &[u8],
        req: &SingleMutationReq<'_>,
        search_op: Option<SearchLogOp>,
        receipt: Option<&ReplicatedIdempotencyReceipt>,
    ) -> Result<Vec<SignalEvent>, MembusError> {
        let seq = ctx.seq;
        let ts_ms = ctx.ts_ms;
        let (kind, value_hint) = self.stage_kv_mutation(ctx, enc_key, &req.op)?;

        let event = SignalEvent {
            seq,
            epoch: self.epoch,
            namespace: req.namespace.to_owned(),
            key: req.key.to_vec(),
            version: seq,
            kind,
            value_hint,
        };
        let events = vec![event];
        let delta = LogMutationDelta {
            namespace: req.namespace.to_owned(),
            key: req.key.to_vec(),
            op: req.op.clone(),
            flags: req.flags,
            preserve_indexes: req.preserve_indexes,
            is_tier_swap: false,
            indexes: match &req.op {
                MutationOp::Put { .. } => req.indexes.cloned(),
                MutationOp::Remove => None,
            },
            search_op,
            origin_stamp: None,
        };
        let encoded_log = encode_log_entry_v5(
            self.epoch,
            seq,
            ts_ms,
            false,
            &events,
            &[],
            &[delta],
            None,
            receipt,
        );
        ctx.tx
            .put_cf(ctx.log_cf, encode_log_seq(seq), &encoded_log)
            .map_err(map_tx_err)?;

        Ok(events)
    }

    pub(super) fn atomic_kv_impl(
        &self,
        namespace: &str,
        key: &[u8],
        operation: &AtomicKvOp,
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(AtomicKvResult, bool), MembusError> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        if let Some(idem) = idempotency {
            validate_idempotency_context(idem)?;
        }
        let input_bytes = operation.input_size(self.config.max_value_bytes)?;
        let enc_key = encode_kv_key(namespace, key);
        let _permit = self
            .admission
            .try_acquire(enc_key.len() + input_bytes + 64)?;
        let kv_cf = self.cf(CF_KV)?;
        let log_cf = self.cf(CF_LOG)?;
        let meta_cf = self.cf(CF_META)?;
        let idem_key = idempotency.map(encode_idempotency_key);
        let mut writes = WriteOptions::default();
        writes.set_sync(ack == Ack::Flush);
        let mut options = OptimisticTransactionOptions::default();
        options.set_snapshot(true);
        let key_guard = self.lock_kv(&enc_key);
        // Non-single-key transactions and replication can also modify this key.
        // RocksDB validates the read at commit even for writers outside our stripe.
        for _ in 0..32 {
            let tx = self.db.transaction_opt(&writes, &options);
            let (actual_version, actual, replacement) = {
                let snapshot = tx.snapshot();
                let mut reads = ReadOptions::default();
                reads.set_snapshot(&snapshot);
                if let Some(saved) = self.check_idempotency_in_tx(
                    &tx,
                    &meta_cf,
                    &reads,
                    idempotency,
                    idem_key.as_deref(),
                    ack,
                )? {
                    let result = saved
                        .atomic_result
                        .ok_or_else(|| MembusError::Corruption("atomic receipt missing".into()))?;
                    _permit.record_replay();
                    return Ok((result, true));
                }
                let raw = tx
                    .get_pinned_for_update_cf_opt(&kv_cf, &enc_key, true, &reads)
                    .map_err(map_tx_err)?;
                let current = raw.as_deref().map(decode_record_parts).transpose()?;
                let version = current.map(|(meta, _)| meta.version);
                let bytes = current.map(|(_, bytes)| bytes);
                let next = operation.replacement(bytes, version)?;
                (version, bytes.map(<[u8]>::to_vec), next)
            };
            let Some(value) = replacement else {
                return Ok((
                    AtomicKvResult {
                        swapped: false,
                        actual,
                        actual_version,
                        value: None,
                        version: actual_version,
                        commit_ts_ms: None,
                    },
                    false,
                ));
            };
            validate_value(&value, self.config.max_value_bytes)?;
            let ts_ms = self.durable_tick()?;
            let ticket = self.sequencer.reserve();
            let seq = ticket.seq();
            let result = AtomicKvResult {
                swapped: true,
                actual,
                actual_version,
                value: Some(value.clone()),
                version: Some(seq),
                commit_ts_ms: Some(ts_ms),
            };
            let req = SingleMutationReq {
                namespace,
                key,
                op: MutationOp::Put { value },
                ack,
                expected: ExpectedVersion::Any,
                flags: 0,
                preserve_indexes: true,
                indexes: None,
                search_op: None,
                idempotency,
                lease_guard: None,
            };
            let ctx = KvStageCtx {
                tx: &tx,
                kv_cf: &kv_cf,
                log_cf: &log_cf,
                meta_cf: &meta_cf,
                flags: 0,
                seq,
                ts_ms,
            };
            let receipt = build_replicated_receipt(
                idempotency.zip(idem_key.as_deref()),
                self.epoch,
                seq,
                vec![seq],
                Some(&result),
            );
            let events = self.stage_single_write(&ctx, &enc_key, &req, None, receipt.as_ref())?;
            self.stage_idempotency_record(
                &tx,
                &meta_cf,
                idempotency.zip(idem_key.as_deref()),
                seq,
                vec![seq],
                Some(&result),
            )?;
            match tx.commit().map_err(map_tx_err) {
                Ok(()) => {
                    drop(key_guard);
                    self.remember_timestamp(seq, ts_ms);
                    ticket.commit(events);
                    self.record_idempotency_commit(idempotency.is_some());
                    return Ok((result, false));
                }
                Err(MembusError::TxConflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(MembusError::Busy {
            retry_after_ms: self.config.admission.retry_after_ms,
            reason: "concurrent transactional modifications to atomic KV key".into(),
        })
    }

    pub(crate) fn commit_indexed_tx_idempotent_impl(
        &self,
        guards: &[VersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.commit_indexed_tx_idempotent_with_leases_impl(guards, &[], mutations, ack, idempotency)
    }

    pub(crate) fn commit_indexed_tx_idempotent_with_leases_impl(
        &self,
        guards: &[VersionGuard],
        lease_guards: &[LeaseGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.commit_indexed_tx_idempotent_with_guards_impl(
            guards,
            lease_guards,
            &[],
            mutations,
            ack,
            idempotency,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_indexed_tx_idempotent_with_guards_impl(
        &self,
        guards: &[VersionGuard],
        lease_guards: &[LeaseGuard],
        ordered_index_guards: &[OrderedIndexVersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        let validated = self.validate_tx_batch(
            guards,
            lease_guards,
            ordered_index_guards,
            mutations,
            idempotency,
        )?;
        let _permit = self.admission.try_acquire(validated.total_bytes)?;

        let kv_cf = self.cf(CF_KV)?;
        let lease_cf = self.cf(CF_LEASE)?;
        let log_cf = self.cf(CF_LOG)?;
        let meta_cf = self.cf(CF_META)?;
        let idx_ord_cf = self.cf(CF_IDX_ORD)?;
        let idx_edge_cf = self.cf(CF_IDX_EDGE)?;
        let idx_rev_cf = self.cf(CF_IDX_REV)?;
        let idem_lookup_key = idempotency.map(encode_idempotency_key);
        let encoded_lease_keys: Vec<Vec<u8>> = lease_guards
            .iter()
            .map(|lg| encode_kv_key(&lg.namespace, lg.resource.as_bytes()))
            .collect();

        let mut write_opts = WriteOptions::default();
        write_opts.set_sync(ack == Ack::Flush);
        let mut tx_opts = OptimisticTransactionOptions::default();
        tx_opts.set_snapshot(true);

        let mut ord_targets: Vec<(String, String)> = Vec::new();
        for og in ordered_index_guards {
            ord_targets.push((og.namespace.clone(), og.index_id.clone()));
        }
        for item in mutations {
            if let Some(idx) = &item.indexes {
                for ord in &idx.ordered {
                    ord_targets.push((item.mutation.namespace.clone(), ord.index_id.clone()));
                }
            }
            let enc_k = encode_kv_key(&item.mutation.namespace, &item.mutation.key);
            for existing in self.existing_ordered_index_ids(&item.mutation.namespace, &enc_k) {
                ord_targets.push((item.mutation.namespace.clone(), existing));
            }
        }
        let touches_ordered = !ord_targets.is_empty()
            || !ordered_index_guards.is_empty()
            || mutations.iter().any(|m| {
                matches!(&m.mutation.op, MutationOp::Remove)
                    || m.indexes.as_ref().is_some_and(|i| !i.ordered.is_empty())
            });
        let max_attempts = if idempotency.is_some() || touches_ordered {
            16
        } else {
            1
        };
        for _ in 0..max_attempts {
            // Serialize lease-guarded transactions and ordered-index version counter updates
            // in canonical ascending stripe order, held through commit or abort.
            let _lease_stripe_guards = if encoded_lease_keys.is_empty() {
                Vec::new()
            } else {
                self.lock_lease_stripes(&encoded_lease_keys)
            };
            let _ord_stripe_guards = if ord_targets.is_empty() {
                Vec::new()
            } else {
                self.lock_ordered_index_stripes(
                    ord_targets
                        .iter()
                        .map(|(ns, id)| (ns.as_str(), id.as_str())),
                )
            };

            let tx = self.db.transaction_opt(&write_opts, &tx_opts);
            {
                let tx_snap = tx.snapshot();
                let mut read_opts = ReadOptions::default();
                read_opts.set_snapshot(&tx_snap);

                if let Some(replayed) = self.check_idempotency_in_tx(
                    &tx,
                    &meta_cf,
                    &read_opts,
                    idempotency,
                    idem_lookup_key.as_deref(),
                    ack,
                )? {
                    _permit.record_replay();
                    return Ok((replayed.into_commit(), true));
                }

                if !lease_guards.is_empty() {
                    let lease_now_ms = self.monotonic_now_ms_impl();
                    for (lg, enc_lease_key) in lease_guards.iter().zip(encoded_lease_keys.iter()) {
                        let current_lease = tx
                            .get_pinned_for_update_cf_opt(
                                &lease_cf,
                                enc_lease_key,
                                true,
                                &read_opts,
                            )
                            .map_err(map_tx_err)?;
                        verify_lease_guard_bytes(current_lease.as_deref(), lg, lease_now_ms)?;
                    }
                }

                let idx_cfs = IndexCfHandles {
                    ord: &idx_ord_cf,
                    edge: &idx_edge_cf,
                    rev: &idx_rev_cf,
                    meta: &meta_cf,
                };
                verify_tx_guards_and_indexes(
                    &tx,
                    &read_opts,
                    &kv_cf,
                    &idx_cfs,
                    guards,
                    ordered_index_guards,
                    mutations,
                    self.config.graph_owner_factoring,
                )?;
            }

            let ts_ms = self.durable_tick()?;
            let ticket = self.sequencer.reserve();
            let seq = ticket.seq();

            let write_ctx = KvStageCtx {
                tx: &tx,
                kv_cf: &kv_cf,
                log_cf: &log_cf,
                meta_cf: &meta_cf,
                flags: 0,
                seq,
                ts_ms,
            };
            let staged =
                self.stage_tx_mutations(&write_ctx, mutations, &validated.sanitized_per_mutation)?;

            let receipt = build_replicated_receipt(
                idempotency.zip(idem_lookup_key.as_deref()),
                self.epoch,
                seq,
                staged.versions.clone(),
                None,
            );
            let encoded_log = encode_log_entry_v5(
                self.epoch,
                seq,
                ts_ms,
                false,
                &staged.events,
                &[],
                &staged.delta_mutations,
                None,
                receipt.as_ref(),
            );
            tx.put_cf(&log_cf, encode_log_seq(seq), &encoded_log)
                .map_err(map_tx_err)?;

            self.stage_idempotency_record(
                &tx,
                &meta_cf,
                idempotency.zip(idem_lookup_key.as_deref()),
                seq,
                staged.versions.clone(),
                None,
            )?;

            match tx.commit().map_err(map_tx_err) {
                Ok(()) => {
                    drop(_ord_stripe_guards);
                    drop(_lease_stripe_guards);
                    self.remember_timestamp(seq, ts_ms);
                    ticket.commit(staged.events);
                    self.record_idempotency_commit(idempotency.is_some());
                    return Ok((
                        CommitResult {
                            seq,
                            epoch: self.epoch,
                            versions: staged.versions,
                        },
                        false,
                    ));
                }
                Err(MembusError::TxConflict(_)) if max_attempts > 1 => {
                    for item in mutations {
                        let enc_k = encode_kv_key(&item.mutation.namespace, &item.mutation.key);
                        for existing in
                            self.existing_ordered_index_ids(&item.mutation.namespace, &enc_k)
                        {
                            let pair = (item.mutation.namespace.clone(), existing);
                            if !ord_targets.contains(&pair) {
                                ord_targets.push(pair);
                            }
                        }
                    }
                    continue;
                }
                Err(err) => return Err(err),
            }
        }

        Err(MembusError::Busy {
            retry_after_ms: self.config.admission.retry_after_ms,
            reason: "idempotent transaction exceeded optimistic retry limit under contention"
                .to_owned(),
        })
    }

    fn validate_single_mutation(
        &self,
        req: &SingleMutationReq<'_>,
    ) -> Result<ValidatedSingleMutation, MembusError> {
        validate_namespace(req.namespace)?;
        validate_key(req.key)?;
        if let Some(idem) = req.idempotency {
            validate_idempotency_context(idem)?;
        }
        if let Some(lg) = req.lease_guard {
            validate_namespace(&lg.namespace)?;
            validate_key(lg.resource.as_bytes())?;
            validate_key(lg.holder.as_bytes())?;
            if lg.generation == 0 {
                return Err(MembusError::InvalidArgument(
                    "lease_guard generation must be >= 1".to_owned(),
                ));
            }
            if lg.token.is_empty() {
                return Err(MembusError::InvalidArgument(
                    "lease_guard token must not be empty".to_owned(),
                ));
            }
        }
        let index_bytes = match req.indexes {
            Some(idx_muts) => validate_and_estimate_indexes(idx_muts, self.config.max_value_bytes)?,
            None => 0,
        };
        let sanitized_search_op = match req.search_op {
            Some(op) => Some(sanitize_search_log_op(op)?),
            None => None,
        };
        let payload_bytes = match &req.op {
            MutationOp::Put { value } => {
                validate_value(value, self.config.max_value_bytes)?;
                value.len()
            }
            MutationOp::Remove => 0,
        };
        let search_bytes = sanitized_search_op
            .as_ref()
            .map_or(0, estimate_search_op_bytes);
        let estimated_bytes = req
            .namespace
            .len()
            .saturating_add(req.key.len())
            .saturating_add(payload_bytes)
            .saturating_add(index_bytes)
            .saturating_add(search_bytes)
            .saturating_add(64);
        Ok(ValidatedSingleMutation {
            sanitized_search_op,
            estimated_bytes,
        })
    }

    fn validate_tx_batch(
        &self,
        guards: &[VersionGuard],
        lease_guards: &[LeaseGuard],
        ordered_index_guards: &[OrderedIndexVersionGuard],
        mutations: &[IndexedMutation],
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<ValidatedTxBatch, MembusError> {
        if mutations.is_empty() {
            return Err(MembusError::InvalidArgument(
                "commit_tx requires at least one mutation".to_owned(),
            ));
        }
        if let Some(idem) = idempotency {
            validate_idempotency_context(idem)?;
        }
        let mut total_bytes = 0usize;
        for guard in guards {
            validate_namespace(&guard.namespace)?;
            validate_key(&guard.key)?;
            total_bytes = total_bytes.saturating_add(guard.namespace.len() + guard.key.len());
        }
        for lg in lease_guards {
            validate_namespace(&lg.namespace)?;
            validate_key(lg.resource.as_bytes())?;
            validate_key(lg.holder.as_bytes())?;
            if lg.generation == 0 {
                return Err(MembusError::InvalidArgument(
                    "lease_guard generation must be >= 1".to_owned(),
                ));
            }
            if lg.token.is_empty() {
                return Err(MembusError::InvalidArgument(
                    "lease_guard token must not be empty".to_owned(),
                ));
            }
            total_bytes = total_bytes
                .saturating_add(lg.namespace.len() + lg.resource.len() + lg.holder.len());
        }
        for og in ordered_index_guards {
            validate_namespace(&og.namespace)?;
            validate_index_id(&og.index_id)?;
            total_bytes = total_bytes.saturating_add(og.namespace.len() + og.index_id.len() + 8);
        }
        let mut seen_targets: HashSet<(&str, &[u8])> = HashSet::with_capacity(mutations.len());
        let mut sanitized_per_mutation = Vec::with_capacity(mutations.len());
        for item in mutations {
            let mutation = &item.mutation;
            validate_namespace(&mutation.namespace)?;
            validate_key(&mutation.key)?;
            if !seen_targets.insert((mutation.namespace.as_str(), mutation.key.as_slice())) {
                return Err(MembusError::InvalidArgument(format!(
                    "duplicate mutation target in commit_tx for namespace '{}'",
                    mutation.namespace
                )));
            }
            if let Some(idx_muts) = &item.indexes {
                total_bytes = total_bytes.saturating_add(validate_and_estimate_indexes(
                    idx_muts,
                    self.config.max_value_bytes,
                )?);
            }
            let sanitized_op = match &item.search_op {
                Some(op) => {
                    let s = sanitize_search_log_op(op)?;
                    total_bytes = total_bytes.saturating_add(estimate_search_op_bytes(&s));
                    Some(s)
                }
                None => None,
            };
            sanitized_per_mutation.push(sanitized_op);
            let payload_len = match &mutation.op {
                MutationOp::Put { value } => {
                    validate_value(value, self.config.max_value_bytes)?;
                    value.len()
                }
                MutationOp::Remove => 0,
            };
            total_bytes = total_bytes
                .saturating_add(mutation.namespace.len() + mutation.key.len() + payload_len + 64);
        }
        Ok(ValidatedTxBatch {
            sanitized_per_mutation,
            total_bytes,
        })
    }

    fn check_idempotency_in_tx(
        &self,
        tx: &Transaction<'_, OptimisticTransactionDB>,
        meta_cf: &Arc<BoundColumnFamily<'_>>,
        read_opts: &ReadOptions,
        idempotency: Option<&IdempotencyContext>,
        idem_lookup_key: Option<&[u8]>,
        ack: Ack,
    ) -> Result<Option<StoredIdempotencyRecord>, MembusError> {
        let (Some(idem), Some(ik)) = (idempotency, idem_lookup_key) else {
            return Ok(None);
        };
        let Some(raw) = tx
            .get_pinned_for_update_cf_opt(meta_cf, ik, true, read_opts)
            .map_err(map_tx_err)?
        else {
            return Ok(None);
        };
        let commit = decode_idempotency_record(raw.as_ref(), idem)?;
        if ack == Ack::Flush {
            self.db.flush_wal(true).map_err(map_rocksdb_err)?;
        }
        Ok(Some(commit))
    }

    fn stage_idempotency_record(
        &self,
        tx: &Transaction<'_, OptimisticTransactionDB>,
        meta_cf: &Arc<BoundColumnFamily<'_>>,
        idempotency: Option<(&IdempotencyContext, &[u8])>,
        seq: u64,
        versions: Vec<u64>,
        atomic_result: Option<&AtomicKvResult>,
    ) -> Result<(), MembusError> {
        let Some((idem, ik)) = idempotency else {
            return Ok(());
        };
        let rec = StoredIdempotencyRecord {
            atomic_result: atomic_result.cloned(),
            request_fingerprint_sha256: idem.request_fingerprint_sha256,
            committed_seq: seq,
            committed_epoch: self.epoch,
            committed_version: seq,
            committed_versions: versions,
            retention_ord_seq: None,
        };
        let rec_bytes = serde_json::to_vec(&rec).map_err(|err| {
            MembusError::Storage(format!("encode idempotency record failed: {err}"))
        })?;
        tx.put_cf(meta_cf, ik, &rec_bytes).map_err(map_tx_err)?;
        tx.put_cf(meta_cf, encode_idempotency_ord_key(seq), ik)
            .map_err(map_tx_err)?;
        Ok(())
    }

    pub(crate) fn record_idempotency_commit(&self, had_idempotency: bool) {
        if !had_idempotency {
            return;
        }
        let mut count = self
            .idempotency_entry_count
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        while count > self.config.max_idempotency_entries {
            if self.pruning.swap(true, Ordering::AcqRel) {
                return;
            }
            let completed = self.prune_idempotency_records();
            // Acquire the increments of writers that observed an active pruner, then
            // recheck after releasing ownership so the last writer cannot miss cleanup.
            self.pruning.swap(false, Ordering::AcqRel);
            if !completed {
                return;
            }
            count = self.idempotency_entry_count.load(Ordering::Acquire);
        }
    }

    fn prune_idempotency_records(&self) -> bool {
        let max_entries = self.config.max_idempotency_entries;
        let current = self.idempotency_entry_count.load(Ordering::Acquire);
        if current <= max_entries {
            return true;
        }
        let Ok(meta_cf) = self.cf(CF_META) else {
            return false;
        };
        let to_remove = current.saturating_sub(max_entries);
        let mut ro = ReadOptions::default();
        ro.fill_cache(false);
        let iter = self.db.iterator_cf_opt(
            &meta_cf,
            ro,
            IteratorMode::From(META_PREFIX_IDEM_ORD, Direction::Forward),
        );
        let mut batch = WriteBatchWithTransaction::<true>::default();
        let mut removed = 0usize;
        for item in iter {
            if removed >= to_remove {
                break;
            }
            let Ok((ord_k, lookup_k)) = item else {
                break;
            };
            if !ord_k.starts_with(META_PREFIX_IDEM_ORD) {
                break;
            }
            let ord_seq = if ord_k.len() == META_PREFIX_IDEM_ORD.len() + 8 {
                Some(u64::from_be_bytes(
                    ord_k[META_PREFIX_IDEM_ORD.len()..].try_into().unwrap(),
                ))
            } else {
                None
            };
            batch.delete_cf(&meta_cf, &ord_k);
            if let (Some(seq), Ok(Some(raw_rec))) = (ord_seq, self.db.get_cf(&meta_cf, &lookup_k)) {
                // Pruning needs only the sequence. Skip decoding potentially large exchange receipts.
                #[derive(serde::Deserialize)]
                struct RetainedCommit {
                    committed_seq: u64,
                    #[serde(default)]
                    retention_ord_seq: Option<u64>,
                }
                if let Ok(rec) = serde_json::from_slice::<RetainedCommit>(&raw_rec) {
                    if rec.retention_ord_seq.unwrap_or(rec.committed_seq) == seq {
                        batch.delete_cf(&meta_cf, &lookup_k);
                    }
                } else {
                    batch.delete_cf(&meta_cf, &lookup_k);
                }
            }
            removed += 1;
        }
        if removed > 0 && self.db.write(batch).is_ok() {
            let mut cur = self.idempotency_entry_count.load(Ordering::Acquire);
            while let Err(next) = self.idempotency_entry_count.compare_exchange_weak(
                cur,
                cur.saturating_sub(removed),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                cur = next;
            }
            return true;
        }
        false
    }

    fn stage_kv_mutation(
        &self,
        ctx: &KvStageCtx<'_>,
        enc_key: &[u8],
        op: &MutationOp,
    ) -> Result<(SignalKind, Option<Vec<u8>>), MembusError> {
        match op {
            MutationOp::Put { value } => {
                let encoded_val = encode_record(ctx.seq, ctx.flags, ctx.ts_ms, value);
                ctx.tx
                    .put_cf(ctx.kv_cf, enc_key, &encoded_val)
                    .map_err(map_tx_err)?;
                stage_key_directory_put(ctx.tx, ctx.meta_cf, enc_key)?;
                let tomb_key = encode_prefixed_key(META_PREFIX_MESH_TOMB, enc_key);
                ctx.tx
                    .delete_cf(ctx.meta_cf, &tomb_key)
                    .map_err(map_tx_err)?;
                Ok((SignalKind::Put, self.build_value_hint(value)))
            }
            MutationOp::Remove => {
                ctx.tx.delete_cf(ctx.kv_cf, enc_key).map_err(map_tx_err)?;
                stage_key_directory_delete(ctx.tx, ctx.meta_cf, enc_key)?;
                let tomb_key = encode_prefixed_key(META_PREFIX_MESH_TOMB, enc_key);
                let mut tomb_val = [0u8; 16];
                tomb_val[..8].copy_from_slice(&ctx.seq.to_be_bytes());
                tomb_val[8..16].copy_from_slice(&ctx.ts_ms.to_be_bytes());
                ctx.tx
                    .put_cf(ctx.meta_cf, &tomb_key, tomb_val)
                    .map_err(map_tx_err)?;
                Ok((SignalKind::Delete, None))
            }
        }
    }

    fn stage_tx_mutations(
        &self,
        write_ctx: &KvStageCtx<'_>,
        mutations: &[IndexedMutation],
        sanitized_per_mutation: &[Option<SearchLogOp>],
    ) -> Result<StagedTxBatch, MembusError> {
        let mut events = Vec::with_capacity(mutations.len());
        let mut versions = Vec::with_capacity(mutations.len());
        let mut delta_mutations = Vec::with_capacity(mutations.len());

        for (item, sanitized_op) in mutations.iter().zip(sanitized_per_mutation.iter()) {
            let mutation = &item.mutation;
            let enc_key = encode_kv_key(&mutation.namespace, &mutation.key);
            let (kind, value_hint) = self.stage_kv_mutation(write_ctx, &enc_key, &mutation.op)?;
            versions.push(write_ctx.seq);
            events.push(SignalEvent {
                seq: write_ctx.seq,
                epoch: self.epoch,
                namespace: mutation.namespace.clone(),
                key: mutation.key.clone(),
                version: write_ctx.seq,
                kind,
                value_hint,
            });
            delta_mutations.push(LogMutationDelta {
                namespace: mutation.namespace.clone(),
                key: mutation.key.clone(),
                op: mutation.op.clone(),
                flags: 0,
                preserve_indexes: false,
                is_tier_swap: false,
                indexes: match &mutation.op {
                    MutationOp::Put { .. } => item.indexes.clone(),
                    MutationOp::Remove => None,
                },
                search_op: sanitized_op.clone(),
                origin_stamp: None,
            });
        }
        Ok(StagedTxBatch {
            events,
            versions,
            delta_mutations,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_tx_guards_and_indexes(
    tx: &Transaction<'_, OptimisticTransactionDB>,
    read_opts: &ReadOptions,
    kv_cf: &Arc<BoundColumnFamily<'_>>,
    idx_cfs: &IndexCfHandles<'_>,
    guards: &[VersionGuard],
    ordered_index_guards: &[OrderedIndexVersionGuard],
    mutations: &[IndexedMutation],
    owner_factoring: bool,
) -> Result<(), MembusError> {
    for guard in guards {
        let enc_key = encode_kv_key(&guard.namespace, &guard.key);
        let current = tx
            .get_pinned_for_update_cf_opt(kv_cf, &enc_key, true, read_opts)
            .map_err(map_tx_err)?;
        let actual_version = match current {
            Some(raw) => Some(decode_record_parts(raw.as_ref())?.0.version),
            None => None,
        };
        verify_expected_version(&guard.namespace, &guard.key, guard.expected, actual_version)?;
    }

    for og in ordered_index_guards {
        let ver_key = ordered_index_version_key(&og.namespace, &og.index_id);
        let cur = decode_ordered_index_version(
            tx.get_pinned_for_update_cf_opt(idx_cfs.meta, &ver_key, true, read_opts)
                .map_err(map_tx_err)?
                .as_deref(),
        )?;
        if cur != og.expected_version {
            return Err(MembusError::Conflict {
                namespace: og.namespace.clone(),
                key: format!("ordered_index:{}", og.index_id).into_bytes(),
                expected: if og.expected_version == 0 {
                    ExpectedVersion::Absent
                } else {
                    ExpectedVersion::Version(og.expected_version)
                },
                actual: if cur == 0 { None } else { Some(cur) },
            });
        }
    }

    for item in mutations {
        let mutation = &item.mutation;
        let enc_key = encode_kv_key(&mutation.namespace, &mutation.key);
        let applied_indexes = match &mutation.op {
            MutationOp::Put { .. } => item.indexes.as_ref(),
            MutationOp::Remove => None,
        };
        let target = IndexTarget {
            namespace: &mutation.namespace,
            pk: &mutation.key,
            enc_pk: &enc_key,
        };
        apply_index_mutations_in_tx(
            tx,
            read_opts,
            idx_cfs,
            &target,
            applied_indexes,
            owner_factoring,
        )?;
    }
    Ok(())
}

fn build_replicated_receipt(
    idempotency: Option<(&IdempotencyContext, &[u8])>,
    epoch: u64,
    seq: u64,
    versions: Vec<u64>,
    atomic_result: Option<&AtomicKvResult>,
) -> Option<ReplicatedIdempotencyReceipt> {
    let (idem, ik) = idempotency?;
    Some(ReplicatedIdempotencyReceipt {
        lookup_key: ik.to_vec(),
        request_fingerprint_sha256: idem.request_fingerprint_sha256,
        committed_seq: seq,
        committed_epoch: epoch,
        committed_version: seq,
        committed_versions: versions,
        atomic_result: atomic_result.cloned(),
    })
}
