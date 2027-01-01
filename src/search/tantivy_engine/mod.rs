mod collectors;
mod error;
mod ingest;
mod query;
mod revoke;
mod schema;
mod state;
mod worker_state;
mod writer;

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, Condvar, Mutex};

use tantivy::directory::MmapDirectory;
use tantivy::{Index, IndexReader, IndexWriter, ReloadPolicy};

use crate::search::overlay::Tier0Overlay;
use crate::storage::rocksdb_kv::{
    accepted_lineage_epochs, decode_restore_lineage, generate_unique_epoch,
    META_KEY_RESTORE_LINEAGE,
};
use crate::storage::StorageEngine;
use crate::types::MembusError;

pub use state::SearchEngine;
pub use worker_state::SearchConfig;

use error::map_tantivy_err;
use schema::{build_schema, SearchSchemaFields};
use worker_state::WorkerState;
use writer::{
    apply_op_to_writer, persist_search_checkpoint, read_search_checkpoint, spawn_commit_worker,
    CommitWorkerContext, OpStamp, OpWriteContext, StagedDoc, LOG_REPLAY_PAGE_LIMIT,
};
pub(crate) use writer::{
    commit_stamped, parse_search_commit_stamp, persist_search_index_id, read_search_index_id,
    SEARCH_INDEX_ID_META_KEY,
};

impl SearchEngine {
    /// Open or create `<state_dir>/search`, verify log horizon continuity, replay
    /// uncommitted `CF_LOG` search ops from `(epoch, last_indexed_seq)` in strict
    /// `(seq, op_idx)` order, and launch the owned committer.
    pub fn open(
        state_dir: &Path,
        storage: Arc<dyn StorageEngine>,
        config: SearchConfig,
    ) -> Result<Self, MembusError> {
        let search_dir = state_dir.join("search");
        std::fs::create_dir_all(&search_dir)?;

        let (schema, fields) = build_schema();
        let mmap_dir = MmapDirectory::open(&search_dir)
            .map_err(|err| MembusError::Storage(format!("open tantivy dir failed: {err}")))?;
        let index = Index::open_or_create(mmap_dir, schema)
            .map_err(|err| MembusError::Storage(format!("open tantivy index failed: {err}")))?;

        let mut writer = index
            .writer(config.writer_heap_bytes.max(15 * 1024 * 1024))
            .map_err(|err| MembusError::Storage(format!("open tantivy writer failed: {err}")))?;
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()
            .map_err(|err| MembusError::Storage(format!("open tantivy reader failed: {err}")))?;

        let current_epoch = storage.epoch();
        let accepted_log_epochs = load_accepted_log_epochs(storage.as_ref(), current_epoch)?;
        let (start_seq, index_id) = resolve_initial_checkpoint(
            storage.as_ref(),
            &index,
            &mut writer,
            &reader,
            current_epoch,
        )?;
        let last_indexed_seq = replay_startup_log(
            storage.as_ref(),
            &mut writer,
            &reader,
            fields,
            current_epoch,
            &accepted_log_epochs,
            index_id,
            start_seq,
        )?;

        let overlay = Arc::new(Tier0Overlay::new(current_epoch, config.max_overlay_docs));
        let committed_seq = Arc::new(AtomicU64::new(last_indexed_seq));
        let deferred_ingest_total = Arc::new(AtomicU64::new(0));
        let search_dirty = Arc::new(AtomicBool::new(false));
        let fail_ingest_remaining = Arc::new(AtomicUsize::new(0));
        let fail_flush_remaining = Arc::new(AtomicUsize::new(0));
        let fail_commit_remaining = Arc::new(AtomicUsize::new(0));
        let worker_state = Arc::new((
            Mutex::new(WorkerState {
                pending_hint_seq: last_indexed_seq,
                dirty_through_seq: 0,
                pending_count: 0,
                flush_requested_seq: 0,
                committed_seq: last_indexed_seq,
                projected_idempotent_seqs: Default::default(),
                last_error: None,
                failed_attempts: 0,
                consecutive_failures: 0,
                retry_not_before: None,
                fatal: None,
                pause_requested: false,
                worker_paused: false,
                pause_error: None,
                shutdown: false,
            }),
            Condvar::new(),
        ));

        let handle = spawn_commit_worker(CommitWorkerContext {
            index: index.clone(),
            writer: Some(writer),
            writer_poisoned: false,
            reader: reader.clone(),
            fields,
            storage: Arc::clone(&storage),
            overlay: Arc::clone(&overlay),
            committed_seq_atomic: Arc::clone(&committed_seq),
            search_dirty: Arc::clone(&search_dirty),
            worker_state: Arc::clone(&worker_state),
            epoch: current_epoch,
            accepted_log_epochs,
            index_id,
            config,
            fail_commit_remaining: Arc::clone(&fail_commit_remaining),
        })?;

        Ok(Self {
            storage,
            index,
            reader,
            fields,
            epoch: current_epoch,
            overlay,
            committed_seq,
            deferred_ingest_total,
            search_dirty,
            fail_ingest_remaining,
            fail_flush_remaining,
            fail_commit_remaining,
            worker_state,
            pause_lock: Mutex::new(()),
            worker_handle: Mutex::new(Some(handle)),
        })
    }
}

fn load_accepted_log_epochs(
    storage: &dyn StorageEngine,
    current_epoch: u64,
) -> Result<Arc<[u64]>, MembusError> {
    let lineage = match storage.meta_get(META_KEY_RESTORE_LINEAGE)? {
        Some(raw) => decode_restore_lineage(&raw)?,
        None => Vec::new(),
    };
    Ok(Arc::from(accepted_lineage_epochs(current_epoch, &lineage)))
}

fn resolve_initial_checkpoint(
    storage: &dyn StorageEngine,
    index: &Index,
    writer: &mut IndexWriter,
    reader: &IndexReader,
    current_epoch: u64,
) -> Result<(u64, u64), MembusError> {
    let stored_id = read_search_index_id(storage)?;
    let metas = index.load_metas().map_err(map_tantivy_err)?;
    let stamp = parse_search_commit_stamp(metas.payload.as_deref());

    if let Some((saved_epoch, saved_seq)) = read_search_checkpoint(storage)? {
        if saved_epoch == current_epoch {
            match (stored_id, stamp) {
                (Some(expected_id), Some(st)) if st.index_id == expected_id => {
                    // The stamp describes the actual segments. A restored directory can
                    // lag the checkpoint, or a crash can leave publication one commit
                    // behind. Replay also republishes the checkpoint on an empty tail.
                    if let Some(seq) = st.seq.filter(|&seq| seq <= storage.latest_seq()) {
                        let horizon = storage.log_horizon_seq();
                        if seq < horizon {
                            return Err(MembusError::Gap {
                                earliest_available_seq: horizon.saturating_add(1),
                                current_epoch,
                            });
                        }
                        return Ok((seq, expected_id));
                    }
                    // A missing sequence or a future commit requires a clean rebuild.
                }
                (None, None) if metas.payload.is_none() => {
                    // Case (b): pre-patch legacy index with a same-epoch checkpoint.
                    let horizon = storage.log_horizon_seq();
                    if saved_seq < horizon {
                        return Err(MembusError::Gap {
                            earliest_available_seq: horizon.saturating_add(1),
                            current_epoch,
                        });
                    }
                    let new_id = generate_unique_epoch();
                    commit_stamped(writer, new_id, saved_seq)?;
                    reader.reload().map_err(map_tantivy_err)?;
                    persist_search_index_id(storage, new_id)?;
                    return Ok((saved_seq, new_id));
                }
                _ => {
                    // Case (c): mismatched/recreated search/ directory -> rebuild below.
                }
            }
        }
    }

    // Case (c): fresh DB, epoch change, or orphaned/recreated search/ directory.
    // Fail closed if CF_LOG was already trimmed past seq 0 so earlier docs are never silently dropped.
    let horizon = storage.log_horizon_seq();
    if horizon > 0 {
        return Err(MembusError::Gap {
            earliest_available_seq: horizon.saturating_add(1),
            current_epoch,
        });
    }
    let new_id = generate_unique_epoch();
    writer.delete_all_documents().map_err(map_tantivy_err)?;
    commit_stamped(writer, new_id, 0)?;
    reader.reload().map_err(map_tantivy_err)?;
    persist_search_index_id(storage, new_id)?;
    persist_search_checkpoint(storage, current_epoch, 0)?;
    Ok((0, new_id))
}

#[allow(clippy::too_many_arguments)]
fn replay_startup_log(
    storage: &dyn StorageEngine,
    writer: &mut IndexWriter,
    reader: &IndexReader,
    fields: SearchSchemaFields,
    current_epoch: u64,
    accepted_log_epochs: &[u64],
    index_id: u64,
    start_seq: u64,
) -> Result<u64, MembusError> {
    let mut last_indexed_seq = start_seq;
    let mut replayed_any = false;
    let mut staged_docs: HashMap<String, StagedDoc> = HashMap::new();
    loop {
        let page = storage.scan_search_log_after(last_indexed_seq, LOG_REPLAY_PAGE_LIMIT)?;
        if page.records.is_empty() && page.scanned_through_seq <= last_indexed_seq {
            break;
        }
        for rec in &page.records {
            if accepted_log_epochs.contains(&rec.epoch) {
                let mut op_ctx = OpWriteContext {
                    writer,
                    reader,
                    fields,
                    staged_docs: &mut staged_docs,
                };
                let stamp = OpStamp {
                    seq: rec.seq,
                    op_idx: rec.op_idx,
                    epoch: rec.epoch,
                };
                apply_op_to_writer(&mut op_ctx, stamp, &rec.op)?;
                replayed_any = true;
            }
        }
        if page.scanned_through_seq > last_indexed_seq {
            last_indexed_seq = page.scanned_through_seq;
        } else {
            break;
        }
    }
    if replayed_any || last_indexed_seq > start_seq {
        // Flush RocksDB WAL BEFORE committing Tantivy so Tantivy never outpaces RocksDB WAL.
        storage.flush_wal(true)?;
        commit_stamped(writer, index_id, last_indexed_seq)?;
        if replayed_any {
            reader.reload().map_err(map_tantivy_err)?;
        }
    } else if read_search_checkpoint(storage)? == Some((current_epoch, last_indexed_seq)) {
        // A clean reopen has nothing to publish. Still repair an interrupted
        // checkpoint publication when the durable stamp leads the metadata.
        return Ok(last_indexed_seq);
    }
    persist_search_checkpoint(storage, current_epoch, last_indexed_seq)?;
    Ok(last_indexed_seq)
}
