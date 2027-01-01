use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tantivy::merge_policy::{LogMergePolicy, NoMergePolicy};
use tantivy::query::TermQuery;
use tantivy::schema::{IndexRecordOption, TantivyDocument};
use tantivy::{Index, IndexReader, IndexWriter, Term};

use crate::search::overlay::{make_doc_key, SanitizedDoc, Tier0Overlay};
use crate::search::trigram::extract_trigrams;
use crate::storage::StorageEngine;
use crate::types::{MembusError, SearchLogOp};

use super::error::map_tantivy_err;
use super::revoke::RevokePrefixCollector;
use super::schema::SearchSchemaFields;
use super::worker_state::{consume_fault, maybe_clear_dirty, SearchConfig, WorkerState};

const SEARCH_CHECKPOINT_META_KEY: &[u8] = b"search:checkpoint";
pub(crate) const SEARCH_INDEX_ID_META_KEY: &[u8] = b"search:index_id";
pub(super) const LOG_REPLAY_PAGE_LIMIT: usize = 512;

const SEARCH_STAMP_PREFIX: &str = "membus-search-index/1";

/// Commit payload identity stamped into Tantivy's `meta.json` on every commit so
/// `SearchEngine::open` and backup verification bind `search/` to `CF_META`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SearchCommitStamp {
    pub(crate) index_id: u64,
    pub(crate) seq: Option<u64>,
}

pub(crate) fn format_search_commit_stamp(index_id: u64, seq: u64) -> String {
    format!("{SEARCH_STAMP_PREFIX} {index_id:016x} {seq}")
}

pub(crate) fn parse_search_commit_stamp(payload: Option<&str>) -> Option<SearchCommitStamp> {
    let raw = payload?.trim();
    let mut parts = raw.split_ascii_whitespace();
    if parts.next()? != SEARCH_STAMP_PREFIX {
        return None;
    }
    let id_hex = parts.next()?;
    let index_id = u64::from_str_radix(id_hex, 16).ok()?;
    let seq = match parts.next() {
        Some(seq_str) => Some(seq_str.parse::<u64>().ok()?),
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(SearchCommitStamp { index_id, seq })
}

/// Commit Tantivy segments while explicitly preserving the bound `(index_id, seq)` payload.
/// Plain `IndexWriter::commit()` resets `meta.json` payload to `None` in Tantivy 0.22.
pub(crate) fn commit_stamped(
    writer: &mut IndexWriter,
    index_id: u64,
    seq: u64,
) -> Result<(), MembusError> {
    let mut prepared = writer.prepare_commit().map_err(map_tantivy_err)?;
    prepared.set_payload(&format_search_commit_stamp(index_id, seq));
    prepared.commit().map_err(map_tantivy_err)?;
    Ok(())
}

pub(crate) fn read_search_index_id(
    storage: &dyn StorageEngine,
) -> Result<Option<u64>, MembusError> {
    let Some(bytes) = storage.meta_get(SEARCH_INDEX_ID_META_KEY)? else {
        return Ok(None);
    };
    if bytes.len() != 8 {
        return Err(MembusError::Corruption(format!(
            "search index id expected 8 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(Some(u64::from_be_bytes(bytes[0..8].try_into().unwrap())))
}

pub(crate) fn persist_search_index_id(
    storage: &dyn StorageEngine,
    index_id: u64,
) -> Result<(), MembusError> {
    storage.meta_put(SEARCH_INDEX_ID_META_KEY, &index_id.to_be_bytes(), true)
}

pub(super) struct StagedDoc {
    namespace: String,
    doc_id: String,
    seq: u64,
    op_idx: u32,
}

pub(super) struct OpWriteContext<'a> {
    pub(super) writer: &'a mut IndexWriter,
    pub(super) reader: &'a IndexReader,
    pub(super) fields: SearchSchemaFields,
    pub(super) staged_docs: &'a mut HashMap<String, StagedDoc>,
}

#[derive(Clone, Copy)]
pub(super) struct OpStamp {
    pub(super) seq: u64,
    pub(super) op_idx: u32,
    pub(super) epoch: u64,
}

pub(super) struct CommitWorkerContext {
    pub(super) index: Index,
    pub(super) writer: Option<IndexWriter>,
    pub(super) writer_poisoned: bool,
    pub(super) reader: IndexReader,
    pub(super) fields: SearchSchemaFields,
    pub(super) storage: Arc<dyn StorageEngine>,
    pub(super) overlay: Arc<Tier0Overlay>,
    pub(super) committed_seq_atomic: Arc<AtomicU64>,
    pub(super) search_dirty: Arc<AtomicBool>,
    pub(super) worker_state: Arc<(Mutex<WorkerState>, Condvar)>,
    pub(super) epoch: u64,
    pub(super) accepted_log_epochs: Arc<[u64]>,
    pub(super) index_id: u64,
    pub(super) config: SearchConfig,
    pub(super) fail_commit_remaining: Arc<AtomicUsize>,
}

pub(super) fn spawn_commit_worker(
    mut ctx: CommitWorkerContext,
) -> Result<JoinHandle<()>, MembusError> {
    let commit_interval = ctx.config.commit_interval();
    let max_buffered = ctx.config.max_buffered_docs.max(1);

    thread::Builder::new()
        .name("membus-tantivy-commit".to_owned())
        .spawn(move || {
            struct FatalOnPanic {
                worker_state: Arc<(Mutex<WorkerState>, Condvar)>,
                search_dirty: Arc<AtomicBool>,
            }
            impl Drop for FatalOnPanic {
                fn drop(&mut self) {
                    if thread::panicking() {
                        let (lock, cv) = &*self.worker_state;
                        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                        if state.fatal.is_none() {
                            eprintln!(
                                "search: tantivy commit worker panicked; marking search fatal"
                            );
                            state.fatal = Some(MembusError::Storage(
                                "search commit worker exited".to_owned(),
                            ));
                        }
                        self.search_dirty.store(true, Ordering::Release);
                        state.worker_paused = false;
                        cv.notify_all();
                    }
                }
            }
            let _fatal_guard = FatalOnPanic {
                worker_state: Arc::clone(&ctx.worker_state),
                search_dirty: Arc::clone(&ctx.search_dirty),
            };
            let mut last_commit = Instant::now();
            loop {
                handle_pause_if_requested(&mut ctx);
                let (want_commit, pause_req, shutting_down) = wait_for_commit_trigger(
                    &ctx.worker_state,
                    &ctx.search_dirty,
                    max_buffered,
                    commit_interval,
                    last_commit,
                );
                if pause_req && !shutting_down {
                    handle_pause_if_requested(&mut ctx);
                    continue;
                }
                if want_commit {
                    run_commit_step(&mut ctx, shutting_down, &mut last_commit);
                }
                if shutting_down {
                    break;
                }
            }
        })
        .map_err(|err| {
            MembusError::Storage(format!("failed to spawn tantivy commit thread: {err}"))
        })
}

fn handle_pause_if_requested(ctx: &mut CommitWorkerContext) {
    let (lock, cv) = &*ctx.worker_state;
    {
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !state.pause_requested || state.shutdown {
            return;
        }
    }
    // Setting NoMergePolicy alone only prevents *new* merges; already-running merge threads
    // would keep mutating meta.json and deleting superseded segments while backup copies `search/`.
    // Consuming the writer via `wait_merging_threads()` drains all active merges and GC to
    // completion before we signal `worker_paused`.
    let mut drain_err: Option<MembusError> = None;
    if let Some(writer) = ctx.writer.take() {
        if !ctx.writer_poisoned {
            writer.set_merge_policy(Box::new(NoMergePolicy));
            if let Err(err) = writer.wait_merging_threads() {
                drain_err = Some(map_tantivy_err(err));
            } else {
                let _ = ctx.reader.reload();
            }
        }
    }
    {
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(err) = drain_err {
            state.pause_error = Some(err);
        }
        state.worker_paused = true;
        cv.notify_all();
        while state.pause_requested && !state.shutdown {
            state = cv.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
    let shutting_down = {
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        state.shutdown
    };
    if !shutting_down {
        let heap = ctx.config.writer_heap_bytes.max(15 * 1024 * 1024);
        match ctx.index.writer(heap) {
            Ok(writer) => {
                writer.set_merge_policy(Box::new(LogMergePolicy::default()));
                ctx.writer = Some(writer);
                ctx.writer_poisoned = false;
            }
            Err(err) => {
                ctx.writer_poisoned = true;
                ctx.search_dirty.store(true, Ordering::Release);
                eprintln!("search: failed to rebuild tantivy writer after pause: {err}");
            }
        }
    }
    {
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        state.worker_paused = false;
        cv.notify_all();
    }
}

fn wait_for_commit_trigger(
    worker_state: &(Mutex<WorkerState>, Condvar),
    search_dirty: &AtomicBool,
    max_buffered: usize,
    commit_interval: Duration,
    last_commit: Instant,
) -> (bool, bool, bool) {
    let (lock, cv) = worker_state;
    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
    while !state.shutdown && !state.pause_requested && state.fatal.is_none() {
        if let Some(not_before) = state.retry_not_before {
            let now = Instant::now();
            if now < not_before {
                // After a failed commit no trigger fires until the retry delay has elapsed.
                let (guard, _) = cv
                    .wait_timeout(state, not_before - now)
                    .unwrap_or_else(|e| e.into_inner());
                state = guard;
                continue;
            }
        }
        let dirty = search_dirty.load(Ordering::Acquire);
        let has_pending = state.pending_hint_seq > state.committed_seq || dirty;
        let explicit_flush = state.flush_requested_seq > state.committed_seq;
        let count_ready = has_pending && state.pending_count >= max_buffered;
        let time_ready = has_pending && last_commit.elapsed() >= commit_interval;
        if count_ready || explicit_flush || time_ready {
            break;
        }
        if !has_pending {
            state = cv.wait(state).unwrap_or_else(|e| e.into_inner());
        } else {
            let wait_for = commit_interval.saturating_sub(last_commit.elapsed());
            let (guard, _) = cv
                .wait_timeout(state, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
    }
    let exited = state.shutdown || state.fatal.is_some();
    let want = !state.pause_requested
        && state.fatal.is_none()
        && (state.pending_hint_seq > state.committed_seq
            || state.flush_requested_seq > state.committed_seq
            || search_dirty.load(Ordering::Acquire));
    (want, state.pause_requested, exited)
}

fn run_commit_step(ctx: &mut CommitWorkerContext, shutting_down: bool, last_commit: &mut Instant) {
    let (lock, cv) = &*ctx.worker_state;
    if ctx.writer_poisoned || ctx.writer.is_none() {
        let _ = ctx.writer.take();
        let heap = ctx.config.writer_heap_bytes.max(15 * 1024 * 1024);
        match ctx.index.writer(heap) {
            Ok(w) => {
                ctx.writer = Some(w);
                ctx.writer_poisoned = false;
            }
            Err(err) => {
                let mapped = map_tantivy_err(err);
                ctx.search_dirty.store(true, Ordering::Release);
                {
                    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                    state.note_commit_failure(mapped.to_string(), ctx.config.commit_interval());
                    cv.notify_all();
                }
                *last_commit = Instant::now();
                return;
            }
        }
    }
    let current_committed = ctx.committed_seq_atomic.load(Ordering::Acquire);
    let settled_seq = ctx.storage.latest_seq();

    if settled_seq <= current_committed {
        if !shutting_down {
            let state = lock.lock().unwrap_or_else(|e| e.into_inner());
            maybe_clear_dirty(&state, &ctx.search_dirty);
            drop(state);
            // Yield cleanly while an in-flight lower-seq writer finishes committing.
            thread::sleep(Duration::from_millis(1));
        }
        return;
    }

    // Drain contiguous settled `CF_LOG` records strictly in `(seq, op_idx)` order.
    let (pending_count, checkpoint_required) = {
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        (
            state.pending_count,
            shutting_down
                || state.flush_requested_seq > current_committed
                || state.pending_hint_seq <= settled_seq
                || ctx.search_dirty.load(Ordering::Acquire),
        )
    };
    let batch_res = if consume_fault(&ctx.fail_commit_remaining) {
        Err(MembusError::Storage(
            "injected search commit failure".to_owned(),
        ))
    } else {
        let writer = ctx
            .writer
            .as_mut()
            .expect("tantivy writer must exist after initialization/rebuild");
        // A later search hint can arrive while earlier KV writes are still
        // settling. Do not stamp a partial, search-free prefix for that hint.
        // Explicit flush, backup, recovery and shutdown still need exact stamps.
        commit_settled_log_batch(
            writer,
            &ctx.reader,
            ctx.fields,
            ctx.storage.as_ref(),
            ctx.epoch,
            &ctx.accepted_log_epochs,
            ctx.index_id,
            current_committed,
            settled_seq,
            checkpoint_required,
        )
    };
    *last_commit = Instant::now();

    match batch_res {
        Ok(None) => {
            // Disarm only the count that triggered this scan. The hint stays
            // live for the next interval, new arrivals and explicit flushes.
            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            state.pending_count = state.pending_count.saturating_sub(pending_count);
        }
        Ok(Some(new_committed)) => {
            // Prune Tier-0 ONLY AFTER `reader.reload()` & checkpoint succeed!
            ctx.committed_seq_atomic
                .store(new_committed, Ordering::Release);
            ctx.overlay.prune_committed(new_committed);

            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            state.committed_seq = new_committed;
            state.projected_idempotent_seqs =
                state.projected_idempotent_seqs.split_off(&new_committed);
            state.projected_idempotent_seqs.remove(&new_committed);
            if new_committed >= state.pending_hint_seq {
                state.pending_count = 0;
            }
            state.note_commit_success();
            maybe_clear_dirty(&state, &ctx.search_dirty);
            cv.notify_all();
        }
        Err(err) => {
            // Roll back uncommitted Tantivy ops; never re-roll a poisoned writer (Tantivy 0.22
            // releases its directory lock on a failed rollback and panics on a second rollback).
            if !ctx.writer_poisoned {
                if let Some(writer) = ctx.writer.as_mut() {
                    if let Err(rb) = writer.rollback() {
                        ctx.writer_poisoned = true;
                        ctx.writer = None;
                        eprintln!("search: tantivy rollback failed, rebuilding writer: {rb}");
                    }
                }
            }
            ctx.search_dirty.store(true, Ordering::Release);
            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            state.note_commit_failure(err.to_string(), ctx.config.commit_interval());
            cv.notify_all();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_settled_log_batch(
    writer: &mut IndexWriter,
    reader: &IndexReader,
    fields: SearchSchemaFields,
    storage: &dyn StorageEngine,
    epoch: u64,
    accepted_log_epochs: &[u64],
    index_id: u64,
    start_after_seq: u64,
    settled_seq: u64,
    checkpoint_required: bool,
) -> Result<Option<u64>, MembusError> {
    let mut cursor = start_after_seq;
    let mut staged_docs: HashMap<String, StagedDoc> = HashMap::new();
    let mut applied_any = false;

    while cursor < settled_seq {
        let page = storage.scan_search_log_after(cursor, LOG_REPLAY_PAGE_LIMIT)?;
        for rec in &page.records {
            if !accepted_log_epochs.contains(&rec.epoch) || rec.seq > settled_seq {
                continue;
            }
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
            applied_any = true;
        }
        let next_cursor = page.scanned_through_seq.min(settled_seq);
        if next_cursor <= cursor {
            break;
        }
        cursor = next_cursor;
    }

    if !applied_any && (!checkpoint_required || cursor == start_after_seq) {
        return Ok(None);
    }
    // An explicit KV-only flush must still bind the checkpoint to the exact
    // stamp before log trimming, but a metadata-only commit has no new hits.
    storage.flush_wal(true)?;
    commit_stamped(writer, index_id, cursor)?;
    if applied_any {
        reader.reload().map_err(map_tantivy_err)?;
    }
    persist_search_checkpoint(storage, epoch, cursor)?;
    Ok(Some(cursor))
}

pub(super) fn apply_op_to_writer(
    ctx: &mut OpWriteContext<'_>,
    stamp: OpStamp,
    op: &SearchLogOp,
) -> Result<(), MembusError> {
    match op {
        SearchLogOp::Index(doc) => {
            let doc_key = make_doc_key(&doc.namespace, &doc.doc_id);
            ctx.writer
                .delete_term(Term::from_field_text(ctx.fields.doc_key, &doc_key));

            // Strict visibility isolation: Sealed is deleted & never indexed;
            // MetadataOnly strips `body` completely.
            let Some(sanitized) = SanitizedDoc::from_document(doc) else {
                ctx.staged_docs.remove(&doc_key);
                return Ok(());
            };
            let tdoc = build_tantivy_document(
                &sanitized,
                ctx.fields,
                stamp.seq,
                stamp.op_idx,
                stamp.epoch,
            );
            ctx.writer.add_document(tdoc).map_err(map_tantivy_err)?;
            ctx.staged_docs.insert(
                doc_key,
                StagedDoc {
                    namespace: sanitized.namespace,
                    doc_id: sanitized.doc_id,
                    seq: stamp.seq,
                    op_idx: stamp.op_idx,
                },
            );
        }
        SearchLogOp::Delete { namespace, doc_id } => {
            let doc_key = make_doc_key(namespace, doc_id);
            ctx.writer
                .delete_term(Term::from_field_text(ctx.fields.doc_key, &doc_key));
            ctx.staged_docs.remove(&doc_key);
        }
        SearchLogOp::RevokePrefix { namespace, prefix } => {
            // 1. Delete matching docs already committed in Tantivy segments without mid-batch commit.
            let searcher = ctx.reader.searcher();
            let ns_term = Term::from_field_text(ctx.fields.namespace, namespace);
            let ns_query = TermQuery::new(ns_term, IndexRecordOption::Basic);
            let collector = RevokePrefixCollector {
                fields: ctx.fields,
                prefix: prefix.clone(),
                revoke_seq: stamp.seq,
                revoke_op_idx: stamp.op_idx,
            };
            let keys_to_delete = searcher
                .search(&ns_query, &collector)
                .map_err(map_tantivy_err)?;
            for doc_key in keys_to_delete {
                ctx.writer
                    .delete_term(Term::from_field_text(ctx.fields.doc_key, &doc_key));
            }

            // 2. Delete matching docs staged earlier in this uncommitted batch (strict `(seq, op_idx)` order).
            let mut staged_matches = Vec::new();
            for (doc_key, staged) in ctx.staged_docs.iter() {
                if staged.namespace == *namespace
                    && staged.doc_id.starts_with(prefix.as_str())
                    && (staged.seq, staged.op_idx) < (stamp.seq, stamp.op_idx)
                {
                    staged_matches.push(doc_key.clone());
                }
            }
            for doc_key in staged_matches {
                ctx.writer
                    .delete_term(Term::from_field_text(ctx.fields.doc_key, &doc_key));
                ctx.staged_docs.remove(&doc_key);
            }
        }
    }
    Ok(())
}

fn build_tantivy_document(
    sanitized: &SanitizedDoc,
    fields: SearchSchemaFields,
    seq: u64,
    op_idx: u32,
    epoch: u64,
) -> TantivyDocument {
    let trigrams = extract_trigrams(&[&sanitized.title, &sanitized.tags_joined, &sanitized.body]);

    let mut tdoc = TantivyDocument::default();
    tdoc.add_text(fields.doc_key, &sanitized.doc_key);
    tdoc.add_text(fields.namespace, &sanitized.namespace);
    tdoc.add_text(fields.doc_id, &sanitized.doc_id);
    tdoc.add_text(fields.kind, &sanitized.kind);
    tdoc.add_text(fields.title, &sanitized.title);
    tdoc.add_text(fields.tags, &sanitized.tags_joined);
    let tags_json = serde_json::to_string(&sanitized.tags).unwrap_or_else(|_| "[]".into());
    tdoc.add_text(fields.tags_raw, &tags_json);
    tdoc.add_text(fields.body, &sanitized.body);
    for gram in &trigrams.grams {
        tdoc.add_text(fields.trigrams, gram);
    }
    tdoc.add_u64(fields.trigram_overflow, u64::from(trigrams.overflow));
    tdoc.add_u64(fields.doc_seq, seq);
    tdoc.add_u64(fields.doc_op_idx, u64::from(op_idx));
    tdoc.add_u64(fields.doc_epoch, epoch);
    tdoc
}

pub(super) fn read_search_checkpoint(
    storage: &dyn StorageEngine,
) -> Result<Option<(u64, u64)>, MembusError> {
    let Some(bytes) = storage.meta_get(SEARCH_CHECKPOINT_META_KEY)? else {
        return Ok(None);
    };
    if bytes.len() != 16 {
        return Err(MembusError::Corruption(format!(
            "search checkpoint expected 16 bytes, got {}",
            bytes.len()
        )));
    }
    let epoch = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
    let seq = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
    Ok(Some((epoch, seq)))
}

pub(super) fn persist_search_checkpoint(
    storage: &dyn StorageEngine,
    epoch: u64,
    seq: u64,
) -> Result<(), MembusError> {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&epoch.to_be_bytes());
    buf[8..16].copy_from_slice(&seq.to_be_bytes());
    storage.meta_put(SEARCH_CHECKPOINT_META_KEY, &buf, true)
}

#[cfg(test)]
mod liveness_tests {
    use super::*;
    use std::io;
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;

    use tantivy::directory::error::{DeleteError, OpenReadError, OpenWriteError};
    use tantivy::directory::{
        Directory, FileHandle, RamDirectory, WatchCallback, WatchHandle, WritePtr,
    };
    use tantivy::ReloadPolicy;

    use crate::search::tantivy_engine::schema::build_schema;
    use crate::storage::{NoopPublisher, RocksDbStorage, StorageConfig};
    use crate::types::{Ack, SearchDocument, SearchVisibility};

    #[derive(Clone, Debug)]
    struct FaultDirectory {
        inner: RamDirectory,
        fail_atomic_write: Arc<AtomicUsize>,
        fail_atomic_read: Arc<AtomicUsize>,
    }

    impl Directory for FaultDirectory {
        fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
            self.inner.get_file_handle(path)
        }

        fn delete(&self, path: &Path) -> Result<(), DeleteError> {
            self.inner.delete(path)
        }

        fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
            self.inner.exists(path)
        }

        fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
            self.inner.open_write(path)
        }

        fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
            if path.file_name().and_then(|n| n.to_str()) == Some("meta.json")
                && crate::search::tantivy_engine::worker_state::consume_fault(
                    &self.fail_atomic_read,
                )
            {
                return Err(OpenReadError::IoError {
                    io_error: Arc::new(io::Error::other("injected meta.json read fault")),
                    filepath: path.to_path_buf(),
                });
            }
            self.inner.atomic_read(path)
        }

        fn atomic_write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
            if path.file_name().and_then(|n| n.to_str()) == Some("meta.json")
                && crate::search::tantivy_engine::worker_state::consume_fault(
                    &self.fail_atomic_write,
                )
            {
                return Err(io::Error::other("injected meta.json write fault"));
            }
            self.inner.atomic_write(path, data)
        }

        fn sync_directory(&self) -> io::Result<()> {
            self.inner.sync_directory()
        }

        fn watch(&self, watch_callback: WatchCallback) -> tantivy::Result<WatchHandle> {
            self.inner.watch(watch_callback)
        }
    }

    #[test]
    fn empty_prefix_waits_for_search_work_unless_a_checkpoint_is_required() {
        let dir = tempfile::tempdir().unwrap();
        let storage = RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .unwrap();
        let (schema, fields) = build_schema();
        let index = Index::create_in_ram(schema);
        let mut writer = index.writer(15 * 1024 * 1024).unwrap();
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()
            .unwrap();
        commit_stamped(&mut writer, 42, 0).unwrap();
        let first = index.load_metas().unwrap();
        let seq = storage
            .put(
                "ns",
                b"k",
                b"value",
                Ack::Fast,
                crate::types::ExpectedVersion::Any,
            )
            .unwrap()
            .seq;
        let epoch = storage.epoch();
        let before = storage.rocksdb_latest_sequence();
        let mut step = |required| {
            commit_settled_log_batch(
                &mut writer,
                &reader,
                fields,
                &storage,
                epoch,
                &[epoch],
                42,
                0,
                seq,
                required,
            )
            .unwrap()
        };
        assert_eq!(step(false), None);
        assert_eq!(storage.rocksdb_latest_sequence(), before);
        assert_eq!(index.load_metas().unwrap().opstamp, first.opstamp);
        assert_eq!(read_search_checkpoint(&storage).unwrap(), None);
        assert_eq!(step(true), Some(seq));
        assert_eq!(
            read_search_checkpoint(&storage).unwrap(),
            Some((epoch, seq))
        );
        assert_eq!(
            index.load_metas().unwrap().payload,
            Some(format_search_commit_stamp(42, seq))
        );
    }

    #[test]
    fn rollback_failure_rebuilds_writer_and_flush_terminates() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let (schema, fields) = build_schema();
        let fail_write = Arc::new(AtomicUsize::new(0));
        let fail_read = Arc::new(AtomicUsize::new(0));
        let fault_dir = FaultDirectory {
            inner: RamDirectory::create(),
            fail_atomic_write: Arc::clone(&fail_write),
            fail_atomic_read: Arc::clone(&fail_read),
        };
        let index = Index::open_or_create(fault_dir, schema).unwrap();
        let mut writer = index.writer(15 * 1024 * 1024).unwrap();
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()
            .unwrap();
        commit_stamped(&mut writer, 42, 0).unwrap();
        reader.reload().unwrap();

        let epoch = storage.epoch();
        let overlay = Arc::new(Tier0Overlay::new(epoch, 64));
        let committed_seq = Arc::new(AtomicU64::new(0));
        let search_dirty = Arc::new(AtomicBool::new(false));
        let worker_state = Arc::new((
            Mutex::new(WorkerState {
                pending_hint_seq: 0,
                dirty_through_seq: 0,
                pending_count: 0,
                flush_requested_seq: 0,
                committed_seq: 0,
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

        let mut ctx = CommitWorkerContext {
            index: index.clone(),
            writer: Some(writer),
            writer_poisoned: false,
            reader: reader.clone(),
            fields,
            storage: Arc::clone(&storage) as Arc<dyn StorageEngine>,
            overlay: Arc::clone(&overlay),
            committed_seq_atomic: Arc::clone(&committed_seq),
            search_dirty: Arc::clone(&search_dirty),
            worker_state: Arc::clone(&worker_state),
            epoch,
            accepted_log_epochs: Arc::from([epoch]),
            index_id: 42,
            config: SearchConfig::default(),
            fail_commit_remaining: Arc::new(AtomicUsize::new(0)),
        };

        // Append doc 1, arm BOTH commit write fault AND rollback meta.json read fault so
        // commit fails AND rollback fails (poisoning the writer).
        let c1 = storage
            .append_search_log_op(
                SearchLogOp::Index(SearchDocument {
                    namespace: "ns".to_owned(),
                    doc_id: "d1".to_owned(),
                    kind: "doc".to_owned(),
                    title: "PoisonRecovery".to_owned(),
                    tags: vec![],
                    body: "hello".to_owned(),
                    visibility: SearchVisibility::Public,
                }),
                Ack::Flush,
            )
            .unwrap();
        fail_write.store(1, Ordering::Release);
        fail_read.store(1, Ordering::Release);
        let mut last = Instant::now();
        run_commit_step(&mut ctx, false, &mut last);
        assert!(ctx.writer_poisoned, "failed rollback must poison writer");
        assert_eq!(committed_seq.load(Ordering::Acquire), 0);

        // Next step with faults cleared MUST rebuild the writer (not panic on re-rollback)
        // and commit doc 1 cleanly!
        run_commit_step(&mut ctx, false, &mut last);
        assert!(!ctx.writer_poisoned, "writer must recover after rebuild");
        assert_eq!(committed_seq.load(Ordering::Acquire), c1.seq);
    }

    #[test]
    fn worker_panic_sets_sticky_fatal_and_wakes_waiters() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let engine = Arc::new(
            crate::search::SearchEngine::open(
                dir.path(),
                Arc::clone(&storage) as Arc<dyn StorageEngine>,
                SearchConfig {
                    commit_interval_ms: 60_000,
                    ..SearchConfig::default()
                },
            )
            .unwrap(),
        );
        // Simulate worker thread panic setting sticky fatal and notifying waiters.
        storage
            .append_search_log_op(
                SearchLogOp::Index(SearchDocument {
                    namespace: "ns".to_owned(),
                    doc_id: "d1".to_owned(),
                    kind: "doc".to_owned(),
                    title: "WaiterWake".to_owned(),
                    tags: vec![],
                    body: "body".to_owned(),
                    visibility: SearchVisibility::Public,
                }),
                Ack::Flush,
            )
            .unwrap();
        let ws = Arc::clone(&engine.worker_state);
        {
            let (lock, cv) = &*ws;
            let mut st = lock.lock().unwrap();
            st.fatal = Some(MembusError::Storage(
                "search commit worker exited".to_owned(),
            ));
            cv.notify_all();
        }
        // Every flush_sync call MUST return Err promptly (sticky, never hangs, never consumed).
        let err1 = engine
            .flush_sync()
            .expect_err("first flush must return fatal");
        assert!(matches!(err1, MembusError::Storage(_)));
        let err2 = engine
            .flush_sync()
            .expect_err("second flush must also return fatal");
        assert!(matches!(err2, MembusError::Storage(_)));
    }

    #[derive(Clone, Debug)]
    struct MergeGateDirectory {
        inner: RamDirectory,
        gate_armed: Arc<AtomicBool>,
        gate_hit: Arc<(Mutex<bool>, Condvar)>,
        gate_release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl Directory for MergeGateDirectory {
        fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
            self.inner.get_file_handle(path)
        }

        fn delete(&self, path: &Path) -> Result<(), DeleteError> {
            self.inner.delete(path)
        }

        fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
            self.inner.exists(path)
        }

        fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
            if self.gate_armed.swap(false, Ordering::AcqRel) {
                {
                    let (lock, cv) = &*self.gate_hit;
                    let mut hit = lock.lock().unwrap();
                    *hit = true;
                    cv.notify_all();
                }
                let (lock, cv) = &*self.gate_release;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cv.wait(released).unwrap();
                }
            }
            self.inner.open_write(path)
        }

        fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
            self.inner.atomic_read(path)
        }

        fn atomic_write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
            self.inner.atomic_write(path, data)
        }

        fn sync_directory(&self) -> io::Result<()> {
            self.inner.sync_directory()
        }

        fn watch(&self, watch_callback: WatchCallback) -> tantivy::Result<WatchHandle> {
            self.inner.watch(watch_callback)
        }
    }

    #[test]
    fn pause_drains_in_flight_merge_before_signaling_paused() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let (schema, fields) = build_schema();
        let gate_armed = Arc::new(AtomicBool::new(false));
        let gate_hit = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_release = Arc::new((Mutex::new(false), Condvar::new()));
        let gated_dir = MergeGateDirectory {
            inner: RamDirectory::create(),
            gate_armed: Arc::clone(&gate_armed),
            gate_hit: Arc::clone(&gate_hit),
            gate_release: Arc::clone(&gate_release),
        };
        let index = Index::open_or_create(gated_dir, schema).unwrap();
        let mut writer = index.writer(15 * 1024 * 1024).unwrap();
        writer.set_merge_policy(Box::new(NoMergePolicy));
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()
            .unwrap();

        // Commit two separate segments so an explicit merge has real work to execute.
        let epoch = storage.epoch();
        let mut staged = HashMap::new();
        for i in 1..=2u64 {
            let doc = SearchDocument {
                namespace: "ns".to_owned(),
                doc_id: format!("seg-{i}"),
                kind: "doc".to_owned(),
                title: format!("Seg {i}"),
                tags: vec![],
                body: format!("merge drain body {i}"),
                visibility: SearchVisibility::Public,
            };
            let commit = storage
                .append_search_log_op(SearchLogOp::Index(doc.clone()), Ack::Flush)
                .unwrap();
            let mut op_ctx = OpWriteContext {
                writer: &mut writer,
                reader: &reader,
                fields,
                staged_docs: &mut staged,
            };
            apply_op_to_writer(
                &mut op_ctx,
                OpStamp {
                    seq: commit.seq,
                    op_idx: 0,
                    epoch,
                },
                &SearchLogOp::Index(doc),
            )
            .unwrap();
            commit_stamped(&mut writer, 99, commit.seq).unwrap();
            reader.reload().unwrap();
        }
        let seg_ids = index.searchable_segment_ids().unwrap();
        assert_eq!(seg_ids.len(), 2, "expected 2 segments before merge");

        // Arm the merge gate and start a real background merge thread.
        gate_armed.store(true, Ordering::Release);
        let _merge_future = writer.merge(&seg_ids);
        {
            let (lock, cv) = &*gate_hit;
            let mut hit = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !*hit {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "merge thread never entered open_write"
                );
                let (guard, _) = cv.wait_timeout(hit, remaining).unwrap();
                hit = guard;
            }
        }

        let committed_seq_val = storage.latest_seq();
        let overlay = Arc::new(Tier0Overlay::new(epoch, 64));
        let committed_seq = Arc::new(AtomicU64::new(committed_seq_val));
        let search_dirty = Arc::new(AtomicBool::new(false));
        let worker_state = Arc::new((
            Mutex::new(WorkerState {
                pending_hint_seq: committed_seq_val,
                dirty_through_seq: 0,
                pending_count: 0,
                flush_requested_seq: 0,
                committed_seq: committed_seq_val,
                projected_idempotent_seqs: Default::default(),
                last_error: None,
                failed_attempts: 0,
                consecutive_failures: 0,
                retry_not_before: None,
                fatal: None,
                pause_requested: true,
                worker_paused: false,
                pause_error: None,
                shutdown: false,
            }),
            Condvar::new(),
        ));

        let mut ctx = CommitWorkerContext {
            index: index.clone(),
            writer: Some(writer),
            writer_poisoned: false,
            reader: reader.clone(),
            fields,
            storage: Arc::clone(&storage) as Arc<dyn StorageEngine>,
            overlay: Arc::clone(&overlay),
            committed_seq_atomic: Arc::clone(&committed_seq),
            search_dirty: Arc::clone(&search_dirty),
            worker_state: Arc::clone(&worker_state),
            epoch,
            accepted_log_epochs: Arc::from([epoch]),
            index_id: 99,
            config: SearchConfig::default(),
            fail_commit_remaining: Arc::new(AtomicUsize::new(0)),
        };

        let pause_thread = thread::spawn(move || {
            handle_pause_if_requested(&mut ctx);
            ctx
        });

        // While the merge thread is still blocked at the gate, pause MUST NOT report paused.
        {
            let (lock, cv) = &*worker_state;
            let state = lock.lock().unwrap();
            let (state, _) = cv.wait_timeout(state, Duration::from_millis(80)).unwrap();
            assert!(
                !state.worker_paused,
                "handle_pause_if_requested signaled worker_paused while a merge thread was still running"
            );
        }

        // Release the merge thread and wait for pause to complete.
        {
            let (lock, cv) = &*gate_release;
            let mut released = lock.lock().unwrap();
            *released = true;
            cv.notify_all();
        }
        {
            let (lock, cv) = &*worker_state;
            let mut state = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !state.worker_paused {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "pause never completed after merge drained"
                );
                let (guard, _) = cv.wait_timeout(state, remaining).unwrap();
                state = guard;
            }
            assert!(state.pause_error.is_none());
            // The merge MUST have finished updating meta.json before pause completed.
            assert_eq!(
                index.searchable_segment_ids().unwrap().len(),
                1,
                "in-flight merge must be fully committed before worker_paused is signaled"
            );
            state.pause_requested = false;
            cv.notify_all();
        }

        let mut ctx = pause_thread.join().unwrap();
        assert!(ctx.writer.is_some(), "writer must be rebuilt on unpause");
        assert!(!ctx.writer_poisoned);

        // Verify the rebuilt writer commits subsequent documents cleanly.
        let c3 = storage
            .append_search_log_op(
                SearchLogOp::Index(SearchDocument {
                    namespace: "ns".to_owned(),
                    doc_id: "seg-3".to_owned(),
                    kind: "doc".to_owned(),
                    title: "AfterPause".to_owned(),
                    tags: vec![],
                    body: "post pause commit works".to_owned(),
                    visibility: SearchVisibility::Public,
                }),
                Ack::Flush,
            )
            .unwrap();
        let mut last = Instant::now();
        run_commit_step(&mut ctx, false, &mut last);
        assert_eq!(committed_seq.load(Ordering::Acquire), c3.seq);
    }
}
