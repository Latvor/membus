use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::Digest;
use tempfile::TempDir;

use super::*;
use crate::cli::diag::accounting::{
    account_files, account_storage_with_profile, AccountingProfile,
};
use crate::storage::{encode_sha256_hex, CF_LOG};
use crate::{
    create_full_backup, Ack, ExpectedVersion, GraphEdgeEntry, IndexMutations, SearchConfig,
    SearchDocument, SearchEngine, SearchLogOp, SearchVisibility,
};

const NS: &str = "fixture-primary";
const OTHER: &str = "fixture-peer";
const PEER: &str = "mesh:peer:delayed-copy";
const GRACE: Duration = Duration::from_millis(250);

fn put(storage: &RocksDbStorage, ns: &str, key: &str, body: &[u8]) {
    storage
        .put(ns, key.as_bytes(), body, Ack::Flush, ExpectedVersion::Any)
        .unwrap();
}

fn head(storage: &RocksDbStorage, ns: &str, key: &str, digest: CasDigest) {
    put(
        storage,
        ns,
        key,
        &serde_json::to_vec(&json!({
            "target_namespace": NS,
            "content": {"cas_sha256": encode_sha256_hex(&digest)}
        }))
        .unwrap(),
    );
}

fn resolve(_ns: &str, key: &[u8], bytes: &[u8]) -> Result<Vec<CasDigest>, MembusError> {
    if !key.starts_with(b"records/") {
        return Ok(Vec::new());
    }
    let body: Value = serde_json::from_slice(bytes).map_err(|error| invalid(&error.to_string()))?;
    if body["target_namespace"] != NS {
        return Err(invalid("unrecognized fixture reference"));
    }
    let digest = body["content"]["cas_sha256"]
        .as_str()
        .filter(|value| value.len() == 64 && value.is_ascii())
        .ok_or_else(|| invalid("missing fixture digest"))?;
    let mut out = [0; 32];
    for (pair, target) in digest.as_bytes().as_chunks::<2>().0.iter().zip(&mut out) {
        let text = std::str::from_utf8(pair).map_err(|error| invalid(&error.to_string()))?;
        *target = u8::from_str_radix(text, 16).map_err(|error| invalid(&error.to_string()))?;
    }
    Ok(vec![out])
}

fn fixture_bytes(mut seed: u32, length: usize) -> Vec<u8> {
    (0..length)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Cohort {
    shared: CasDigest,
    pinned: CasDigest,
    during_grace: CasDigest,
    after_remark: CasDigest,
    external: [CasDigest; 4],
    garbage: Vec<CasDigest>,
}

impl Cohort {
    fn all(&self) -> Vec<CasDigest> {
        let mut all = vec![
            self.shared,
            self.pinned,
            self.during_grace,
            self.after_remark,
        ];
        all.extend_from_slice(&self.external);
        all.extend_from_slice(&self.garbage);
        all
    }

    fn protected(&self) -> impl Iterator<Item = CasDigest> {
        [
            self.shared,
            self.pinned,
            self.during_grace,
            self.after_remark,
        ]
        .into_iter()
        .chain(self.external)
    }

    fn roots(&self) -> ReclamationRoots {
        let [snapshot, consumer, replica, backup] = self.external;
        ReclamationRoots {
            retained_editions: BTreeSet::from([self.pinned]),
            snapshots: BTreeSet::from([snapshot]),
            consumers: BTreeSet::from([consumer]),
            replication: BTreeSet::from([replica]),
            backups: BTreeSet::from([backup]),
        }
    }
}

fn storage_at(dir: &Path) -> RocksDbStorage {
    RocksDbStorage::open(
        dir,
        StorageConfig {
            bg_sync_interval: None,
            ..StorageConfig::default()
        },
        Arc::new(NoopPublisher),
    )
    .unwrap()
}

fn verify_file_accounting(dir: &Path, source: PathBuf, backup: PathBuf) {
    let checkpoint = backup.join("checkpoint");
    let shared_files = account_files(&[source.clone(), checkpoint.clone()]).unwrap();
    // On filesystems where RocksDB falls back to copying, exercise a known hard link too.
    let link_root = dir.join("links");
    fs::create_dir(&link_root).unwrap();
    let large_file = fs::read_dir(&checkpoint)
        .unwrap()
        .filter_map(Result::ok)
        .find(|file| file.path().extension().is_some_and(|ext| ext == "blob"))
        .unwrap()
        .path();
    fs::hard_link(large_file, link_root.join("shared.blob")).unwrap();
    let combined = account_files(&[source, checkpoint, link_root.clone()]).unwrap();
    let single = account_files(&[link_root]).unwrap();
    assert_eq!(
        combined.total.allocated_bytes,
        shared_files.total.allocated_bytes
    );
    assert_eq!(
        combined.duplicate_file_names,
        shared_files.duplicate_file_names + 1
    );
    assert_eq!(
        combined.duplicate_allocated_bytes,
        shared_files.duplicate_allocated_bytes + single.total.allocated_bytes
    );
    assert_eq!(
        combined
            .by_class
            .values()
            .map(|x| x.allocated_bytes)
            .sum::<u64>(),
        combined.total.allocated_bytes
    );
    fs::write(
        dir.join("identity-totals.json"),
        serde_json::to_vec(&combined).unwrap(),
    )
    .unwrap();
}

fn prepare(dir: &Path) -> Cohort {
    let source = dir.join("source");
    let storage = Arc::new(storage_at(&source));
    let payload = fixture_bytes(1, 278_528);
    let shared = storage.put_cas_blob(NS, &payload, Ack::Flush).unwrap();
    assert_eq!(
        shared,
        storage.put_cas_blob(OTHER, &payload, Ack::Flush).unwrap()
    );
    let pinned_payload = fixture_bytes(2, 65_536);
    let pinned = storage
        .put_cas_blob(NS, &pinned_payload, Ack::Flush)
        .unwrap();
    let during_grace = storage
        .put_cas_blob(NS, b"reference added during grace", Ack::Flush)
        .unwrap();
    let after_remark = storage
        .put_cas_blob(NS, b"reference added after re-mark", Ack::Flush)
        .unwrap();
    let document = SearchDocument {
        namespace: NS.to_owned(),
        doc_id: "current".to_owned(),
        kind: "record".to_owned(),
        title: "Protected fixture entry".to_owned(),
        tags: vec![],
        body: "A protected fixture entry tied to the shared digest.".to_owned(),
        visibility: SearchVisibility::Public,
    };
    let graph = IndexMutations {
        ordered: vec![],
        edges: vec![GraphEdgeEntry {
            index_id: "fixture-graph".to_owned(),
            src_id: b"current".to_vec(),
            rel_label: b"pins".to_vec(),
            dst_id: b"protected".to_vec(),
            meta: vec![],
        }],
    };
    let body = serde_json::to_vec(&json!({
        "target_namespace": NS,
        "content": {"cas_sha256": encode_sha256_hex(&shared)}
    }))
    .unwrap();
    storage
        .put_indexed(
            NS,
            b"records/current",
            &body,
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&graph),
            Some(&SearchLogOp::Index(document)),
        )
        .unwrap();
    put(&storage, NS, "fixture-editions/pin", &serde_json::to_vec(&json!({
        "format":"fixture-edition-manifest/1",
        "editions":[{"before_body_sha256": encode_sha256_hex(&pinned), "after_body_sha256": null}]
    })).unwrap());
    let external = [b"snapshot".as_slice(), b"consumer", b"replica", b"backup"]
        .map(|body| storage.put_cas_blob(NS, body, Ack::Flush).unwrap());
    let mut garbage = Vec::new();
    let blob = storage.cf(CF_BLOB).unwrap();
    for group in 0..6 {
        for slot in 0..6 {
            let value = fixture_bytes(100 + group * 6 + slot, 524_288);
            garbage.push(storage.put_cas_blob(NS, &value, Ack::Flush).unwrap());
        }
        storage.db.flush_cf(&blob).unwrap();
    }
    let search = SearchEngine::open(&source, storage.clone(), SearchConfig::default()).unwrap();
    assert_eq!(search.flush_sync().unwrap(), storage.latest_seq());
    let backup = dir.join("backup");
    let manifest = create_full_backup(storage.as_ref(), &backup).unwrap();
    assert!(!manifest.files.is_empty());
    // Close the source before measuring file identities and allocation.
    drop(blob);
    drop(search);
    drop(storage);
    verify_file_accounting(dir, source, backup);
    Cohort {
        shared,
        pinned,
        during_grace,
        after_remark,
        external,
        garbage,
    }
}

fn set_peer(storage: &RocksDbStorage, acknowledged: u64) {
    let body = serde_json::to_vec(&json!({
        "peer_id": "delayed-copy",
        "remote_epoch": 123,
        "last_origin_seq": 999999,
        "local_epoch": storage.epoch(),
        "outbound_acked_seq": acknowledged,
        "updated_at_ms": 0
    }))
    .unwrap();
    storage.meta_put(PEER.as_bytes(), &body, true).unwrap();
}

fn set_fixture_progress(storage: &RocksDbStorage) {
    let seq = storage.latest_seq();
    let stamp = [storage.epoch().to_be_bytes(), seq.to_be_bytes()].concat();
    for key in [b"search:checkpoint".as_slice(), b"backup:last_seq"] {
        storage.meta_put(key, &stamp, true).unwrap();
    }
    if let Some(dir) = storage.data_dir() {
        let search_dir = dir.join("search");
        if search_dir.is_dir() {
            if let Some(index_id) =
                crate::search::tantivy_engine::read_search_index_id(storage).unwrap()
            {
                let mmap = tantivy::directory::MmapDirectory::open(&search_dir).unwrap();
                let index = tantivy::Index::open(mmap).unwrap();
                let mut writer: tantivy::IndexWriter = index.writer(15 * 1024 * 1024).unwrap();
                crate::search::tantivy_engine::commit_stamped(&mut writer, index_id, seq).unwrap();
            }
        }
    }
    set_peer(storage, seq);
}

fn has(restore: &ReclamationRestore, digest: &CasDigest) -> bool {
    restore.storage().has_cas_blob(NS, digest).unwrap()
}

fn fixture_accounting_profile() -> AccountingProfile {
    AccountingProfile {
        head_prefix: Some(b"records/".to_vec()),
        edition_prefix: Some(b"fixture-editions/".to_vec()),
        edition_format: Some("fixture-edition-manifest/1".to_owned()),
    }
}

fn measure_restored_cut(dir: &Path) {
    let target = dir.join("accounting-restore");
    restore_clean_room(&dir.join("backup"), &[], &target).unwrap();
    let accounting = account_storage_with_profile(&target, &fixture_accounting_profile()).unwrap();
    assert!(accounting.files.by_class["sst"].file_bytes > 0);
    assert!(accounting.files.by_class["blobdb"].file_bytes > 0);
    assert!(accounting.files.by_class["search"].file_bytes > 0);
    assert!(accounting.files.by_class["metadata"].file_bytes > 0);
    assert!(accounting
        .store
        .cf_stats
        .iter()
        .any(|cf| cf.name == CF_LOG && cf.total_value_bytes > 0));
    assert!(accounting
        .store
        .cf_stats
        .iter()
        .any(|cf| cf.name == "idx_edge" && cf.entry_count > 0));
    assert_eq!(accounting.namespaces[NS].head_items, 1);
    assert_eq!(accounting.namespaces[NS].edition_manifest_items, 1);
    assert_eq!(accounting.namespaces[NS].edition_body_references, 1);
    assert_eq!(accounting.namespaces[NS].present_referenced_cas_items, 2);
    assert_eq!(accounting.namespaces[OTHER].cas_items, 1);
    let json = serde_json::to_vec(&accounting).unwrap();
    fs::write(dir.join("accounting-before.json"), json).unwrap();
}

fn exercise_reclamation(dir: &Path, cohort: &Cohort) -> ReclamationRestore {
    let target = dir.join("restored");
    let mut restore = ReclamationRestore::restore(
        &dir.join("backup"),
        &target,
        NS,
        GRACE,
        BTreeSet::from([PEER.to_owned()]),
    )
    .unwrap();
    let roots = cohort.roots();
    let cuts = cohort.all();
    let seq = restore.storage().latest_seq();
    set_fixture_progress(restore.storage());
    set_peer(restore.storage(), seq - 1);
    assert_eq!(
        restore.mark(&cuts, &roots, resolve).unwrap(),
        cohort.garbage.len() + 2
    );
    assert!(restore
        .remark(&roots, resolve)
        .unwrap_err()
        .to_string()
        .contains("grace"));
    assert!(restore.sweep(&roots).is_err());
    thread::sleep(GRACE);
    assert!(restore
        .remark(&roots, resolve)
        .unwrap_err()
        .to_string()
        .contains(PEER));
    assert!(cuts.iter().all(|digest| has(&restore, digest)));

    head(
        restore.storage(),
        OTHER,
        "records/new-in-grace",
        cohort.during_grace,
    );
    set_fixture_progress(restore.storage());
    assert_eq!(
        restore.remark(&roots, resolve).unwrap(),
        cohort.garbage.len() + 1
    );
    head(
        restore.storage(),
        OTHER,
        "records/new-after-remark",
        cohort.after_remark,
    );
    assert!(restore
        .sweep(&roots)
        .unwrap_err()
        .to_string()
        .contains("fence changed"));
    assert!(cuts.iter().all(|digest| has(&restore, digest)));

    set_fixture_progress(restore.storage());
    assert_eq!(
        restore.remark(&roots, resolve).unwrap(),
        cohort.garbage.len()
    );
    let snapshot = restore.storage().open_snapshot().unwrap();
    assert!(restore
        .sweep(&roots)
        .unwrap_err()
        .to_string()
        .contains("fence changed"));
    drop(snapshot);
    let mut changed = roots.clone();
    changed.consumers.insert(cohort.garbage[0]);
    assert_eq!(
        restore.remark(&roots, resolve).unwrap(),
        cohort.garbage.len()
    );
    assert!(restore
        .sweep(&changed)
        .unwrap_err()
        .to_string()
        .contains("fence changed"));
    assert_eq!(
        restore.remark(&roots, resolve).unwrap(),
        cohort.garbage.len()
    );
    assert_eq!(restore.sweep(&roots).unwrap(), cohort.garbage.len());
    assert!(restore.sweep(&roots).is_err());
    assert!(cohort.garbage.iter().all(|digest| !has(&restore, digest)));
    assert!(cohort.protected().all(|digest| has(&restore, &digest)));
    assert!(restore
        .storage()
        .has_cas_blob(OTHER, &cohort.shared)
        .unwrap());
    restore
}

#[test]
fn accounting_classifies_wal_and_charges_file_identity_once() {
    let dir = TempDir::new().unwrap();
    let primary = dir.path().join("primary");
    let second = dir.path().join("second");
    fs::create_dir_all(primary.join("archive")).unwrap();
    fs::create_dir(&second).unwrap();
    fs::write(primary.join("000008.log"), [1; 6000]).unwrap();
    fs::write(primary.join("archive").join("000007.log"), [2; 9000]).unwrap();
    fs::write(primary.join("unclassified"), [3; 1000]).unwrap();
    fs::hard_link(primary.join("000008.log"), second.join("copy.log")).unwrap();
    let result = account_files(&[primary, second]).unwrap();
    assert_eq!(result.by_class["wal_current"].file_bytes, 6000);
    assert_eq!(result.by_class["wal_archived"].file_bytes, 9000);
    assert_eq!(result.total.file_bytes, 16000);
    assert_eq!(result.duplicate_file_names, 1);
    assert_eq!(
        result.residual_allocated_bytes,
        result.by_class["other"].allocated_bytes
    );
}

#[test]
fn restored_reclamation_survives_interrupted_compaction() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().to_path_buf();
    let keep = std::env::var_os("MEMBUS_RECLAMATION_KEEP_FIXTURE").is_some();
    let _cleanup = if keep {
        println!("fixture directory: {}", temp.keep().display());
        None
    } else {
        Some(temp)
    };
    let cohort = prepare(&dir);
    measure_restored_cut(&dir);
    fs::write(
        dir.join("cohort.json"),
        serde_json::to_vec(&cohort).unwrap(),
    )
    .unwrap();
    let mut child = start_worker(&dir);
    let witness = dir.join("compaction-observed");
    let deadline = Instant::now() + Duration::from_secs(45);
    while !witness.is_file() {
        assert!(
            Instant::now() < deadline,
            "compaction observation timed out"
        );
        if let Some(status) = child.0.try_wait().unwrap() {
            let output = fs::read_to_string(dir.join("worker-output.log")).unwrap_or_default();
            let errors = fs::read_to_string(dir.join("worker-errors.log")).unwrap_or_default();
            panic!("fixture subprocess exited before compaction was observed: {status}\n{output}\n{errors}");
        }
        thread::sleep(Duration::from_millis(1));
    }
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    assert!(
        !dir.join("compaction-finished").exists(),
        "compaction completed before interruption"
    );

    let target = dir.join("restored");
    let recovered = storage_at(&target);
    for digest in cohort.protected() {
        let payload = recovered.get_cas_blob(NS, &digest).unwrap().unwrap();
        assert_eq!(sha2::Sha256::digest(&payload)[..], digest);
    }
    assert!(recovered
        .get_cas_blob(OTHER, &cohort.shared)
        .unwrap()
        .is_some());
    for digest in &cohort.garbage {
        assert!(!recovered.has_cas_blob(NS, digest).unwrap());
    }
    let historical_key = b"fixture-editions/pin";
    let historical = recovered.get(NS, historical_key).unwrap().unwrap();
    let parsed: Value = serde_json::from_slice(&historical.value).unwrap();
    assert_eq!(
        parsed["editions"][0]["before_body_sha256"],
        encode_sha256_hex(&cohort.pinned)
    );
    let recovery_backup = dir.join("recovery-backup");
    create_full_backup(&recovered, &recovery_backup).unwrap();
    drop(recovered);
    assert!(verify_data_dir(&target).unwrap().ok);
    crate::verify_backup_dir(&dir.join("backup")).unwrap();

    let mut followup = ReclamationRestore::restore(
        &recovery_backup,
        &dir.join("followup"),
        NS,
        GRACE,
        BTreeSet::from([PEER.to_owned()]),
    )
    .unwrap();
    assert_eq!(
        followup
            .mark(&cohort.all(), &cohort.roots(), resolve)
            .unwrap(),
        0
    );
    let report = account_storage_with_profile(&target, &fixture_accounting_profile()).unwrap();
    let before: Value =
        serde_json::from_slice(&fs::read(dir.join("accounting-before.json")).unwrap()).unwrap();
    let identity: Value =
        serde_json::from_slice(&fs::read(dir.join("identity-totals.json")).unwrap()).unwrap();
    println!("storage accounting before: {before}");
    println!("file identity accounting: {identity}");
    println!(
        "storage accounting recovered: {}",
        serde_json::to_string(&report).unwrap()
    );
    println!("reclamation: peer denied, writer fenced, snapshot fenced, {} tombstones durable, 9 CAS roots verified", cohort.garbage.len());
}

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_worker(dir: &Path) -> Worker {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "reclamation::fixture::compaction_worker",
            "--nocapture",
        ])
        .env("MEMBUS_RECLAMATION_FIXTURE", dir)
        .stdout(Stdio::from(
            fs::File::create(dir.join("worker-output.log")).unwrap(),
        ))
        .stderr(Stdio::from(
            fs::File::create(dir.join("worker-errors.log")).unwrap(),
        ));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    Worker(command.spawn().unwrap())
}

#[test]
fn compaction_worker() {
    let Some(dir) = std::env::var_os("MEMBUS_RECLAMATION_FIXTURE").map(PathBuf::from) else {
        return;
    };
    let cohort = serde_json::from_slice(&fs::read(dir.join("cohort.json")).unwrap()).unwrap();
    let restore = exercise_reclamation(&dir, &cohort);
    let cf = restore.storage().cf(CF_BLOB).unwrap();
    // Flush the tombstones before racing manual compaction.
    restore.storage().db.flush_cf(&cf).unwrap();
    thread::scope(|scope| {
        let thread = scope.spawn(|| {
            restore.compact_cas().unwrap();
            fs::write(
                dir.join("compaction-finished"),
                b"manual compaction returned",
            )
            .unwrap();
        });
        while !thread.is_finished() {
            let running = restore
                .storage()
                .db
                .property_int_value_cf(&cf, "rocksdb.num-running-compactions")
                .unwrap();
            if running.is_some_and(|count| count > 0) {
                fs::write(
                    dir.join("compaction-observed"),
                    b"RocksDB reports running compaction",
                )
                .unwrap();
                thread.join().unwrap();
                return;
            }
            thread::yield_now();
        }
        thread.join().unwrap();
        panic!("manual compaction finished before a running compaction was observable");
    });
}

#[test]
fn reclamation_sweeps_more_than_one_batch_of_candidates() {
    let dir = TempDir::new().unwrap();
    let source = dir.path().join("source");
    let storage = storage_at(&source);
    let total = MAX_RECLAMATION_CANDIDATES + 14;
    let mut candidates = Vec::with_capacity(total);
    for i in 0..total {
        let payload = format!("batched-reclaim-payload-{i}");
        candidates.push(
            storage
                .put_cas_blob(NS, payload.as_bytes(), Ack::Flush)
                .unwrap(),
        );
    }
    let backup = dir.path().join("backup");
    create_full_backup(&storage, &backup).unwrap();
    drop(storage);

    let target = dir.path().join("restored");
    let mut restore = ReclamationRestore::restore(
        &backup,
        &target,
        NS,
        Duration::from_millis(10),
        BTreeSet::new(),
    )
    .unwrap();
    let roots = ReclamationRoots::default();
    assert_eq!(restore.mark(&candidates, &roots, resolve).unwrap(), total);
    thread::sleep(Duration::from_millis(15));
    assert_eq!(restore.remark(&roots, resolve).unwrap(), total);
    assert_eq!(restore.sweep(&roots).unwrap(), total);
    assert!(candidates.iter().all(|digest| !has(&restore, digest)));
}
