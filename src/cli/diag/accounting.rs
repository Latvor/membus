use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, Metadata};
use std::path::{Path, PathBuf};

use rocksdb::{IteratorMode, ReadOptions, DB, DEFAULT_COLUMN_FAMILY_NAME};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{cf, inspect_db, open_offline_db, DiagInspectReport};
use crate::storage::codec::{
    decode_kv_key, decode_record_parts, BLOB_DOMAIN_CAS, RECORD_FLAG_COLD_REF,
};
use crate::storage::{ALL_COLUMN_FAMILIES, CF_BLOB, CF_KV};
use crate::tiering::ColdStore;
use crate::types::{ColdRef, MembusError};

#[derive(Debug, Default, Serialize)]
pub struct FileBytes {
    pub files: u64,
    pub file_bytes: u64,
    pub allocated_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct FileAccounting {
    pub by_class: BTreeMap<&'static str, FileBytes>,
    pub total: FileBytes,
    pub skipped_links: u64,
    pub duplicate_file_names: u64,
    pub duplicate_allocated_bytes: u64,
    pub residual_allocated_bytes: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct NamespaceBytes {
    pub kv_items: u64,
    /// Stored KV payload bytes, including serialized cold pointers.
    pub kv_payload_bytes: u64,
    pub cold_pointer_bytes: u64,
    /// Cold payload bytes verified against both digest and original length.
    pub cold_logical_bytes: u64,
    pub cold_rows_without_store: u64,
    pub missing_cold_objects: u64,
    pub corrupt_cold_objects: u64,
    pub invalid_cold_refs: u64,
    pub head_items: u64,
    pub head_payload_bytes: u64,
    pub edition_manifest_items: u64,
    pub edition_manifest_bytes: u64,
    pub edition_body_references: u64,
    pub edition_body_digests_in_cas: u64,
    pub edition_body_payload_bytes_in_cas: u64,
    pub unparsed_head_values: u64,
    pub unrecognized_edition_manifests: u64,
    pub cas_reference_occurrences: u64,
    pub cas_items: u64,
    pub cas_payload_bytes: u64,
    pub present_referenced_cas_items: u64,
    pub present_referenced_cas_bytes: u64,
    pub unresolved_reference_digests: u64,
}

#[derive(Debug, Serialize)]
pub struct ColumnFamilyEstimate {
    pub name: String,
    pub live_data_bytes_estimate: Option<u64>,
    pub live_sst_bytes: Option<u64>,
    pub total_sst_bytes: Option<u64>,
    pub obsolete_sst_bytes_estimate: Option<u64>,
    pub live_blob_file_bytes: Option<u64>,
    pub total_blob_file_bytes: Option<u64>,
    pub obsolete_blob_file_bytes_estimate: Option<u64>,
    pub garbage_bytes_in_live_blob_files: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct StorageAccounting {
    pub rocksdb_seq: u64,
    pub files: FileAccounting,
    pub store: DiagInspectReport,
    pub column_family_estimates: Vec<ColumnFamilyEstimate>,
    pub namespaces: BTreeMap<String, NamespaceBytes>,
    pub sst_and_blob_file_bytes_minus_live_estimates: Option<i128>,
}

/// Caller-supplied record-prefix and reference-extraction conventions for storage accounting.
///
/// Membus stays consumer- and schema-neutral: [`AccountingProfile::default`] accounts raw
/// per-namespace KV and CAS totals without assuming any consumer key prefix or payload format.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountingProfile {
    /// Optional KV key prefix whose JSON object bodies carry CAS digest references.
    pub head_prefix: Option<Vec<u8>>,
    /// Optional KV key prefix whose JSON edition-manifest bodies carry `editions[]` body digests.
    pub edition_prefix: Option<Vec<u8>>,
    /// Optional expected `format` string for edition-manifest bodies under `edition_prefix`.
    pub edition_format: Option<String>,
}

/// Read a closed RocksDB database or checkpoint and inventory its files using the default
/// consumer-neutral [`AccountingProfile`].
/// The caller must keep the directory quiescent until the report returns.
pub fn account_storage(data_dir: &Path) -> Result<StorageAccounting, MembusError> {
    account_storage_with_profile(data_dir, &AccountingProfile::default())
}

/// Read a closed RocksDB database or checkpoint and inventory its files using an explicit
/// caller-supplied [`AccountingProfile`].
/// The caller must keep the directory quiescent until the report returns.
pub fn account_storage_with_profile(
    data_dir: &Path,
    profile: &AccountingProfile,
) -> Result<StorageAccounting, MembusError> {
    profile.account_storage_with_cold_store(data_dir, None)
}

impl AccountingProfile {
    /// Inventory a quiescent database. With a store, verify cold bodies before
    /// extracting references. Without one, only their stored pointers are counted.
    pub fn account_storage_with_cold_store(
        &self,
        data_dir: &Path,
        cold_store: Option<&dyn ColdStore>,
    ) -> Result<StorageAccounting, MembusError> {
        let reader = open_offline_db(data_dir)?;
        let db = &reader;
        let rocksdb_seq = db.latest_sequence_number();
        let store = inspect_db(db)?;
        let namespaces = namespace_bytes(db, self, cold_store)?;
        let column_family_estimates = column_estimates(db)?;
        let files = account_files(&[data_dir.to_path_buf()])?;
        let tables: u64 = ["sst", "blobdb"]
            .iter()
            .map(|name| files.by_class[*name].file_bytes)
            .sum();
        let live = column_family_estimates.iter().try_fold(0u64, |sum, row| {
            Some(sum + row.live_sst_bytes? + row.live_blob_file_bytes?)
        });
        Ok(StorageAccounting {
            rocksdb_seq,
            files,
            store,
            column_family_estimates,
            namespaces,
            sst_and_blob_file_bytes_minus_live_estimates: live
                .map(|n| i128::from(tables) - i128::from(n)),
        })
    }
}

fn column_estimates(db: &DB) -> Result<Vec<ColumnFamilyEstimate>, MembusError> {
    ALL_COLUMN_FAMILIES
        .iter()
        .copied()
        .chain([DEFAULT_COLUMN_FAMILY_NAME])
        .map(|name| {
            let handle = cf(db, name)?;
            let get = |name: &str| db.property_int_value_cf(&handle, name).map_err(rocks);
            let live_sst = get("rocksdb.live-sst-files-size")?;
            let total_sst = get("rocksdb.total-sst-files-size")?;
            let live_blob = get("rocksdb.live-blob-file-size")?;
            let total_blob = get("rocksdb.total-blob-file-size")?;
            Ok(ColumnFamilyEstimate {
                name: name.to_owned(),
                live_data_bytes_estimate: get("rocksdb.estimate-live-data-size")?,
                live_sst_bytes: live_sst,
                total_sst_bytes: total_sst,
                obsolete_sst_bytes_estimate: total_sst
                    .zip(live_sst)
                    .map(|(a, b)| a.saturating_sub(b)),
                live_blob_file_bytes: live_blob,
                total_blob_file_bytes: total_blob,
                obsolete_blob_file_bytes_estimate: total_blob
                    .zip(live_blob)
                    .map(|(a, b)| a.saturating_sub(b)),
                garbage_bytes_in_live_blob_files: get("rocksdb.live-blob-file-garbage-size")?,
            })
        })
        .collect()
}

fn read_cold_body(
    pointer: &[u8],
    store: Option<&dyn ColdStore>,
    row: &mut NamespaceBytes,
) -> Result<Option<Vec<u8>>, MembusError> {
    row.cold_pointer_bytes += pointer.len() as u64;
    let Ok(reference) = serde_json::from_slice::<ColdRef>(pointer) else {
        row.invalid_cold_refs += 1;
        return Ok(None);
    };
    let Some(store) = store else {
        row.cold_rows_without_store += 1;
        return Ok(None);
    };
    match store.get_object(&reference.cold_sha256) {
        Ok(Some(bytes)) => {
            let actual: [u8; 32] = Sha256::digest(&bytes).into();
            if actual == reference.cold_sha256 && bytes.len() as u64 == reference.original_bytes {
                row.cold_logical_bytes += bytes.len() as u64;
                return Ok(Some(bytes));
            }
            row.corrupt_cold_objects += 1;
        }
        Ok(None) => row.missing_cold_objects += 1,
        Err(MembusError::Corruption(_)) => row.corrupt_cold_objects += 1,
        Err(err) => return Err(err),
    }
    Ok(None)
}

fn namespace_bytes(
    db: &DB,
    profile: &AccountingProfile,
    cold_store: Option<&dyn ColdStore>,
) -> Result<BTreeMap<String, NamespaceBytes>, MembusError> {
    let kv = cf(db, CF_KV)?;
    let mut totals = BTreeMap::<String, NamespaceBytes>::new();
    let mut references = BTreeMap::<String, BTreeSet<String>>::new();
    let mut edition_references = BTreeMap::<String, BTreeSet<String>>::new();
    for item in db.iterator_cf_opt(&kv, uncached(), IteratorMode::Start) {
        let (key, data) = item.map_err(rocks)?;
        let (namespace, key) = decode_kv_key(&key)?;
        let (meta, payload) = decode_record_parts(&data)?;
        let row = totals.entry(namespace.to_owned()).or_default();
        row.kv_items += 1;
        row.kv_payload_bytes += payload.len() as u64;
        let is_head = profile
            .head_prefix
            .as_deref()
            .is_some_and(|prefix| key.starts_with(prefix));
        let is_edition = profile
            .edition_prefix
            .as_deref()
            .is_some_and(|prefix| key.starts_with(prefix));
        if is_head {
            row.head_items += 1;
            row.head_payload_bytes += payload.len() as u64;
        } else if is_edition {
            row.edition_manifest_items += 1;
            row.edition_manifest_bytes += payload.len() as u64;
        }
        let hydrated;
        let body_bytes = if meta.flags & RECORD_FLAG_COLD_REF != 0 {
            let Some(bytes) = read_cold_body(payload, cold_store, row)? else {
                continue;
            };
            hydrated = bytes;
            hydrated.as_slice()
        } else {
            payload
        };
        if !is_head && !is_edition {
            continue;
        }
        let body = serde_json::from_slice::<Value>(body_bytes);
        match (is_edition, body) {
            (true, Ok(body))
                if profile
                    .edition_format
                    .as_deref()
                    .is_none_or(|expected| body["format"] == expected)
                    && body["editions"].is_array() =>
            {
                add_edition_refs(
                    &body,
                    row,
                    edition_references.entry(namespace.to_owned()).or_default(),
                );
            }
            (true, _) => row.unrecognized_edition_manifests += 1,
            (false, Ok(body)) if body.is_object() => {
                add_head_refs(
                    &body,
                    row,
                    references.entry(namespace.to_owned()).or_default(),
                );
            }
            (false, _) => row.unparsed_head_values += 1,
        }
    }
    let blob = cf(db, CF_BLOB)?;
    for item in db.iterator_cf_opt(&blob, uncached(), IteratorMode::Start) {
        let (key, data) = item.map_err(rocks)?;
        let Some(key) = key.strip_prefix(&[BLOB_DOMAIN_CAS]) else {
            continue;
        };
        let (namespace, digest) = decode_kv_key(key)?;
        let digest: &[u8; 32] = digest.try_into().map_err(|_| {
            MembusError::Corruption("invalid namespace CAS digest length".to_owned())
        })?;
        let row = totals.entry(namespace.to_owned()).or_default();
        row.cas_items += 1;
        row.cas_payload_bytes += data.len() as u64;
        let hex = crate::storage::encode_sha256_hex(digest);
        let head_ref = references
            .get_mut(namespace)
            .is_some_and(|set| set.remove(&hex));
        let edition_ref = edition_references
            .get_mut(namespace)
            .is_some_and(|set| set.remove(&hex));
        if edition_ref {
            row.edition_body_digests_in_cas += 1;
            row.edition_body_payload_bytes_in_cas += data.len() as u64;
        }
        if head_ref || edition_ref {
            row.present_referenced_cas_items += 1;
            row.present_referenced_cas_bytes += data.len() as u64;
        }
    }
    for (namespace, digests) in edition_references {
        references.entry(namespace).or_default().extend(digests);
    }
    for (namespace, digests) in references {
        totals
            .entry(namespace)
            .or_default()
            .unresolved_reference_digests = digests.len() as u64;
    }
    Ok(totals)
}

fn add_edition_refs(body: &Value, row: &mut NamespaceBytes, refs: &mut BTreeSet<String>) {
    if let Some(entries) = body["editions"].as_array() {
        for entry in entries {
            for field in ["before_body_sha256", "after_body_sha256"] {
                if add_digest(entry[field].as_str(), refs) {
                    row.edition_body_references += 1;
                    row.cas_reference_occurrences += 1;
                }
            }
        }
    }
}

fn add_head_refs(body: &Value, row: &mut NamespaceBytes, refs: &mut BTreeSet<String>) {
    for field in [&body["content"]["cas_sha256"], &body["previous_object"]] {
        row.cas_reference_occurrences += u64::from(add_digest(field.as_str(), refs));
    }
    if let Some(basis) = body["basis"].as_array() {
        for entry in basis {
            let digest = entry["path"]
                .as_str()
                .and_then(|path| path.strip_prefix("object:"));
            row.cas_reference_occurrences += u64::from(add_digest(digest, refs));
        }
    }
}

fn add_digest(value: Option<&str>, refs: &mut BTreeSet<String>) -> bool {
    if let Some(digest) =
        value.filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        refs.insert(digest.to_ascii_lowercase());
        return true;
    }
    false
}

const CLASSES: [&str; 7] = [
    "sst",
    "blobdb",
    "wal_current",
    "wal_archived",
    "search",
    "metadata",
    "other",
];

/// Inventory regular files across ordered roots, charging hard links once.
/// Earlier roots own a shared file's category. A traversal error fails the sample.
pub fn account_files(roots: &[PathBuf]) -> Result<FileAccounting, MembusError> {
    let mut by_class = BTreeMap::from(CLASSES.map(|class| (class, FileBytes::default())));
    let mut total = FileBytes::default();
    let mut seen = HashSet::new();
    let mut skipped_links = 0;
    let mut duplicate_file_names = 0;
    let mut duplicate_allocated_bytes = 0;
    for root in roots {
        let mut pending = vec![root.clone()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                if kind.is_symlink() || is_reparse_point(&entry)? {
                    skipped_links += 1;
                } else if kind.is_dir() {
                    pending.push(entry.path());
                } else if kind.is_file() {
                    let path = entry.path();
                    let file = open_file_attributes(&path)?;
                    let meta = file.metadata()?;
                    let (id, allocated) = file_allocation(&file, &meta)?;
                    if seen.insert(id) {
                        let class = file_class(path.strip_prefix(root).expect("traversal child"));
                        let row = by_class.get_mut(class).expect("registered file class");
                        row.files += 1;
                        row.file_bytes += meta.len();
                        row.allocated_bytes += allocated;
                        total.files += 1;
                        total.file_bytes += meta.len();
                        total.allocated_bytes += allocated;
                    } else {
                        duplicate_file_names += 1;
                        duplicate_allocated_bytes += allocated;
                    }
                }
            }
        }
    }
    Ok(FileAccounting {
        residual_allocated_bytes: by_class["other"].allocated_bytes,
        by_class,
        total,
        skipped_links,
        duplicate_file_names,
        duplicate_allocated_bytes,
    })
}

fn file_class(path: &Path) -> &'static str {
    if path.starts_with("search") {
        return "search";
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    match path.extension().and_then(|e| e.to_str()) {
        Some("sst") => "sst",
        Some("blob") => "blobdb",
        Some("log")
            if name.strip_suffix(".log").is_some_and(|stem| {
                !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit())
            }) =>
        {
            if path.starts_with("archive") {
                "wal_archived"
            } else {
                "wal_current"
            }
        }
        _ if matches!(
            name,
            "CURRENT" | "LOCK" | "IDENTITY" | "LOG" | "manifest.json"
        ) || name.starts_with("OPTIONS-")
            || name.starts_with("MANIFEST-")
            || name.starts_with("LOG.old.") =>
        {
            "metadata"
        }
        _ => "other",
    }
}

#[cfg(unix)]
fn is_reparse_point(_: &fs::DirEntry) -> std::io::Result<bool> {
    Ok(false)
}

#[cfg(windows)]
fn is_reparse_point(entry: &fs::DirEntry) -> std::io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    Ok(entry.metadata()?.file_attributes() & 0x400 != 0)
}

#[cfg(unix)]
fn open_file_attributes(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

#[cfg(windows)]
fn open_file_attributes(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new().access_mode(0x80).open(path) // FILE_READ_ATTRIBUTES
}

#[cfg(unix)]
fn file_allocation(_: &File, meta: &Metadata) -> std::io::Result<((u64, u128), u64)> {
    use std::os::unix::fs::MetadataExt;
    Ok(((meta.dev(), u128::from(meta.ino())), meta.blocks() * 512))
}

#[cfg(windows)]
fn file_allocation(file: &File, _: &Metadata) -> std::io::Result<((u64, u128), u64)> {
    use std::ffi::c_void;
    use std::io;
    use std::mem::{size_of, MaybeUninit};
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct FileId {
        volume: u64,
        id: [u8; 16],
    }
    #[repr(C)]
    struct StandardInfo {
        allocation: i64,
        eof: i64,
        links: u32,
        delete_pending: u8,
        directory: u8,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandleEx(
            handle: *mut c_void,
            class: i32,
            data: *mut c_void,
            len: u32,
        ) -> i32;
    }
    fn query<T>(file: &File, class: i32) -> io::Result<T> {
        let mut buffer = MaybeUninit::<T>::uninit();
        // SAFETY: The caller selects the matching Windows structure for the class.
        // The buffer is correctly aligned and read only after a successful query.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                size_of::<T>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The successful call initialized the fields of the output structure.
        Ok(unsafe { buffer.assume_init() })
    }
    let id: FileId = query(file, 18)?; // FileIdInfo
    let standard: StandardInfo = query(file, 1)?; // FileStandardInfo
    let allocation = u64::try_from(standard.allocation)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative file allocation"))?;
    Ok(((id.volume, u128::from_ne_bytes(id.id)), allocation))
}

fn uncached() -> ReadOptions {
    let mut options = ReadOptions::default();
    options.fill_cache(false);
    options
}

fn rocks(error: rocksdb::Error) -> MembusError {
    MembusError::Storage(error.into_string())
}
