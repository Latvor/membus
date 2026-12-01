use std::path::{Path, PathBuf};

use crate::types::MembusError;

/// Opt-in placement of immutable, verified copies. The hot root owns the RocksDB
/// database, WAL, key directory, leases, and mutable state. Cold storage is never
/// passed to RocksDB as a writable DB path. The OS tier is strictly read-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageTierConfig {
    pub hot_wal_root: PathBuf,
    pub cold_blob_root: Option<PathBuf>,
    pub os_cache_root: Option<PathBuf>,
    pub max_iops: u32,
    pub max_inflight: usize,
    pub disk_busy_cutoff_pct: u32,
}

impl StorageTierConfig {
    pub fn new(hot_wal_root: impl Into<PathBuf>) -> Self {
        Self {
            hot_wal_root: hot_wal_root.into(),
            cold_blob_root: None,
            os_cache_root: None,
            max_iops: 20,
            max_inflight: 1,
            disk_busy_cutoff_pct: 10,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), MembusError> {
        if self.hot_wal_root.as_os_str().is_empty() {
            return Err(invalid("hot storage root must not be empty"));
        }
        if self.os_cache_root.is_some()
            && (!(1..=20).contains(&self.max_iops)
                || self.max_inflight != 1
                || !(1..=10).contains(&self.disk_busy_cutoff_pct))
        {
            return Err(invalid(
                "OS cache limits must be 1..=20 IOPS, one in flight, and 1..=10% busy",
            ));
        }
        let hot = normalized(&self.hot_wal_root)?;
        let cold = self
            .cold_blob_root
            .as_deref()
            .map(|path| {
                let lexical = absolute(path)?;
                Ok::<_, MembusError>(normalized(path).unwrap_or(lexical))
            })
            .transpose()?;
        // Do not probe, create, canonicalize, or otherwise access the OS cache
        // root on startup. All cache access must go through the admission gate.
        let os = self.os_cache_root.as_deref().map(absolute).transpose()?;
        for (a, b) in [
            (Some(&hot), cold.as_ref()),
            (Some(&hot), os.as_ref()),
            (cold.as_ref(), os.as_ref()),
        ] {
            if let (Some(a), Some(b)) = (a, b) {
                if overlaps(a, b) {
                    return Err(invalid("storage tier roots must be disjoint"));
                }
            }
        }
        Ok(())
    }
}

fn invalid(msg: &str) -> MembusError {
    MembusError::InvalidArgument(msg.to_owned())
}

fn absolute(path: &Path) -> Result<PathBuf, MembusError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(invalid("invalid storage tier root"));
    }
    Ok(std::path::absolute(path)?)
}

// Resolve existing ancestors, including symlinks/junctions, without creating
// anything. The OS root deliberately does not use this function.
fn normalized(path: &Path) -> Result<PathBuf, MembusError> {
    let abs = absolute(path)?;
    let mut ancestor = abs.as_path();
    let mut suffix = Vec::new();
    loop {
        match ancestor.canonicalize() {
            Ok(mut base) => {
                for part in suffix.iter().rev() {
                    base.push(part);
                }
                return Ok(base);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                suffix.push(ancestor.file_name().ok_or(e)?.to_os_string());
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| invalid("invalid storage tier root"))?;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn overlaps(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        // Canonicalized Windows paths carry a verbatim prefix, unlike a
        // non-probed OS-cache path. Compare the same case-folded spelling.
        let a = windows_key(a);
        let b = windows_key(b);
        a.starts_with(&b) || b.starts_with(&a)
    }
    #[cfg(not(windows))]
    {
        a.starts_with(b) || b.starts_with(a)
    }
}

#[cfg(windows)]
fn windows_key(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let plain = s.strip_prefix(r"\\?\").unwrap_or(&s);
    PathBuf::from(plain.to_lowercase())
}
