use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage::contract::CasReadSource;
use crate::storage::os_cache::{OsCacheGuard, OsCacheStats};
use crate::storage::tier_config::StorageTierConfig;
use crate::storage::tier_routing::ReadRouter;
use crate::types::MembusError;

static STAGING_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierReadStats {
    pub cold_hits: u64,
    pub cold_shed: u64,
    pub cold_failures: u64,
    pub os_hits: u64,
    pub hot_fallbacks: u64,
}

pub(crate) struct TieredBlobs {
    config: StorageTierConfig,
    router: ReadRouter,
    os: Option<OsCacheGuard>,
    // Serialize off-path placement within one engine; the primary immutable
    // copy is retained, including across failed placement and old snapshots.
    placement: Mutex<()>,
    stats: Mutex<TierReadStats>,
}

impl TieredBlobs {
    pub(crate) fn new(config: StorageTierConfig) -> Result<Option<Self>, MembusError> {
        config.validate()?;
        if config.cold_blob_root.is_none() && config.os_cache_root.is_none() {
            return Ok(None);
        }
        let os = config.os_cache_root.as_ref().map(|_| {
            OsCacheGuard::new(
                config.max_iops,
                config.max_inflight,
                config.disk_busy_cutoff_pct,
            )
        });
        Ok(Some(Self {
            config,
            router: ReadRouter::default(),
            os,
            placement: Mutex::new(()),
            stats: Mutex::new(TierReadStats::default()),
        }))
    }

    pub(crate) fn config(&self) -> &StorageTierConfig {
        &self.config
    }

    pub(crate) fn place(&self, digest: &[u8; 32], bytes: &[u8]) -> Result<(), MembusError> {
        let _lock = self.placement.lock();
        verify(bytes, digest)?;
        if let Some(root) = &self.config.cold_blob_root {
            let path = object_path(root, digest);
            ensure_cold_dirs(
                root,
                path.parent()
                    .ok_or_else(|| MembusError::InvalidArgument("invalid object path".into()))?,
            )?;
            publish_file(&path, digest, bytes)?;
        }
        // No cache fills, maintenance writes, or probes on the OS drive:
        // pre-seeded cache files are disposable and never authoritative.
        Ok(())
    }

    pub(crate) fn observe_os_at(&self, observed_at: Instant, busy_pct: f64, queue_depth: f64) {
        if let Some(os) = &self.os {
            os.observe(observed_at, busy_pct, queue_depth);
        }
    }

    pub(crate) fn stats(&self) -> TierReadStats {
        *self.stats.lock()
    }

    pub(crate) fn os_stats(&self) -> OsCacheStats {
        self.os
            .as_ref()
            .map_or(OsCacheStats::default(), OsCacheGuard::stats)
    }

    pub(crate) fn read(
        &self,
        digest: &[u8; 32],
        size: usize,
        primary: impl FnOnce() -> Result<Option<Vec<u8>>, MembusError>,
    ) -> Result<(Vec<u8>, CasReadSource), MembusError> {
        let started = Instant::now();
        if let Some(root) = &self.config.cold_blob_root {
            if self.router.begin_cold(size, started) {
                let result = read_verified(&object_path(root, digest), digest, size);
                let finished = Instant::now();
                self.router.finish_cold(
                    size,
                    finished.duration_since(started),
                    finished,
                    result.is_ok(),
                );
                if let Ok(data) = result {
                    self.stats.lock().cold_hits += 1;
                    return Ok((data, CasReadSource::Cold));
                }
                self.stats.lock().cold_failures += 1;
            } else {
                self.stats.lock().cold_shed += 1;
            }
        }
        if let (Some(root), Some(os)) = (&self.config.os_cache_root, &self.os) {
            // The gate covers every file operation including missing/corrupt
            // files. The expected byte length comes from the hot manifest.
            if let Some(_permit) = os.try_read(Instant::now(), size) {
                if let Ok(data) = read_verified(&object_path(root, digest), digest, size) {
                    self.stats.lock().os_hits += 1;
                    return Ok((data, CasReadSource::OsCache));
                }
            }
        }
        self.stats.lock().hot_fallbacks += 1;
        let start = Instant::now();
        self.router.begin_hot(size);
        let result = primary();
        let end = Instant::now();
        self.router.finish_hot(
            size,
            end.duration_since(start),
            end,
            matches!(&result, Ok(Some(_))),
        );
        match result? {
            Some(data) if data.len() == size => {
                verify(&data, digest)?;
                Ok((data, CasReadSource::HotFallback))
            }
            _ => Err(MembusError::Corruption(
                "placed blob has no available verified copy".to_owned(),
            )),
        }
    }
}

/// Same content-addressed layout for cold copies and optional pre-seeded
/// read-only cache objects. Namespace authorization is checked in the hot DB,
/// not by the existence of this digest-addressed file.
pub(crate) fn object_path(root: &Path, digest: &[u8; 32]) -> PathBuf {
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    root.join("objects")
        .join(&hex[..2])
        .join(&hex[2..4])
        .join(format!("{hex}.blob"))
}

fn verify(bytes: &[u8], expected: &[u8; 32]) -> Result<(), MembusError> {
    let actual: [u8; 32] = Sha256::digest(bytes).into();
    if actual != *expected {
        return Err(MembusError::Corruption(
            "tier blob SHA-256 mismatch".to_owned(),
        ));
    }
    Ok(())
}

fn read_verified(path: &Path, digest: &[u8; 32], size: usize) -> Result<Vec<u8>, MembusError> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != size as u64 {
        return Err(MembusError::Corruption(
            "tier blob length mismatch".to_owned(),
        ));
    }
    // Never read more bytes than the admitted length even if a cache file is
    // concurrently enlarged. Digest plus the expected length identify content.
    let mut bytes = vec![0; size];
    file.read_exact(&mut bytes)?;
    verify(&bytes, digest)?;
    Ok(bytes)
}

// Configured directories are trusted, but a redirected child must never
// bypass placement policy. Check existing components before creating any.
pub(crate) fn ensure_cold_dirs(root: &Path, parent: &Path) -> Result<(), MembusError> {
    let absolute = std::path::absolute(root)?;
    let mut here = PathBuf::new();
    for component in absolute.components() {
        here.push(component.as_os_str());
        if matches!(
            component,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        ensure_ordinary_dir(&here)?;
    }
    for part in parent
        .strip_prefix(root)
        .map_err(|_| MembusError::InvalidArgument("object escapes configured cold root".into()))?
        .components()
    {
        here.push(part.as_os_str());
        ensure_ordinary_dir(&here)?;
    }
    Ok(())
}

fn ensure_ordinary_dir(path: &Path) -> Result<(), MembusError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(windows)]
            let redirected = {
                use std::os::windows::fs::MetadataExt;
                meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
            };
            #[cfg(not(windows))]
            let redirected = meta.file_type().is_symlink();
            if redirected || !meta.is_dir() {
                return Err(MembusError::InvalidArgument(
                    "cold path is not an ordinary directory".into(),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => fs::create_dir(path)?,
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn publish_file(path: &Path, digest: &[u8; 32], bytes: &[u8]) -> Result<(), MembusError> {
    if path.try_exists()? {
        read_verified(path, digest, bytes.len())?;
        return Ok(());
    }
    #[cfg(unix)]
    let parent = path
        .parent()
        .ok_or_else(|| MembusError::InvalidArgument("invalid object path".into()))?;
    let n = STAGING_ID.fetch_add(1, Ordering::Relaxed);
    let staging = path.with_extension(format!("staging.{}.{n}", std::process::id()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&staging)?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        read_verified(&staging, digest, bytes.len())?;
        match fs::rename(&staging, path) {
            Ok(()) => {}
            Err(e) if path.try_exists()? => {
                let _ = e;
            }
            Err(e) => return Err(e.into()),
        }
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        read_verified(path, digest, bytes.len())?;
        Ok(())
    })();
    let _ = fs::remove_file(staging);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn actual_cache_read_is_guarded_verified_and_bypassed_without_waiting() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut config = StorageTierConfig::new(temp.path().join("hot"));
        let cache = temp.path().join("cache");
        config.os_cache_root = Some(cache.clone());
        let tiers = TieredBlobs::new(config).unwrap().unwrap();
        let data = b"verified cached payload";
        let digest: [u8; 32] = Sha256::digest(data).into();
        let path = object_path(&cache, &digest);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        let hot = || Ok(Some(data.to_vec()));
        let fallback = (data.to_vec(), CasReadSource::HotFallback);
        assert_eq!(tiers.read(&digest, data.len(), hot).unwrap(), fallback);
        assert_eq!(tiers.stats().os_hits, 0);
        let now = Instant::now();
        let guard = tiers.os.as_ref().unwrap();
        for n in 0..=5 {
            guard.observe(now - Duration::from_secs(5 - n), 1.0, 0.1);
        }
        assert_eq!(
            tiers
                .read(&digest, data.len(), || panic!(
                    "verified OS copy should win"
                ))
                .unwrap(),
            (data.to_vec(), CasReadSource::OsCache)
        );
        assert_eq!(tiers.stats().os_hits, 1);
        assert_eq!(tiers.read(&digest, data.len(), hot).unwrap(), fallback);
        assert_eq!(tiers.os_stats().rate_limited, 1);
        guard.observe(Instant::now(), 10.0, 0.0);
        assert_eq!(tiers.read(&digest, data.len(), hot).unwrap(), fallback);
        assert_eq!(tiers.os_stats().admitted, 1);
    }
}
