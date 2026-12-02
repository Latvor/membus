use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::types::MembusError;

/// Number of mutexes serializing read-modify-write record patches by key.
const RECORD_PATCH_STRIPES: usize = 1024;

/// Striped per-key mutexes for server-side read-modify-write of one record.
///
/// Patches to one key take turns instead of racing a CAS, so none of them loses a round
/// to another patch. Keys sharing a stripe only wait for each other; they never conflict.
pub(crate) struct KeyStripes {
    stripes: Vec<parking_lot::Mutex<()>>,
}

impl Default for KeyStripes {
    fn default() -> Self {
        Self {
            stripes: (0..RECORD_PATCH_STRIPES)
                .map(|_| parking_lot::Mutex::new(()))
                .collect(),
        }
    }
}

impl KeyStripes {
    pub(crate) fn lock(&self, namespace: &str, key: &[u8]) -> parking_lot::MutexGuard<'_, ()> {
        // FNV-1a over the namespace, a separator, and the key.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in namespace.as_bytes().iter().chain(&[0u8]).chain(key) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        self.stripes[(h % self.stripes.len() as u64) as usize].lock()
    }
}

/// RAII guard tracking one active transport connection (binary, WS, or SSE).
pub(crate) struct ConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl ConnectionGuard {
    pub(crate) fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Run a blocking query closure with an optional server-side timeout.
pub(crate) async fn run_blocking_query<T, F>(
    timeout: Option<Duration>,
    op_name: &'static str,
    f: F,
) -> Result<T, MembusError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, MembusError> + Send + 'static,
{
    let handle = tokio::task::spawn_blocking(f);
    match timeout {
        Some(limit) => match tokio::time::timeout(limit, handle).await {
            Ok(Ok(res)) => res,
            Ok(Err(join_err)) => Err(MembusError::Storage(format!(
                "{op_name} task failed: {join_err}"
            ))),
            Err(_) => Err(MembusError::Busy {
                retry_after_ms: 50,
                reason: format!("{op_name} query timeout exceeded ({limit:?})"),
            }),
        },
        None => handle.await.map_err(|join_err| {
            MembusError::Storage(format!("{op_name} task failed: {join_err}"))
        })?,
    }
}

/// Restrict remote checkpoint destinations strictly inside a configured `checkpoint_root`.
pub(crate) fn resolve_checkpoint_path(
    root: Option<&Path>,
    raw_dest: &str,
) -> Result<PathBuf, MembusError> {
    let root = root.ok_or_else(|| {
        MembusError::InvalidArgument(
            "checkpoint RPC is disabled unless server checkpoint_root is configured".to_owned(),
        )
    })?;
    if raw_dest.is_empty() {
        return Err(MembusError::InvalidArgument(
            "checkpoint destination must not be empty".to_owned(),
        ));
    }
    let rel = Path::new(raw_dest);
    if rel.is_absolute() {
        return Err(MembusError::InvalidArgument(
            "checkpoint destination must be a relative path under checkpoint_root".to_owned(),
        ));
    }

    let mut clean = PathBuf::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MembusError::InvalidArgument(format!(
                    "checkpoint destination '{raw_dest}' escapes checkpoint_root"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(MembusError::InvalidArgument(
            "checkpoint destination must name a subdirectory under checkpoint_root".to_owned(),
        ));
    }
    Ok(root.join(clean))
}
