//! Local zero-TCP downstream listeners for `membus-ab-router`:
//! - Windows IOCP Named Pipe (`--data-pipe`, local-only via `reject_remote_clients(true)`)
//! - Unix Domain Socket (`--data-uds`, `0o660` group-shared permissions matching `a2s-gateway-plane.json` with stale-file cleanup)

use std::io;
use std::path::{Path, PathBuf};

use crate::types::MembusError;

/// Validate a Windows Named Pipe path (`\\.\pipe\<name>`).
pub fn validate_pipe_name(raw: &str) -> Result<String, MembusError> {
    let trimmed = raw.trim();
    let Some(suffix) = trimmed.strip_prefix(r"\\.\pipe\") else {
        return Err(MembusError::InvalidArgument(format!(
            "--data-pipe '{raw}' must start with '\\\\.\\pipe\\'"
        )));
    };
    if suffix.is_empty()
        || suffix.contains(['\\', '/', '\0'])
        || suffix.contains("..")
        || suffix.len() > 200
    {
        return Err(MembusError::InvalidArgument(format!(
            "--data-pipe '{raw}' contains an invalid pipe name"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validate a Unix Domain Socket filesystem path.
pub fn validate_uds_path(path: &Path) -> Result<PathBuf, MembusError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(MembusError::InvalidArgument(
            "--data-uds path must not be empty".to_owned(),
        ));
    }
    Ok(path.to_path_buf())
}

/// Windows IOCP Named Pipe [`axum::serve::Listener`] that pre-creates the next pipe instance
/// immediately after each client connects so concurrent bursts do not hit `ERROR_FILE_NOT_FOUND`.
#[cfg(windows)]
pub struct LocalPipeListener {
    pipe_name: String,
    current: tokio::net::windows::named_pipe::NamedPipeServer,
}

#[cfg(windows)]
impl LocalPipeListener {
    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

    pub fn bind(pipe_name: &str) -> Result<Self, MembusError> {
        let validated = validate_pipe_name(pipe_name)?;
        let current = Self::create_instance(&validated, true)?;
        Ok(Self {
            pipe_name: validated,
            current,
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    fn create_instance(
        pipe_name: &str,
        first_instance: bool,
    ) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, MembusError> {
        use tokio::net::windows::named_pipe::ServerOptions;
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .in_buffer_size(Self::PIPE_BUFFER_BYTES)
            .out_buffer_size(Self::PIPE_BUFFER_BYTES);
        opts.create(pipe_name).map_err(|err| {
            MembusError::Io(format!("failed to create named pipe '{pipe_name}': {err}"))
        })
    }
}

#[cfg(windows)]
impl axum::serve::Listener for LocalPipeListener {
    type Io = tokio::net::windows::named_pipe::NamedPipeServer;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.current.connect().await {
                Ok(()) => match Self::create_instance(&self.pipe_name, false) {
                    Ok(next) => {
                        let connected = std::mem::replace(&mut self.current, next);
                        return (connected, ());
                    }
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                    }
                },
                Err(_) => {
                    if let Ok(next) = Self::create_instance(&self.pipe_name, false) {
                        self.current = next;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(())
    }
}

/// Unix Domain Socket [`axum::serve::Listener`] with `0o660` permissions and stale-file cleanup.
#[cfg(unix)]
pub struct LocalUdsListener {
    path: PathBuf,
    inner: tokio::net::UnixListener,
}

#[cfg(unix)]
impl LocalUdsListener {
    pub fn bind(path: &Path) -> Result<Self, MembusError> {
        use std::os::unix::fs::PermissionsExt;
        let validated = validate_uds_path(path)?;
        if validated.exists() {
            let _ = std::fs::remove_file(&validated);
        }
        if let Some(parent) = validated.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    MembusError::Io(format!(
                        "failed to create UDS parent directory '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
        }
        let inner = tokio::net::UnixListener::bind(&validated).map_err(|err| {
            MembusError::Io(format!(
                "failed to bind UDS '{}': {err}",
                validated.display()
            ))
        })?;
        let _ = std::fs::set_permissions(&validated, std::fs::Permissions::from_mode(0o660));
        Ok(Self {
            path: validated,
            inner,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
impl Drop for LocalUdsListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
impl axum::serve::Listener for LocalUdsListener {
    type Io = tokio::net::UnixStream;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, _)) => return (stream, ()),
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(())
    }
}
