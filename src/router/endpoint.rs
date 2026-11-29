use std::path::{Path, PathBuf};

use crate::types::MembusError;

/// Connection and credential settings for a single upstream Membus slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotEndpointConfig {
    pub url: String,
    pub token_file: Option<PathBuf>,
    pub inline_token: Option<String>,
    pub tls_ca_file: Option<PathBuf>,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub tls_server_name: Option<String>,
}

impl SlotEndpointConfig {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            token_file: None,
            inline_token: None,
            tls_ca_file: None,
            tls_cert_file: None,
            tls_key_file: None,
            tls_server_name: None,
        }
    }

    pub fn has_auth_configured(&self) -> bool {
        self.token_file.is_some()
            || self
                .inline_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty())
    }
}

pub fn load_secret_file(path: &Path) -> Result<String, MembusError> {
    let raw = std::fs::read_to_string(path).map_err(|err| {
        MembusError::InvalidArgument(format!(
            "failed to read secret file '{}': {err}",
            path.display()
        ))
    })?;
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Err(MembusError::InvalidArgument(format!(
            "secret file '{}' must not be empty",
            path.display()
        )));
    }
    Ok(trimmed)
}
