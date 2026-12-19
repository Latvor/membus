//! Isolated append-only retention. A trusted host provisions the backing directory
//! and hands only the returned HTTP router to the serving layer.

mod http;
mod protocol;
mod store;

#[cfg(test)]
mod oracle;

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use axum::Router;
use serde::{Deserialize, Serialize};

use crate::auth::{AuthConfig, TokenBinding};
use crate::types::Principal;

pub use protocol::Version;
use store::Store;

/// Exact opaque stream identity. Components must each contain 1 to 1,024 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stream {
    pub scope: Vec<u8>,
    pub request: Vec<u8>,
    pub leg: Vec<u8>,
}

impl Stream {
    fn validate(&self) -> Result<(), Error> {
        protocol::identity(&self.scope)?;
        protocol::identity(&self.request)?;
        protocol::identity(&self.leg)
    }
}

pub enum Grant {
    Writer { stream: Stream, attempt: Vec<u8> },
    Reader { stream: Stream },
}

/// One private bearer per role binding. Supply these directly from the trusted host.
pub struct Binding {
    pub bearer: String,
    pub grant: Grant,
}

#[derive(Clone, Copy)]
pub enum OpenMode {
    /// The path must not yet exist. The host supplies a newly provisioned identity.
    Initialize,
    /// Position attested by the trusted host for this exact private backing. The
    /// host must refuse to attest if continuity is uncertain and preserve any
    /// known higher durable sequence as the floor across restarts.
    Reopen { continuity: Option<Version> },
}

/// Verified release facts from the Development release record and trusted clock.
/// The verifier is responsible for authenticating the authority and confirming
/// retention duties, including independent reads, have ended.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub scope: Vec<u8>,
    pub edition: String,
    pub record_id: String,
    pub record_sha256: [u8; 32],
    pub effective_utc_ms: u64,
}

pub struct VerifiedRelease {
    pub release: Release,
    pub observed_utc_ms: u64,
    pub duties_complete: bool,
}

/// Resolve and verify a release record for the supplied scope and record ID.
/// Return None on unknown authority, missing evidence or uncertain time.
pub trait ReleaseVerifier: Send + Sync {
    fn verify(&self, scope: &[u8], record_id: &str) -> Option<VerifiedRelease>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid retention input")]
    Invalid,
    #[error("retention input too large")]
    Oversized,
    #[error("retention authentication required")]
    Unauthenticated,
    #[error("retention operation forbidden")]
    Forbidden,
    #[error("retention history conflicts with request")]
    Conflict,
    #[error("retention scope expired")]
    Expired,
    #[error("retention state cannot be verified")]
    Unavailable,
}

/// Host-only controls, separate from the HTTP route state.
pub struct Control {
    store: Arc<Mutex<Store>>,
    verifier: Arc<dyn ReleaseVerifier>,
}

impl Control {
    /// Obtain a verified durable floor to supply to a future reopen.
    pub fn position(&self) -> Result<Version, Error> {
        self.store
            .lock()
            .map_err(|_| Error::Unavailable)?
            .position()
    }

    /// Append a verified release marker. This preserves the underlying history.
    pub fn release(&self, scope: &[u8], record_id: &str) -> Result<(), Error> {
        protocol::identity(scope)?;
        if record_id.is_empty() || record_id.len() > 1024 {
            return Err(Error::Invalid);
        }
        let store = self.store.lock().map_err(|_| Error::Unavailable)?;
        let proof = self
            .verifier
            .verify(scope, record_id)
            .ok_or(Error::Forbidden)?;
        let release = proof.release;
        if !proof.duties_complete
            || release.scope != scope
            || release.edition != protocol::EDITION
            || release.record_id != record_id
            || release.record_sha256 == [0; 32]
            || release.effective_utc_ms == 0
            || proof.observed_utc_ms < release.effective_utc_ms
        {
            return Err(Error::Forbidden);
        }
        store.release(&release)
    }
}

/// Open a dedicated receiver without starting a listener. The trusted host
/// exclusively owns the path and ensures it is private and continuous from
/// provisioning through reopen. Call on a blocking thread.
pub fn open(
    path: &Path,
    identity: [u8; 32],
    mode: OpenMode,
    bindings: Vec<Binding>,
    verifier: Arc<dyn ReleaseVerifier>,
) -> Result<(Router, Control), Error> {
    use std::collections::{HashMap, HashSet};

    if identity == [0; 32] || bindings.is_empty() {
        return Err(Error::Invalid);
    }
    let mut tokens = Vec::new();
    let mut grants = HashMap::new();
    let mut scopes = HashSet::new();
    let mut readers = HashSet::new();
    let mut writers = HashSet::new();
    for (index, binding) in bindings.into_iter().enumerate() {
        if !http::valid_bearer(&binding.bearer) {
            return Err(Error::Invalid);
        }
        let stream = match &binding.grant {
            Grant::Writer { stream, attempt } => {
                protocol::identity(attempt)?;
                if !writers.insert((stream.clone(), attempt.clone())) {
                    return Err(Error::Invalid);
                }
                stream
            }
            Grant::Reader { stream } => {
                if !readers.insert(stream.clone()) {
                    return Err(Error::Invalid);
                }
                stream
            }
        };
        stream.validate()?;
        scopes.insert(stream.scope.clone());
        let id = index.to_string();
        tokens.push(TokenBinding {
            token: binding.bearer,
            principal: Principal {
                id: id.clone(),
                grants: Vec::new(),
            },
        });
        grants.insert(id, binding.grant);
    }
    let auth = AuthConfig::try_enforced(tokens).map_err(|_| Error::Invalid)?;
    let store = Arc::new(Mutex::new(Store::open(path, identity, mode, &scopes)?));
    let router = http::router(auth, grants, Arc::clone(&store));
    Ok((router, Control { store, verifier }))
}
