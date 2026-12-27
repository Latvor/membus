//! Single-key read/modify/write operations. Counters are signed decimal UTF-8 integers.
//! A missing counter starts at zero. A rejected guard leaves the key and log untouched.

use serde::{Deserialize, Serialize};

#[cfg(feature = "server")]
use super::{validate_value, MembusError};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CasExpected {
    Absent,
    Version(u64),
    Value(#[serde(with = "super::base64_bytes")] Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AtomicKvOp {
    Cas {
        expected: CasExpected,
        #[serde(with = "super::base64_bytes")]
        value: Vec<u8>,
    },
    Swap {
        #[serde(with = "super::base64_bytes")]
        value: Vec<u8>,
    },
    FetchAdd {
        amount: u64,
        max_cap: Option<i64>,
    },
    FetchSub {
        amount: u64,
        min_floor: Option<i64>,
    },
}

/// The observed bytes and version always describe the same pre-operation record.
/// On a successful exchange, value, version and commit_ts_ms describe the committed write.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicKvResult {
    pub swapped: bool,
    #[serde(rename = "actual_b64", with = "super::routing::opt_base64_bytes")]
    pub actual: Option<Vec<u8>>,
    pub actual_version: Option<u64>,
    #[serde(rename = "value_b64", with = "super::routing::opt_base64_bytes")]
    pub value: Option<Vec<u8>>,
    pub version: Option<u64>,
    pub commit_ts_ms: Option<u64>,
}

#[cfg(feature = "server")]
impl AtomicKvOp {
    pub(crate) fn input_size(&self, limit: usize) -> Result<usize, MembusError> {
        match self {
            Self::Cas {
                expected: CasExpected::Value(old),
                value,
            } => {
                validate_value(old, limit)?;
                validate_value(value, limit)?;
                Ok(old.len().saturating_add(value.len()))
            }
            Self::Cas { value, .. } | Self::Swap { value } => {
                validate_value(value, limit)?;
                Ok(value.len())
            }
            _ => Ok(20),
        }
    }

    pub(crate) fn replacement(
        &self,
        actual: Option<&[u8]>,
        version: Option<u64>,
    ) -> Result<Option<Vec<u8>>, MembusError> {
        match self {
            Self::Cas { expected, value } => {
                let matched = match expected {
                    CasExpected::Absent => actual.is_none(),
                    CasExpected::Version(v) => version == Some(*v),
                    CasExpected::Value(v) => actual == Some(v.as_slice()),
                };
                Ok(matched.then(|| value.clone()))
            }
            Self::Swap { value } => Ok(Some(value.clone())),
            Self::FetchAdd { amount, max_cap } => {
                let next = counter(actual)? + i128::from(*amount);
                encode_counter(next, max_cap.is_some_and(|cap| next > i128::from(cap)))
            }
            Self::FetchSub { amount, min_floor } => {
                let next = counter(actual)? - i128::from(*amount);
                encode_counter(
                    next,
                    min_floor.is_some_and(|floor| next < i128::from(floor)),
                )
            }
        }
    }
}

#[cfg(feature = "server")]
fn counter(bytes: Option<&[u8]>) -> Result<i128, MembusError> {
    let Some(bytes) = bytes else {
        return Ok(0);
    };
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .map(i128::from)
        .ok_or_else(|| {
            MembusError::InvalidArgument(
                "counter must contain a decimal signed 64-bit integer".into(),
            )
        })
}

#[cfg(feature = "server")]
fn encode_counter(next: i128, rejected: bool) -> Result<Option<Vec<u8>>, MembusError> {
    if rejected {
        return Ok(None);
    }
    let n = i64::try_from(next).map_err(|_| {
        MembusError::InvalidArgument("counter result exceeds signed 64-bit range".into())
    })?;
    Ok(Some(n.to_string().into_bytes()))
}
