use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{
    de::{value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use sha2::{Digest, Sha256};
use std::{fmt, marker::PhantomData};

use super::{Error, Stream};

pub(super) const EDITION: &str = "append-only/1";
pub(super) const MAX_BODY: usize = 48 * 1024 * 1024;
pub(super) const MAX_PAYLOAD: usize = 32 * 1024 * 1024;
const MAX_ID: usize = 1024;
const MAX_RESERVATION: usize = 64 * 1024;

pub(super) fn identity(bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_ID {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn decode(encoded: &str, max: usize, empty: bool) -> Result<Vec<u8>, Error> {
    if encoded.len() > max.div_ceil(3) * 4 {
        return Err(Error::Oversized);
    }
    let bytes = STANDARD.decode(encoded).map_err(|_| Error::Invalid)?;
    if bytes.len() > max {
        return Err(Error::Oversized);
    }
    if !empty && bytes.is_empty() {
        return Err(Error::Invalid);
    }
    // STANDARD requires canonical padding and rejects nonzero trailing bits.
    Ok(bytes)
}

// Distinguish a required null from an omitted key.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(PhantomData))
}

fn nullable_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    struct OptionalObject<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for OptionalObject<T> {
        type Value = Option<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object or null")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Option<T>, E> {
            Ok(None)
        }
        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Option<T>, D::Error> {
            object(d).map(Some)
        }
    }
    d.deserialize_option(OptionalObject(PhantomData))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Operation {
    Open,
    Append,
    Close,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WriteRequest {
    edition: String,
    scope: String,
    request: String,
    leg: String,
    attempt: String,
    sequence: u64,
    #[serde(deserialize_with = "nullable_object")]
    previous: Option<Receipt>,
    kind: String,
    payload: String,
    #[serde(deserialize_with = "nullable")]
    reservation: Option<String>,
    #[serde(deserialize_with = "nullable")]
    count: Option<u64>,
}

pub(super) struct Write {
    pub stream: Stream,
    pub attempt: Vec<u8>,
    pub sequence: u64,
    pub previous: Option<Receipt>,
    pub operation: Operation,
    pub kind: String,
    pub payload: Vec<u8>,
    pub reservation: Option<String>,
    pub count: Option<u64>,
}

impl WriteRequest {
    pub fn validate(self, operation: Operation) -> Result<Write, Error> {
        check_edition(&self.edition)?;
        let stream = decode_stream(&self.scope, &self.request, &self.leg)?;
        let attempt = decode(&self.attempt, MAX_ID, false)?;
        decode(&self.kind, MAX_ID, false)?;
        if let Some(reservation) = &self.reservation {
            decode(reservation, MAX_RESERVATION, false)?;
        }
        if let Some(previous) = &self.previous {
            previous.validate()?;
        }
        validate_shape(
            operation,
            self.sequence,
            self.reservation.as_ref(),
            self.count,
        )?;
        if self.previous.is_none() != (operation == Operation::Open) {
            return Err(Error::Invalid);
        }
        Ok(Write {
            stream,
            attempt,
            sequence: self.sequence,
            previous: self.previous,
            operation,
            kind: self.kind,
            payload: decode(&self.payload, MAX_PAYLOAD, true)?,
            reservation: self.reservation,
            count: self.count,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecoverRequest {
    edition: String,
    scope: String,
    request: String,
    leg: String,
    sequence: u64,
    #[serde(deserialize_with = "nullable_object")]
    tip: Option<Receipt>,
}

pub(super) struct Recover {
    pub stream: Stream,
    pub sequence: u64,
    pub tip: Option<Receipt>,
}

impl RecoverRequest {
    pub fn validate(self) -> Result<Recover, Error> {
        check_edition(&self.edition)?;
        if let Some(tip) = &self.tip {
            tip.validate()?;
        }
        if (self.sequence == 0) != self.tip.is_none() {
            return Err(Error::Invalid);
        }
        Ok(Recover {
            stream: decode_stream(&self.scope, &self.request, &self.leg)?,
            sequence: self.sequence,
            tip: self.tip,
        })
    }
}

fn check_edition(edition: &str) -> Result<(), Error> {
    if edition != EDITION {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn decode_stream(scope: &str, request: &str, leg: &str) -> Result<Stream, Error> {
    Ok(Stream {
        scope: decode(scope, MAX_ID, false)?,
        request: decode(request, MAX_ID, false)?,
        leg: decode(leg, MAX_ID, false)?,
    })
}

fn validate_shape(
    operation: Operation,
    sequence: u64,
    reservation: Option<&String>,
    count: Option<u64>,
) -> Result<(), Error> {
    let next = sequence.checked_add(1).ok_or(Error::Invalid)?;
    let valid = match operation {
        Operation::Open => sequence == 0 && reservation.is_none() && count.is_none(),
        Operation::Append => sequence != 0 && count.is_none(),
        Operation::Close => sequence != 0 && count == Some(next),
    };
    if !valid {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub epoch: u64,
    pub seq: u64,
}

// Store the receipt fields before the backend assigns the commit version. The
// public durable_version is reconstructed exclusively from record metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub edition: String,
    pub scope: String,
    pub request: String,
    pub leg: String,
    pub attempt: String,
    pub sequence: u64,
    pub operation: Operation,
    pub kind: String,
    #[serde(deserialize_with = "nullable")]
    pub reservation: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub count: Option<u64>,
    #[serde(deserialize_with = "nullable_object")]
    pub prior_version: Option<Version>,
    pub length: u64,
    pub sha256: String,
    #[serde(deserialize_with = "object")]
    pub durable_version: Version,
}

impl Receipt {
    pub fn from_write(write: &Write) -> Self {
        Self {
            edition: EDITION.into(),
            scope: STANDARD.encode(&write.stream.scope),
            request: STANDARD.encode(&write.stream.request),
            leg: STANDARD.encode(&write.stream.leg),
            attempt: STANDARD.encode(&write.attempt),
            sequence: write.sequence,
            operation: write.operation,
            kind: write.kind.clone(),
            reservation: write.reservation.clone(),
            count: write.count,
            prior_version: write.previous.as_ref().map(|r| r.durable_version),
            length: write.payload.len() as u64,
            sha256: digest(&write.payload),
            durable_version: Version { epoch: 0, seq: 0 },
        }
    }

    pub fn validate(&self) -> Result<(Stream, Vec<u8>), Error> {
        check_edition(&self.edition)?;
        let stream = decode_stream(&self.scope, &self.request, &self.leg)?;
        let attempt = decode(&self.attempt, MAX_ID, false)?;
        decode(&self.kind, MAX_ID, false)?;
        if let Some(reservation) = &self.reservation {
            decode(reservation, MAX_RESERVATION, false)?;
        }
        validate_shape(
            self.operation,
            self.sequence,
            self.reservation.as_ref(),
            self.count,
        )?;
        if (self.sequence == 0) != self.prior_version.is_none()
            || self.length > MAX_PAYLOAD as u64
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.durable_version.seq == 0
            || self.durable_version.epoch == 0
            || self.prior_version.is_some_and(|prior| {
                prior.epoch != self.durable_version.epoch
                    || prior.seq == 0
                    || prior.seq >= self.durable_version.seq
            })
        {
            return Err(Error::Invalid);
        }
        Ok((stream, attempt))
    }
}

#[derive(Serialize)]
pub(super) struct Recovered {
    pub state: &'static str,
    pub tip: Option<Receipt>,
    pub receipt: Option<Receipt>,
    pub payload: Option<String>,
}

pub(super) fn digest(bytes: &[u8]) -> String {
    crate::types::encode_sha256_hex(&Sha256::digest(bytes).into())
}
