use crate::types::{ExpectedVersion, MembusError};
use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};

pub(super) const MAX_BATCH_ITEMS: usize = 65_536;

pub(super) fn put_str(buf: &mut BytesMut, s: &str) {
    put_bytes(buf, s.as_bytes());
}

pub(super) fn put_bytes(buf: &mut BytesMut, b: &[u8]) {
    buf.put_u32(b.len() as u32);
    buf.put_slice(b);
}

pub(super) fn put_opt_u64(buf: &mut BytesMut, val: Option<u64>) {
    match val {
        Some(v) => {
            buf.put_u8(1);
            buf.put_u64(v);
        }
        None => buf.put_u8(0),
    }
}

pub(super) fn put_expected(buf: &mut BytesMut, expected: ExpectedVersion) {
    match expected {
        ExpectedVersion::Any => buf.put_u8(0),
        ExpectedVersion::Absent => buf.put_u8(1),
        ExpectedVersion::Version(v) => {
            buf.put_u8(2);
            buf.put_u64(v);
        }
    }
}

pub(super) fn take_u8(cur: &mut &[u8]) -> Result<u8, MembusError> {
    if cur.is_empty() {
        return Err(MembusError::Protocol(
            "unexpected eof decoding u8".to_owned(),
        ));
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

pub(super) fn take_u32(cur: &mut &[u8]) -> Result<u32, MembusError> {
    let s = take_slice(cur, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub(super) fn take_u64(cur: &mut &[u8]) -> Result<u64, MembusError> {
    let s = take_slice(cur, 8)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub(super) fn take_slice<'a>(cur: &mut &'a [u8], len: usize) -> Result<&'a [u8], MembusError> {
    if cur.len() < len {
        return Err(MembusError::Protocol(format!(
            "unexpected eof decoding {len} bytes (remaining {})",
            cur.len()
        )));
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head)
}

pub(super) fn take_bytes(cur: &mut &[u8]) -> Result<Vec<u8>, MembusError> {
    let len = take_u32(cur)? as usize;
    Ok(take_slice(cur, len)?.to_vec())
}

pub(super) fn take_string(cur: &mut &[u8]) -> Result<String, MembusError> {
    let bytes = take_bytes(cur)?;
    String::from_utf8(bytes)
        .map_err(|err| MembusError::Protocol(format!("invalid utf8 string: {err}")))
}

pub(super) fn bounded_vec_cap(count: usize, remaining_bytes: usize) -> usize {
    count.min(remaining_bytes).min(256)
}

pub(super) fn take_count(cur: &mut &[u8]) -> Result<usize, MembusError> {
    let count = take_u32(cur)? as usize;
    if count > MAX_BATCH_ITEMS {
        return Err(MembusError::Protocol(format!(
            "batch count {count} exceeds limit {MAX_BATCH_ITEMS}"
        )));
    }
    Ok(count)
}

pub(super) fn take_opt_u64(cur: &mut &[u8]) -> Result<Option<u64>, MembusError> {
    match take_u8(cur)? {
        0 => Ok(None),
        1 => Ok(Some(take_u64(cur)?)),
        other => Err(MembusError::Protocol(format!(
            "invalid optional u64 tag: {other}"
        ))),
    }
}

pub(super) fn take_expected(cur: &mut &[u8]) -> Result<ExpectedVersion, MembusError> {
    match take_u8(cur)? {
        0 => Ok(ExpectedVersion::Any),
        1 => Ok(ExpectedVersion::Absent),
        2 => Ok(ExpectedVersion::Version(take_u64(cur)?)),
        other => Err(MembusError::Protocol(format!(
            "invalid expected_version tag: {other}"
        ))),
    }
}

pub(super) fn ensure_empty(cur: &[u8]) -> Result<(), MembusError> {
    if cur.is_empty() {
        Ok(())
    } else {
        Err(MembusError::Protocol(format!(
            "trailing {} bytes in wire message",
            cur.len()
        )))
    }
}

pub(super) fn put_json<T: Serialize>(buf: &mut BytesMut, val: &T) -> Result<(), MembusError> {
    let bytes = serde_json::to_vec(val)
        .map_err(|err| MembusError::Protocol(format!("wire JSON encode failed: {err}")))?;
    put_bytes(buf, &bytes);
    Ok(())
}

pub(super) fn take_json<T: for<'de> Deserialize<'de>>(cur: &mut &[u8]) -> Result<T, MembusError> {
    let len = take_u32(cur)? as usize;
    let slice = take_slice(cur, len)?;
    serde_json::from_slice(slice)
        .map_err(|err| MembusError::Protocol(format!("wire JSON decode failed: {err}")))
}

pub(super) fn take_sha256(cur: &mut &[u8]) -> Result<[u8; 32], MembusError> {
    let slice = take_slice(cur, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(slice);
    Ok(out)
}
