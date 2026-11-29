/// Raw `(key, value)` byte pair returned by low-level `CF_META` prefix scans.
pub type RawKeyValue = (Vec<u8>, Vec<u8>);

/// Atomic compare-and-swap precondition on a raw `CF_META` key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaCasGuard {
    pub key: Vec<u8>,
    pub expected: Option<Vec<u8>>,
}
