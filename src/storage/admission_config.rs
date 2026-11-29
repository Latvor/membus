/// Configuration for bounded in-flight write admission backpressure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionConfig {
    pub max_in_flight_ops: usize,
    pub max_in_flight_bytes: usize,
    pub retry_after_ms: u32,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            max_in_flight_ops: 16_384,
            max_in_flight_bytes: 128 * 1024 * 1024,
            retry_after_ms: 5,
        }
    }
}
