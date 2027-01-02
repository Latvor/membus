//! Configuration, CLI parsing, and fail-closed bind security validation for `membus-ab-router`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::protocol::DEFAULT_MAX_FRAME_BODY;
use crate::types::MembusError;

pub use super::coalesce::{CoalesceMetrics, DEFAULT_COALESCE_WINDOW_MS, MAX_COALESCE_WINDOW_MS};
pub use super::cutover_hold::{
    CutoverHoldConfig, DEFAULT_CUTOVER_HOLD_MAX_BYTES, DEFAULT_CUTOVER_HOLD_MAX_OPS,
    DEFAULT_CUTOVER_HOLD_TIMEOUT_MS,
};
pub use super::endpoint::{load_secret_file, SlotEndpointConfig};
pub use super::local_ipc::{validate_pipe_name, validate_uds_path};
pub use super::shard_map::{parse_shard_map_entries, ShardRouteConfig};
pub use super::slot::SlotId;
pub use super::upstream::{DEFAULT_H2_LANES, MAX_H2_LANES};

impl SlotId {
    pub fn parse(raw: &str) -> Result<Self, MembusError> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("slot-a") || trimmed.eq_ignore_ascii_case("a") {
            Ok(Self::SlotA)
        } else if trimmed.eq_ignore_ascii_case("slot-b") || trimmed.eq_ignore_ascii_case("b") {
            Ok(Self::SlotB)
        } else {
            Err(MembusError::InvalidArgument(format!(
                "invalid slot '{raw}' (expected 'slot-a', 'slot-b', or 'auto')"
            )))
        }
    }
}

/// Default bounded drain timeout during graceful router shutdown.
pub const DEFAULT_ROUTER_DRAIN_TIMEOUT: Duration = Duration::from_secs(25);

/// Default maximum queued operations in the bounded asynchronous shadow queue.
pub const DEFAULT_SHADOW_MAX_OPS: usize = 4096;

/// Default maximum queued payload bytes in the bounded asynchronous shadow queue (64 MiB).
pub const DEFAULT_SHADOW_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Default per-operation shadow apply timeout in milliseconds.
pub const DEFAULT_SHADOW_TIMEOUT_MS: u64 = 2000;

/// Default periodic background catch-up retry interval in milliseconds.
pub const DEFAULT_SHADOW_CATCHUP_INTERVAL_MS: u64 = 5000;

/// Default maximum exponential backoff for shadow delivery errors in milliseconds.
pub const DEFAULT_SHADOW_MAX_BACKOFF_MS: u64 = 5000;

/// Default synchronous timeout for primary slot forwarding in milliseconds.
pub const DEFAULT_PRIMARY_TIMEOUT_MS: u64 = 30_000;

/// Default maximum concurrent in-flight data-plane requests handled by the router.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 1024;

/// Capacity, timeout, and retry bounds for the asynchronous shadow write-tee queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowQueueConfig {
    pub max_ops: usize,
    pub max_bytes: usize,
    pub timeout_ms: u64,
    pub catchup_interval_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for ShadowQueueConfig {
    fn default() -> Self {
        Self {
            max_ops: DEFAULT_SHADOW_MAX_OPS,
            max_bytes: DEFAULT_SHADOW_MAX_BYTES,
            timeout_ms: DEFAULT_SHADOW_TIMEOUT_MS,
            catchup_interval_ms: DEFAULT_SHADOW_CATCHUP_INTERVAL_MS,
            max_backoff_ms: DEFAULT_SHADOW_MAX_BACKOFF_MS,
        }
    }
}

/// Complete runtime configuration for [`crate::router::AbRouterServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterConfig {
    pub data_listen: SocketAddr,
    pub admin_listen: SocketAddr,
    /// Optional Windows IOCP Named Pipe downstream data listener (`\\.\pipe\<name>`).
    pub data_pipe: Option<String>,
    /// Optional Unix Domain Socket downstream data listener path.
    pub data_uds: Option<PathBuf>,
    /// Optional namespace-prefix shard routing rules (`PREFIX=URL`).
    pub shard_map: Vec<ShardRouteConfig>,
    /// Enable single-flight in-flight read coalescing on pure read routes (default: `true`).
    pub coalesce_enabled: bool,
    /// Single-flight read coalescing join window in milliseconds (0–15ms default; max 50ms).
    pub coalesce_window_ms: u64,
    /// Number of persistent multiplexed HTTP/2 lanes per upstream slot/shard (default: 8, max: 256).
    pub h2_lanes: usize,
    /// Forward caller `Authorization` headers to upstream slots/shards on data-plane requests (default: `true`).
    pub caller_auth_passthrough: bool,
    /// Reject cross-shard `/v2/tx` transactions fail-closed when shard routing is configured (default: `true`).
    pub reject_cross_shard_tx: bool,
    pub slot_a: SlotEndpointConfig,
    pub slot_b: SlotEndpointConfig,
    pub initial_primary: SlotId,
    /// When `true`, startup MUST discover the single `Active` slot from `/v2/health`
    /// on both slots (failing closed if 0 or 2 slots report `Active`).
    pub primary_auto: bool,
    pub single_node: bool,
    /// Per-node edge gateway mode (`--edge-gateway --upstream-url <URL>`): forwards over
    /// persistent H2 lanes to a single upstream gateway with shadow write-teeing disabled.
    pub edge_gateway: bool,
    pub shadow_enabled: bool,
    pub admin_token_file: Option<PathBuf>,
    pub admin_inline_token: Option<String>,
    pub shadow: ShadowQueueConfig,
    pub cutover_hold: CutoverHoldConfig,
    pub primary_timeout_ms: u64,
    pub max_body_bytes: usize,
    pub max_in_flight: usize,
    /// Explicit assertion that a TLS-terminating reverse proxy fronts non-loopback listeners.
    pub tls_terminated_by_proxy: bool,
    /// Legacy alias mapped to `allow_insecure_data_non_loopback` (never lifts admin token auth).
    pub allow_insecure_non_loopback: bool,
    /// Per-listener override permitting a plain-HTTP non-loopback data listener without TLS assertion.
    pub allow_insecure_data_non_loopback: bool,
    /// Per-listener override permitting a plain-HTTP non-loopback admin listener without TLS assertion
    /// (still requires `--admin-token-file` / admin auth unconditionally).
    pub allow_insecure_admin_non_loopback: bool,
    pub shutdown_drain_timeout: Duration,
    /// Treat a CAS comparison that cannot list a slot's inventory (an older binary) as a match
    /// while no blob copy has failed. Off by default: the router cannot see blobs written before
    /// it started, so the operator asserts that the shadow was seeded from a checkpoint of the
    /// primary taken while this router process was already fronting it.
    pub accept_unverified_cas: bool,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            data_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            admin_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8081),
            data_pipe: None,
            data_uds: None,
            shard_map: Vec::new(),
            coalesce_enabled: true,
            coalesce_window_ms: DEFAULT_COALESCE_WINDOW_MS,
            h2_lanes: DEFAULT_H2_LANES,
            caller_auth_passthrough: true,
            reject_cross_shard_tx: true,
            slot_a: SlotEndpointConfig::new("http://127.0.0.1:18080"),
            slot_b: SlotEndpointConfig::new("http://127.0.0.1:18081"),
            initial_primary: SlotId::SlotA,
            primary_auto: false,
            single_node: false,
            edge_gateway: false,
            shadow_enabled: true,
            admin_token_file: None,
            admin_inline_token: None,
            shadow: ShadowQueueConfig::default(),
            cutover_hold: CutoverHoldConfig::default(),
            primary_timeout_ms: DEFAULT_PRIMARY_TIMEOUT_MS,
            max_body_bytes: DEFAULT_MAX_FRAME_BODY,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            tls_terminated_by_proxy: false,
            allow_insecure_non_loopback: false,
            allow_insecure_data_non_loopback: false,
            allow_insecure_admin_non_loopback: false,
            shutdown_drain_timeout: DEFAULT_ROUTER_DRAIN_TIMEOUT,
            accept_unverified_cas: false,
        }
    }
}

impl RouterConfig {
    pub fn has_admin_auth_configured(&self) -> bool {
        self.admin_token_file.is_some()
            || self
                .admin_inline_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty())
    }
}

/// Parsed CLI command for `membus-ab-router`.
#[derive(Debug, PartialEq, Eq)]
pub enum RouterCliCommand {
    Run(Box<RouterConfig>),
    Help(&'static str),
}

/// Usage help text printed to stdout with exit code 0 on `--help`, `-h`, or `help`.
pub fn router_usage_text() -> &'static str {
    "\
membus-ab-router — Primary-isolated multi-route A/B write-tee gateway for Membus v2

USAGE:
    membus-ab-router [OPTIONS]
    membus-ab-router --help | -h | help

OPTIONS:
    --data-listen <ADDR>                Data-plane listen address (default: 127.0.0.1:8080)
    --data-pipe <PIPE>                  Optional Windows Named Pipe data listener (\\\\.\\pipe\\<name>)
    --data-uds <PATH>                   Optional Unix Domain Socket data listener path
    --shard-map <SPEC|PATH.json>        Namespace-prefix shard map (PREFIX=URL,... or .json file, repeatable)
    --edge-gateway                      Run as a per-node edge gateway forwarding to --upstream-url
    --upstream-url <URL>                Single upstream gateway URL (used with --edge-gateway)
    --coalesce-disabled                 Disable single-flight in-flight read coalescing
    --coalesce-window-ms <MS>           Single-flight read join window in ms (default: 15, max: 50)
    --h2-lanes <N>                      Persistent HTTP/2 lanes per upstream slot/shard (default: 8, max: 256)
    --caller-auth-passthrough[=<bool>]  Forward caller Authorization headers on data-plane requests (default: true)
    --reject-cross-shard-tx[=<bool>]    Reject cross-shard transactions fail-closed (default: true)
    --admin-listen <ADDR>               Admin control-plane listen address (default: 127.0.0.1:8081)
    --slot-a-url <URL>                  Upstream Slot A base URL (http:// or https://)
    --slot-b-url <URL>                  Upstream Slot B base URL (http:// or https://)
    --single-node                       Hold for in-place restarts of slot A (omit slot B)
    --primary <auto|slot-a|slot-b>      Initial active primary slot or 'auto' discovery (default: slot-a)
    --shadow-enabled[=<true|false>]     Enable asynchronous shadow write-teeing (default: true)
    --shadow-disabled                   Disable asynchronous shadow write-teeing
    --slot-a-token-file <PATH>          Bearer token file for Slot A control-plane/shadow calls
    --slot-b-token-file <PATH>          Bearer token file for Slot B control-plane/shadow calls
    --admin-token-file <PATH>           Bearer token file protecting admin endpoints
    --slot-a-tls-ca <PATH>              CA bundle PEM for HTTPS Slot A verification
    --slot-b-tls-ca <PATH>              CA bundle PEM for HTTPS Slot B verification
    --slot-a-tls-cert <PATH>            Optional mTLS client certificate PEM for Slot A
    --slot-a-tls-key <PATH>             Optional mTLS client private key PEM for Slot A
    --slot-b-tls-cert <PATH>            Optional mTLS client certificate PEM for Slot B
    --slot-b-tls-key <PATH>             Optional mTLS client private key PEM for Slot B
    --shadow-max-ops <N>                Maximum queued shadow operations (default: 4096)
    --shadow-max-bytes <N>              Maximum queued shadow payload bytes (default: 67108864)
    --shadow-timeout-ms <MS>            Per-request shadow apply timeout in ms (default: 2000)
    --shadow-catchup-interval-ms <MS>   Background catch-up retry interval in ms (default: 5000)
    --shadow-max-backoff-ms <MS>        Maximum shadow retry backoff in ms (default: 5000)
    --cutover-hold-max-ops <N>          Max writes held during planned cutover (default: 256)
    --cutover-hold-max-bytes <N>        Max retained bytes held during cutover (default: 16777216)
    --cutover-hold-timeout-ms <MS>      Max cutover hold wait per write in ms (default: 5000)
    --primary-timeout-ms <MS>           Synchronous primary slot timeout in ms (default: 30000)
    --max-body-bytes <BYTES>            Maximum HTTP request body size in bytes (default: 33554432)
    --shutdown-drain-timeout-ms <MS>    Graceful shutdown drain timeout in ms (default: 25000)
    --slot-a-tls-server-name <NAME>     Optional TLS SNI server name override for Slot A
    --slot-b-tls-server-name <NAME>     Optional TLS SNI server name override for Slot B
    --max-in-flight <N>                 Maximum concurrent data-plane requests (default: 1024)
    --tls-terminated-by-proxy           Assert a TLS proxy fronts non-loopback data/admin listeners
    --allow-insecure-data-non-loopback  Allow non-loopback plain-HTTP data listener without TLS assertion
    --allow-insecure-admin-non-loopback Allow non-loopback plain-HTTP admin listener (still requires admin token)
    --allow-insecure-non-loopback       Deprecated alias for --allow-insecure-data-non-loopback
    --accept-unverified-cas             Accept CAS parity for a slot whose binary cannot list its
                                        CAS inventory, while no blob copy has failed (assert the
                                        shadow was seeded after this router began fronting the primary)
    -h, --help                          Print this help message and exit 0"
}

/// Parse CLI arguments (excluding `argv[0]`) with optional environment variable fallbacks.
pub fn parse_router_args<I, S>(args: I) -> Result<RouterCliCommand, MembusError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_router_args_with_env(args, |key| std::env::var(key).ok())
}

/// Parse CLI arguments with an explicit environment lookup function (CLI flags take precedence).
pub fn parse_router_args_with_env<I, S, F>(
    args: I,
    get_env: F,
) -> Result<RouterCliCommand, MembusError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    F: Fn(&str) -> Option<String>,
{
    let raw: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    if raw
        .first()
        .is_some_and(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
        || raw.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        return Ok(RouterCliCommand::Help(router_usage_text()));
    }

    let mut cfg = RouterConfig::default();
    let mut slot_a_set = false;
    let mut slot_b_set = false;
    apply_env_defaults(&mut cfg, &mut slot_a_set, &mut slot_b_set, &get_env)?;

    let mut idx = 0;
    while idx < raw.len() {
        let arg = raw[idx].as_str();
        if let Some(val) = arg.strip_prefix("--shadow-enabled=") {
            cfg.shadow_enabled = parse_bool_flag(val, "--shadow-enabled")?;
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--caller-auth-passthrough=") {
            cfg.caller_auth_passthrough = parse_bool_flag(val, "--caller-auth-passthrough")?;
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--reject-cross-shard-tx=") {
            cfg.reject_cross_shard_tx = parse_bool_flag(val, "--reject-cross-shard-tx")?;
            idx += 1;
            continue;
        }
        match arg {
            "--single-node" => cfg.single_node = true,
            "--edge-gateway" => {
                cfg.edge_gateway = true;
                cfg.shadow_enabled = false;
                cfg.primary_auto = false;
                cfg.initial_primary = SlotId::SlotA;
            }
            "--upstream-url" => {
                idx += 1;
                cfg.slot_a.url = require_val(&raw, idx, "--upstream-url")?.to_owned();
                slot_a_set = true;
            }
            "--upstream-tls-ca" => {
                idx += 1;
                cfg.slot_a.tls_ca_file = opt_path(require_val(&raw, idx, "--upstream-tls-ca")?);
            }
            "--upstream-tls-cert" => {
                idx += 1;
                cfg.slot_a.tls_cert_file = opt_path(require_val(&raw, idx, "--upstream-tls-cert")?);
            }
            "--upstream-tls-key" => {
                idx += 1;
                cfg.slot_a.tls_key_file = opt_path(require_val(&raw, idx, "--upstream-tls-key")?);
            }
            "--data-listen" => {
                idx += 1;
                cfg.data_listen =
                    parse_addr(require_val(&raw, idx, "--data-listen")?, "--data-listen")?;
            }
            "--data-pipe" => {
                idx += 1;
                cfg.data_pipe = opt_string(require_val(&raw, idx, "--data-pipe")?);
            }
            "--data-uds" => {
                idx += 1;
                cfg.data_uds = opt_path(require_val(&raw, idx, "--data-uds")?);
            }
            "--shard-map" => {
                idx += 1;
                let parsed = parse_shard_map_entries(require_val(&raw, idx, "--shard-map")?)?;
                cfg.shard_map.extend(parsed);
            }
            "--coalesce-disabled" => {
                cfg.coalesce_enabled = false;
            }
            "--coalesce-window-ms" => {
                idx += 1;
                cfg.coalesce_window_ms = require_val(&raw, idx, "--coalesce-window-ms")?
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| {
                        MembusError::InvalidArgument(
                            "--coalesce-window-ms must be a non-negative integer".to_owned(),
                        )
                    })?;
            }
            "--h2-lanes" => {
                idx += 1;
                cfg.h2_lanes =
                    parse_positive_usize(require_val(&raw, idx, "--h2-lanes")?, "--h2-lanes")?;
            }
            "--caller-auth-passthrough" => {
                if let Some(next) = raw.get(idx + 1) {
                    if !next.starts_with("--") {
                        cfg.caller_auth_passthrough =
                            parse_bool_flag(next, "--caller-auth-passthrough")?;
                        idx += 1;
                    } else {
                        cfg.caller_auth_passthrough = true;
                    }
                } else {
                    cfg.caller_auth_passthrough = true;
                }
            }
            "--reject-cross-shard-tx" => {
                if let Some(next) = raw.get(idx + 1) {
                    if !next.starts_with("--") {
                        cfg.reject_cross_shard_tx =
                            parse_bool_flag(next, "--reject-cross-shard-tx")?;
                        idx += 1;
                    } else {
                        cfg.reject_cross_shard_tx = true;
                    }
                } else {
                    cfg.reject_cross_shard_tx = true;
                }
            }
            "--admin-listen" => {
                idx += 1;
                cfg.admin_listen =
                    parse_addr(require_val(&raw, idx, "--admin-listen")?, "--admin-listen")?;
            }
            "--slot-a-url" => {
                idx += 1;
                cfg.slot_a.url = require_val(&raw, idx, "--slot-a-url")?.to_owned();
                slot_a_set = true;
            }
            "--slot-b-url" => {
                idx += 1;
                cfg.slot_b.url = require_val(&raw, idx, "--slot-b-url")?.to_owned();
                slot_b_set = true;
            }
            "--primary" => {
                idx += 1;
                parse_primary_setting(require_val(&raw, idx, "--primary")?, &mut cfg)?;
            }
            "--shadow-enabled" => {
                if let Some(next) = raw.get(idx + 1) {
                    if !next.starts_with("--") {
                        cfg.shadow_enabled = parse_bool_flag(next, "--shadow-enabled")?;
                        idx += 1;
                    } else {
                        cfg.shadow_enabled = true;
                    }
                } else {
                    cfg.shadow_enabled = true;
                }
            }
            "--shadow-disabled" => {
                cfg.shadow_enabled = false;
            }
            "--slot-a-token-file" => {
                idx += 1;
                cfg.slot_a.token_file = opt_path(require_val(&raw, idx, "--slot-a-token-file")?);
            }
            "--slot-b-token-file" => {
                idx += 1;
                cfg.slot_b.token_file = opt_path(require_val(&raw, idx, "--slot-b-token-file")?);
            }
            "--admin-token-file" => {
                idx += 1;
                cfg.admin_token_file = opt_path(require_val(&raw, idx, "--admin-token-file")?);
            }
            "--slot-a-tls-ca" => {
                idx += 1;
                cfg.slot_a.tls_ca_file = opt_path(require_val(&raw, idx, "--slot-a-tls-ca")?);
            }
            "--slot-b-tls-ca" => {
                idx += 1;
                cfg.slot_b.tls_ca_file = opt_path(require_val(&raw, idx, "--slot-b-tls-ca")?);
            }
            "--slot-a-tls-cert" => {
                idx += 1;
                cfg.slot_a.tls_cert_file = opt_path(require_val(&raw, idx, "--slot-a-tls-cert")?);
            }
            "--slot-a-tls-key" => {
                idx += 1;
                cfg.slot_a.tls_key_file = opt_path(require_val(&raw, idx, "--slot-a-tls-key")?);
            }
            "--slot-b-tls-cert" => {
                idx += 1;
                cfg.slot_b.tls_cert_file = opt_path(require_val(&raw, idx, "--slot-b-tls-cert")?);
            }
            "--slot-b-tls-key" => {
                idx += 1;
                cfg.slot_b.tls_key_file = opt_path(require_val(&raw, idx, "--slot-b-tls-key")?);
            }
            "--shadow-max-ops" => {
                idx += 1;
                cfg.shadow.max_ops = parse_positive_usize(
                    require_val(&raw, idx, "--shadow-max-ops")?,
                    "--shadow-max-ops",
                )?;
            }
            "--shadow-max-bytes" => {
                idx += 1;
                cfg.shadow.max_bytes = parse_positive_usize(
                    require_val(&raw, idx, "--shadow-max-bytes")?,
                    "--shadow-max-bytes",
                )?;
            }
            "--shadow-timeout-ms" => {
                idx += 1;
                cfg.shadow.timeout_ms = parse_positive_u64(
                    require_val(&raw, idx, "--shadow-timeout-ms")?,
                    "--shadow-timeout-ms",
                )?;
            }
            "--shadow-catchup-interval-ms" => {
                idx += 1;
                cfg.shadow.catchup_interval_ms = parse_positive_u64(
                    require_val(&raw, idx, "--shadow-catchup-interval-ms")?,
                    "--shadow-catchup-interval-ms",
                )?;
            }
            "--shadow-max-backoff-ms" => {
                idx += 1;
                cfg.shadow.max_backoff_ms = parse_positive_u64(
                    require_val(&raw, idx, "--shadow-max-backoff-ms")?,
                    "--shadow-max-backoff-ms",
                )?;
            }
            "--cutover-hold-max-ops" => {
                idx += 1;
                let max_ops = require_val(&raw, idx, "--cutover-hold-max-ops")?
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| {
                        MembusError::InvalidArgument(
                            "--cutover-hold-max-ops must be a non-negative integer".to_owned(),
                        )
                    })?;
                cfg.cutover_hold.max_ops = max_ops;
                cfg.cutover_hold.enabled = max_ops > 0;
            }
            "--cutover-hold-max-bytes" => {
                idx += 1;
                cfg.cutover_hold.max_bytes = parse_positive_usize(
                    require_val(&raw, idx, "--cutover-hold-max-bytes")?,
                    "--cutover-hold-max-bytes",
                )?;
            }
            "--cutover-hold-timeout-ms" => {
                idx += 1;
                cfg.cutover_hold.timeout_ms = parse_positive_u64(
                    require_val(&raw, idx, "--cutover-hold-timeout-ms")?,
                    "--cutover-hold-timeout-ms",
                )?;
            }
            "--primary-timeout-ms" => {
                idx += 1;
                cfg.primary_timeout_ms = parse_positive_u64(
                    require_val(&raw, idx, "--primary-timeout-ms")?,
                    "--primary-timeout-ms",
                )?;
            }
            "--max-body-bytes" => {
                idx += 1;
                cfg.max_body_bytes = parse_positive_usize(
                    require_val(&raw, idx, "--max-body-bytes")?,
                    "--max-body-bytes",
                )?;
            }
            "--shutdown-drain-timeout-ms" => {
                idx += 1;
                cfg.shutdown_drain_timeout = Duration::from_millis(parse_positive_u64(
                    require_val(&raw, idx, "--shutdown-drain-timeout-ms")?,
                    "--shutdown-drain-timeout-ms",
                )?);
            }
            "--slot-a-tls-server-name" => {
                idx += 1;
                cfg.slot_a.tls_server_name =
                    opt_string(require_val(&raw, idx, "--slot-a-tls-server-name")?);
            }
            "--slot-b-tls-server-name" => {
                idx += 1;
                cfg.slot_b.tls_server_name =
                    opt_string(require_val(&raw, idx, "--slot-b-tls-server-name")?);
            }
            "--max-in-flight" => {
                idx += 1;
                cfg.max_in_flight = parse_positive_usize(
                    require_val(&raw, idx, "--max-in-flight")?,
                    "--max-in-flight",
                )?;
            }
            "--tls-terminated-by-proxy" => {
                cfg.tls_terminated_by_proxy = true;
            }
            "--allow-insecure-data-non-loopback" => {
                cfg.allow_insecure_data_non_loopback = true;
            }
            "--allow-insecure-admin-non-loopback" => {
                cfg.allow_insecure_admin_non_loopback = true;
            }
            "--allow-insecure-non-loopback" => {
                eprintln!(
                    "WARN: --allow-insecure-non-loopback is deprecated and applies only to the data listener; use --tls-terminated-by-proxy or --allow-insecure-data-non-loopback / --allow-insecure-admin-non-loopback"
                );
                cfg.allow_insecure_non_loopback = true;
                cfg.allow_insecure_data_non_loopback = true;
            }
            "--accept-unverified-cas" => {
                cfg.accept_unverified_cas = true;
            }
            other => {
                return Err(MembusError::InvalidArgument(format!(
                    "unknown option '{other}'\n\n{}",
                    router_usage_text()
                )));
            }
        }
        idx += 1;
    }

    if cfg.edge_gateway {
        cfg.shadow_enabled = false;
        cfg.primary_auto = false;
        cfg.initial_primary = SlotId::SlotA;
        if cfg.slot_a.url.trim().starts_with("https://") && cfg.slot_a.tls_ca_file.is_none() {
            let default_ca = PathBuf::from("/etc/latvor/tls/ca.crt");
            if default_ca.is_file() {
                cfg.slot_a.tls_ca_file = Some(default_ca);
            }
            let default_cert = PathBuf::from("/etc/latvor/tls/tls.crt");
            let default_key = PathBuf::from("/etc/latvor/tls/tls.key");
            if cfg.slot_a.tls_cert_file.is_none()
                && cfg.slot_a.tls_key_file.is_none()
                && default_cert.is_file()
                && default_key.is_file()
            {
                cfg.slot_a.tls_cert_file = Some(default_cert);
                cfg.slot_a.tls_key_file = Some(default_key);
            }
        }
    }

    if !slot_a_set && !cfg.shard_map.is_empty() {
        cfg.slot_a.url = cfg.shard_map[0].url.clone();
        slot_a_set = true;
        if !slot_b_set {
            cfg.edge_gateway = true;
            cfg.shadow_enabled = false;
            cfg.primary_auto = false;
            cfg.initial_primary = SlotId::SlotA;
        }
    }

    if !slot_a_set {
        return Err(MembusError::InvalidArgument(
            "missing required --slot-a-url <URL> (or --upstream-url / AB_SLOT_A_URL)".to_owned(),
        ));
    }
    if cfg.single_node && slot_b_set {
        return Err(MembusError::InvalidArgument(
            "--single-node does not accept a second upstream".to_owned(),
        ));
    }
    if !cfg.single_node && !cfg.edge_gateway && !slot_b_set {
        return Err(MembusError::InvalidArgument(
            "missing required --slot-b-url <URL> (or AB_SLOT_B_URL)".to_owned(),
        ));
    }

    validate_router_config(&cfg)?;
    Ok(RouterCliCommand::Run(Box::new(cfg)))
}

/// Validate structural configuration invariants and fail-closed bind security rules.
pub fn validate_router_config(cfg: &RouterConfig) -> Result<(), MembusError> {
    if cfg.single_node
        && (cfg.shadow_enabled
            || cfg.primary_auto
            || cfg.initial_primary != SlotId::SlotA
            || !cfg.cutover_hold.enabled
            || cfg.cutover_hold.max_ops == 0)
    {
        return Err(MembusError::InvalidArgument(
            "--single-node requires slot-a, --shadow-disabled and positive --cutover-hold-max-ops"
                .to_owned(),
        ));
    }
    if cfg.data_listen.port() != 0 && cfg.data_listen == cfg.admin_listen {
        return Err(MembusError::InvalidArgument(format!(
            "--data-listen and --admin-listen must use distinct addresses (both set to {})",
            cfg.data_listen
        )));
    }
    if cfg.shadow.max_ops == 0 {
        return Err(MembusError::InvalidArgument(
            "shadow max_ops must be greater than 0".to_owned(),
        ));
    }
    if cfg.shadow.max_bytes == 0 {
        return Err(MembusError::InvalidArgument(
            "shadow max_bytes must be greater than 0".to_owned(),
        ));
    }
    if cfg.shadow.timeout_ms == 0 {
        return Err(MembusError::InvalidArgument(
            "shadow timeout_ms must be greater than 0".to_owned(),
        ));
    }
    if cfg.shadow.catchup_interval_ms == 0 {
        return Err(MembusError::InvalidArgument(
            "shadow catchup_interval_ms must be greater than 0".to_owned(),
        ));
    }
    if cfg.shadow.max_backoff_ms == 0 {
        return Err(MembusError::InvalidArgument(
            "shadow max_backoff_ms must be greater than 0".to_owned(),
        ));
    }
    if cfg.primary_timeout_ms == 0 {
        return Err(MembusError::InvalidArgument(
            "primary_timeout_ms must be greater than 0".to_owned(),
        ));
    }
    if cfg.max_in_flight == 0 {
        return Err(MembusError::InvalidArgument(
            "max_in_flight must be greater than 0".to_owned(),
        ));
    }
    if cfg.coalesce_window_ms > MAX_COALESCE_WINDOW_MS {
        return Err(MembusError::InvalidArgument(format!(
            "--coalesce-window-ms ({}) must not exceed {MAX_COALESCE_WINDOW_MS} ms",
            cfg.coalesce_window_ms
        )));
    }
    if cfg.h2_lanes == 0 || cfg.h2_lanes > MAX_H2_LANES {
        return Err(MembusError::InvalidArgument(format!(
            "--h2-lanes ({}) must be within 1..={MAX_H2_LANES}",
            cfg.h2_lanes
        )));
    }
    if let Some(pipe) = &cfg.data_pipe {
        validate_pipe_name(pipe)?;
    }
    if let Some(uds) = &cfg.data_uds {
        validate_uds_path(uds)?;
    }
    validate_base_url_syntax("slot-a", &cfg.slot_a.url)?;
    if !cfg.edge_gateway {
        validate_base_url_syntax("slot-b", &cfg.slot_b.url)?;
    }
    if !cfg.single_node
        && !cfg.edge_gateway
        && normalize_url_for_equality(&cfg.slot_a.url)
            == normalize_url_for_equality(&cfg.slot_b.url)
    {
        return Err(MembusError::InvalidArgument(format!(
            "--slot-a-url and --slot-b-url must target distinct endpoints (both set to '{}')",
            cfg.slot_a.url
        )));
    }
    if !cfg.edge_gateway || cfg.slot_a.tls_ca_file.is_some() || !cfg.slot_a.url.trim().starts_with("https://") {
        validate_tls_pair("slot-a", &cfg.slot_a)?;
    }
    if !cfg.edge_gateway {
        validate_tls_pair("slot-b", &cfg.slot_b)?;
    }
    validate_router_bind_security(cfg)
}

/// Fail-closed bind guard matching the resident security rule:
/// - Non-loopback admin listener ALWAYS requires `--admin-token-file` (no override lifts it)
///   AND requires `--tls-terminated-by-proxy` or `--allow-insecure-admin-non-loopback`.
/// - Non-loopback data listener requires upstream slot auth plus `--tls-terminated-by-proxy`,
///   or `--allow-insecure-data-non-loopback` (or deprecated `--allow-insecure-non-loopback`).
pub fn validate_router_bind_security(cfg: &RouterConfig) -> Result<(), MembusError> {
    let admin_auth = cfg.has_admin_auth_configured();
    let slots_auth = cfg.slot_a.has_auth_configured()
        && (cfg.single_node || cfg.edge_gateway || cfg.slot_b.has_auth_configured());
    let allow_data_insecure =
        cfg.allow_insecure_data_non_loopback || cfg.allow_insecure_non_loopback;

    if !cfg.data_listen.ip().is_loopback() {
        if !slots_auth && !allow_data_insecure {
            return Err(MembusError::InvalidArgument(format!(
                "refusing to bind data listener on non-loopback address {} without upstream slot auth tokens configured; provide --slot-a-token-file and --slot-b-token-file or pass --allow-insecure-data-non-loopback",
                cfg.data_listen
            )));
        }
        if !cfg.tls_terminated_by_proxy && !allow_data_insecure {
            return Err(MembusError::InvalidArgument(format!(
                "refusing to bind plain-HTTP data listener on non-loopback address {} without TLS termination assertion; pass --tls-terminated-by-proxy or --allow-insecure-data-non-loopback",
                cfg.data_listen
            )));
        }
    }

    if !cfg.admin_listen.ip().is_loopback() {
        if !admin_auth {
            return Err(MembusError::InvalidArgument(format!(
                "refusing to bind admin listener on non-loopback address {} without --admin-token-file configured (unconditional requirement)",
                cfg.admin_listen
            )));
        }
        if !cfg.tls_terminated_by_proxy && !cfg.allow_insecure_admin_non_loopback {
            return Err(MembusError::InvalidArgument(format!(
                "refusing to bind plain-HTTP admin listener on non-loopback address {} without TLS termination assertion; pass --tls-terminated-by-proxy or --allow-insecure-admin-non-loopback",
                cfg.admin_listen
            )));
        }
    }

    Ok(())
}

/// Read and trim a bearer token secret from disk, failing closed on missing or empty files.
fn parse_primary_setting(raw: &str, cfg: &mut RouterConfig) -> Result<(), MembusError> {
    if raw.trim().eq_ignore_ascii_case("auto") {
        cfg.primary_auto = true;
        return Ok(());
    }
    cfg.initial_primary = SlotId::parse(raw)?;
    cfg.primary_auto = false;
    Ok(())
}

fn validate_base_url_syntax(label: &str, url: &str) -> Result<(), MembusError> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(MembusError::InvalidArgument(format!(
            "--{label}-url '{url}' must start with http:// or https://"
        )));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(MembusError::InvalidArgument(format!(
            "--{label}-url '{url}' must not contain query ('?') or fragment ('#') components"
        )));
    }
    Ok(())
}

fn normalize_url_for_equality(url: &str) -> String {
    url.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn validate_tls_pair(label: &str, ep: &SlotEndpointConfig) -> Result<(), MembusError> {
    if ep.tls_cert_file.is_some() != ep.tls_key_file.is_some() {
        return Err(MembusError::InvalidArgument(format!(
            "--{label}-tls-cert and --{label}-tls-key must both be provided together"
        )));
    }
    let trimmed = ep.url.trim();
    let is_https = trimmed.starts_with("https://");
    let has_any_tls = ep.tls_ca_file.is_some()
        || ep.tls_cert_file.is_some()
        || ep.tls_key_file.is_some()
        || ep.tls_server_name.is_some();
    if !is_https && has_any_tls {
        return Err(MembusError::InvalidArgument(format!(
            "--{label}-url '{}' uses http://; refusing TLS options on a plaintext slot",
            ep.url
        )));
    }
    if is_https && ep.tls_ca_file.is_none() {
        return Err(MembusError::InvalidArgument(format!(
            "HTTPS upstream for {label} ('{}') requires --{label}-tls-ca <PATH>",
            ep.url
        )));
    }
    Ok(())
}

fn apply_env_defaults<F>(
    cfg: &mut RouterConfig,
    slot_a_set: &mut bool,
    slot_b_set: &mut bool,
    get_env: &F,
) -> Result<(), MembusError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(v) = get_env("AB_DATA_LISTEN") {
        if !v.trim().is_empty() {
            cfg.data_listen = parse_addr(v.trim(), "AB_DATA_LISTEN")?;
        }
    }
    if let Some(v) = get_env("AB_DATA_PIPE") {
        cfg.data_pipe = opt_string(&v);
    }
    if let Some(v) = get_env("AB_DATA_UDS") {
        cfg.data_uds = opt_path(&v);
    }
    if let Some(v) = get_env("AB_SHARD_MAP") {
        if !v.trim().is_empty() {
            cfg.shard_map.extend(parse_shard_map_entries(v.trim())?);
        }
    }
    if let Some(v) = get_env("AB_COALESCE_ENABLED") {
        if !v.trim().is_empty() {
            cfg.coalesce_enabled = parse_bool_flag(v.trim(), "AB_COALESCE_ENABLED")?;
        }
    }
    if let Some(v) = get_env("AB_COALESCE_WINDOW_MS") {
        if !v.trim().is_empty() {
            cfg.coalesce_window_ms = v.trim().parse::<u64>().map_err(|_| {
                MembusError::InvalidArgument(
                    "AB_COALESCE_WINDOW_MS must be a non-negative integer".to_owned(),
                )
            })?;
        }
    }
    if let Some(v) = get_env("LATVOR_COALESCE_WINDOW_MS") {
        if !v.trim().is_empty() {
            cfg.coalesce_window_ms = v.trim().parse::<u64>().map_err(|_| {
                MembusError::InvalidArgument(
                    "LATVOR_COALESCE_WINDOW_MS must be a non-negative integer".to_owned(),
                )
            })?;
        }
    }
    if let Some(v) = get_env("LATVOR_H2_LANES") {
        if !v.trim().is_empty() {
            cfg.h2_lanes = parse_positive_usize(v.trim(), "LATVOR_H2_LANES")?;
        }
    }
    if let Some(v) = get_env("LATVOR_CALLER_AUTH_PASSTHROUGH") {
        if !v.trim().is_empty() {
            cfg.caller_auth_passthrough =
                parse_bool_flag(v.trim(), "LATVOR_CALLER_AUTH_PASSTHROUGH")?;
        }
    }
    if let Some(v) = get_env("LATVOR_REJECT_CROSS_SHARD_TX") {
        if !v.trim().is_empty() {
            cfg.reject_cross_shard_tx =
                parse_bool_flag(v.trim(), "LATVOR_REJECT_CROSS_SHARD_TX")?;
        }
    }
    if let Some(v) = get_env("AB_ADMIN_LISTEN") {
        if !v.trim().is_empty() {
            cfg.admin_listen = parse_addr(v.trim(), "AB_ADMIN_LISTEN")?;
        }
    }
    if let Some(v) = get_env("AB_SLOT_A_URL") {
        if !v.trim().is_empty() {
            cfg.slot_a.url = v.trim().to_owned();
            *slot_a_set = true;
        }
    }
    if let Some(v) = get_env("AB_UPSTREAM_URL") {
        if !v.trim().is_empty() {
            cfg.slot_a.url = v.trim().to_owned();
            *slot_a_set = true;
        }
    }
    if let Some(v) = get_env("AB_EDGE_GATEWAY") {
        if !v.trim().is_empty() {
            cfg.edge_gateway = parse_bool_flag(v.trim(), "AB_EDGE_GATEWAY")?;
        }
    }
    if let Some(v) = get_env("AB_SLOT_B_URL") {
        if !v.trim().is_empty() {
            cfg.slot_b.url = v.trim().to_owned();
            *slot_b_set = true;
        }
    }
    if let Some(v) = get_env("AB_PRIMARY_SLOT") {
        if !v.trim().is_empty() {
            parse_primary_setting(v.trim(), cfg)?;
        }
    }
    if let Some(v) = get_env("AB_SHADOW_ENABLED") {
        if !v.trim().is_empty() {
            cfg.shadow_enabled = parse_bool_flag(v.trim(), "AB_SHADOW_ENABLED")?;
        }
    }
    if let Some(v) = get_env("AB_SLOT_A_TOKEN_FILE") {
        cfg.slot_a.token_file = opt_path(&v);
    }
    if let Some(v) = get_env("AB_SLOT_B_TOKEN_FILE") {
        cfg.slot_b.token_file = opt_path(&v);
    }
    if let Some(v) = get_env("AB_ADMIN_TOKEN_FILE") {
        cfg.admin_token_file = opt_path(&v);
    }
    if let Some(v) = get_env("AB_SHADOW_MAX_QUEUE_OPS") {
        if !v.trim().is_empty() {
            cfg.shadow.max_ops = parse_positive_usize(v.trim(), "AB_SHADOW_MAX_QUEUE_OPS")?;
        }
    }
    if let Some(v) = get_env("AB_SHADOW_MAX_QUEUE_BYTES") {
        if !v.trim().is_empty() {
            cfg.shadow.max_bytes = parse_positive_usize(v.trim(), "AB_SHADOW_MAX_QUEUE_BYTES")?;
        }
    }
    if let Some(v) = get_env("AB_SHADOW_TIMEOUT_MS") {
        if !v.trim().is_empty() {
            cfg.shadow.timeout_ms = parse_positive_u64(v.trim(), "AB_SHADOW_TIMEOUT_MS")?;
        }
    }
    if let Some(v) = get_env("AB_SHADOW_CATCHUP_INTERVAL_MS") {
        if !v.trim().is_empty() {
            cfg.shadow.catchup_interval_ms =
                parse_positive_u64(v.trim(), "AB_SHADOW_CATCHUP_INTERVAL_MS")?;
        }
    }
    if let Some(v) = get_env("AB_SHADOW_MAX_BACKOFF_MS") {
        if !v.trim().is_empty() {
            cfg.shadow.max_backoff_ms = parse_positive_u64(v.trim(), "AB_SHADOW_MAX_BACKOFF_MS")?;
        }
    }
    if let Some(v) = get_env("AB_PRIMARY_TIMEOUT_MS") {
        if !v.trim().is_empty() {
            cfg.primary_timeout_ms = parse_positive_u64(v.trim(), "AB_PRIMARY_TIMEOUT_MS")?;
        }
    }
    if let Some(v) = get_env("AB_MAX_BODY_BYTES") {
        if !v.trim().is_empty() {
            cfg.max_body_bytes = parse_positive_usize(v.trim(), "AB_MAX_BODY_BYTES")?;
        }
    }
    if let Some(v) = get_env("AB_SHUTDOWN_DRAIN_TIMEOUT_MS") {
        if !v.trim().is_empty() {
            cfg.shutdown_drain_timeout = Duration::from_millis(parse_positive_u64(
                v.trim(),
                "AB_SHUTDOWN_DRAIN_TIMEOUT_MS",
            )?);
        }
    }
    if let Some(v) = get_env("AB_MAX_IN_FLIGHT") {
        if !v.trim().is_empty() {
            cfg.max_in_flight = parse_positive_usize(v.trim(), "AB_MAX_IN_FLIGHT")?;
        }
    }
    if let Some(v) = get_env("AB_SLOT_A_TLS_SERVER_NAME") {
        cfg.slot_a.tls_server_name = opt_string(&v);
    }
    if let Some(v) = get_env("AB_SLOT_B_TLS_SERVER_NAME") {
        cfg.slot_b.tls_server_name = opt_string(&v);
    }
    if let Some(v) = get_env("AB_ACCEPT_UNVERIFIED_CAS") {
        if !v.trim().is_empty() {
            cfg.accept_unverified_cas = parse_bool_flag(v.trim(), "AB_ACCEPT_UNVERIFIED_CAS")?;
        }
    }
    if let Some(v) = get_env("AB_TLS_TERMINATED_BY_PROXY") {
        if !v.trim().is_empty() {
            cfg.tls_terminated_by_proxy = parse_bool_flag(v.trim(), "AB_TLS_TERMINATED_BY_PROXY")?;
        }
    }
    if let Some(v) = get_env("AB_ALLOW_INSECURE_DATA_NON_LOOPBACK") {
        if !v.trim().is_empty() {
            cfg.allow_insecure_data_non_loopback =
                parse_bool_flag(v.trim(), "AB_ALLOW_INSECURE_DATA_NON_LOOPBACK")?;
        }
    }
    if let Some(v) = get_env("AB_ALLOW_INSECURE_ADMIN_NON_LOOPBACK") {
        if !v.trim().is_empty() {
            cfg.allow_insecure_admin_non_loopback =
                parse_bool_flag(v.trim(), "AB_ALLOW_INSECURE_ADMIN_NON_LOOPBACK")?;
        }
    }
    if let Some(v) = get_env("AB_ALLOW_INSECURE_NON_LOOPBACK") {
        if !v.trim().is_empty() {
            let legacy = parse_bool_flag(v.trim(), "AB_ALLOW_INSECURE_NON_LOOPBACK")?;
            cfg.allow_insecure_non_loopback = legacy;
            if legacy {
                eprintln!(
                    "WARN: AB_ALLOW_INSECURE_NON_LOOPBACK is deprecated and applies only to the data listener"
                );
                cfg.allow_insecure_data_non_loopback = true;
            }
        }
    }
    Ok(())
}

fn opt_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn opt_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn require_val<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, MembusError> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| MembusError::InvalidArgument(format!("missing value for {flag}")))
}

fn parse_addr(raw: &str, flag: &str) -> Result<SocketAddr, MembusError> {
    raw.parse::<SocketAddr>().map_err(|err| {
        MembusError::InvalidArgument(format!("invalid {flag} socket address '{raw}': {err}"))
    })
}

fn parse_positive_usize(raw: &str, flag: &str) -> Result<usize, MembusError> {
    let parsed = raw.parse::<usize>().map_err(|err| {
        MembusError::InvalidArgument(format!("invalid {flag} value '{raw}': {err}"))
    })?;
    if parsed == 0 {
        return Err(MembusError::InvalidArgument(format!(
            "{flag} must be greater than 0"
        )));
    }
    Ok(parsed)
}

fn parse_positive_u64(raw: &str, flag: &str) -> Result<u64, MembusError> {
    let parsed = raw.parse::<u64>().map_err(|err| {
        MembusError::InvalidArgument(format!("invalid {flag} value '{raw}': {err}"))
    })?;
    if parsed == 0 {
        return Err(MembusError::InvalidArgument(format!(
            "{flag} must be greater than 0"
        )));
    }
    Ok(parsed)
}

fn parse_bool_flag(raw: &str, flag: &str) -> Result<bool, MembusError> {
    if raw.eq_ignore_ascii_case("true") || raw == "1" || raw.eq_ignore_ascii_case("yes") {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("false") || raw == "0" || raw.eq_ignore_ascii_case("no") {
        Ok(false)
    } else {
        Err(MembusError::InvalidArgument(format!(
            "invalid boolean value '{raw}' for {flag} (expected true or false)"
        )))
    }
}

#[cfg(test)]
mod single_node_tests {
    use super::*;

    #[test]
    fn one_active_upstream_with_a_bounded_hold() {
        let options = [
            "--single-node",
            "--slot-a-url",
            "http://127.0.0.1:8088",
            "--shadow-disabled",
            "--cutover-hold-max-ops",
            "16",
        ];
        let RouterCliCommand::Run(cfg) = parse_router_args(options).unwrap() else {
            panic!("expected a running configuration");
        };
        assert!(cfg.single_node && cfg.cutover_hold.enabled && !cfg.shadow_enabled);
        for pair in [
            ["--slot-b-url", "http://127.0.0.1:8089"],
            ["--primary", "auto"],
            ["--primary", "slot-b"],
            ["--shadow-enabled", "true"],
            ["--cutover-hold-max-ops", "0"],
        ] {
            assert!(parse_router_args(options.into_iter().chain(pair)).is_err());
        }
    }

    #[test]
    fn edge_gateway_and_json_shard_map_parse_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "membus-shard-map-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let map_path = dir.join("shard-map.json");
        std::fs::write(
            &map_path,
            r#"{"shards":[{"prefix":"repo-","url":"http://127.0.0.1:19101"},{"prefix":"task-","url":"http://127.0.0.1:19102"}]}"#,
        )
        .unwrap();

        let RouterCliCommand::Run(edge_cfg) = parse_router_args([
            "--edge-gateway",
            "--upstream-url",
            "http://127.0.0.1:18080",
            "--admin-listen",
            "127.0.0.1:18422",
        ])
        .unwrap() else {
            panic!("expected edge gateway config");
        };
        assert!(edge_cfg.edge_gateway);
        assert!(!edge_cfg.shadow_enabled);
        assert_eq!(edge_cfg.slot_a.url, "http://127.0.0.1:18080");

        let RouterCliCommand::Run(shard_cfg) = parse_router_args([
            "--data-listen",
            "127.0.0.1:18080",
            "--admin-listen",
            "127.0.0.1:18081",
            "--shard-map",
            map_path.to_str().unwrap(),
        ])
        .unwrap() else {
            panic!("expected shard-map config");
        };
        assert_eq!(shard_cfg.shard_map.len(), 2);
        assert_eq!(shard_cfg.shard_map[0].prefix, "repo-");
        assert_eq!(shard_cfg.shard_map[1].prefix, "task-");

        let _ = std::fs::remove_file(&map_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn latvor_env_vars_parse_validate_and_yield_to_cli_flags() {
        let base_args = [
            "--edge-gateway",
            "--upstream-url",
            "http://127.0.0.1:18080",
            "--admin-listen",
            "127.0.0.1:18422",
        ];

        // 1. Safe defaults when unset.
        let RouterCliCommand::Run(defaults) =
            parse_router_args_with_env(base_args, |_| None).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(defaults.h2_lanes, DEFAULT_H2_LANES);
        assert_eq!(defaults.coalesce_window_ms, DEFAULT_COALESCE_WINDOW_MS);
        assert!(defaults.caller_auth_passthrough);
        assert!(defaults.reject_cross_shard_tx);

        // 2. All 4 LATVOR_* env vars parsed when set.
        let env_map = |k: &str| match k {
            "LATVOR_H2_LANES" => Some("16".to_owned()),
            "LATVOR_COALESCE_WINDOW_MS" => Some("25".to_owned()),
            "LATVOR_CALLER_AUTH_PASSTHROUGH" => Some("false".to_owned()),
            "LATVOR_REJECT_CROSS_SHARD_TX" => Some("false".to_owned()),
            _ => None,
        };
        let RouterCliCommand::Run(from_env) =
            parse_router_args_with_env(base_args, env_map).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(from_env.h2_lanes, 16);
        assert_eq!(from_env.coalesce_window_ms, 25);
        assert!(!from_env.caller_auth_passthrough);
        assert!(!from_env.reject_cross_shard_tx);

        // 3. CLI flags take precedence over LATVOR_* env vars.
        let cli_override_args = [
            "--edge-gateway",
            "--upstream-url",
            "http://127.0.0.1:18080",
            "--admin-listen",
            "127.0.0.1:18422",
            "--h2-lanes",
            "4",
            "--coalesce-window-ms",
            "5",
            "--caller-auth-passthrough=true",
            "--reject-cross-shard-tx=true",
        ];
        let RouterCliCommand::Run(from_cli) =
            parse_router_args_with_env(cli_override_args, env_map).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(from_cli.h2_lanes, 4);
        assert_eq!(from_cli.coalesce_window_ms, 5);
        assert!(from_cli.caller_auth_passthrough);
        assert!(from_cli.reject_cross_shard_tx);

        // 4. Invalid env var values fail closed.
        for (bad_k, bad_v) in [
            ("LATVOR_H2_LANES", "0"),
            ("LATVOR_H2_LANES", "999"),
            ("LATVOR_H2_LANES", "abc"),
            ("LATVOR_COALESCE_WINDOW_MS", "51"),
            ("LATVOR_COALESCE_WINDOW_MS", "-1"),
            ("LATVOR_CALLER_AUTH_PASSTHROUGH", "maybe"),
            ("LATVOR_REJECT_CROSS_SHARD_TX", "nope"),
        ] {
            let err = parse_router_args_with_env(base_args, |k| {
                (k == bad_k).then(|| bad_v.to_owned())
            });
            assert!(err.is_err(), "expected error for {bad_k}={bad_v}");
        }
    }
}
