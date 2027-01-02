use std::net::SocketAddr;
use std::path::PathBuf;

use super::{require_arg, serve_usage_text, Command, ServeArgs};
use crate::storage::StorageTierConfig;
use crate::types::{MembusError, SlotRole};

pub(super) fn parse_serve(args: &[String]) -> Result<Command, MembusError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(Command::Help(serve_usage_text()));
    }

    let mut options = ServeOptions::default();
    let mut index = 0;
    while index < args.len() {
        options.parse_option(args, &mut index)?;
        index += 1;
    }

    options
        .finish()
        .map(|config| Command::Serve(Box::new(config)))
}

#[derive(Default)]
struct ServeOptions {
    data_dir: Option<PathBuf>,
    cold_blob_root: Option<PathBuf>,
    os_cache_root: Option<PathBuf>,
    os_max_iops: Option<u32>,
    os_max_inflight: Option<usize>,
    os_busy_cutoff_pct: Option<u32>,
    listeners: ServeListeners,
    auth_config: Option<PathBuf>,
    checkpoint_root: Option<PathBuf>,
    max_in_flight_ops: Option<usize>,
    max_in_flight_bytes: Option<usize>,
    max_in_flight_per_conn: Option<usize>,
    max_http_in_flight: Option<usize>,
    strict_request_fields: bool,
    graph_owner_factoring: bool,
    max_active_streams: Option<usize>,
    max_active_snapshots: Option<usize>,
    max_cut_pins: Option<usize>,
    query_timeout_ms: Option<u64>,
    allow_insecure_non_loopback: bool,
    public_health_probe: bool,
    slot_role: Option<SlotRole>,
    node_id: Option<String>,
    allow_plaintext_mesh: bool,
    mesh_node_id: Option<String>,
    mesh_cluster: Option<String>,
    mesh_listen: Vec<String>,
    mesh_connect: Vec<String>,
}

impl ServeOptions {
    fn parse_option(&mut self, args: &[String], index: &mut usize) -> Result<(), MembusError> {
        let flag = args[*index].as_str();
        let mut value = || {
            *index += 1;
            require_arg(args, *index, flag)
        };

        match flag {
            "--data-dir" => self.data_dir = Some(PathBuf::from(value()?)),
            "--cold-blob-root" => self.cold_blob_root = Some(PathBuf::from(value()?)),
            "--os-cache-root" => self.os_cache_root = Some(PathBuf::from(value()?)),
            "--os-max-iops" => self.os_max_iops = Some(parse_u32(value()?, flag)?),
            "--os-max-inflight" => self.os_max_inflight = Some(parse_usize(value()?, flag)?),
            "--os-busy-cutoff-pct" => self.os_busy_cutoff_pct = Some(parse_u32(value()?, flag)?),
            "--tcp" => self.listeners.tcp = Some(parse_address(value()?, flag)?),
            "--pipe" => self.listeners.pipe = Some(value()?.to_owned()),
            "--http-listen" => self.listeners.http = Some(parse_address(value()?, flag)?),
            "--tls-cert" => self.listeners.tcp_tls.cert = Some(PathBuf::from(value()?)),
            "--tls-key" => self.listeners.tcp_tls.key = Some(PathBuf::from(value()?)),
            "--tls-client-ca" => self.listeners.tcp_tls.client_ca = Some(PathBuf::from(value()?)),
            "--http-tls-cert" => self.listeners.http_tls.cert = Some(PathBuf::from(value()?)),
            "--http-tls-key" => self.listeners.http_tls.key = Some(PathBuf::from(value()?)),
            "--http-tls-client-ca" => {
                self.listeners.http_tls.client_ca = Some(PathBuf::from(value()?));
            }
            "--auth-config" => self.auth_config = Some(PathBuf::from(value()?)),
            "--checkpoint-root" => self.checkpoint_root = Some(PathBuf::from(value()?)),
            "--max-in-flight-ops" => self.max_in_flight_ops = Some(parse_usize(value()?, flag)?),
            "--max-in-flight-bytes" => {
                self.max_in_flight_bytes = Some(parse_usize(value()?, flag)?)
            }
            "--max-in-flight-per-conn" => {
                self.max_in_flight_per_conn = Some(parse_usize(value()?, flag)?);
            }
            "--max-http-in-flight" => self.max_http_in_flight = Some(parse_usize(value()?, flag)?),
            "--strict-request-fields" => self.strict_request_fields = true,
            "--graph-owner-factoring" => self.graph_owner_factoring = true,
            "--max-active-streams" => self.max_active_streams = Some(parse_usize(value()?, flag)?),
            "--max-active-snapshots" => {
                self.max_active_snapshots = Some(parse_usize(value()?, flag)?);
            }
            "--max-cut-pins" => {
                self.max_cut_pins = Some(parse_usize(value()?, flag)?);
            }
            "--query-timeout-ms" => self.query_timeout_ms = Some(parse_u64(value()?, flag)?),
            "--allow-insecure-non-loopback" => self.allow_insecure_non_loopback = true,
            "--public-health-probe" => self.public_health_probe = true,
            "--slot-role" => self.slot_role = Some(SlotRole::parse(value()?)?),
            "--node-id" => self.node_id = Some(value()?.to_owned()),
            "--allow-plaintext-mesh" => self.allow_plaintext_mesh = true,
            "--mesh-node-id" => self.mesh_node_id = Some(value()?.to_owned()),
            "--mesh-cluster" => self.mesh_cluster = Some(value()?.to_owned()),
            "--mesh-listen" => self.mesh_listen.push(value()?.to_owned()),
            "--mesh-connect" => self.mesh_connect.push(value()?.to_owned()),
            other => {
                return Err(MembusError::InvalidArgument(format!(
                    "unexpected serve option '{other}'"
                )));
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<ServeArgs, MembusError> {
        let data_dir = self.data_dir.ok_or_else(|| {
            MembusError::InvalidArgument("serve requires --data-dir <PATH>".to_owned())
        })?;
        self.listeners.validate()?;
        if self.mesh_node_id.is_none()
            && (self.allow_plaintext_mesh
                || !self.mesh_listen.is_empty()
                || !self.mesh_connect.is_empty()
                || self.mesh_cluster.is_some())
        {
            return Err(MembusError::InvalidArgument(
                "--allow-plaintext-mesh, --mesh-listen, --mesh-connect, and --mesh-cluster require --mesh-node-id <ID>"
                    .to_owned(),
            ));
        }
        if let (Some(node_id), Some(mesh_node_id)) = (&self.node_id, &self.mesh_node_id) {
            if node_id != mesh_node_id {
                return Err(MembusError::InvalidArgument(format!(
                    "--node-id '{node_id}' and --mesh-node-id '{mesh_node_id}' must match when both are specified"
                )));
            }
        }
        #[cfg(not(windows))]
        if self.os_cache_root.is_some() {
            return Err(MembusError::InvalidArgument(
                "--os-cache-root requires Windows OS cache pressure sampling".to_owned(),
            ));
        }
        if self.os_cache_root.is_none()
            && (self.os_max_iops.is_some()
                || self.os_max_inflight.is_some()
                || self.os_busy_cutoff_pct.is_some())
        {
            return Err(MembusError::InvalidArgument(
                "OS cache limits require --os-cache-root".into(),
            ));
        }
        let storage_tiers = if self.cold_blob_root.is_some() || self.os_cache_root.is_some() {
            let mut tiers = StorageTierConfig::new(data_dir.clone());
            tiers.cold_blob_root = self.cold_blob_root;
            tiers.os_cache_root = self.os_cache_root;
            if let Some(v) = self.os_max_iops {
                tiers.max_iops = v;
            }
            if let Some(v) = self.os_max_inflight {
                tiers.max_inflight = v;
            }
            if let Some(v) = self.os_busy_cutoff_pct {
                tiers.disk_busy_cutoff_pct = v;
            }
            tiers.validate()?;
            Some(tiers)
        } else {
            None
        };

        let ServeListeners {
            tcp,
            pipe,
            http,
            tcp_tls,
            http_tls,
        } = self.listeners;
        Ok(ServeArgs {
            data_dir,
            storage_tiers,
            tcp,
            pipe,
            http_listen: http,
            tls_cert: tcp_tls.cert,
            tls_key: tcp_tls.key,
            tls_client_ca: tcp_tls.client_ca,
            http_tls_cert: http_tls.cert,
            http_tls_key: http_tls.key,
            http_tls_client_ca: http_tls.client_ca,
            auth_config: self.auth_config,
            checkpoint_root: self.checkpoint_root,
            max_in_flight_ops: self.max_in_flight_ops,
            max_in_flight_bytes: self.max_in_flight_bytes,
            max_in_flight_per_conn: self.max_in_flight_per_conn,
            max_http_in_flight: self.max_http_in_flight,
            strict_request_fields: self.strict_request_fields,
            graph_owner_factoring: self.graph_owner_factoring,
            max_active_streams: self.max_active_streams,
            max_active_snapshots: self.max_active_snapshots,
            max_cut_pins: self.max_cut_pins,
            query_timeout_ms: self.query_timeout_ms,
            allow_insecure_non_loopback: self.allow_insecure_non_loopback,
            public_health_probe: self.public_health_probe,
            slot_role: self.slot_role.unwrap_or(SlotRole::Active),
            node_id: self.node_id,
            allow_plaintext_mesh: self.allow_plaintext_mesh,
            mesh_node_id: self.mesh_node_id,
            mesh_cluster: self.mesh_cluster,
            mesh_listen: self.mesh_listen,
            mesh_connect: self.mesh_connect,
        })
    }
}

#[derive(Default)]
struct ServeListeners {
    tcp: Option<SocketAddr>,
    pipe: Option<String>,
    http: Option<SocketAddr>,
    tcp_tls: ServeTlsOptions,
    http_tls: ServeTlsOptions,
}

impl ServeListeners {
    fn validate(&self) -> Result<(), MembusError> {
        if self.tcp.is_none() && self.pipe.is_none() && self.http.is_none() {
            return Err(MembusError::InvalidArgument(
                "serve requires at least one of --tcp <ADDR>, --pipe <NAME>, or --http-listen <ADDR>"
                    .to_owned(),
            ));
        }
        self.tcp_tls.validate("", "--tcp", self.tcp.is_some())?;
        self.http_tls
            .validate("http-", "--http-listen", self.http.is_some())
    }
}

#[derive(Default)]
struct ServeTlsOptions {
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    client_ca: Option<PathBuf>,
}

impl ServeTlsOptions {
    fn validate(
        &self,
        prefix: &str,
        listener_flag: &str,
        has_listener: bool,
    ) -> Result<(), MembusError> {
        if self.cert.is_some() != self.key.is_some() {
            return Err(MembusError::InvalidArgument(format!(
                "--{prefix}tls-cert and --{prefix}tls-key must both be specified together"
            )));
        }
        if self.client_ca.is_some() && self.cert.is_none() {
            return Err(MembusError::InvalidArgument(format!(
                "--{prefix}tls-client-ca requires --{prefix}tls-cert and --{prefix}tls-key"
            )));
        }
        if self.cert.is_some() && !has_listener {
            return Err(MembusError::InvalidArgument(format!(
                "--{prefix}tls-cert/--{prefix}tls-key requires {listener_flag} <ADDR>"
            )));
        }
        Ok(())
    }
}

fn parse_address(value: &str, flag: &str) -> Result<SocketAddr, MembusError> {
    value.parse().map_err(|err| {
        MembusError::InvalidArgument(format!("invalid {flag} address '{value}': {err}"))
    })
}

fn parse_usize(val: &str, flag: &str) -> Result<usize, MembusError> {
    val.parse::<usize>().map_err(|err| {
        MembusError::InvalidArgument(format!("invalid integer for {flag} ('{val}'): {err}"))
    })
}

fn parse_u64(val: &str, flag: &str) -> Result<u64, MembusError> {
    val.parse::<u64>().map_err(|err| {
        MembusError::InvalidArgument(format!("invalid integer for {flag} ('{val}'): {err}"))
    })
}

fn parse_u32(val: &str, flag: &str) -> Result<u32, MembusError> {
    val.parse::<u32>().map_err(|err| {
        MembusError::InvalidArgument(format!("invalid integer for {flag} ('{val}'): {err}"))
    })
}
