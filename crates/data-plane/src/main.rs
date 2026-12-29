#[cfg(test)]
use anyhow::bail;
use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
#[cfg(test)]
use mtevil_egress::{apply_cooldown_jitter_ms, compute_egress_cooldown_unclamped_ms};
#[cfg(test)]
use mtevil_guard::replay::Decision;
use mtevil_guard::replay::{self, ReplayCache};
use mtevil_proto as wire;
#[cfg(test)]
use mtevil_proto::AesCtr;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore},
    time::{timeout, Instant},
};
use zeroize::Zeroizing;

mod config;
use config::{Config, EgressStrategy, NamedSecret, Role};
mod telemetry;
use serde_json::json;

mod access;
mod admission;
mod alerts;
#[cfg(test)]
mod alloc_profile;
mod background;
mod connect;
mod cover;
mod egress_health;
mod egress_server;
mod flow;
mod history;
mod host_health;
#[cfg(target_os = "linux")]
mod hot_upgrade;
mod me;
mod multipath;
mod private_file;
mod relay;
mod serve;
mod smart;
#[cfg(unix)]
mod watchdog;
mod ws_egress;

use access::{access_lock, AccessCandidate, AccessSnapshot};
use alerts::*;
use background::{
    default_runtime_stats_path, spawn_stats_writer, spawn_users_reloader, RUNTIME_SHUTDOWN_TIMEOUT,
    RUNTIME_STATS_DEFAULT_PATH, RUNTIME_STATS_LEGACY_PATH, RUNTIME_STATS_WRITE_PERIOD,
};
use connect::*;
use cover::*;
use egress_health::*;
use egress_server::*;
use relay::*;
use serve::*;
use ws_egress::*;

const BUILD_VERSION: &str = match option_env!("MTEVIL_BUILD_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser)]
#[command(name = "mtevil", version = BUILD_VERSION, about = "Experimental MTProto Direct proxy")]
struct Args {
    // Docker entrypoint only. One-shot commands must run in this process.
    #[cfg(unix)]
    #[arg(long, hide = true)]
    supervise: bool,
    /// Keep a stable Linux supervisor. USR2 upgrades workers in place.
    #[cfg(target_os = "linux")]
    #[arg(long, requires = "config", conflicts_with = "supervise")]
    hot_upgrade: bool,
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true, requires = "config", conflicts_with_all = ["hot_upgrade", "supervise"])]
    hot_worker_v1: bool,
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true, requires = "config", conflicts_with_all = ["hot_upgrade", "supervise", "hot_worker_v1"])]
    hot_worker_v2: bool,
    #[command(subcommand)]
    command: Option<Action>,
    #[arg(long, conflicts_with_all=["listen","secret_file","users_file","replay_file","sni","cover","dc","egress_upstreams","egress_strategy","egress_token_file","egress_ws_path","egress_ws_pool_size","egress_tls_ca_file","role","enable_dd","proxy_protocol","proxy_protocol_allow_from","max_connections","client_hello_timeout_secs","handshake_timeout_secs","idle_timeout_secs","drain_timeout_secs","fake_tls_cert_bytes","fake_tls_cert_jitter","flight_shaping","client_mss","client_mss_bulk","egress_cooldown_base_ms","egress_cooldown_max_ms","egress_probe_interval_secs","egress_probe_degraded_interval_secs","egress_hedge_ms","egress_accept_legacy","egress_use_mtv3","egress_allow_from","egress_max_failed_per_ip","dc_media_override","dc_probe_interval_secs","cover_dns_ttl_secs","diagnostics","metrics_listen"])]
    config: Option<PathBuf>,
    #[arg(long)]
    check_config: bool,
    #[arg(long)]
    role: Option<Role>,
    #[arg(long)]
    listen: Option<SocketAddr>,
    #[arg(long)]
    secret_file: Option<PathBuf>,
    #[arg(long)]
    users_file: Option<PathBuf>,
    #[arg(long)]
    replay_file: Option<PathBuf>,
    #[arg(long)]
    sni: Option<String>,
    #[arg(long)]
    cover: Option<String>,
    #[arg(long)]
    dc: Vec<String>,
    #[arg(long)]
    egress_upstreams: Vec<EgressEndpoint>,
    #[arg(long)]
    egress_strategy: Option<EgressStrategy>,
    #[arg(long)]
    egress_token_file: Option<PathBuf>,
    /// Secret HTTP path on `egress` for accepting RFC 6455 WebSocket upgrades.
    #[arg(long)]
    egress_ws_path: Option<String>,
    /// Warm pool size of pre-established `ws://`/`wss://` streams per WS upstream on `edge`.
    #[arg(long)]
    egress_ws_pool_size: Option<usize>,
    /// Optional PEM root CA file on `edge` for `wss://` egress certificate verification.
    #[arg(long)]
    egress_tls_ca_file: Option<PathBuf>,
    #[arg(long)]
    enable_dd: bool,
    #[arg(long)]
    proxy_protocol: bool,
    /// Optional CIDRs trusted to send PROXY protocol v2 headers when proxy_protocol=true.
    #[arg(long)]
    proxy_protocol_allow_from: Vec<String>,
    #[arg(long)]
    max_connections: Option<usize>,
    #[arg(long)]
    client_hello_timeout_secs: Option<u64>,
    #[arg(long)]
    handshake_timeout_secs: Option<u64>,
    #[arg(long)]
    idle_timeout_secs: Option<u64>,
    #[arg(long)]
    drain_timeout_secs: Option<u64>,
    /// Size of the fake TLS certificate record in the ServerHello flight.
    #[arg(long)]
    fake_tls_cert_bytes: Option<usize>,
    /// Symmetric spread applied to the fake TLS certificate size.
    #[arg(long)]
    fake_tls_cert_jitter: Option<usize>,
    /// Unevenly fragment the outgoing ServerHello flight with small jittered delays.
    #[arg(long)]
    flight_shaping: bool,
    /// Client-facing TCP MSS (TCP_MAXSEG) set on the listener before listen(2).
    #[arg(long)]
    client_mss: Option<u16>,
    /// Bulk-phase TCP MSS applied to the client socket after handshake.
    #[arg(long)]
    client_mss_bulk: Option<u16>,
    /// Base cooldown in milliseconds for an egress upstream or DC after a failure.
    #[arg(long)]
    egress_cooldown_base_ms: Option<u64>,
    /// Maximum exponential backoff cooldown in milliseconds for an egress upstream or DC.
    #[arg(long)]
    egress_cooldown_max_ms: Option<u64>,
    /// Background egress probe interval in seconds when all egress nodes are healthy.
    #[arg(long)]
    egress_probe_interval_secs: Option<u64>,
    /// Background egress probe interval in seconds while at least one egress node is unavailable.
    #[arg(long)]
    egress_probe_degraded_interval_secs: Option<u64>,
    /// Hedged connect delay in milliseconds for ordered egress strategy (0 = disabled).
    #[arg(long)]
    egress_hedge_ms: Option<u64>,
    /// Whether egress accepts legacy MTV2 prefaces alongside MTV3.
    #[arg(long)]
    egress_accept_legacy: Option<bool>,
    /// Whether edge uses MTV3 when dialing egress.
    #[arg(long)]
    egress_use_mtv3: Option<bool>,
    /// Optional CIDR source allowlist on egress.
    #[arg(long)]
    egress_allow_from: Vec<String>,
    /// Maximum failed authentication attempts per source IP within a 60s sliding window on egress.
    #[arg(long)]
    egress_max_failed_per_ip: Option<usize>,
    /// Configurable media/alternate DC candidate overrides (`ID=IP:PORT`).
    #[arg(long)]
    dc_media_override: Vec<String>,
    /// Background DC self-check interval in seconds on direct/egress (0 = disabled).
    #[arg(long)]
    dc_probe_interval_secs: Option<u64>,
    /// Background cover DNS cache TTL / refresh interval in seconds.
    #[arg(long)]
    cover_dns_ttl_secs: Option<u64>,
    /// Enable per-chunk timeline diagnostic marks on relay paths.
    #[arg(long)]
    diagnostics: bool,
    /// Optional localhost-only Prometheus `/metrics` HTTP listener (disabled by default).
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,
}

#[derive(Subcommand)]
enum Action {
    /// Create a random secret once; never overwrite an existing secret.
    Secret {
        #[arg(long)]
        output: PathBuf,
    },
    /// Add a named user secret to a JSON users file (never overwrites an existing user).
    UserAdd {
        #[arg(long)]
        users_file: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Replace the key of one existing named user without displaying it.
    UserRotate {
        #[arg(long)]
        users_file: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Remove a named user secret from a JSON users file.
    UserDel {
        #[arg(long)]
        users_file: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// List user names from a JSON users file (one name per line, never prints secrets).
    UserList {
        #[arg(long)]
        users_file: PathBuf,
    },
    /// Explicitly print a Telegram proxy link. Treat the output as a credential.
    Link {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        server: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long)]
        dd: bool,
        #[arg(long, conflicts_with = "all")]
        user: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        sni: Option<String>,
    },
    /// TCP listener check only. Does not verify Telegram DC connectivity.
    Health {
        #[arg(long, default_value = "127.0.0.1:24443")]
        address: SocketAddr,
    },
    /// Check configured egress endpoints via MTV2 handshake from the edge network context.
    CheckEgress {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value_t = 2)]
        dc: i16,
    },
    /// Print runtime traffic and session counters from the state volume as JSON.
    Stats {
        #[arg(long, default_value = RUNTIME_STATS_DEFAULT_PATH)]
        stats_file: PathBuf,
    },
    /// End-to-end Telegram probe through the local proxy (FakeTLS/MTV2 handshake + req_pq_multi -> resPQ).
    ProbeTelegram {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        address: Option<SocketAddr>,
        #[arg(long, default_value_t = 2)]
        dc: i16,
        #[arg(long, default_value_t = 8)]
        timeout_secs: u64,
    },
}

impl Args {
    fn runtime_config(self) -> Result<Config> {
        if let Some(path) = self.config {
            return Config::load(&path);
        }
        let role = self.role.unwrap_or(Role::Direct);
        let config = Config {
            flow_mbps: 0,
            role,
            listen: self
                .listen
                .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 24443))),
            secret_file: self.secret_file,
            users_file: self.users_file,
            replay_file: self.replay_file,
            sni: self.sni.unwrap_or_default(),
            cover: self.cover.unwrap_or_default(),
            enable_dd: self.enable_dd,
            proxy_protocol: self.proxy_protocol,
            proxy_protocol_allow_from: self.proxy_protocol_allow_from,
            dc: self.dc,
            egress_upstreams: self.egress_upstreams,
            egress_strategy: self.egress_strategy.unwrap_or(EgressStrategy::RoundRobin),
            egress_token_file: self.egress_token_file,
            egress_ws_path: self.egress_ws_path,
            egress_ws_pool_size: self
                .egress_ws_pool_size
                .unwrap_or_else(config::default_egress_ws_pool_size),
            egress_tls_ca_file: self.egress_tls_ca_file,
            max_connections: self.max_connections.unwrap_or(128),
            client_hello_timeout_secs: self.client_hello_timeout_secs.unwrap_or(5),
            handshake_timeout_secs: self.handshake_timeout_secs.unwrap_or(10),
            idle_timeout_secs: self.idle_timeout_secs.unwrap_or(300),
            drain_timeout_secs: self.drain_timeout_secs.unwrap_or(5),
            fake_tls_cert_bytes: self.fake_tls_cert_bytes.unwrap_or(wire::DEFAULT_CERT_BYTES),
            fake_tls_cert_bytes_explicit: self.fake_tls_cert_bytes.is_some(),
            fake_tls_cert_jitter: self
                .fake_tls_cert_jitter
                .unwrap_or(wire::DEFAULT_CERT_JITTER),
            flight_shaping: self.flight_shaping,
            client_mss: self.client_mss,
            client_mss_bulk: self.client_mss_bulk,
            alert_webhook_url: None,
            egress_cooldown_base_ms: self
                .egress_cooldown_base_ms
                .unwrap_or_else(config::default_egress_cooldown_base_ms),
            egress_cooldown_max_ms: self
                .egress_cooldown_max_ms
                .unwrap_or_else(config::default_egress_cooldown_max_ms),
            egress_probe_interval_secs: self
                .egress_probe_interval_secs
                .unwrap_or_else(config::default_egress_probe_interval_secs),
            egress_probe_degraded_interval_secs: self
                .egress_probe_degraded_interval_secs
                .unwrap_or_else(config::default_egress_probe_degraded_interval_secs),
            egress_hedge_ms: self
                .egress_hedge_ms
                .unwrap_or_else(config::default_egress_hedge_ms),
            egress_accept_legacy: self
                .egress_accept_legacy
                .unwrap_or_else(config::default_egress_accept_legacy),
            egress_mptcp: false,
            egress_use_mtv3: self
                .egress_use_mtv3
                .unwrap_or_else(config::default_egress_use_mtv3),
            egress_allow_from: self.egress_allow_from,
            egress_max_failed_per_ip: self
                .egress_max_failed_per_ip
                .unwrap_or_else(config::default_egress_max_failed_per_ip),
            egress_nonce_cache_capacity: None,
            dc_media_override: if self.dc_media_override.is_empty() {
                config::default_dc_media_override()
            } else {
                self.dc_media_override
            },
            dc_probe_interval_secs: self
                .dc_probe_interval_secs
                .unwrap_or_else(config::default_dc_probe_interval_secs),
            cover_dns_ttl_secs: self
                .cover_dns_ttl_secs
                .unwrap_or_else(config::default_cover_dns_ttl_secs),
            diagnostics: self.diagnostics,
            metrics_listen: self.metrics_listen,
            me: config::MeConfig::default(),
        };
        config.validate()?;
        Ok(config)
    }
}

struct State {
    access: access::AccessStore,
    sni: String,
    cover_resolver: Arc<CoverResolver>,
    enable_dd: bool,
    proxy_protocol: bool,
    proxy_protocol_allow_from: Vec<config::IpCidr>,
    cover_permits: Semaphore,
    dcs: HashMap<i16, SocketAddr>,
    dc_media_overrides: HashMap<i16, Vec<SocketAddr>>,
    egress_upstreams: Vec<EgressEndpoint>,
    ws_pool: Option<Arc<WsWarmPool>>,
    egress_strategy: EgressStrategy,
    egress_token: [u8; 16],
    egress_rr: std::sync::atomic::AtomicUsize,
    egress_health: std::sync::Mutex<EgressHealth>,
    /// Per-egress cooldown strictly for `MTV4` (when an egress rejects `MTV4` or is `v0.2.0`),
    /// kept separate from `EgressHealth` so `MTV3` Direct fallback is never penalized.
    mtv4_cooldown: std::sync::Mutex<Vec<Option<Instant>>>,
    egress_probe_notify: Arc<tokio::sync::Notify>,
    egress_cooldown: Duration,
    egress_cooldown_max: Duration,
    egress_probe_interval: Duration,
    egress_probe_degraded_interval: Duration,
    egress_hedge_ms: u64,
    egress_mptcp: bool,
    egress_use_mtv3: bool,
    client_hello: Duration,
    handshake: Duration,
    idle: Duration,
    drain: Duration,
    flight: wire::ServerFlightProfile,
    flight_cert_bytes: Arc<std::sync::atomic::AtomicUsize>,
    flight_shaping: bool,
    client_mss_bulk: Option<u16>,
    replay: Mutex<ReplayCache>,
    counters: Arc<telemetry::Counters>,
    alert_webhook_url: Option<String>,
    alerts_file: Option<PathBuf>,
    diagnostics: bool,
    me: Option<Arc<me::MeRuntime>>,
    edge_me: Option<Arc<me::EdgeMeSettings>>,
}

impl State {
    fn strategy(&self) -> EgressStrategy {
        self.counters
            .flow
            .as_ref()
            .and_then(|f| f.strategy())
            .unwrap_or(self.egress_strategy)
    }
    fn paused(&self, i: usize) -> bool {
        self.counters.flow.as_ref().is_some_and(|f| f.paused(i))
    }
    fn live_diagnostics(&self) -> bool {
        self.counters
            .flow
            .as_ref()
            .and_then(|f| f.diagnostics())
            .unwrap_or(self.diagnostics)
    }
    fn load_traffic(&self, cfg: &Config) -> anyhow::Result<()> {
        if let Some(dir) = cfg.users_file.as_deref().and_then(|p| p.parent()) {
            if let Some(flow) = &self.counters.flow {
                flow.reload(dir, self.egress_upstreams.len())?;
            }
        }
        Ok(())
    }

    fn is_trusted_proxy_peer(&self, ip: IpAddr) -> bool {
        config::is_canonical_loopback(ip)
            || self
                .proxy_protocol_allow_from
                .iter()
                .any(|c| c.contains(ip))
    }

    fn flight_profile(&self) -> wire::ServerFlightProfile {
        wire::ServerFlightProfile {
            cert_bytes: self
                .flight_cert_bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            jitter: self.flight.jitter,
        }
    }

    fn current_access(&self) -> Arc<AccessSnapshot> {
        self.access.current()
    }

    #[allow(dead_code)]
    fn current_secrets(&self) -> Arc<Vec<NamedSecret>> {
        self.current_access().secrets.clone()
    }

    #[allow(dead_code)]
    fn current_allowed_snis(&self) -> Arc<String> {
        self.current_access().allowed_snis.clone()
    }

    fn load_access_candidate(
        config: &Config,
        current_secrets: Arc<Vec<NamedSecret>>,
    ) -> Result<AccessCandidate> {
        access::load_access_candidate(config, current_secrets)
    }

    fn access_error_code(err: &anyhow::Error) -> &'static str {
        access::access_error_code(err)
    }

    fn record_reload_failure(&self, code: &'static str) {
        let flag = if code == "traffic_policy" {
            &self.counters.policy_reload_failed
        } else {
            &self.counters.access_reload_failed
        };
        if !flag.swap(true, std::sync::atomic::Ordering::Relaxed) {
            self.access.record_failure(code);
        }
    }

    fn publish_access_candidate(
        &self,
        candidate: AccessCandidate,
        current: &AccessSnapshot,
    ) -> bool {
        self.access.publish(candidate, current)
    }

    #[allow(dead_code)]
    fn reload_secrets(&self, config: &Config) {
        self.access.reload(config);
    }
}

// OS-level exclusive advisory file lock (flock on Unix, LockFileEx on Windows) so the
// kernel automatically releases the lock if a CLI user edit crashes.
#[allow(unsafe_code)]
fn lock_users_file(users_file: &std::path::Path) -> Result<std::fs::File> {
    if let Some(parent) = users_file.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let lock_path = users_file.with_extension("lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("opening lock file {}", lock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        const LOCK_EX: i32 = 2;
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("locking {}", lock_path.display()));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        struct Overlapped {
            internal: usize,
            internal_high: usize,
            offset: u32,
            offset_high: u32,
            h_event: isize,
        }
        extern "system" {
            fn LockFileEx(
                h_file: isize,
                dw_flags: u32,
                dw_reserved: u32,
                n_number_of_bytes_to_lock_low: u32,
                n_number_of_bytes_to_lock_high: u32,
                lp_overlapped: *mut Overlapped,
            ) -> i32;
        }
        const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: 0,
        };
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle() as isize,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("locking {}", lock_path.display()));
        }
    }
    Ok(file)
}

const MAX_USERS_FILE: usize = 262_144;

fn write_users_map_atomic(
    users_file: &std::path::Path,
    map: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    publish_users(users_file, map)
}

fn publish_users(users_file: &std::path::Path, map: &impl serde::Serialize) -> Result<()> {
    let mut encoded = Zeroizing::new(serde_json::to_string_pretty(map)?);
    // The publisher appends a newline. Keep large files readable by Config.
    if encoded.len() >= MAX_USERS_FILE {
        encoded = Zeroizing::new(serde_json::to_string(map)?);
    }
    ensure!(encoded.len() < MAX_USERS_FILE, "users file exceeds 256 KiB");
    let tmp = users_file.with_extension(format!("tmp.{}", std::process::id()));
    private_file::publish(users_file, &tmp, encoded.as_bytes(), true)?;
    Ok(())
}

fn valid_user_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

// Deserializing straight into a map would silently discard duplicate names.
// Rotation must never repair an ambiguous file by overwriting it.
struct DistinctUsers;

impl<'de> serde::de::Visitor<'de> for DistinctUsers {
    type Value = std::collections::BTreeMap<String, Zeroizing<String>>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a users object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut entries: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut users = Self::Value::new();
        while let Some((name, key)) = entries.next_entry::<String, String>()? {
            let key = Zeroizing::new(key);
            if !valid_user_name(&name) || users.insert(name, key).is_some() {
                return Err(serde::de::Error::custom("invalid or duplicate user name"));
            }
        }
        Ok(users)
    }
}

fn rotate_user(users_file: &std::path::Path, name: &str) -> Result<()> {
    use rand::RngCore;
    use serde::Deserializer;
    ensure!(valid_user_name(name), "invalid user name");
    let _lock = lock_users_file(users_file)?;
    let meta = std::fs::symlink_metadata(users_file).context("opening users file")?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_USERS_FILE as u64,
        "invalid users file"
    );
    let raw = Zeroizing::new(std::fs::read_to_string(users_file)?);
    let mut decoder = serde_json::Deserializer::from_str(&raw);
    let users = decoder
        .deserialize_map(DistinctUsers)
        .and_then(|users| decoder.end().map(|()| users))
        .map_err(|_| anyhow::anyhow!("invalid users file JSON"))?;
    ensure!(users.contains_key(name), "user not found in users file");
    let mut keys = Zeroizing::new(Vec::with_capacity(users.len()));
    let mut updated = std::collections::BTreeMap::new();
    for (user, secret) in &users {
        let mut bytes = Zeroizing::new([0u8; 16]);
        hex::decode_to_slice(secret.trim(), &mut bytes[..])
            .map_err(|_| anyhow::anyhow!("invalid key in users file"))?;
        keys.push(*bytes);
        updated.insert(user.as_str(), secret.as_str());
    }
    keys.sort_unstable();
    ensure!(
        keys.windows(2).all(|pair| pair[0] != pair[1]),
        "duplicate key in users file"
    );
    let mut fresh = Zeroizing::new([0u8; 16]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut fresh[..])
        .context("generating user key")?;
    ensure!(keys.binary_search(&fresh).is_err(), "key generation failed");
    let encoded = Zeroizing::new(hex::encode(&fresh[..]));
    updated.insert(name, encoded.as_str());
    publish_users(users_file, &updated)
}

fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(unix)]
    if args.supervise && args.command.is_none() && !args.check_config {
        return watchdog::supervise();
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("initializing Tokio runtime")?;
    let result = runtime.block_on(async_main(args));
    // Bound process shutdown even if a runtime-stats spawn_blocking write is
    // still stuck on a slow disk: dropping this JoinHandle does not stop it.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    result
}

#[cfg(unix)]
use watchdog::shutdown_signal;

#[cfg(not(unix))]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

type Stop = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
#[cfg(target_os = "linux")]
type Control = tokio::net::UnixStream;
#[cfg(not(target_os = "linux"))]
type Control = ();

async fn bind_sockets(config: &Config) -> Result<(TcpListener, Option<TcpListener>)> {
    // Reserve the fixed metrics port before the kernel chooses a proxy port.
    let metrics = match config.metrics_listen {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding metrics listener on {addr}"))?,
        ),
        None => None,
    };
    let proxy = if config.role == Role::Egress {
        serve::bind_transport(config.listen, None, config.egress_mptcp)?
    } else {
        bind_listener(config.listen, config.client_mss)?
    };
    Ok((proxy, metrics))
}

struct Service {
    control: Option<Control>,
    #[cfg(target_os = "linux")]
    v2: bool,
    metrics: Option<TcpListener>,
    counters: Arc<telemetry::Counters>,
    client: Option<Arc<State>>,
    rlimit: Option<usize>,
}

impl Service {
    async fn run<S, F>(
        self,
        start: impl FnOnce(Stop, Stop) -> S,
        publish: impl FnOnce(tokio::sync::oneshot::Receiver<()>) -> F,
    ) -> Result<()>
    where
        S: std::future::Future<Output = Result<()>>,
        F: std::future::Future<Output = ()>,
    {
        let stop = shutdown_signal()?;
        #[cfg(target_os = "linux")]
        let mut control = self.control;
        #[cfg(target_os = "linux")]
        if let Some(channel) = &mut control {
            hot_upgrade::activate(channel, self.v2, self.counters.ensure_started()).await?;
        }
        let (metrics_stop, metrics_rx) = tokio::sync::oneshot::channel();
        let metrics = self.metrics.map(|socket| {
            spawn_metrics_server(
                socket,
                self.counters.clone(),
                self.client,
                self.rlimit,
                metrics_rx,
            )
        });
        #[cfg(not(target_os = "linux"))]
        let control = self.control;
        let result = match control {
            #[cfg(target_os = "linux")]
            Some(channel) => {
                hot_upgrade::run_worker(
                    channel,
                    self.v2,
                    self.counters,
                    start,
                    stop,
                    publish,
                    metrics_stop,
                )
                .await
            }
            _ => {
                let (stats_stop, stats_rx) = tokio::sync::oneshot::channel();
                let stats = publish(stats_rx);
                let res = start(Box::pin(stop), Box::pin(std::future::pending())).await;
                let _ = metrics_stop.send(());
                let _ = stats_stop.send(());
                stats.await;
                res
            }
        };
        if let Some(task) = metrics {
            let _ = task.await;
        }
        result
    }
}

async fn async_main(mut args: Args) -> Result<()> {
    if let Some(action) = args.command.take() {
        match action {
            Action::Secret { output } => {
                use rand::RngCore;
                use std::io::Write;
                let mut bytes = Zeroizing::new([0u8; 16]);
                rand::rngs::OsRng.fill_bytes(&mut bytes[..]);
                let encoded = Zeroizing::new(hex::encode(&bytes[..]));
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut file = options
                    .open(output)
                    .context("creating secret (existing files are never overwritten)")?;
                file.write_all(encoded.as_bytes())?;
                file.sync_all()?;
                println!("secret created");
                return Ok(());
            }
            Action::UserAdd { users_file, name } => {
                use rand::RngCore;
                ensure!(valid_user_name(&name), "invalid user name");
                let _lock = lock_users_file(&users_file)?;
                let mut map: std::collections::BTreeMap<String, String> =
                    if users_file.try_exists()? {
                        let text = Zeroizing::new(std::fs::read_to_string(&users_file)?);
                        serde_json::from_str(&text)
                            .map_err(|_| anyhow::anyhow!("invalid users file JSON"))?
                    } else {
                        std::collections::BTreeMap::new()
                    };
                ensure!(
                    !map.contains_key(&name),
                    "user '{name}' already exists (refusing to overwrite)"
                );
                let mut bytes = Zeroizing::new([0u8; 16]);
                rand::rngs::OsRng.fill_bytes(&mut bytes[..]);
                map.insert(name.clone(), hex::encode(&bytes[..]));
                write_users_map_atomic(&users_file, &map)?;
                println!("user '{name}' added");
                return Ok(());
            }
            Action::UserRotate { users_file, name } => {
                rotate_user(&users_file, &name)?;
                println!("user key rotated");
                return Ok(());
            }
            Action::UserDel { users_file, name } => {
                let _lock = lock_users_file(&users_file)?;
                ensure!(users_file.try_exists()?, "users file does not exist");
                let text = Zeroizing::new(std::fs::read_to_string(&users_file)?);
                let mut map: std::collections::BTreeMap<String, String> =
                    serde_json::from_str(&text)
                        .map_err(|_| anyhow::anyhow!("invalid users file JSON"))?;
                ensure!(
                    map.remove(&name).is_some(),
                    "user '{name}' not found in users file"
                );
                write_users_map_atomic(&users_file, &map)?;
                println!("user '{name}' deleted");
                return Ok(());
            }
            Action::UserList { users_file } => {
                if !users_file.try_exists()? {
                    return Ok(());
                }
                let text = Zeroizing::new(std::fs::read_to_string(&users_file)?);
                let map: std::collections::BTreeMap<String, String> =
                    serde_json::from_str(&text)
                        .map_err(|_| anyhow::anyhow!("invalid users file JSON"))?;
                for name in map.keys() {
                    println!("{name}");
                }
                return Ok(());
            }
            Action::Link {
                config,
                server,
                port,
                dd,
                user,
                all,
                sni,
            } => {
                ensure!(
                    !server.is_empty()
                        && server.len() <= 253
                        && port > 0
                        && server
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".:-[]".contains(&b)),
                    "invalid server or port"
                );
                let config = Config::load(&config)?;
                let target_sni = match sni.as_deref() {
                    Some(custom) => {
                        ensure!(
                            config::is_valid_sni_hostname(custom),
                            "invalid SNI hostname"
                        );
                        custom
                    }
                    None => config.sni.as_str(),
                };
                let secrets = config.secrets()?;
                let server = server
                    .replace(':', "%3A")
                    .replace('[', "%5B")
                    .replace(']', "%5D");
                let selected: Vec<&NamedSecret> = if all {
                    secrets.iter().collect()
                } else if let Some(target) = user.as_deref() {
                    let found = secrets
                        .iter()
                        .find(|s| s.name == target)
                        .with_context(|| format!("user '{target}' not found"))?;
                    vec![found]
                } else {
                    vec![&secrets[0]]
                };
                for secret in selected {
                    let key = hex::encode(&secret.key[..]);
                    let encoded = if dd {
                        ensure!(config.enable_dd, "dd mode is disabled in this config");
                        format!("dd{key}")
                    } else {
                        format!("ee{key}{}", hex::encode(target_sni.as_bytes()))
                    };
                    if all || user.is_some() {
                        println!(
                            "{}: https://t.me/proxy?server={server}&port={port}&secret={encoded}",
                            secret.name
                        );
                    } else {
                        println!("https://t.me/proxy?server={server}&port={port}&secret={encoded}");
                    }
                }
                return Ok(());
            }
            Action::Health { address } => {
                timeout(Duration::from_secs(2), TcpStream::connect(address)).await??;
                println!("listener reachable; DC connectivity not checked");
                return Ok(());
            }
            Action::CheckEgress { config, dc } => {
                ensure!((1..=5).contains(&dc), "DC id must be 1..5");
                let config = Config::load(&config)?;
                ensure!(
                    !config.egress_upstreams.is_empty(),
                    "egress_upstreams is empty in config"
                );
                let token = config.egress_token()?;
                let tls_conn = if config.egress_upstreams.iter().any(EgressEndpoint::is_ws) {
                    Some(build_tls_connector(config.egress_tls_ca_file.as_deref())?)
                } else {
                    None
                };
                let per_try = Duration::from_secs(config.handshake_timeout_secs.clamp(1, 5));
                let mut results = Vec::with_capacity(config.egress_upstreams.len());
                let mut all_ok = true;
                for endpoint in &config.egress_upstreams {
                    let probe = probe_egress_endpoint_proto(
                        endpoint,
                        dc,
                        &token,
                        per_try,
                        config.egress_use_mtv3,
                        config.egress_mptcp,
                        tls_conn.as_ref(),
                    )
                    .await;
                    if !probe.dc_reachable {
                        all_ok = false;
                    }
                    results.push(json!({
                        "address": endpoint.redacted_label(),
                        "dc_tested": dc,
                        "tcp_reachable": probe.tcp_reachable,
                        "token_status": probe.token_status,
                        "dc_reachable": probe.dc_reachable,
                        "status": if probe.dc_reachable { "ok" } else { "fail" },
                        "detail": probe.detail,
                    }));
                }
                println!("{}", serde_json::to_string_pretty(&results)?);
                ensure!(all_ok, "one or more egress checks failed");
                return Ok(());
            }
            Action::Stats { stats_file } => {
                let effective = if !stats_file.exists()
                    && stats_file == std::path::Path::new(RUNTIME_STATS_DEFAULT_PATH)
                    && std::path::Path::new(RUNTIME_STATS_LEGACY_PATH).exists()
                {
                    PathBuf::from(RUNTIME_STATS_LEGACY_PATH)
                } else {
                    stats_file
                };
                let text = std::fs::read_to_string(&effective).with_context(|| {
                    format!("reading runtime stats file {}", effective.display())
                })?;
                let val: serde_json::Value = serde_json::from_str(&text).with_context(|| {
                    format!("parsing runtime stats file {}", effective.display())
                })?;
                println!("{}", serde_json::to_string_pretty(&val)?);
                return Ok(());
            }
            Action::ProbeTelegram {
                config,
                address,
                dc,
                timeout_secs,
            } => {
                ensure!((1..=5).contains(&dc), "DC id must be 1..5");
                let cfg = Config::load(&config)?;
                let target_addr = address.unwrap_or_else(|| {
                    let ip = if cfg.listen.ip().is_unspecified() {
                        if cfg.listen.is_ipv6() {
                            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                        } else {
                            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                        }
                    } else {
                        cfg.listen.ip()
                    };
                    SocketAddr::new(ip, cfg.listen.port())
                });
                let limit = Duration::from_secs(timeout_secs.clamp(1, 30));
                let rtt_ms = probe_telegram_e2e(&cfg, target_addr, dc, limit).await?;
                println!(
                    "{}",
                    json!({
                        "status": "ok",
                        "role": match cfg.role {
                            Role::Direct => if cfg.egress_upstreams.is_empty() { "direct" } else { "edge" },
                            Role::Edge => "edge",
                            Role::Egress => "egress",
                        },
                        "address": target_addr.to_string(),
                        "dc": dc,
                        "rtt_ms": rtt_ms,
                    })
                );
                return Ok(());
            }
        }
    }
    let check_config = args.check_config;
    #[cfg(target_os = "linux")]
    let (supervisor, worker, v2) = (
        args.hot_upgrade,
        args.hot_worker_v1 || args.hot_worker_v2,
        args.hot_worker_v2,
    );
    #[cfg(not(target_os = "linux"))]
    let worker = false;
    let config = args.runtime_config()?;
    let dcs = config.datacenters().unwrap_or_default();
    let dc_media_overrides = config.dc_media_overrides().unwrap_or_default();
    let egress_token = config.egress_token()?;
    let stats_path = std::env::var_os("MTEVIL_STATS_FILE")
        .map(PathBuf::from)
        .or_else(|| {
            config
                .replay_file
                .as_ref()
                .and_then(|p| p.parent().map(|dir| dir.join("runtime-stats.json")))
        })
        .or_else(|| {
            let preferred = PathBuf::from(RUNTIME_STATS_DEFAULT_PATH);
            preferred
                .parent()
                .is_some_and(|p| p.is_dir())
                .then_some(preferred)
        })
        .or_else(|| {
            config
                .secret_file
                .as_ref()
                .or(config.egress_token_file.as_ref())
                .and_then(|p| p.parent().map(|dir| dir.join("runtime-stats.json")))
        })
        .unwrap_or_else(default_runtime_stats_path);
    if check_config {
        if config.role != Role::Egress {
            config.secrets()?;
        }
        println!("configuration valid");
        return Ok(());
    }
    let rlimit_nofile = detect_rlimit_nofile();
    let effective_max = compute_effective_max_connections_with_reserve(
        config.max_connections,
        rlimit_nofile,
        configured_fd_reserve(&config),
    )?;
    #[cfg(target_os = "linux")]
    if supervisor {
        return hot_upgrade::supervise(config, effective_max, stats_path).await;
    }
    #[cfg(target_os = "linux")]
    let inherited = if worker {
        ensure!(
            v2 || config.role != Role::Egress,
            "egress requires a v2 supervisor"
        );
        Some(hot_upgrade::inherit(&config).await?)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let inherited = None::<(TcpListener, Option<TcpListener>, Control)>;
    let (listener, metrics, control) = match inherited {
        Some((listener, metrics, control)) => (listener, metrics, Some(control)),
        None => {
            let (listener, metrics) = bind_sockets(&config).await?;
            (listener, metrics, None)
        }
    };
    if config.role == Role::Egress {
        let allow_from = config.parsed_egress_allow_from()?;
        let local_addr = listener.local_addr()?;
        if !config::is_loopback_or_private_ip(local_addr.ip()) {
            telemetry::event(
                "egress_public_listen_warning",
                0,
                json!({
                    "listen": local_addr.to_string(),
                    "allowlist_empty": allow_from.is_empty(),
                    "warning": "egress listener is bound to a non-private/non-loopback address"
                }),
            );
        }
        telemetry::event(
            "startup",
            0,
            json!({
                "version":BUILD_VERSION,
                "role":"egress",
                "listen":local_addr.to_string(),
                "max_connections":config.max_connections,
                "effective_max_connections":effective_max,
                "rlimit_nofile":rlimit_nofile,
                "authenticated":config.egress_token_file.is_some(),
                "accept_legacy_mtv2":config.egress_accept_legacy,
                "ws_enabled":config.egress_ws_path.is_some(),
                "allow_from_cidrs":allow_from.len(),
                "test_only":true
            }),
        );
        let counters = Arc::new(telemetry::Counters::default());
        counters.ensure_started();
        let me_cache_dir = stats_path
            .parent()
            .map(|d| d.join("me-cache"))
            .unwrap_or_else(|| PathBuf::from("/var/lib/mtevil-replay/me-cache"));
        let egress_me_rt = if config.me.enabled {
            Some(me::MeRuntime::start(config.me.clone(), me_cache_dir, counters.clone()).await)
        } else {
            None
        };
        let security = EgressSecurityConfig {
            accept_legacy: config.egress_accept_legacy,
            allow_from,
            max_failed_per_ip: config.egress_max_failed_per_ip,
            failed_window: Duration::from_secs(60),
            max_unauth_handshakes: (effective_max / 4).clamp(4, 128),
            nonce_cache_capacity: config
                .egress_nonce_cache_capacity
                .unwrap_or_else(|| config::default_egress_nonce_cache_capacity(effective_max)),
            dc_media_overrides: dc_media_overrides.clone(),
            me: egress_me_rt.clone(),
            ws_path: config.egress_ws_path.clone(),
        };
        let dcs_arc = Arc::new(dcs);
        let dc_monitor = (config.dc_probe_interval_secs > 0).then(|| {
            tokio::spawn(monitor_dc_reachability(
                dcs_arc.clone(),
                Arc::new(dc_media_overrides),
                counters.clone(),
                Duration::from_secs(config.dc_probe_interval_secs),
            ))
        });
        let publish = |stop_rx| {
            let health = host_health::start_egress(
                counters.clone(),
                config.alert_webhook_url.clone(),
                &stats_path,
            );
            let mut source = background::StatsSource::from(counters.clone());
            source.coordinated = worker;
            let stats = spawn_stats_writer(
                source,
                "egress",
                stats_path,
                RUNTIME_STATS_WRITE_PERIOD,
                egress_me_rt.clone(),
                stop_rx,
            );
            async move {
                let _ = stats.await;
                health.abort();
            }
        };
        let res = Service {
            control,
            metrics,
            counters: counters.clone(),
            client: None,
            rlimit: rlimit_nofile,
            #[cfg(target_os = "linux")]
            v2,
        }
        .run(
            |stop, retire| {
                serve_egress_until(
                    listener,
                    dcs_arc,
                    egress_token,
                    effective_max,
                    Duration::from_secs(config.handshake_timeout_secs),
                    Duration::from_secs(config.idle_timeout_secs),
                    Duration::from_secs(config.drain_timeout_secs),
                    counters.clone(),
                    security,
                    stop,
                    retire,
                )
            },
            publish,
        )
        .await;
        if let Some(task) = dc_monitor {
            task.abort();
            let _ = task.await;
        }
        if let Some(me_rt) = &egress_me_rt {
            me_rt.shutdown();
        }
        return res;
    }
    let access_checked = background::unix_ms_now();
    let secrets = config.secrets()?;
    let replay_ttl = Duration::from_secs(300);
    let (replay, replay_load_status) = match config.replay_file.as_ref().filter(|_| !worker) {
        Some(path) => ReplayCache::load_with_status(path.clone(), 65536, replay_ttl),
        None => (
            ReplayCache::new(if worker { 0 } else { 65536 }, replay_ttl),
            replay::ReplayLoadStatus::Disabled,
        ),
    };
    if replay_load_status == replay::ReplayLoadStatus::CorruptedReinitialized {
        telemetry::event(
            "replay_table_reinitialized",
            0,
            json!({"reason": "corrupted_or_unreadable_replay_file"}),
        );
    }
    let max_cover_connections = (effective_max / 4).max(1);
    let user_count = secrets.len();
    let persistent_replay = config.replay_file.is_some();
    let reload_config = (config.users_file.is_some() || config.allowed_sni_file().is_some())
        .then(|| config.clone());
    let allowed_snis = config.allowed_snis()?;
    let proxy_protocol_allow_from = config.parsed_proxy_protocol_allow_from()?;
    let egress_count = config.egress_upstreams.len();
    let counters = Arc::new(telemetry::Counters::with_flow(config.flow_mbps));
    counters
        .access_checked_unix_ms
        .store(access_checked, std::sync::atomic::Ordering::Release);
    if let Some(dir) = config.users_file.as_deref().and_then(|p| p.parent()) {
        if let Some(flow) = &counters.flow {
            if flow.reload(dir, egress_count).is_err() {
                counters
                    .policy_reload_failed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                eprintln!("Ignoring invalid traffic policy");
            }
        }
    }
    counters.ensure_started();
    let alerts_file = std::env::var_os("MTEVIL_ALERTS_FILE")
        .map(PathBuf::from)
        .or_else(|| stats_path.parent().map(|dir| dir.join("edge-alerts.jsonl")));
    let cover_resolver = Arc::new(CoverResolver::new(
        config.cover,
        Duration::from_secs(config.cover_dns_ttl_secs),
    ));
    let handshake_dur = Duration::from_secs(config.handshake_timeout_secs);
    let _ = cover_resolver.refresh_once(handshake_dur, &counters).await;
    let me_cache_dir = config
        .replay_file
        .as_ref()
        .and_then(|p| p.parent().map(|d| d.join("me-cache")))
        .or_else(|| stats_path.parent().map(|d| d.join("me-cache")))
        .unwrap_or_else(|| PathBuf::from("/var/lib/mtevil-replay/me-cache"));
    let is_edge_role = config.role == Role::Edge || !config.egress_upstreams.is_empty();
    let me_runtime = if config.me.enabled && !is_edge_role {
        Some(me::MeRuntime::start(config.me.clone(), me_cache_dir, counters.clone()).await)
    } else {
        None
    };
    let edge_me_settings = if config.me.enabled && is_edge_role {
        Some(Arc::new(me::EdgeMeSettings::new(
            config.me.fallback_to_direct,
            config.me.send_client_ip,
        )))
    } else {
        None
    };
    let ws_pool = if config.egress_upstreams.iter().any(EgressEndpoint::is_ws) {
        Some(Arc::new(WsWarmPool::new(
            &config.egress_upstreams,
            config.egress_ws_pool_size,
            config.egress_tls_ca_file.as_deref(),
        )?))
    } else {
        None
    };
    let state = Arc::new(State {
        access: access_lock(secrets, allowed_snis),
        sni: config.sni,
        cover_resolver: cover_resolver.clone(),
        enable_dd: config.enable_dd,
        proxy_protocol: config.proxy_protocol,
        proxy_protocol_allow_from,
        cover_permits: Semaphore::new(max_cover_connections),
        dcs,
        dc_media_overrides,
        egress_upstreams: config.egress_upstreams,
        ws_pool: ws_pool.clone(),
        egress_strategy: config.egress_strategy,
        egress_token,
        egress_rr: std::sync::atomic::AtomicUsize::new(0),
        egress_health: std::sync::Mutex::new(EgressHealth::new(egress_count)),
        mtv4_cooldown: std::sync::Mutex::new(vec![None; egress_count]),
        egress_probe_notify: Arc::new(tokio::sync::Notify::new()),
        egress_cooldown: Duration::from_millis(config.egress_cooldown_base_ms),
        egress_cooldown_max: Duration::from_millis(config.egress_cooldown_max_ms),
        egress_probe_interval: Duration::from_secs(config.egress_probe_interval_secs),
        egress_probe_degraded_interval: Duration::from_secs(
            config.egress_probe_degraded_interval_secs,
        ),
        egress_hedge_ms: config.egress_hedge_ms,
        egress_mptcp: config.egress_mptcp,
        egress_use_mtv3: config.egress_use_mtv3,
        client_hello: Duration::from_secs(config.client_hello_timeout_secs),
        handshake: Duration::from_secs(config.handshake_timeout_secs),
        idle: Duration::from_secs(config.idle_timeout_secs),
        drain: Duration::from_secs(config.drain_timeout_secs),
        flight: wire::ServerFlightProfile {
            cert_bytes: config.fake_tls_cert_bytes,
            jitter: config.fake_tls_cert_jitter,
        },
        flight_cert_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(
            config.fake_tls_cert_bytes,
        )),
        flight_shaping: config.flight_shaping,
        client_mss_bulk: config.client_mss_bulk,
        replay: Mutex::new(replay),
        counters,
        alert_webhook_url: config.alert_webhook_url,
        alerts_file,
        diagnostics: config.diagnostics,
        me: me_runtime.clone(),
        edge_me: edge_me_settings,
    });
    let role_str: &'static str = if state.egress_upstreams.is_empty() {
        "direct"
    } else {
        "edge"
    };
    telemetry::event(
        "startup",
        0,
        json!({
            "version":BUILD_VERSION,
            "role": role_str,
            "listen":listener.local_addr()?.to_string(),
            "max_connections":config.max_connections,
            "effective_max_connections":effective_max,
            "rlimit_nofile":rlimit_nofile,
            "max_cover_connections":max_cover_connections,
            "users":user_count,
            "persistent_replay":persistent_replay,
            "replay_load_status":replay_load_status.as_str(),
            "replay_loaded_entries":replay_load_status.loaded_entries(),
            "fake_tls_cert_bytes":config.fake_tls_cert_bytes,
            "fake_tls_cert_auto_calibrate":!config.fake_tls_cert_bytes_explicit,
            "fake_tls_cert_jitter":config.fake_tls_cert_jitter,
            "flight_shaping":state.flight_shaping,
            "client_mss":config.client_mss,
            "client_mss_bulk":config.client_mss_bulk,
            "egress_upstreams":state.egress_upstreams.len(),
            "egress_strategy":match state.egress_strategy {
                EgressStrategy::RoundRobin => "round-robin",
                EgressStrategy::Smart => "smart",
                EgressStrategy::Ordered => "ordered",
            },
            "test_only":true
        }),
    );
    let (flush_stop_tx, mut flush_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let flush_task = (persistent_replay && !worker).then(|| {
        let state = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {}
                    _ = &mut flush_stop_rx => break,
                }
                let dirty = state.replay.lock().await.dirty_snapshot();
                if let Some((path, gen, items)) = dirty {
                    match tokio::task::spawn_blocking(move || {
                        replay::write_snapshot_items(&path, &items)
                    })
                    .await
                    {
                        Ok(Ok(())) => state.replay.lock().await.mark_flushed(gen),
                        Ok(Err(err)) => {
                            state
                                .counters
                                .replay_flush_failed
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            telemetry::event(
                                "replay_flush_failed",
                                0,
                                json!({"error": format!("{err:#}")}),
                            );
                        }
                        Err(err) => {
                            state
                                .counters
                                .replay_flush_failed
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            telemetry::event(
                                "replay_flush_failed",
                                0,
                                json!({"error": format!("{err:#}")}),
                            );
                        }
                    }
                }
            }
        })
    });
    let (ws_pool_stop_tx, ws_pool_stop_rx) = tokio::sync::watch::channel(false);
    let ws_pool_tasks = ws_pool
        .as_ref()
        .map(|p| p.spawn_replenishers(state.clone(), ws_pool_stop_rx))
        .unwrap_or_default();
    let egress_monitor = (!state.egress_upstreams.is_empty()).then(|| {
        let interval = state.egress_probe_interval;
        tokio::spawn(monitor_edge_egress(state.clone(), interval))
    });
    let dc_monitor =
        (state.egress_upstreams.is_empty() && config.dc_probe_interval_secs > 0).then(|| {
            tokio::spawn(monitor_dc_reachability(
                Arc::new(state.dcs.clone()),
                Arc::new(state.dc_media_overrides.clone()),
                state.counters.clone(),
                Duration::from_secs(config.dc_probe_interval_secs),
            ))
        });
    let (cover_stop_tx, cover_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let cover_dns_task = (!cover_resolver.is_static_ip()).then(|| {
        spawn_cover_resolver(
            cover_resolver.clone(),
            state.counters.clone(),
            handshake_dur,
            cover_stop_rx,
        )
    });
    let (calib_stop_tx, calib_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let cover_calib_task = (!config.fake_tls_cert_bytes_explicit).then(|| {
        spawn_cover_calibrator(
            cover_resolver,
            state.sni.clone(),
            handshake_dur.min(Duration::from_secs(5)),
            state.flight_cert_bytes.clone(),
            calib_stop_rx,
        )
    });
    let (users_stop_tx, users_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let users_task = reload_config
        .map(|cfg| spawn_users_reloader(state.clone(), cfg, Duration::from_secs(1), users_stop_rx));
    let publish = |stop_rx| {
        let health = host_health::start(state.clone(), &stats_path);
        let mut source = background::StatsSource::client(&state, config.secret_file.is_some());
        source.coordinated = worker;
        let stats = spawn_stats_writer(
            source,
            role_str,
            stats_path,
            RUNTIME_STATS_WRITE_PERIOD,
            me_runtime.clone(),
            stop_rx,
        );
        async move {
            let _ = stats.await;
            health.abort();
        }
    };
    let res = Service {
        control,
        metrics,
        counters: state.counters.clone(),
        client: Some(state.clone()),
        rlimit: rlimit_nofile,
        #[cfg(target_os = "linux")]
        v2,
    }
    .run(
        |stop, retire| serve_until(listener, state.clone(), effective_max, stop, retire),
        publish,
    )
    .await;
    if let Some(me_rt) = &state.me {
        me_rt.shutdown();
    }
    let _ = ws_pool_stop_tx.send(true);
    for task in ws_pool_tasks {
        let _ = task.await;
    }
    if let Some(task) = egress_monitor {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = dc_monitor {
        task.abort();
        let _ = task.await;
    }
    let _ = cover_stop_tx.send(());
    if let Some(task) = cover_dns_task {
        let _ = task.await;
    }
    let _ = calib_stop_tx.send(());
    if let Some(task) = cover_calib_task {
        task.abort();
        let _ = task.await;
    }
    let _ = users_stop_tx.send(());
    if let Some(task) = users_task {
        let _ = task.await;
    }
    let _ = flush_stop_tx.send(());
    if let Some(task) = flush_task {
        let _ = task.await;
    }
    if let Err(err) = state.replay.lock().await.flush_snapshot() {
        state
            .counters
            .replay_flush_failed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        telemetry::event(
            "replay_flush_failed",
            0,
            json!({"error": format!("{err:#}")}),
        );
    }
    res
}

#[cfg(test)]
mod tests;
