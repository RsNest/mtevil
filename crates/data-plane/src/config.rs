use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip_part, p_part)) => (ip_part, Some(p_part)),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .with_context(|| format!("invalid CIDR IP '{ip_str}'"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix: u8 = match prefix_opt {
                    Some(p) => p.parse().context("invalid IPv4 CIDR prefix")?,
                    None => 32,
                };
                ensure!(prefix <= 32, "IPv4 CIDR prefix must be 0..=32");
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let net = u32::from_be_bytes(v4.octets()) & mask;
                Ok(Self::V4 { net, mask })
            }
            IpAddr::V6(v6) => {
                let prefix: u8 = match prefix_opt {
                    Some(p) => p.parse().context("invalid IPv6 CIDR prefix")?,
                    None => 128,
                };
                ensure!(prefix <= 128, "IPv6 CIDR prefix must be 0..=128");
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix >= 96 {
                        let v4_prefix = prefix - 96;
                        let mask = if v4_prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - v4_prefix)
                        };
                        let net = u32::from_be_bytes(v4.octets()) & mask;
                        return Ok(Self::V4 { net, mask });
                    }
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let net = u128::from_be_bytes(v6.octets()) & mask;
                Ok(Self::V6 { net, mask })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        match (*self, canonical) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => {
                (u32::from_be_bytes(v4.octets()) & mask) == net
            }
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => {
                (u128::from_be_bytes(v6.octets()) & mask) == net
            }
            _ => false,
        }
    }
}

pub fn is_canonical_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_loopback(),
            None => v6.is_loopback(),
        },
    }
}

pub fn is_loopback_or_private_ip(ip: IpAddr) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match canonical {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

#[derive(Deserialize, clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    Direct,
    Edge,
    Egress,
}

#[derive(Deserialize, clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EgressStrategy {
    #[default]
    RoundRobin,
    Smart,
    Ordered,
}

pub struct NamedSecret {
    pub name: String,
    pub key: Zeroizing<[u8; 16]>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub egress_mptcp: bool,
    #[serde(default)]
    pub flow_mbps: u32,
    #[serde(default)]
    pub role: Role,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default)]
    pub secret_file: Option<PathBuf>,
    #[serde(default)]
    pub users_file: Option<PathBuf>,
    #[serde(default)]
    pub replay_file: Option<PathBuf>,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub cover: String,
    #[serde(default)]
    pub enable_dd: bool,
    #[serde(default)]
    pub proxy_protocol: bool,
    #[serde(default)]
    pub proxy_protocol_allow_from: Vec<String>,
    #[serde(default)]
    pub dc: Vec<String>,
    #[serde(default)]
    pub egress_upstreams: Vec<crate::ws_egress::EgressEndpoint>,
    #[serde(default)]
    pub egress_strategy: EgressStrategy,
    #[serde(default)]
    pub egress_token_file: Option<PathBuf>,
    /// Optional secret HTTP path on `egress` for accepting RFC 6455 WebSocket upgrades.
    #[serde(default)]
    pub egress_ws_path: Option<String>,
    /// Warm pool size of pre-established `ws://`/`wss://` streams per WS upstream on `edge` (0 = disabled).
    #[serde(default = "default_egress_ws_pool_size")]
    pub egress_ws_pool_size: usize,
    /// Optional PEM root CA file on `edge` for `wss://` egress certificate verification.
    #[serde(default)]
    pub egress_tls_ca_file: Option<PathBuf>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_client_hello")]
    pub client_hello_timeout_secs: u64,
    #[serde(default = "default_handshake")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_idle")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_drain")]
    pub drain_timeout_secs: u64,
    /// Size of the fake TLS certificate record in the ServerHello flight.
    /// ADR-000 §5.2: the size comes from the measured profile, not a constant.
    #[serde(default = "default_fake_tls_cert_bytes")]
    pub fake_tls_cert_bytes: usize,
    /// Whether `fake_tls_cert_bytes` was explicitly configured by the user.
    /// When false, `mtevil` auto-calibrates the flight size against `cover`.
    #[serde(skip)]
    pub fake_tls_cert_bytes_explicit: bool,
    /// Symmetric spread applied to the certificate size.
    #[serde(default = "default_fake_tls_cert_jitter")]
    pub fake_tls_cert_jitter: usize,
    /// Unevenly fragment the outgoing ServerHello flight with small jittered delays.
    #[serde(default)]
    pub flight_shaping: bool,
    /// Optional client-facing TCP MSS (TCP_MAXSEG) applied on the listener before listen(2).
    /// Linux only; e.g. 92 for TSPU handshake fragmentation.
    #[serde(default)]
    pub client_mss: Option<u16>,
    /// Optional bulk-phase TCP MSS applied on the client socket after ServerHello completes.
    #[serde(default)]
    pub client_mss_bulk: Option<u16>,
    /// Optional webhook URL on edge to receive one alert per egress state transition
    /// (primary_ok, failover_backup, all_down).
    #[serde(default)]
    pub alert_webhook_url: Option<String>,
    /// Base cooldown in milliseconds for an egress upstream or DC after a failure.
    #[serde(default = "default_egress_cooldown_base_ms")]
    pub egress_cooldown_base_ms: u64,
    /// Maximum exponential backoff cooldown in milliseconds for an egress upstream or DC.
    #[serde(default = "default_egress_cooldown_max_ms")]
    pub egress_cooldown_max_ms: u64,
    /// Background egress probe interval in seconds when all egress nodes are healthy.
    #[serde(default = "default_egress_probe_interval_secs")]
    pub egress_probe_interval_secs: u64,
    /// Background egress probe interval in seconds while at least one egress node is unavailable.
    #[serde(default = "default_egress_probe_degraded_interval_secs")]
    pub egress_probe_degraded_interval_secs: u64,
    /// Hedged connect delay in milliseconds for ordered egress strategy (0 = disabled).
    #[serde(default = "default_egress_hedge_ms")]
    pub egress_hedge_ms: u64,
    /// Whether egress accepts legacy MTV2 prefaces alongside MTV3.
    #[serde(default = "default_egress_accept_legacy")]
    pub egress_accept_legacy: bool,
    /// Whether edge uses MTV3 (HMAC-SHA256 + timestamp + nonce) when dialing egress.
    #[serde(default = "default_egress_use_mtv3")]
    pub egress_use_mtv3: bool,
    /// Optional CIDR source allowlist on egress (empty = allow any source IP).
    #[serde(default)]
    pub egress_allow_from: Vec<String>,
    /// Maximum failed authentication attempts per source IP within a 60s sliding window on egress.
    #[serde(default = "default_egress_max_failed_per_ip")]
    pub egress_max_failed_per_ip: usize,
    /// Optional capacity of the egress MTV3 nonce replay cache (default: derived from max_connections).
    #[serde(default)]
    pub egress_nonce_cache_capacity: Option<usize>,
    /// Configurable media/alternate DC candidate overrides (`ID=IP:PORT`, multiple entries per ID allowed).
    #[serde(default = "default_dc_media_override")]
    pub dc_media_override: Vec<String>,
    /// Background DC self-check interval in seconds on direct/egress (0 = disabled).
    #[serde(default = "default_dc_probe_interval_secs")]
    pub dc_probe_interval_secs: u64,
    /// Background cover DNS cache TTL / refresh interval in seconds (INV-04).
    #[serde(default = "default_cover_dns_ttl_secs")]
    pub cover_dns_ttl_secs: u64,
    /// Enable per-chunk timeline diagnostic marks on relay paths (default false).
    #[serde(default)]
    pub diagnostics: bool,
    /// Optional localhost-only Prometheus `/metrics` HTTP listener (disabled by default).
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
    /// Optional Telegram Middle-End (ME) pool & `ad_tag` configuration (disabled by default).
    #[serde(default)]
    pub me: MeConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_me_fallback_to_direct")]
    pub fallback_to_direct: bool,
    #[serde(default = "default_me_send_client_ip")]
    pub send_client_ip: bool,
    #[serde(default)]
    pub public_ipv4: Option<std::net::Ipv4Addr>,
    #[serde(default = "default_me_pool_size")]
    pub pool_size: usize,
    #[serde(default = "default_me_refresh_interval_secs")]
    pub refresh_interval_secs: u64,
    #[serde(default = "default_me_drain_timeout_secs")]
    pub drain_timeout_secs: u64,
    #[serde(default)]
    pub ad_tag_file: Option<PathBuf>,
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default = "default_me_secret_url")]
    pub proxy_secret_url: String,
    #[serde(default = "default_me_config_url")]
    pub proxy_config_url: String,
}

impl Default for MeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fallback_to_direct: default_me_fallback_to_direct(),
            send_client_ip: default_me_send_client_ip(),
            public_ipv4: None,
            pool_size: default_me_pool_size(),
            refresh_interval_secs: default_me_refresh_interval_secs(),
            drain_timeout_secs: default_me_drain_timeout_secs(),
            ad_tag_file: None,
            cache_dir: None,
            proxy_secret_url: default_me_secret_url(),
            proxy_config_url: default_me_config_url(),
        }
    }
}

fn default_me_fallback_to_direct() -> bool {
    true
}
fn default_me_send_client_ip() -> bool {
    true
}
fn default_me_pool_size() -> usize {
    2
}
fn default_me_refresh_interval_secs() -> u64 {
    43_200
}
fn default_me_drain_timeout_secs() -> u64 {
    60
}
fn default_me_secret_url() -> String {
    "https://core.telegram.org/getProxySecret".to_string()
}
fn default_me_config_url() -> String {
    "https://core.telegram.org/getProxyConfig".to_string()
}

/// Validate ME config URL: `https://` is allowed for any host, while `http://` is permitted
/// strictly for loopback endpoints (`127.0.0.1`, `[::1]`, `localhost`) used in local tests.
pub fn validate_me_config_url(url: &str) -> Result<()> {
    if let Some(rest) = url.strip_prefix("https://") {
        ensure!(!rest.is_empty(), "empty https:// URL");
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        ensure!(!authority.is_empty(), "empty http:// authority");
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            bracketed
                .split(']')
                .next()
                .ok_or_else(|| anyhow::anyhow!("malformed IPv6 host in http:// URL"))?
        } else {
            authority.split(':').next().unwrap_or("")
        };
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        ensure!(
            is_loopback,
            "plain http:// ME config URL is only allowed for loopback addresses; use https://"
        );
        return Ok(());
    }
    anyhow::bail!("ME config URL must start with https:// (or http:// for loopback tests)");
}

/// Read and validate an `ad_tag` file (32 hex chars, Unix mode `0600`).
/// Returns `Ok(None)` if the file is empty/whitespace-only; never includes the tag in error text.
pub fn load_ad_tag_file(path: &Path) -> Result<Option<[u8; 16]>> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("ad_tag_file metadata '{}'", path.display()))?;
    ensure!(meta.len() <= 256, "ad_tag_file exceeds 256 bytes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        ensure!(
            (mode & 0o077) == 0,
            "ad_tag_file '{}' must have mode 0600 (no group/other access), got {:04o}",
            path.display(),
            mode
        );
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading ad_tag_file '{}'", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let tag = mtevil_me_pool::parse_ad_tag_hex(&raw)
        .map_err(|_| anyhow::anyhow!("ad_tag_file must contain exactly 32 hex characters"))?;
    Ok(Some(tag))
}
fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 24443))
}
fn default_connections() -> usize {
    128
}
fn default_client_hello() -> u64 {
    5
}
fn default_handshake() -> u64 {
    10
}
fn default_idle() -> u64 {
    300
}
fn default_drain() -> u64 {
    5
}
fn default_fake_tls_cert_bytes() -> usize {
    mtevil_proto::DEFAULT_CERT_BYTES
}
fn default_fake_tls_cert_jitter() -> usize {
    mtevil_proto::DEFAULT_CERT_JITTER
}
pub fn default_egress_cooldown_base_ms() -> u64 {
    3_000
}
pub fn default_egress_cooldown_max_ms() -> u64 {
    60_000
}
pub fn default_egress_probe_interval_secs() -> u64 {
    30
}
pub fn default_egress_probe_degraded_interval_secs() -> u64 {
    5
}
pub fn default_egress_hedge_ms() -> u64 {
    400
}
pub fn default_egress_ws_pool_size() -> usize {
    4
}
pub fn default_egress_accept_legacy() -> bool {
    true
}
pub fn default_egress_use_mtv3() -> bool {
    true
}
pub fn default_egress_max_failed_per_ip() -> usize {
    16
}
pub fn default_egress_nonce_cache_capacity(max_connections: usize) -> usize {
    max_connections.saturating_mul(64).clamp(16_384, 262_144)
}
pub fn default_dc_media_override() -> Vec<String> {
    vec![
        "2=149.154.167.220:443".to_string(),
        "-2=149.154.167.151:443".to_string(),
        "-2=149.154.167.220:443".to_string(),
        "4=149.154.167.92:443".to_string(),
        "-4=149.154.166.120:443".to_string(),
        "-4=149.154.167.92:443".to_string(),
    ]
}
pub fn default_dc_probe_interval_secs() -> u64 {
    60
}
pub fn default_cover_dns_ttl_secs() -> u64 {
    60
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path).context("config file")?;
        ensure!(meta.len() <= 65536, "config exceeds 64 KiB");
        let bytes = std::fs::read(path).context("config file")?;
        let mut config: Self = serde_json::from_slice(&bytes).context("invalid configuration")?;
        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_slice::<serde_json::Value>(&bytes)
        {
            config.fake_tls_cert_bytes_explicit = map.contains_key("fake_tls_cert_bytes");
        }
        let base = path.parent().unwrap_or(Path::new("."));
        for p in [
            &mut config.secret_file,
            &mut config.users_file,
            &mut config.replay_file,
            &mut config.egress_token_file,
            &mut config.me.ad_tag_file,
            &mut config.me.cache_dir,
        ]
        .into_iter()
        .flatten()
        {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        if self.egress_mptcp {
            ensure!(
                self.role == Role::Egress || self.egress_upstreams.iter().any(|ep| !ep.is_ws()),
                "egress_mptcp requires egress or a TCP upstream"
            );
            if self.role == Role::Egress {
                crate::multipath::socket(self.listen, true)
                    .context("egress_mptcp listener unavailable")?;
            } else {
                for ep in &self.egress_upstreams {
                    if let crate::ws_egress::EgressEndpoint::Tcp(addr) = ep {
                        crate::multipath::socket(*addr, true)
                            .context("egress_mptcp unavailable")?;
                    }
                }
            }
        }
        ensure!(
            (1..=4096).contains(&self.max_connections),
            "max-connections must be 1..4096"
        );
        ensure!(
            (1..=60).contains(&self.client_hello_timeout_secs),
            "client-hello timeout must be 1..60 seconds"
        );
        ensure!(
            (1..=120).contains(&self.handshake_timeout_secs),
            "handshake timeout must be 1..120 seconds"
        );
        ensure!(
            (1..=86400).contains(&self.idle_timeout_secs),
            "idle timeout must be 1..86400 seconds"
        );
        ensure!(
            (1..=300).contains(&self.drain_timeout_secs),
            "drain timeout must be 1..300 seconds"
        );
        ensure!(
            (50..=300_000).contains(&self.egress_cooldown_base_ms),
            "egress_cooldown_base_ms must be 50..=300000"
        );
        ensure!(
            (50..=600_000).contains(&self.egress_cooldown_max_ms)
                && self.egress_cooldown_max_ms >= self.egress_cooldown_base_ms,
            "egress_cooldown_max_ms must be >= egress_cooldown_base_ms and <= 600000"
        );
        ensure!(
            (1..=3600).contains(&self.egress_probe_interval_secs),
            "egress_probe_interval_secs must be 1..=3600"
        );
        ensure!(
            (1..=3600).contains(&self.egress_probe_degraded_interval_secs)
                && self.egress_probe_degraded_interval_secs <= self.egress_probe_interval_secs,
            "egress_probe_degraded_interval_secs must be 1..=egress_probe_interval_secs"
        );
        ensure!(
            self.flow_mbps <= 10000 && (self.role != Role::Egress || self.flow_mbps == 0),
            "flow_mbps must be 0..=10000 on direct/edge only"
        );
        ensure!(
            self.egress_hedge_ms <= 30_000,
            "egress_hedge_ms must be 0..=30000"
        );
        ensure!(
            (1..=4096).contains(&self.egress_max_failed_per_ip),
            "egress_max_failed_per_ip must be 1..=4096"
        );
        if let Some(cap) = self.egress_nonce_cache_capacity {
            ensure!(
                (1024..=1_000_000).contains(&cap),
                "egress_nonce_cache_capacity must be 1024..=1000000"
            );
        }
        ensure!(
            self.dc_probe_interval_secs <= 86400,
            "dc_probe_interval_secs must be 0..=86400"
        );
        ensure!(
            (1..=86400).contains(&self.cover_dns_ttl_secs),
            "cover_dns_ttl_secs must be 1..=86400"
        );
        if let Some(addr) = self.metrics_listen {
            ensure!(
                addr.ip().is_loopback(),
                "metrics_listen must bind to a loopback address (127.0.0.1 or ::1)"
            );
            ensure!(addr.port() > 0, "metrics_listen port must not be zero");
        }
        self.parsed_egress_allow_from()?;
        let pp_allow_from = self.parsed_proxy_protocol_allow_from()?;
        if self.proxy_protocol {
            ensure!(
                self.role != Role::Egress,
                "proxy_protocol is not supported on role='egress'"
            );
            ensure!(
                is_canonical_loopback(self.listen.ip()) || !pp_allow_from.is_empty(),
                "proxy_protocol=true requires a loopback listen address (e.g. 127.0.0.1:PORT) or explicit trusted CIDRs in proxy_protocol_allow_from"
            );
        }
        self.dc_media_overrides()?;
        mtevil_proto::ServerFlightProfile {
            cert_bytes: self.fake_tls_cert_bytes,
            jitter: self.fake_tls_cert_jitter,
        }
        .validate()
        .context("fake TLS profile")?;
        if let Some(mss) = self.client_mss {
            ensure!((88..=1460).contains(&mss), "client_mss must be 88..=1460");
        }
        if let Some(mss) = self.client_mss_bulk {
            ensure!(
                (88..=1460).contains(&mss),
                "client_mss_bulk must be 88..=1460"
            );
        }
        ensure!(
            self.egress_ws_pool_size <= 64,
            "egress_ws_pool_size must be 0..=64"
        );
        if let Some(ref ws_path) = self.egress_ws_path {
            crate::ws_egress::validate_egress_ws_path(ws_path)?;
        }
        if let Some(ref ca_file) = self.egress_tls_ca_file {
            ensure!(
                !ca_file.as_os_str().is_empty(),
                "egress_tls_ca_file path must not be empty"
            );
            if ca_file.exists() {
                let _ = crate::ws_egress::build_tls_connector(Some(ca_file))?;
            }
        }
        if self.me.enabled {
            ensure!(
                (1..=16).contains(&self.me.pool_size),
                "me.pool_size must be 1..=16"
            );
            ensure!(
                (60..=86_400).contains(&self.me.refresh_interval_secs),
                "me.refresh_interval_secs must be 60..=86400"
            );
            ensure!(
                (1..=300).contains(&self.me.drain_timeout_secs),
                "me.drain_timeout_secs must be 1..=300"
            );
            validate_me_config_url(&self.me.proxy_secret_url)
                .context("invalid me.proxy_secret_url")?;
            validate_me_config_url(&self.me.proxy_config_url)
                .context("invalid me.proxy_config_url")?;
            if let Some(ref tag_path) = self.me.ad_tag_file {
                if tag_path.exists() {
                    let _ = load_ad_tag_file(tag_path)?;
                }
            }
        }
        if self.role == Role::Egress {
            ensure!(!self.dc.is_empty(), "egress role requires at least one DC");
            self.datacenters()?;
            return Ok(());
        }
        ensure!(
            self.secret_file.is_some() || self.users_file.is_some(),
            "secret_file or users_file is required"
        );
        if self.role == Role::Edge {
            ensure!(
                !self.egress_upstreams.is_empty(),
                "edge role requires at least one egress_upstream"
            );
            for addr in &self.egress_upstreams {
                ensure!(addr.port() > 0, "egress_upstream port must not be zero");
            }
        } else {
            self.datacenters()?;
        }
        ensure!(is_valid_sni_hostname(&self.sni), "invalid SNI hostname");
        let (host, port) = self
            .cover
            .rsplit_once(':')
            .context("cover must be host:port")?;
        ensure!(
            !host.is_empty()
                && !host.contains(['/', ' ', '\n', '\r'])
                && port.parse::<u16>().is_ok_and(|p| p > 0),
            "invalid cover host:port"
        );
        Ok(())
    }
    pub fn datacenters(&self) -> Result<HashMap<i16, SocketAddr>> {
        ensure!(!self.dc.is_empty(), "at least one DC is required");
        let mut dcs = HashMap::new();
        for entry in &self.dc {
            let (id, address) = entry.split_once('=').context("DC must be ID=IP:PORT")?;
            let id: i16 = id.parse().context("invalid DC id")?;
            ensure!(
                (-5..=-1).contains(&id) || (1..=5).contains(&id),
                "DC id must be 1..5 or -5..-1"
            );
            let address: SocketAddr = address.parse().context("invalid DC address")?;
            ensure!(address.port() > 0, "DC port must not be zero");
            ensure!(dcs.insert(id, address).is_none(), "duplicate DC id");
        }
        Ok(dcs)
    }
    pub fn dc_media_overrides(&self) -> Result<HashMap<i16, Vec<SocketAddr>>> {
        let mut out: HashMap<i16, Vec<SocketAddr>> = HashMap::new();
        for entry in &self.dc_media_override {
            let (id, address) = entry
                .split_once('=')
                .context("dc_media_override must be ID=IP:PORT")?;
            let id: i16 = id.parse().context("invalid dc_media_override DC id")?;
            ensure!(
                (-5..=-1).contains(&id) || (1..=5).contains(&id),
                "dc_media_override DC id must be 1..5 or -5..-1"
            );
            let address: SocketAddr = address
                .parse()
                .context("invalid dc_media_override address")?;
            ensure!(
                address.port() > 0,
                "dc_media_override port must not be zero"
            );
            let list = out.entry(id).or_default();
            if !list.contains(&address) {
                list.push(address);
            }
        }
        Ok(out)
    }
    pub fn load_secrets_allow_empty(&self) -> Result<Vec<NamedSecret>> {
        let mut out = Vec::new();
        if let Some(path) = &self.secret_file {
            out.push(NamedSecret {
                name: "default".to_string(),
                key: decode_secret_file(path)?,
            });
        }
        if let Some(path) = &self.users_file {
            if path.try_exists().context("users file")? || self.secret_file.is_none() {
                let meta = std::fs::metadata(path).context("users file")?;
                ensure!(meta.len() <= 262_144, "users file exceeds 256 KiB");
                let text = Zeroizing::new(std::fs::read_to_string(path).context("users file")?);
                let map: HashMap<String, String> = serde_json::from_str(&text)
                    .map_err(|_| anyhow::anyhow!("invalid users file JSON"))?;
                let mut names: Vec<_> = map.keys().cloned().collect();
                names.sort();
                for name in names {
                    ensure!(
                        !name.is_empty()
                            && name.len() <= 32
                            && name
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                        "invalid user name"
                    );
                    let mut key = Zeroizing::new([0u8; 16]);
                    hex::decode_to_slice(map[&name].trim(), &mut key[..])
                        .map_err(|_| anyhow::anyhow!("invalid 32-hex secret in users_file"))?;
                    ensure!(
                        !out.iter().any(|existing| *existing.key == *key),
                        "duplicate secret in users_file"
                    );
                    out.push(NamedSecret { name, key });
                }
            }
        }
        Ok(out)
    }

    pub fn secrets(&self) -> Result<Vec<NamedSecret>> {
        let out = self.load_secrets_allow_empty()?;
        ensure!(!out.is_empty(), "at least one secret is required");
        Ok(out)
    }

    pub fn egress_token(&self) -> Result<[u8; 16]> {
        match &self.egress_token_file {
            Some(path) => Ok(*decode_secret_file(path)?),
            None => Ok([0u8; 16]),
        }
    }

    pub fn parsed_egress_allow_from(&self) -> Result<Vec<IpCidr>> {
        let mut cidrs = Vec::with_capacity(self.egress_allow_from.len());
        for raw in &self.egress_allow_from {
            cidrs.push(IpCidr::parse(raw)?);
        }
        Ok(cidrs)
    }

    pub fn parsed_proxy_protocol_allow_from(&self) -> Result<Vec<IpCidr>> {
        let mut cidrs = Vec::with_capacity(self.proxy_protocol_allow_from.len());
        for raw in &self.proxy_protocol_allow_from {
            cidrs.push(IpCidr::parse(raw)?);
        }
        Ok(cidrs)
    }

    pub fn allowed_sni_file(&self) -> Option<PathBuf> {
        self.secret_file
            .as_ref()
            .or(self.users_file.as_ref())
            .or(self.replay_file.as_ref())
            .and_then(|p| p.parent().map(|dir| dir.join("allowed-sni.txt")))
    }

    pub fn allowed_snis(&self) -> Result<String> {
        let mut list = vec![self.sni.trim().to_ascii_lowercase()];
        if let Some(path) = self.allowed_sni_file() {
            match std::fs::metadata(&path) {
                Ok(meta) => {
                    ensure!(meta.len() <= 262_144, "allowed-SNI file exceeds 256 KiB");
                    let text =
                        std::fs::read_to_string(&path).context("reading allowed-SNI file")?;
                    for token in text.split(['\n', '\r', ',']) {
                        let s = token.trim().to_ascii_lowercase();
                        if s.is_empty() {
                            continue;
                        }
                        ensure!(
                            is_valid_sni_hostname(&s),
                            "invalid SNI hostname in allowed-SNI file"
                        );
                        if !list.contains(&s) {
                            list.push(s);
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).context("reading allowed-SNI file metadata");
                }
            }
        }
        Ok(list.join(","))
    }
}

pub fn is_valid_sni_hostname(sni: &str) -> bool {
    !sni.is_empty()
        && sni.len() <= 253
        && sni.is_ascii()
        && sni.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn decode_secret_file(path: &Path) -> Result<Zeroizing<[u8; 16]>> {
    ensure!(
        std::fs::metadata(path).context("secret file")?.len() <= 128,
        "secret file too large"
    );
    let text = Zeroizing::new(std::fs::read_to_string(path).context("secret file")?);
    let mut secret = Zeroizing::new([0; 16]);
    hex::decode_to_slice(text.trim(), &mut secret[..])
        .context("secret must contain exactly 32 hex characters")?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Result<Config> {
        Ok(serde_json::from_str(
            r#"{"secret_file":"secret","sni":"example.com","cover":"example.com:443","dc":["2=149.154.167.51:443"]}"#,
        )?)
    }
    #[test]
    fn defaults_are_bounded_and_unknown_settings_fail() -> Result<()> {
        let c = config()?;
        c.validate()?;
        assert_eq!(c.listen, SocketAddr::from(([127, 0, 0, 1], 24443)));
        assert_eq!(c.max_connections, 128);
        assert!(!c.enable_dd);
        assert_eq!(c.fake_tls_cert_bytes, mtevil_proto::DEFAULT_CERT_BYTES);
        assert_eq!(c.fake_tls_cert_jitter, mtevil_proto::DEFAULT_CERT_JITTER);
        assert_eq!(c.egress_cooldown_base_ms, 3_000);
        assert_eq!(c.egress_cooldown_max_ms, 60_000);
        assert_eq!(c.egress_probe_interval_secs, 30);
        assert_eq!(c.egress_probe_degraded_interval_secs, 5);
        assert_eq!(c.egress_hedge_ms, 400);
        assert!(c.egress_accept_legacy);
        assert!(c.egress_use_mtv3);
        assert!(c.egress_allow_from.is_empty());
        assert_eq!(c.egress_max_failed_per_ip, 16);
        assert_eq!(c.dc_media_override.len(), 6);
        assert_eq!(c.dc_probe_interval_secs, 60);
        assert_eq!(c.cover_dns_ttl_secs, 60);
        assert!(!c.diagnostics);
        assert!(c.metrics_listen.is_none());
        assert!(serde_json::from_str::<Config>(r#"{"secret_file":"secret","sni":"example.com","cover":"example.com:443","dc":[],"max_conections":100}"#).is_err());
        Ok(())
    }

    #[test]
    fn fake_tls_profile_is_configurable_and_bounded() -> Result<()> {
        let mut c = config()?;
        c.fake_tls_cert_bytes = 4096;
        c.fake_tls_cert_jitter = 128;
        c.validate()?;
        assert_eq!(c.fake_tls_cert_bytes, 4096);

        let mut c = config()?;
        c.fake_tls_cert_bytes = 512;
        c.validate()?;
        c.fake_tls_cert_bytes = 511;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.fake_tls_cert_bytes = mtevil_proto::MAX_CERT_BYTES + 1;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.fake_tls_cert_jitter = 4096;
        assert!(c.validate().is_err());

        let dir = std::env::temp_dir().join(format!("mtevil-config-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let omitted_path = dir.join("omitted.json");
        std::fs::write(
            &omitted_path,
            r#"{"secret_file":"s","sni":"mozilla.org","cover":"mozilla.org:443","dc":["2=149.154.167.51:443"]}"#,
        )?;
        let loaded_omitted = Config::load(&omitted_path)?;
        assert!(!loaded_omitted.fake_tls_cert_bytes_explicit);
        assert_eq!(
            loaded_omitted.fake_tls_cert_bytes,
            mtevil_proto::DEFAULT_CERT_BYTES
        );
        assert_eq!(
            loaded_omitted.fake_tls_cert_jitter,
            mtevil_proto::DEFAULT_CERT_JITTER
        );

        let explicit_path = dir.join("explicit.json");
        std::fs::write(
            &explicit_path,
            r#"{"secret_file":"s","sni":"mozilla.org","cover":"mozilla.org:443","dc":["2=149.154.167.51:443"],"fake_tls_cert_bytes":2878}"#,
        )?;
        let loaded_explicit = Config::load(&explicit_path)?;
        assert!(loaded_explicit.fake_tls_cert_bytes_explicit);
        assert_eq!(loaded_explicit.fake_tls_cert_bytes, 2878);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
    #[test]
    fn malformed_limits_hosts_and_duplicate_dcs_are_rejected() -> Result<()> {
        let mut c = config()?;
        c.max_connections = 0;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.idle_timeout_secs = 0;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.sni = "https://example.com".into();
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.cover = "example.com:0".into();
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.dc.push("-2=149.154.167.151:443".into());
        c.validate()?;
        let dcs = c.datacenters()?;
        assert_eq!(dcs.get(&-2).copied(), Some("149.154.167.151:443".parse()?));
        let mut c_zero = config()?;
        c_zero.dc.push("0=149.154.167.51:443".into());
        assert!(c_zero.validate().is_err());
        let mut c = config()?;
        c.dc.push(c.dc[0].clone());
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.client_mss = Some(92);
        c.client_mss_bulk = Some(1400);
        c.validate()?;
        c.client_mss = Some(87);
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.client_mss_bulk = Some(1461);
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.egress_cooldown_base_ms = 5_000;
        c.egress_cooldown_max_ms = 3_000;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.egress_cooldown_base_ms = 10;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.egress_probe_interval_secs = 10;
        c.egress_probe_degraded_interval_secs = 20;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.egress_hedge_ms = 30_001;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.egress_max_failed_per_ip = 0;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.egress_allow_from = vec!["10.203.0.0/24".into(), "2001:db8::/32".into()];
        c.validate()?;
        let cidrs = c.parsed_egress_allow_from()?;
        assert!(cidrs[0].contains("10.203.0.42".parse()?));
        assert!(!cidrs[0].contains("10.203.1.1".parse()?));
        assert!(cidrs[1].contains("2001:db8::1".parse()?));
        let mut c = config()?;
        c.egress_allow_from = vec!["10.203.0.0/33".into()];
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.dc_media_override = vec!["0=149.154.167.151:443".into()];
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.dc_probe_interval_secs = 86_401;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.cover_dns_ttl_secs = 0;
        assert!(c.validate().is_err());
        let mut c = config()?;
        c.metrics_listen = Some("127.0.0.1:9108".parse()?);
        c.validate()?;
        c.metrics_listen = Some("0.0.0.0:9108".parse()?);
        assert!(c.validate().is_err());

        let edge: Config = serde_json::from_str(
            r#"{"role":"edge","users_file":"users.json","sni":"example.com","cover":"127.0.0.1:8443","egress_upstreams":["10.203.0.9:29443"],"flight_shaping":true}"#,
        )?;
        edge.validate()?;
        assert_eq!(edge.egress_strategy, EgressStrategy::RoundRobin);
        let ordered_edge: Config = serde_json::from_str(
            r#"{"role":"edge","users_file":"users.json","sni":"example.com","cover":"127.0.0.1:8443","egress_upstreams":["10.203.0.9:29443"],"egress_strategy":"ordered"}"#,
        )?;
        ordered_edge.validate()?;
        assert_eq!(ordered_edge.egress_strategy, EgressStrategy::Ordered);
        let egress: Config = serde_json::from_str(
            r#"{"role":"egress","listen":"10.203.0.9:29443","dc":["2=149.154.167.51:443"]}"#,
        )?;
        egress.validate()?;

        // H1: proxy_protocol validation requires loopback listen or explicit allow_from CIDRs
        let mut pp_loopback = config()?;
        pp_loopback.proxy_protocol = true;
        pp_loopback.listen = "127.0.0.1:24443".parse()?;
        pp_loopback.validate()?;

        let mut pp_v4_mapped_loopback = config()?;
        pp_v4_mapped_loopback.proxy_protocol = true;
        pp_v4_mapped_loopback.listen = "[::ffff:127.0.0.1]:24443".parse()?;
        pp_v4_mapped_loopback.validate()?;

        let mut pp_public_no_allow = config()?;
        pp_public_no_allow.proxy_protocol = true;
        pp_public_no_allow.listen = "0.0.0.0:24443".parse()?;
        assert!(pp_public_no_allow.validate().is_err());

        let mut pp_public_with_cidr = config()?;
        pp_public_with_cidr.proxy_protocol = true;
        pp_public_with_cidr.listen = "0.0.0.0:24443".parse()?;
        pp_public_with_cidr.proxy_protocol_allow_from = vec!["127.0.0.1/32".into()];
        pp_public_with_cidr.validate()?;

        let mut pp_bad_cidr = config()?;
        pp_bad_cidr.proxy_protocol_allow_from = vec!["10.0.0.0/99".into()];
        assert!(pp_bad_cidr.validate().is_err());

        let pp_egress: Config = serde_json::from_str(
            r#"{"role":"egress","listen":"127.0.0.1:29443","proxy_protocol":true,"dc":["2=149.154.167.51:443"]}"#,
        )?;
        assert!(pp_egress.validate().is_err());
        egress.validate()?;
        Ok(())
    }

    #[test]
    fn ip_cidr_normalizes_ipv4_mapped_ipv6_on_parse_and_contains() -> Result<()> {
        let v4_cidr = IpCidr::parse("10.203.0.0/24")?;
        let mapped_cidr = IpCidr::parse("::ffff:10.203.0.0/120")?;
        let mapped_host = IpCidr::parse("::ffff:10.203.0.42")?;
        let v6_cidr = IpCidr::parse("2001:db8::/32")?;
        assert!(v4_cidr.contains("10.203.0.42".parse()?));
        assert!(v4_cidr.contains("::ffff:10.203.0.42".parse()?));
        assert!(!v4_cidr.contains("::ffff:10.204.0.1".parse()?));
        assert!(mapped_cidr.contains("10.203.0.42".parse()?));
        assert!(mapped_cidr.contains("::ffff:10.203.0.42".parse()?));
        assert!(!mapped_cidr.contains("10.204.0.1".parse()?));
        assert!(mapped_host.contains("10.203.0.42".parse()?));
        assert!(mapped_host.contains("::ffff:10.203.0.42".parse()?));
        assert!(!mapped_host.contains("10.203.0.43".parse()?));
        assert!(v6_cidr.contains("2001:db8::1".parse()?));
        assert!(!v6_cidr.contains("10.203.0.42".parse()?));
        assert!(!v6_cidr.contains("::ffff:10.203.0.42".parse()?));
        Ok(())
    }

    #[test]
    fn allowed_snis_missing_read_error_parse_error_and_empty_are_distinct() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "mtevil-sni-parse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let secret = dir.join("secret");
        std::fs::write(&secret, "00112233445566778899aabbccddeeff\n")?;
        let allowed = dir.join("allowed-sni.txt");
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "role": "direct",
            "listen": "127.0.0.1:0",
            "secret_file": secret,
            "sni": "Example.COM",
            "cover": "127.0.0.1:1",
            "dc": ["2=127.0.0.1:1"]
        }))?;
        // Missing optional file: primary SNI only, no error.
        assert_eq!(cfg.allowed_snis()?, "example.com");
        // Explicitly empty file: primary SNI only.
        std::fs::write(&allowed, " \n\n")?;
        assert_eq!(cfg.allowed_snis()?, "example.com");
        // Valid list: lowercased, deduplicated, primary always present.
        std::fs::write(&allowed, "Old.Example.com\nexample.com,old.example.com\n")?;
        assert_eq!(cfg.allowed_snis()?, "example.com,old.example.com");
        // Parse error must not silently shrink the list.
        std::fs::write(&allowed, "not a valid hostname\n")?;
        let err = cfg.allowed_snis().err().context("invalid SNI must fail")?;
        assert!(format!("{err:#}").contains("invalid SNI hostname"));
        // Read error (directory in place of file) must not silently shrink.
        std::fs::remove_file(&allowed)?;
        std::fs::create_dir(&allowed)?;
        let err = cfg
            .allowed_snis()
            .err()
            .context("directory must be a read error")?;
        assert!(format!("{err:#}").contains("allowed-SNI file"));
        std::fs::remove_dir(&allowed)?;
        // Permission denied on Unix when not running as root.
        std::fs::write(&allowed, "old.example.com\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&allowed, std::fs::Permissions::from_mode(0o000))?;
            let res = cfg.allowed_snis();
            std::fs::set_permissions(&allowed, std::fs::Permissions::from_mode(0o600))?;
            if res.is_err() {
                assert!(
                    format!("{:#}", res.err().unwrap_or_else(|| anyhow::anyhow!("")))
                        .contains("allowed-SNI file")
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn optional_missing_users_file_does_not_resurrect_deleted_users() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "mtevil-users-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let secret = dir.join("secret");
        std::fs::write(&secret, "00112233445566778899aabbccddeeff\n")?;
        let users = dir.join("users.json");
        let both: Config = serde_json::from_value(serde_json::json!({
            "role": "direct", "listen": "127.0.0.1:0",
            "secret_file": secret, "users_file": users,
            "sni": "example.com", "cover": "127.0.0.1:1", "dc": ["2=127.0.0.1:1"]
        }))?;
        // Missing optional users file: only the default secret remains.
        let secrets = both.load_secrets_allow_empty()?;
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].name, "default");
        // Explicitly empty users file with only users_file revokes everyone.
        let only_users: Config = serde_json::from_value(serde_json::json!({
            "role": "direct", "listen": "127.0.0.1:0",
            "users_file": users,
            "sni": "example.com", "cover": "127.0.0.1:1", "dc": ["2=127.0.0.1:1"]
        }))?;
        std::fs::write(&users, "{}\n")?;
        assert!(only_users.load_secrets_allow_empty()?.is_empty());
        std::fs::write(&users, r#""private-input""#)?;
        let error = both
            .load_secrets_allow_empty()
            .err()
            .context("missing load error")?;
        ensure!(
            !format!("{error:#}").contains("private-input"),
            "users content in startup error"
        );
        // If the only users file disappears, loading fails instead of using stale values.
        std::fs::remove_file(&users)?;
        assert!(only_users.load_secrets_allow_empty().is_err());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
