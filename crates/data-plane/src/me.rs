//! Telegram Middle-End (ME) runtime manager, config refresher, hot-reloading `ad_tag`,
//! and client-to-ME framed relay for `direct` mode (ADR-002 Phase 2).
use crate::config;
use crate::relay::{
    relay_until_end, relay_until_end_with_drain, stream_raw_fd, write_all_counted,
    write_client_bytes, HelloDiag, RelayOutcome, RelayStats, TlsReader, DC_EOF_SHUTDOWN_TIMEOUT,
    RELAY_WRITE_TIMEOUT,
};
use crate::serve::{graceful_fin_close, DrainRx};
use crate::ws_egress::UpstreamStream;
use crate::{telemetry, wire, State};
use anyhow::{ensure, Context, Result};
use mtevil_me_pool::{
    MeClientProto, MeConfigBundle, MeConnOptions, MeDiskCache, MeInboundEvent, MePool,
    MePoolConfig, MeSession,
};
use rand::{Rng, RngCore};
use serde_json::json;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{timeout, Instant};

#[cfg(test)]
use crate::access_lock;
#[cfg(test)]
use crate::config::{Config, EgressStrategy, NamedSecret};
#[cfg(test)]
use crate::connect::{connect_upstream, connect_upstream_mtv4, EGRESS_ACK_OK};
#[cfg(test)]
use crate::cover::CoverResolver;
#[cfg(test)]
use crate::egress_health::EgressHealth;
#[cfg(test)]
use crate::egress_server::{serve_egress_with_security, EgressSecurityConfig};
#[cfg(test)]
use crate::relay::{io_kind, NONE_US};
#[cfg(test)]
use crate::serve::{inactive_drain_rx, serve};
#[cfg(test)]
use anyhow::bail;
#[cfg(test)]
use mtevil_guard::replay::ReplayCache;
#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use tokio::sync::Semaphore;
#[cfg(test)]
use zeroize::Zeroizing;

const MAX_ME_FETCH_BYTES: usize = 256 * 1024;
const ME_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const ME_FALLBACK_EVENT_PERIOD: Duration = Duration::from_secs(60);
const ME_REFRESH_BACKOFF_MIN: Duration = Duration::from_secs(30);
const ME_REFRESH_BACKOFF_MAX: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Default)]
pub struct MeTelemetrySnapshot {
    pub enabled: bool,
    pub fallback_to_direct: bool,
    pub degraded: bool,
    pub alive_connections: usize,
    pub total_slots: usize,
    pub configured_dcs: usize,
    pub config_age_secs: Option<u64>,
    pub backpressure_drops: u64,
    pub dropped_close_ext: u64,
    pub ad_tag_configured: bool,
}

pub(crate) struct MeRuntime {
    cfg: config::MeConfig,
    cache: MeDiskCache,
    pool: Mutex<Option<MePool>>,
    ad_tag: RwLock<Option<[u8; 16]>>,
    ad_tag_mtime: Mutex<Option<SystemTime>>,
    last_config_updated_unix: AtomicU64,
    fallback_event_state: Mutex<(Option<Instant>, u64)>,
    counters: Arc<telemetry::Counters>,
    shutdown_tx: watch::Sender<bool>,
    stopped: AtomicBool,
}

impl MeRuntime {
    pub(crate) async fn start(
        cfg: config::MeConfig,
        default_cache_dir: PathBuf,
        counters: Arc<telemetry::Counters>,
    ) -> Arc<Self> {
        Self::start_with_backoff(
            cfg,
            default_cache_dir,
            counters,
            ME_REFRESH_BACKOFF_MIN,
            ME_REFRESH_BACKOFF_MAX,
        )
        .await
    }

    pub(crate) async fn start_with_backoff(
        cfg: config::MeConfig,
        default_cache_dir: PathBuf,
        counters: Arc<telemetry::Counters>,
        backoff_min: Duration,
        backoff_max: Duration,
    ) -> Arc<Self> {
        let cache_dir = cfg.cache_dir.clone().unwrap_or(default_cache_dir);
        let cache = MeDiskCache::new(cache_dir);
        let initial_tag = cfg
            .ad_tag_file
            .as_deref()
            .and_then(|p| read_ad_tag_with_mtime(p).ok());
        let (ad_tag_val, ad_tag_mtime) = match initial_tag {
            Some((tag, mtime)) => (tag, mtime),
            None => (None, None),
        };
        let (shutdown_tx, _) = watch::channel(false);

        let rt = Arc::new(Self {
            cfg: cfg.clone(),
            cache,
            pool: Mutex::new(None),
            ad_tag: RwLock::new(ad_tag_val),
            ad_tag_mtime: Mutex::new(ad_tag_mtime),
            last_config_updated_unix: AtomicU64::new(0),
            fallback_event_state: Mutex::new((None, 0)),
            counters,
            shutdown_tx,
            stopped: AtomicBool::new(false),
        });

        // Initial load: try remote fetch first, fall back to LKG disk cache, never crash-loop.
        match rt.fetch_and_save_bundle().await {
            Ok(bundle) => {
                rt.install_bundle(bundle);
                telemetry::event(
                    "me_config_loaded",
                    0,
                    json!({
                        "source": "remote",
                        "ad_tag": if rt.current_ad_tag().is_some() { "configured" } else { "disabled" },
                        "send_client_ip": rt.cfg.send_client_ip,
                        "fallback_to_direct": rt.cfg.fallback_to_direct,
                    }),
                );
            }
            Err(err) => {
                rt.counters
                    .me_refresh_errors
                    .fetch_add(1, Ordering::Relaxed);
                match rt.cache.load() {
                    Ok(lkg) => {
                        rt.install_bundle(lkg);
                        telemetry::event(
                            "me_config_loaded",
                            0,
                            json!({
                                "source": "lkg_cache",
                                "fetch_error": format!("{err:#}"),
                                "fallback_to_direct": rt.cfg.fallback_to_direct,
                            }),
                        );
                    }
                    Err(cache_err) => {
                        telemetry::event(
                            "me_startup_degraded",
                            0,
                            json!({
                                "fetch_error": format!("{err:#}"),
                                "cache_error": format!("{cache_err:#}"),
                                "fallback_to_direct": rt.cfg.fallback_to_direct,
                            }),
                        );
                    }
                }
            }
        }

        // Background refresh task: periodic refresh on success, exponential backoff on failure.
        let rt_bg = rt.clone();
        let mut stop_rx = rt.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut failures: u32 = if rt_bg.has_pool() { 0 } else { 1 };
            let refresh_interval = Duration::from_secs(rt_bg.cfg.refresh_interval_secs.max(1));
            loop {
                let wait = if failures == 0 {
                    refresh_interval
                } else {
                    mtevil_egress::compute_egress_cooldown(backoff_min, backoff_max, failures)
                };
                let stopped = tokio::select! {
                    biased;
                    _ = stop_rx.wait_for(|&s| s) => true,
                    () = tokio::time::sleep(wait) => false,
                };
                if stopped || rt_bg.stopped.load(Ordering::Relaxed) {
                    break;
                }
                match rt_bg.fetch_and_save_bundle().await {
                    Ok(bundle) => {
                        failures = 0;
                        rt_bg.install_bundle(bundle);
                        telemetry::event("me_config_refreshed", 0, json!({"status": "ok"}));
                    }
                    Err(err) => {
                        failures = failures.saturating_add(1);
                        rt_bg
                            .counters
                            .me_refresh_errors
                            .fetch_add(1, Ordering::Relaxed);
                        telemetry::event(
                            "me_config_refresh_failed",
                            0,
                            json!({
                                "failures": failures,
                                "error": format!("{err:#}"),
                            }),
                        );
                    }
                }
            }
        });

        // Hot-reload `ad_tag_file` every 2 seconds without restart.
        if rt.cfg.ad_tag_file.is_some() {
            let rt_tag = rt.clone();
            let mut stop_rx_tag = rt.shutdown_tx.subscribe();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(2));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx_tag.wait_for(|&s| s) => break,
                        _ = ticker.tick() => {}
                    }
                    rt_tag.reload_ad_tag_if_changed();
                }
            });
        }

        rt
    }

    pub(crate) fn reload_ad_tag_if_changed(&self) {
        let Some(ref path) = self.cfg.ad_tag_file else {
            return;
        };
        if !path.exists() {
            let had_tag = {
                let mut w = self.ad_tag.write().unwrap_or_else(|e| e.into_inner());
                w.take().is_some()
            };
            if had_tag {
                let mut mt = self.ad_tag_mtime.lock().unwrap_or_else(|e| e.into_inner());
                *mt = None;
                telemetry::event("me_ad_tag_reloaded", 0, json!({"status": "disabled"}));
            }
            return;
        }
        let cur_mtime = std::fs::metadata(path).ok().and_then(|m| m.modified().ok());
        {
            let prev_mtime = self.ad_tag_mtime.lock().unwrap_or_else(|e| e.into_inner());
            if cur_mtime.is_some() && *prev_mtime == cur_mtime {
                return;
            }
        }
        match read_ad_tag_with_mtime(path) {
            Ok((tag, mtime)) => {
                {
                    let mut w = self.ad_tag.write().unwrap_or_else(|e| e.into_inner());
                    *w = tag;
                }
                {
                    let mut mt = self.ad_tag_mtime.lock().unwrap_or_else(|e| e.into_inner());
                    *mt = mtime;
                }
                telemetry::event(
                    "me_ad_tag_reloaded",
                    0,
                    json!({"status": if tag.is_some() { "configured" } else { "disabled" }}),
                );
            }
            Err(err) => {
                telemetry::event(
                    "me_ad_tag_reload_failed",
                    0,
                    json!({"error": format!("{err:#}")}),
                );
            }
        }
    }

    async fn fetch_and_save_bundle(&self) -> Result<MeConfigBundle> {
        let secret_bytes = fetch_url_bounded(&self.cfg.proxy_secret_url).await?;
        let conf_bytes = fetch_url_bounded(&self.cfg.proxy_config_url).await?;
        let conf_text =
            String::from_utf8(conf_bytes).context("proxy-multi.conf is not valid UTF-8")?;
        // Validate & atomically persist LKG cache (corrupted response never overwrites LKG).
        self.cache.save_validated(&secret_bytes, &conf_text)
    }

    fn install_bundle(&self, bundle: MeConfigBundle) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.last_config_updated_unix
            .store(now_unix, Ordering::Relaxed);
        let pool_cfg = MePoolConfig {
            conns_per_dc: self.cfg.pool_size,
            drain_timeout: Duration::from_secs(self.cfg.drain_timeout_secs),
            conn_opts: MeConnOptions {
                public_ipv4: self.cfg.public_ipv4,
                ..MeConnOptions::default()
            },
            ..MePoolConfig::default()
        };
        let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(existing) => existing.update_config(bundle),
            None => *guard = Some(MePool::start(bundle, pool_cfg)),
        }
    }

    fn has_pool(&self) -> bool {
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub(crate) fn current_ad_tag(&self) -> Option<[u8; 16]> {
        *self.ad_tag.read().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn fallback_to_direct(&self) -> bool {
        self.cfg.fallback_to_direct
    }

    pub(crate) fn send_client_ip(&self) -> bool {
        self.cfg.send_client_ip
    }

    pub(crate) fn open_session(
        &self,
        dc_id: i16,
        remote_addr: Option<SocketAddrV4>,
        proto: wire::ClientProtoKind,
    ) -> Result<MeSession> {
        let pool = {
            let guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .clone()
                .ok_or_else(|| anyhow::anyhow!("ME pool not initialized yet"))?
        };
        let ad_tag = self.current_ad_tag();
        pool.open_session(dc_id, remote_addr, to_me_proto(proto), ad_tag)
    }

    pub(crate) fn record_fallback_to_direct(&self, session_id: u64, dc_id: i16, reason: &str) {
        self.counters
            .me_fallback_direct_total
            .fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let emit = {
            let mut st = self
                .fallback_event_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match st.0 {
                Some(last) if now.duration_since(last) < ME_FALLBACK_EVENT_PERIOD => {
                    st.1 = st.1.saturating_add(1);
                    None
                }
                _ => {
                    let suppressed = st.1;
                    st.0 = Some(now);
                    st.1 = 0;
                    Some(suppressed)
                }
            }
        };
        if let Some(suppressed) = emit {
            telemetry::event(
                "me_fallback_direct",
                session_id,
                json!({
                    "dc": dc_id,
                    "reason": reason,
                    "suppressed": suppressed,
                }),
            );
        }
    }

    pub(crate) fn telemetry_snapshot(&self) -> MeTelemetrySnapshot {
        let pool_health = {
            let guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(MePool::health)
        };
        let last_unix = self.last_config_updated_unix.load(Ordering::Relaxed);
        let config_age_secs = if last_unix == 0 {
            None
        } else {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(last_unix);
            Some(now_unix.saturating_sub(last_unix))
        };
        let ad_tag_configured = self.current_ad_tag().is_some();
        match pool_health {
            Some(h) => MeTelemetrySnapshot {
                enabled: true,
                fallback_to_direct: self.cfg.fallback_to_direct,
                degraded: h.degraded,
                alive_connections: h.alive_connections,
                total_slots: h.total_slots,
                configured_dcs: h.configured_dcs,
                config_age_secs,
                backpressure_drops: h.backpressure_drops,
                dropped_close_ext: h.dropped_close_ext,
                ad_tag_configured,
            },
            None => MeTelemetrySnapshot {
                enabled: true,
                fallback_to_direct: self.cfg.fallback_to_direct,
                degraded: true,
                alive_connections: 0,
                total_slots: 0,
                configured_dcs: 0,
                config_age_secs,
                backpressure_drops: 0,
                dropped_close_ext: 0,
                ad_tag_configured,
            },
        }
    }

    pub(crate) fn shutdown(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        let _ = self.shutdown_tx.send(true);
        let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pool) = guard.take() {
            pool.shutdown();
        }
    }
}

fn read_ad_tag_with_mtime(path: &Path) -> Result<(Option<[u8; 16]>, Option<SystemTime>)> {
    let mtime = std::fs::metadata(path).ok().and_then(|m| m.modified().ok());
    let tag = config::load_ad_tag_file(path)?;
    Ok((tag, mtime))
}

/// Extract IPv4 peer address (normalizing IPv4-mapped IPv6) for `RPC_PROXY_REQ`.
/// Never logged or persisted.
pub(crate) fn extract_client_ipv4(addr: Option<SocketAddr>) -> Option<SocketAddrV4> {
    let sa = addr?;
    match sa.ip() {
        IpAddr::V4(v4) => Some(SocketAddrV4::new(v4, sa.port())),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| SocketAddrV4::new(v4, sa.port())),
    }
}

/// Fetch `http://` (native bounded async TCP) or `https://` (system `curl` with TLS 1.2+ CA verify)
/// with strict size bound (`MAX_ME_FETCH_BYTES`) and timeout (`ME_FETCH_TIMEOUT`).
pub(crate) async fn fetch_url_bounded(url: &str) -> Result<Vec<u8>> {
    config::validate_me_config_url(url)?;
    if let Some(rest) = url.strip_prefix("http://") {
        fetch_http_plain_bounded(rest).await
    } else if url.starts_with("https://") {
        fetch_https_via_curl_bounded(url).await
    } else {
        anyhow::bail!("unsupported ME config URL scheme");
    }
}

async fn fetch_http_plain_bounded(rest: &str) -> Result<Vec<u8>> {
    let (host_port, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    let mut stream = timeout(ME_FETCH_TIMEOUT, TcpStream::connect(host_port))
        .await
        .context("ME config HTTP connect timeout")?
        .context("ME config HTTP connect failed")?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: mtevil\r\nConnection: close\r\n\r\n"
    );
    timeout(ME_FETCH_TIMEOUT, stream.write_all(req.as_bytes()))
        .await
        .context("ME config HTTP write timeout")?
        .context("ME config HTTP write failed")?;

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let max_raw = MAX_ME_FETCH_BYTES + 16 * 1024;
    timeout(ME_FETCH_TIMEOUT, async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            ensure!(
                raw.len().saturating_add(n) <= max_raw,
                "ME config HTTP response exceeds bound"
            );
            raw.extend_from_slice(&buf[..n]);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("ME config HTTP read timeout")??;

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response header"))?;
    let header_str = std::str::from_utf8(&raw[..sep]).context("non-UTF8 HTTP response header")?;
    let status_line = header_str.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    ensure!(code == 200, "ME config HTTP returned status {code}");
    let body = raw[sep + 4..].to_vec();
    ensure!(
        body.len() <= MAX_ME_FETCH_BYTES,
        "ME config body exceeds {MAX_ME_FETCH_BYTES} bytes"
    );
    Ok(body)
}

async fn fetch_https_via_curl_bounded(url: &str) -> Result<Vec<u8>> {
    let output = timeout(
        ME_FETCH_TIMEOUT,
        tokio::process::Command::new("curl")
            .args([
                "-fsSL",
                "--max-time",
                "12",
                "--max-filesize",
                &MAX_ME_FETCH_BYTES.to_string(),
                "--proto",
                "=https",
                "--tlsv1.2",
                url,
            ])
            .output(),
    )
    .await
    .context("ME config HTTPS fetch timeout")?
    .context("spawning curl for ME config HTTPS fetch")?;
    ensure!(
        output.status.success(),
        "ME config HTTPS fetch failed with status {}",
        output.status
    );
    ensure!(
        output.stdout.len() <= MAX_ME_FETCH_BYTES,
        "ME config HTTPS body exceeds {MAX_ME_FETCH_BYTES} bytes"
    );
    Ok(output.stdout)
}

pub(crate) struct EdgeMeSettings {
    pub(crate) fallback_to_direct: bool,
    pub(crate) send_client_ip: bool,
    fallback_event_state: Mutex<(Option<Instant>, u64)>,
}

impl EdgeMeSettings {
    pub(crate) fn new(fallback_to_direct: bool, send_client_ip: bool) -> Self {
        Self {
            fallback_to_direct,
            send_client_ip,
            fallback_event_state: Mutex::new((None, 0)),
        }
    }

    pub(crate) fn record_fallback_to_direct(
        &self,
        counters: &telemetry::Counters,
        session_id: u64,
        dc_id: i16,
        reason: &str,
    ) {
        counters
            .me_fallback_direct_total
            .fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let emit = {
            let mut st = self
                .fallback_event_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match st.0 {
                Some(last) if now.duration_since(last) < ME_FALLBACK_EVENT_PERIOD => {
                    st.1 = st.1.saturating_add(1);
                    None
                }
                _ => {
                    let suppressed = st.1;
                    st.0 = Some(now);
                    st.1 = 0;
                    Some(suppressed)
                }
            }
        };
        if let Some(suppressed) = emit {
            telemetry::event(
                "me_fallback_direct",
                session_id,
                json!({
                    "dc": dc_id,
                    "reason": reason,
                    "suppressed": suppressed,
                }),
            );
        }
    }
}

pub(crate) fn to_me_proto(kind: wire::ClientProtoKind) -> MeClientProto {
    match kind {
        wire::ClientProtoKind::Abridged => MeClientProto::Abridged,
        wire::ClientProtoKind::Intermediate => MeClientProto::Intermediate,
        wire::ClientProtoKind::PaddedIntermediate => MeClientProto::PaddedIntermediate,
    }
}

/// Read one `MTV4` frame from an async reader, checking length bounds before allocating (INV-08).
pub(crate) async fn read_mtv4_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<wire::Mtv4Frame>> {
    let mut hdr = [0u8; wire::MTV4_FRAME_HEADER_LEN];
    let first = r.read(&mut hdr[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    r.read_exact(&mut hdr[1..]).await?;
    let (kind, len) = wire::parse_mtv4_frame_header(&hdr)?;
    match kind {
        wire::MTV4_FRAME_PAYLOAD => {
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).await?;
            Ok(Some(wire::Mtv4Frame::Payload(body)))
        }
        wire::MTV4_FRAME_PAYLOAD_QUICK_ACK => {
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).await?;
            Ok(Some(wire::Mtv4Frame::PayloadQuickAck(body)))
        }
        wire::MTV4_FRAME_QUICK_ACK => {
            let mut key_bytes = [0u8; 4];
            r.read_exact(&mut key_bytes).await?;
            Ok(Some(wire::Mtv4Frame::QuickAck(u32::from_be_bytes(
                key_bytes,
            ))))
        }
        wire::MTV4_FRAME_EOF => Ok(Some(wire::Mtv4Frame::Eof)),
        _ => anyhow::bail!("unknown MTV4 frame kind {kind}"),
    }
}

/// Edge-side `MTV4` relay: decodes client transport (abridged/intermediate/padded-intermediate)
/// and forwards bounded MTProto frames over an authenticated `MTV4` stream to `egress`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_edge_mtv4_session(
    client: &mut TcpStream,
    mut upstream: UpstreamStream,
    route: &'static str,
    state: &State,
    session_id: u64,
    t0: Instant,
    user: String,
    transport: wire::ClientTransport,
    tls: Option<TlsReader>,
    hello_read_us: u64,
    flight_written_us: Option<u64>,
    diag: HelloDiag,
    drain_rx: DrainRx,
) -> Result<()> {
    struct MeActiveGuard(Arc<telemetry::Counters>);
    impl Drop for MeActiveGuard {
        fn drop(&mut self) {
            self.0.me_active_sessions.fetch_sub(1, Ordering::Relaxed);
        }
    }
    state
        .counters
        .me_active_sessions
        .fetch_add(1, Ordering::Relaxed);
    let _me_guard = MeActiveGuard(state.counters.clone());

    let us = || t0.elapsed().as_micros() as u64;
    let framed = tls.is_some();
    let kind = transport.kind;
    let mut client_decrypt = transport.decrypt;
    let mut client_encrypt = transport.encrypt;

    telemetry::event(
        "authenticated",
        session_id,
        json!({
            "user": user,
            "dc": transport.dc,
            "route": route,
            "protocol": "mtv4",
            "transport": kind.as_str(),
            "mode": if framed { "ee" } else { "dd" },
            "hello_read_us": hello_read_us,
            "flight_written_us": flight_written_us,
            "inner_header_us": us(),
            "client_hello_bytes": diag.client_hello_bytes,
            "client_hello_records": diag.client_hello_records,
            "record_version": diag.record_version,
            "client_template": diag.client_template,
            "cipher_suite": diag.cipher_suite,
            "flight_bytes": diag.flight_bytes,
            "fake_tls_cert_bytes": diag.fake_tls_cert_bytes,
        }),
    );

    let client_fd = stream_raw_fd(client);
    let upstream_fd = stream_raw_fd(upstream.tcp_ref());
    let relay = RelayStats {
        counters: Some(state.counters.clone()),
        client_fd,
        upstream_fd,
        flow_user: Arc::from(user.as_str()),
        diagnostics: state.live_diagnostics(),
        ..RelayStats::default()
    };
    let relay_start_us = us();
    let max_dec_buf = wire::MAX_MTPROTO_FRAME_LEN + 64;

    let result = {
        let (mut cr, mut cw) = client.split();
        let (mut ur, mut uw) = tokio::io::split(&mut upstream);
        relay_until_end_with_drain(
            &relay,
            state.idle,
            drain_rx,
            async {
                let mut tls = tls;
                let mut raw = [0u8; 16 * 1024];
                let mut dec_buf = Vec::with_capacity(16 * 1024);
                loop {
                    let n = match tls.as_mut() {
                        Some(reader) => reader.read_into(&mut cr, &mut raw).await?,
                        None => cr.read(&mut raw).await?,
                    };
                    if n == 0 {
                        break;
                    }
                    relay.uploaded.fetch_add(n as u64, Ordering::Relaxed);
                    relay.client_reads.fetch_add(1, Ordering::Relaxed);
                    relay.stamp(&relay.first_up_us, &relay.last_up_us);
                    if let Some(c) = &relay.counters {
                        c.downstream_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    let chunk = &mut raw[..n];
                    wire::crypt(&mut client_decrypt, chunk);
                    ensure!(
                        dec_buf.len().saturating_add(n) <= max_dec_buf,
                        "edge MTV4 decode buffer exceeded bound"
                    );
                    dec_buf.extend_from_slice(chunk);
                    while let Some(view) = wire::decode_client_frame_view(kind, &dec_buf)? {
                        let wire_frame = wire::encode_mtv4_payload_frame(
                            view.payload(&dec_buf),
                            view.quick_ack,
                        )?;
                        dec_buf.drain(..view.total_len);
                        write_all_counted(
                            &mut uw,
                            &wire_frame,
                            0,
                            RELAY_WRITE_TIMEOUT,
                            |wire, _payload| {
                                relay.record_activity();
                                relay.stamp(&relay.first_up_us, &relay.last_up_us);
                                if let Some(c) = &relay.counters {
                                    c.upstream_tx_bytes
                                        .fetch_add(wire as u64, Ordering::Relaxed);
                                }
                            },
                        )
                        .await
                        .map_err(|error| {
                            write_error_context(
                                error,
                                "edge_mtv4_upload_timeout",
                                "edge_mtv4_upload_failed",
                            )
                        })?;
                        relay.dc_writes.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if let Ok(eof_frame) = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof) {
                    let _ = timeout(RELAY_WRITE_TIMEOUT, uw.write_all(&eof_frame)).await;
                }
                let _ = timeout(RELAY_WRITE_TIMEOUT, uw.shutdown()).await;
                Ok::<_, anyhow::Error>(())
            },
            async {
                while let Some(frame) = read_mtv4_frame(&mut ur).await? {
                    match frame {
                        wire::Mtv4Frame::Payload(payload)
                        | wire::Mtv4Frame::PayloadQuickAck(payload) => {
                            if let Some(c) = &relay.counters {
                                c.upstream_rx_bytes.fetch_add(
                                    (wire::MTV4_FRAME_HEADER_LEN + payload.len()) as u64,
                                    Ordering::Relaxed,
                                );
                            }
                            let mut pad = [0u8; 15];
                            let pad_len = if kind == wire::ClientProtoKind::PaddedIntermediate {
                                let n = rand::rngs::OsRng.gen_range(0..=15);
                                rand::rngs::OsRng.fill_bytes(&mut pad[..n]);
                                n
                            } else {
                                0
                            };
                            let mut encoded =
                                wire::encode_client_frame(kind, &payload, &pad[..pad_len])?;
                            wire::crypt(&mut client_encrypt, &mut encoded);
                            write_client_encrypted(
                                &mut cw,
                                &encoded,
                                framed,
                                RELAY_WRITE_TIMEOUT,
                                &relay,
                            )
                            .await?;
                        }
                        wire::Mtv4Frame::QuickAck(confirm_key) => {
                            let mut ack = wire::encode_quick_ack(kind, confirm_key);
                            wire::crypt(&mut client_encrypt, &mut ack);
                            write_client_encrypted(
                                &mut cw,
                                &ack,
                                framed,
                                RELAY_WRITE_TIMEOUT,
                                &relay,
                            )
                            .await?;
                        }
                        wire::Mtv4Frame::Eof => break,
                    }
                }
                let _ = timeout(RELAY_WRITE_TIMEOUT, cw.shutdown()).await;
                Ok::<_, anyhow::Error>(())
            },
        )
        .await
    };

    let mut summary = relay.summary();
    summary["relay_start_us"] = json!(relay_start_us);
    summary["elapsed_us"] = json!(us());
    summary["route"] = json!(route);
    summary["protocol"] = json!("mtv4");
    summary["transport"] = json!(kind.as_str());
    match result {
        Ok(RelayOutcome::Completed) => {
            telemetry::event("relay_closed", session_id, summary);
            Ok(())
        }
        Ok(RelayOutcome::Drained) => {
            if let Ok(eof_frame) = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof) {
                let _ = timeout(Duration::from_millis(150), upstream.write_all(&eof_frame)).await;
            }
            let _ = timeout(Duration::from_millis(150), upstream.shutdown()).await;
            graceful_fin_close(client, state.drain / 2).await;
            summary["final_reason"] = json!("server_drain");
            telemetry::event("relay_closed", session_id, summary);
            Ok(())
        }
        Err(err) => {
            if relay.idle_timed_out.load(Ordering::Relaxed) {
                let _ = timeout(Duration::from_millis(150), upstream.shutdown()).await;
                graceful_fin_close(client, DC_EOF_SHUTDOWN_TIMEOUT).await;
            }
            summary["error"] = json!(format!("{err:#}"));
            telemetry::event("relay_failed", session_id, summary);
            Err(err)
        }
    }
}

/// Egress-side `MTV4` relay: bridges bounded `MTV4` frames from `edge` to a multiplexed `MeSession`.
pub(crate) async fn relay_egress_mtv4_me<E: AsyncRead + AsyncWrite + Unpin>(
    edge: &mut E,
    me_session: MeSession,
    idle: Duration,
    counters: Arc<telemetry::Counters>,
) -> Result<()> {
    struct MeActiveGuard(Arc<telemetry::Counters>);
    impl Drop for MeActiveGuard {
        fn drop(&mut self) {
            self.0.me_active_sessions.fetch_sub(1, Ordering::Relaxed);
        }
    }
    counters.me_active_sessions.fetch_add(1, Ordering::Relaxed);
    let _me_guard = MeActiveGuard(counters.clone());

    let (mut er, mut ew) = tokio::io::split(edge);
    let (mut me_rx, me_tx) = split_me_session_handles(me_session);
    let relay = RelayStats {
        counters: Some(counters.clone()),
        ..RelayStats::default()
    };

    let result = relay_until_end(
        &relay,
        idle,
        async {
            while let Some(frame) = read_mtv4_frame(&mut er).await? {
                match frame {
                    wire::Mtv4Frame::Payload(payload) => {
                        let wire_len = wire::MTV4_FRAME_HEADER_LEN + payload.len();
                        relay.uploaded.fetch_add(wire_len as u64, Ordering::Relaxed);
                        counters
                            .downstream_rx_bytes
                            .fetch_add(wire_len as u64, Ordering::Relaxed);
                        timeout(
                            RELAY_WRITE_TIMEOUT,
                            me_tx.send_frame_with_flags(&payload, false),
                        )
                        .await
                        .context("egress_mtv4_me_send_timeout")??;
                        // F-09/F-10, INV-03/05. Timestamp and TX counters move
                        // only after the ME pool accepted the frame; a blocked
                        // queue send is not reported as transfer progress.
                        relay.stamp(&relay.first_up_us, &relay.last_up_us);
                        counters
                            .upstream_tx_bytes
                            .fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                    wire::Mtv4Frame::PayloadQuickAck(payload) => {
                        let wire_len = wire::MTV4_FRAME_HEADER_LEN + payload.len();
                        relay.uploaded.fetch_add(wire_len as u64, Ordering::Relaxed);
                        counters
                            .downstream_rx_bytes
                            .fetch_add(wire_len as u64, Ordering::Relaxed);
                        timeout(
                            RELAY_WRITE_TIMEOUT,
                            me_tx.send_frame_with_flags(&payload, true),
                        )
                        .await
                        .context("egress_mtv4_me_send_timeout")??;
                        relay.stamp(&relay.first_up_us, &relay.last_up_us);
                        counters
                            .upstream_tx_bytes
                            .fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                    wire::Mtv4Frame::QuickAck(_) => {}
                    wire::Mtv4Frame::Eof => break,
                }
            }
            Ok::<_, anyhow::Error>(())
        },
        async {
            while let Some(ev) = me_rx.recv_event().await {
                let wire_frame = match ev {
                    MeInboundEvent::Payload(payload) => {
                        counters
                            .upstream_rx_bytes
                            .fetch_add(payload.len() as u64, Ordering::Relaxed);
                        wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload))?
                    }
                    MeInboundEvent::QuickAck(confirm_key) => {
                        wire::encode_mtv4_frame(&wire::Mtv4Frame::QuickAck(confirm_key))?
                    }
                };
                write_client_bytes(
                    &mut ew,
                    &wire_frame,
                    wire::MTV4_FRAME_HEADER_LEN,
                    RELAY_WRITE_TIMEOUT,
                    &relay,
                    |_| {},
                )
                .await
                .map_err(|error| {
                    write_error_context(
                        error,
                        "egress_mtv4_edge_write_timeout",
                        "egress_mtv4_edge_write_failed",
                    )
                })?;
                relay.client_writes.fetch_add(1, Ordering::Relaxed);
            }
            if let Ok(eof_frame) = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof) {
                let _ = timeout(RELAY_WRITE_TIMEOUT, ew.write_all(&eof_frame)).await;
            }
            let _ = timeout(RELAY_WRITE_TIMEOUT, ew.shutdown()).await;
            Ok::<_, anyhow::Error>(())
        },
    )
    .await;
    // Keep the ME sender registered until the relay finishes so replies that
    // arrive after edge FIN are delivered. Explicit close covers success and
    // errors; cancellation drops the local sender, whose Drop closes it.
    me_tx.close();
    result
}

/// Relay one authenticated client session over a multiplexed `MeSession`.
/// Strictly post-ServerHello (INV-01: no cover fallback; INV-03: bounded queues & timeouts;
/// INV-08: bounded frame lengths before allocation).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_me_session(
    client: &mut TcpStream,
    state: &State,
    session_id: u64,
    t0: Instant,
    user: String,
    transport: wire::ClientTransport,
    tls: Option<TlsReader>,
    hello_read_us: u64,
    flight_written_us: Option<u64>,
    diag: HelloDiag,
    me_session: MeSession,
    ad_tag_configured: bool,
    drain_rx: DrainRx,
) -> Result<()> {
    struct MeActiveGuard(Arc<telemetry::Counters>);
    impl Drop for MeActiveGuard {
        fn drop(&mut self) {
            self.0.me_active_sessions.fetch_sub(1, Ordering::Relaxed);
        }
    }
    state
        .counters
        .me_active_sessions
        .fetch_add(1, Ordering::Relaxed);
    let _me_guard = MeActiveGuard(state.counters.clone());

    let us = || t0.elapsed().as_micros() as u64;
    let framed = tls.is_some();
    let kind = transport.kind;
    let mut client_decrypt = transport.decrypt;
    let mut client_encrypt = transport.encrypt;

    telemetry::event(
        "authenticated",
        session_id,
        json!({
            "user": user,
            "dc": transport.dc,
            "route": "me",
            "transport": kind.as_str(),
            "mode": if framed { "ee" } else { "dd" },
            "ad_tag": if ad_tag_configured { "configured" } else { "disabled" },
            "hello_read_us": hello_read_us,
            "flight_written_us": flight_written_us,
            "inner_header_us": us(),
            "client_hello_bytes": diag.client_hello_bytes,
            "client_hello_records": diag.client_hello_records,
            "record_version": diag.record_version,
            "client_template": diag.client_template,
            "cipher_suite": diag.cipher_suite,
            "flight_bytes": diag.flight_bytes,
            "fake_tls_cert_bytes": diag.fake_tls_cert_bytes,
        }),
    );

    let client_fd = stream_raw_fd(client);
    let relay = RelayStats {
        counters: Some(state.counters.clone()),
        client_fd,
        upstream_fd: None,
        flow_user: Arc::from(user.as_str()),
        diagnostics: state.live_diagnostics(),
        ..RelayStats::default()
    };
    let relay_start_us = us();

    let (mut me_rx_sess, me_tx_sess) = split_me_session_handles(me_session);
    let max_dec_buf = wire::MAX_MTPROTO_FRAME_LEN + 64;

    let result = {
        let (mut cr, mut cw) = client.split();
        relay_until_end_with_drain(
            &relay,
            state.idle,
            drain_rx,
            async {
                let mut tls = tls;
                let mut raw = [0u8; 16 * 1024];
                let mut dec_buf = Vec::with_capacity(16 * 1024);
                loop {
                    let n = match tls.as_mut() {
                        Some(reader) => reader.read_into(&mut cr, &mut raw).await?,
                        None => cr.read(&mut raw).await?,
                    };
                    if n == 0 {
                        break;
                    }
                    relay.uploaded.fetch_add(n as u64, Ordering::Relaxed);
                    relay.client_reads.fetch_add(1, Ordering::Relaxed);
                    relay.stamp(&relay.first_up_us, &relay.last_up_us);
                    if let Some(c) = &relay.counters {
                        c.downstream_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    let chunk = &mut raw[..n];
                    wire::crypt(&mut client_decrypt, chunk);
                    ensure!(
                        dec_buf.len().saturating_add(n) <= max_dec_buf,
                        "client ME decode buffer exceeded bound"
                    );
                    dec_buf.extend_from_slice(chunk);
                    while let Some(view) = wire::decode_client_frame_view(kind, &dec_buf)? {
                        let payload_len = view.payload_len;
                        timeout(
                            RELAY_WRITE_TIMEOUT,
                            me_tx_sess
                                .send_frame_with_flags(view.payload(&dec_buf), view.quick_ack),
                        )
                        .await
                        .context("me_upload_send_timeout")??;
                        dec_buf.drain(..view.total_len);
                        relay.dc_writes.fetch_add(1, Ordering::Relaxed);
                        relay.stamp(&relay.first_up_us, &relay.last_up_us);
                        if let Some(c) = &relay.counters {
                            c.upstream_tx_bytes
                                .fetch_add(payload_len as u64, Ordering::Relaxed);
                        }
                    }
                }
                Ok::<_, anyhow::Error>(())
            },
            async {
                while let Some(ev) = me_rx_sess.recv_event().await {
                    match ev {
                        MeInboundEvent::Payload(payload) => {
                            if let Some(c) = &relay.counters {
                                c.upstream_rx_bytes
                                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                            }
                            let mut pad = [0u8; 15];
                            let pad_len = if kind == wire::ClientProtoKind::PaddedIntermediate {
                                let n = rand::rngs::OsRng.gen_range(0..=15);
                                rand::rngs::OsRng.fill_bytes(&mut pad[..n]);
                                n
                            } else {
                                0
                            };
                            let mut encoded =
                                wire::encode_client_frame(kind, &payload, &pad[..pad_len])?;
                            wire::crypt(&mut client_encrypt, &mut encoded);
                            write_client_encrypted(
                                &mut cw,
                                &encoded,
                                framed,
                                RELAY_WRITE_TIMEOUT,
                                &relay,
                            )
                            .await?;
                        }
                        MeInboundEvent::QuickAck(confirm_key) => {
                            let mut ack = wire::encode_quick_ack(kind, confirm_key);
                            wire::crypt(&mut client_encrypt, &mut ack);
                            write_client_encrypted(
                                &mut cw,
                                &ack,
                                framed,
                                RELAY_WRITE_TIMEOUT,
                                &relay,
                            )
                            .await?;
                        }
                    }
                }
                let _ = timeout(RELAY_WRITE_TIMEOUT, cw.shutdown()).await;
                Ok::<_, anyhow::Error>(())
            },
        )
        .await
    };
    // Hold the sender outside the upload future until the relay completes:
    // closing on client FIN would remove the session before a pending reply
    // arrives. Cancellation drops the sender and its Drop closes the session.
    me_tx_sess.close();

    let mut summary = relay.summary();
    summary["relay_start_us"] = json!(relay_start_us);
    summary["elapsed_us"] = json!(us());
    summary["route"] = json!("me");
    summary["transport"] = json!(kind.as_str());
    match result {
        Ok(RelayOutcome::Completed) => {
            telemetry::event("relay_closed", session_id, summary);
            Ok(())
        }
        Ok(RelayOutcome::Drained) => {
            graceful_fin_close(client, state.drain / 2).await;
            summary["final_reason"] = json!("server_drain");
            telemetry::event("relay_closed", session_id, summary);
            Ok(())
        }
        Err(err) => {
            if relay.idle_timed_out.load(Ordering::Relaxed) {
                graceful_fin_close(client, DC_EOF_SHUTDOWN_TIMEOUT).await;
            }
            summary["error"] = json!(format!("{err:#}"));
            telemetry::event("relay_failed", session_id, summary);
            Err(err)
        }
    }
}

/// Split a `MeSession` into an upload sender handle and download receiver handle
/// so upload and download futures can run concurrently inside `relay_until_end`.
fn split_me_session_handles(session: MeSession) -> (MeSessionRecv, MeSessionSend) {
    let (rx, tx) = session.into_split();
    (MeSessionRecv(rx), MeSessionSend(tx))
}

struct MeSessionRecv(mtevil_me_pool::MeSessionReceiver);
impl MeSessionRecv {
    async fn recv_event(&mut self) -> Option<MeInboundEvent> {
        self.0.recv_event().await
    }
}

struct MeSessionSend(mtevil_me_pool::MeSessionSender);
impl MeSessionSend {
    async fn send_frame_with_flags(&self, payload: &[u8], quick_ack: bool) -> Result<()> {
        self.0.send_frame_with_flags(payload, quick_ack).await
    }
    fn close(self) {
        self.0.close();
    }
}

fn write_error_context(
    error: anyhow::Error,
    timeout_tag: &'static str,
    failed_tag: &'static str,
) -> anyhow::Error {
    if error.is::<tokio::time::error::Elapsed>() {
        error.context(timeout_tag)
    } else {
        error.context(failed_tag)
    }
}

async fn write_client_encrypted<W: tokio::io::AsyncWrite + Unpin>(
    cw: &mut W,
    data: &[u8],
    framed: bool,
    write_timeout: Duration,
    relay: &RelayStats,
) -> Result<()> {
    if !framed {
        write_client_bytes(cw, data, 0, write_timeout, relay, |_| {})
            .await
            .map_err(|error| {
                write_error_context(
                    error,
                    "me_download_write_timeout",
                    "me_download_write_failed",
                )
            })?;
        relay.client_writes.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    for chunk in data.chunks(wire::MAX_RECORD) {
        let rec = wire::record(0x17, chunk)?;
        write_client_bytes(cw, &rec, 5, write_timeout, relay, |_| {})
            .await
            .map_err(|error| {
                write_error_context(
                    error,
                    "me_download_tls_write_timeout",
                    "me_download_tls_write_failed",
                )
            })?;
        relay.client_writes.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod me_fin_review_tests;
