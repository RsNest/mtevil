//! Telegram Middle-End (ME) runtime manager, config refresher, hot-reloading `ad_tag`,
//! and client-to-ME framed relay for `direct` mode (ADR-002 Phase 2).
use super::*;
use mtevil_me_pool::{
    MeClientProto, MeConfigBundle, MeConnOptions, MeDiskCache, MeInboundEvent, MePool,
    MePoolConfig, MeSession,
};
use rand::{Rng, RngCore};
use std::net::{IpAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;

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
        diagnostics: state.diagnostics,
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
                    while let Some(frame) = wire::decode_client_frame(kind, &mut dec_buf)? {
                        let mtv4_frame = if frame.quick_ack {
                            wire::Mtv4Frame::PayloadQuickAck(frame.payload)
                        } else {
                            wire::Mtv4Frame::Payload(frame.payload)
                        };
                        let wire_frame = wire::encode_mtv4_frame(&mtv4_frame)?;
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
        diagnostics: state.diagnostics,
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
                    while let Some(frame) = wire::decode_client_frame(kind, &mut dec_buf)? {
                        let payload_len = frame.payload.len();
                        timeout(
                            RELAY_WRITE_TIMEOUT,
                            me_tx_sess.send_frame_with_flags(&frame.payload, frame.quick_ack),
                        )
                        .await
                        .context("me_upload_send_timeout")??;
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
mod tests {
    use super::*;
    use mtevil_me_pool::{
        decode_rpc_frame, derive_me_aes_key_iv, encode_handshake, encode_nonce, pack_rpc_frame,
        parse_rpc_message, KdfPurpose, MeCbcDecryptor, MeCbcEncryptor, RpcMessage,
    };
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    const TEST_RPC_HANDSHAKE: u32 = 0x7682_eef5;
    const TEST_RPC_PROXY_REQ: u32 = 0x36ce_f1ee;
    const TEST_RPC_PROXY_ANS: u32 = 0x4403_da0d;
    const TEST_RPC_SIMPLE_ACK: u32 = 0x3bac_409b;
    const TEST_FLAG_HAS_AD_TAG: u32 = 0x08;

    struct TestMeObserved {
        flags: u32,
        remote_ip: [u8; 16],
        remote_port: u32,
        ad_tag: Option<[u8; 16]>,
    }

    struct TestMockMe {
        addr: SocketAddrV4,
        observed: Arc<Mutex<Vec<TestMeObserved>>>,
        send_quick_ack: Arc<AtomicBool>,
        drop_after_first_req: Arc<AtomicBool>,
        reply_delay_ms: Arc<std::sync::atomic::AtomicU64>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestMockMe {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_test_mock_me(secret: Vec<u8>) -> Result<TestMockMe> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let SocketAddr::V4(addr) = listener.local_addr()? else {
            anyhow::bail!("expected IPv4 listener");
        };
        let observed = Arc::new(Mutex::new(Vec::new()));
        let send_quick_ack = Arc::new(AtomicBool::new(false));
        let drop_after_first_req = Arc::new(AtomicBool::new(false));
        let reply_delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let obs_c = observed.clone();
        let qa_c = send_quick_ack.clone();
        let dr_c = drop_after_first_req.clone();
        let rd_c = reply_delay_ms.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut s, peer)) = listener.accept().await else {
                    break;
                };
                let SocketAddr::V4(peer_v4) = peer else {
                    continue;
                };
                let secret = secret.clone();
                let obs = obs_c.clone();
                let qa = qa_c.clone();
                let dr = dr_c.clone();
                let rd = rd_c.clone();
                tokio::spawn(async move {
                    let mut pbuf = Vec::new();
                    let mut tmp = [0u8; 256];
                    let (seq, pay) = loop {
                        if let Ok(Some(f)) = decode_rpc_frame(&mut pbuf) {
                            break f;
                        }
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        pbuf.extend_from_slice(&tmp[..n]);
                    };
                    if seq != -2 {
                        return;
                    }
                    let Ok(RpcMessage::Nonce {
                        key_selector,
                        ts,
                        nonce: clt_nonce,
                        ..
                    }) = parse_rpc_message(&pay)
                    else {
                        return;
                    };
                    let srv_nonce = [0x42; 16];
                    let Ok(resp) =
                        pack_rpc_frame(-2, &encode_nonce(key_selector, ts, &srv_nonce), false)
                    else {
                        return;
                    };
                    if s.write_all(&resp).await.is_err() {
                        return;
                    }
                    let (dk, div) = derive_me_aes_key_iv(
                        &srv_nonce,
                        &clt_nonce,
                        ts,
                        *addr.ip(),
                        peer_v4.port(),
                        KdfPurpose::Client,
                        *peer_v4.ip(),
                        addr.port(),
                        &secret,
                    );
                    let (ek, eiv) = derive_me_aes_key_iv(
                        &srv_nonce,
                        &clt_nonce,
                        ts,
                        *addr.ip(),
                        peer_v4.port(),
                        KdfPurpose::Server,
                        *peer_v4.ip(),
                        addr.port(),
                        &secret,
                    );
                    let mut dec = MeCbcDecryptor::new(&dk, &div);
                    let mut enc = MeCbcEncryptor::new(&ek, &eiv);
                    let mut ebuf = Vec::new();
                    let mut blk = [0u8; 16];
                    let mut next_seq: i32 = 0;
                    loop {
                        let (rseq, rpay) = loop {
                            if let Ok(Some(f)) = decode_rpc_frame(&mut ebuf) {
                                break f;
                            }
                            if s.read_exact(&mut blk).await.is_err()
                                || dec.decrypt_in_place(&mut blk).is_err()
                            {
                                return;
                            }
                            ebuf.extend_from_slice(&blk);
                        };
                        if rpay.len() < 4 {
                            return;
                        }
                        let op = u32::from_le_bytes([rpay[0], rpay[1], rpay[2], rpay[3]]);
                        if op == TEST_RPC_HANDSHAKE && rseq == -1 {
                            let Ok(mut f) =
                                pack_rpc_frame(-1, &encode_handshake(0, &[1; 12], &[2; 12]), true)
                            else {
                                return;
                            };
                            if enc.encrypt_in_place(&mut f).is_err()
                                || s.write_all(&f).await.is_err()
                            {
                                return;
                            }
                        } else if op == TEST_RPC_PROXY_REQ && rpay.len() >= 56 {
                            let flags = u32::from_le_bytes([rpay[4], rpay[5], rpay[6], rpay[7]]);
                            let cid = u64::from_le_bytes([
                                rpay[8], rpay[9], rpay[10], rpay[11], rpay[12], rpay[13], rpay[14],
                                rpay[15],
                            ]);
                            let mut rip = [0u8; 16];
                            rip.copy_from_slice(&rpay[16..32]);
                            let rport =
                                u32::from_le_bytes([rpay[32], rpay[33], rpay[34], rpay[35]]);
                            let (ad_tag, body_off) = if flags & TEST_FLAG_HAS_AD_TAG != 0 {
                                // Independent wire parser matching MIT alexbers/mtprotoproxy:
                                // [extra_size=24: u32 LE][TL_PROXY_TAG=0xdb1e26ae: u32 LE][len=16][16B tag][3 zero align bytes]
                                if rpay.len() < 56 + 28 {
                                    return;
                                }
                                let extra_size =
                                    u32::from_le_bytes([rpay[56], rpay[57], rpay[58], rpay[59]]);
                                let tl_tag =
                                    u32::from_le_bytes([rpay[60], rpay[61], rpay[62], rpay[63]]);
                                if extra_size != 24
                                    || tl_tag != 0xdb1e_26ae
                                    || rpay[64] != 16
                                    || rpay[81..84] != [0u8; 3]
                                {
                                    return;
                                }
                                let mut tag = [0u8; 16];
                                tag.copy_from_slice(&rpay[65..81]);
                                (Some(tag), 84)
                            } else {
                                (None, 56)
                            };
                            let body = rpay[body_off..].to_vec();
                            obs.lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(TestMeObserved {
                                    flags,
                                    remote_ip: rip,
                                    remote_port: rport,
                                    ad_tag,
                                });
                            if dr.load(Ordering::Relaxed) {
                                return; // Simulate sudden ME disconnect mid-session
                            }
                            let delay = rd.load(Ordering::Relaxed);
                            if delay > 0 {
                                tokio::time::sleep(Duration::from_millis(delay)).await;
                            }
                            if qa.load(Ordering::Relaxed) {
                                let mut ack = Vec::with_capacity(16);
                                ack.extend_from_slice(&TEST_RPC_SIMPLE_ACK.to_le_bytes());
                                ack.extend_from_slice(&cid.to_le_bytes());
                                ack.extend_from_slice(&0x1234_5678u32.to_le_bytes());
                                let Ok(mut f) = pack_rpc_frame(next_seq, &ack, true) else {
                                    return;
                                };
                                next_seq = next_seq.wrapping_add(1);
                                if enc.encrypt_in_place(&mut f).is_err()
                                    || s.write_all(&f).await.is_err()
                                {
                                    return;
                                }
                            }
                            let mut ans = Vec::with_capacity(16 + body.len());
                            ans.extend_from_slice(&TEST_RPC_PROXY_ANS.to_le_bytes());
                            ans.extend_from_slice(&0u32.to_le_bytes());
                            ans.extend_from_slice(&cid.to_le_bytes());
                            ans.extend_from_slice(&body);
                            let Ok(mut f) = pack_rpc_frame(next_seq, &ans, true) else {
                                return;
                            };
                            next_seq = next_seq.wrapping_add(1);
                            if enc.encrypt_in_place(&mut f).is_err()
                                || s.write_all(&f).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });

        Ok(TestMockMe {
            addr,
            observed,
            send_quick_ack,
            drop_after_first_req,
            reply_delay_ms,
            task,
        })
    }

    async fn spawn_test_http_cfg(
        secret: Arc<Mutex<Vec<u8>>>,
        conf: Arc<Mutex<Vec<u8>>>,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let sec = secret.clone();
                let cnf = conf.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let body = if path == "/secret" {
                        sec.lock().unwrap_or_else(|e| e.into_inner()).clone()
                    } else {
                        cnf.lock().unwrap_or_else(|e| e.into_inner()).clone()
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                });
            }
        });
        Ok((addr, task))
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mtevil-me-dp-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn write_ad_tag_0600(path: &Path, text: &str) -> Result<()> {
        std::fs::write(path, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    #[test]
    fn me_config_validation_and_backward_compatibility() -> Result<()> {
        let dir = make_temp_dir("cfg");
        let secret_file = dir.join("secret");
        std::fs::write(&secret_file, "00112233445566778899aabbccddeeff\n")?;

        // 1. Old v0.2 config without `me` loads identically with me.enabled = false.
        let old_cfg_path = dir.join("old.json");
        std::fs::write(
            &old_cfg_path,
            serde_json::to_string(&json!({
                "role": "direct",
                "secret_file": secret_file,
                "sni": "example.com",
                "cover": "127.0.0.1:443",
                "dc": ["2=127.0.0.1:443"]
            }))?,
        )?;
        let loaded = Config::load(&old_cfg_path)?;
        assert!(!loaded.me.enabled);
        assert!(loaded.me.fallback_to_direct);
        assert!(loaded.me.send_client_ip);

        // 2. Role edge and egress with me.enabled = true are accepted (Phase 3 MTV4).
        let edge_cfg_path = dir.join("edge.json");
        std::fs::write(
            &edge_cfg_path,
            serde_json::to_string(&json!({
                "role": "edge",
                "secret_file": secret_file,
                "sni": "example.com",
                "cover": "127.0.0.1:443",
                "egress_upstreams": ["127.0.0.1:9443"],
                "me": { "enabled": true }
            }))?,
        )?;
        assert!(Config::load(&edge_cfg_path)?.me.enabled);

        let egress_cfg_path = dir.join("egress.json");
        std::fs::write(
            &egress_cfg_path,
            serde_json::to_string(&json!({
                "role": "egress",
                "dc": ["2=127.0.0.1:443"],
                "me": { "enabled": true }
            }))?,
        )?;
        assert!(Config::load(&egress_cfg_path)?.me.enabled);

        // 3. Invalid ad_tag rejected; valid 32-hex ad_tag (0600) accepted.
        let tag_path = dir.join("ad-tag");
        write_ad_tag_0600(&tag_path, "not-a-valid-tag\n")?;
        let bad_tag_cfg = dir.join("bad_tag.json");
        std::fs::write(
            &bad_tag_cfg,
            serde_json::to_string(&json!({
                "role": "direct",
                "secret_file": secret_file,
                "sni": "example.com",
                "cover": "127.0.0.1:443",
                "dc": ["2=127.0.0.1:443"],
                "me": { "enabled": true, "ad_tag_file": tag_path }
            }))?,
        )?;
        assert!(Config::load(&bad_tag_cfg).is_err());

        write_ad_tag_0600(&tag_path, "0123456789abcdef0123456789abcdef\n")?;
        let ok_cfg = Config::load(&bad_tag_cfg)?;
        assert!(ok_cfg.me.enabled);

        // 4. Plain http:// ME config URLs are rejected for non-loopback hosts, allowed only for loopback.
        assert!(config::validate_me_config_url("https://core.telegram.org/getProxySecret").is_ok());
        assert!(config::validate_me_config_url("http://127.0.0.1:8080/secret").is_ok());
        assert!(config::validate_me_config_url("http://[::1]:8080/conf").is_ok());
        assert!(config::validate_me_config_url("http://localhost:8080/conf").is_ok());
        assert!(config::validate_me_config_url("http://core.telegram.org/getProxySecret").is_err());
        assert!(config::validate_me_config_url("http://198.51.100.10/secret").is_err());
        assert!(config::validate_me_config_url("ftp://core.telegram.org/secret").is_err());

        let bad_http_cfg = dir.join("bad_http.json");
        std::fs::write(
            &bad_http_cfg,
            serde_json::to_string(&json!({
                "role": "direct",
                "secret_file": secret_file,
                "sni": "example.com",
                "cover": "127.0.0.1:443",
                "dc": ["2=127.0.0.1:443"],
                "me": {
                    "enabled": true,
                    "proxy_secret_url": "http://198.51.100.10/secret"
                }
            }))?,
        )?;
        assert!(Config::load(&bad_http_cfg).is_err());

        // 5. extract_client_ipv4: IPv4 and IPv4-mapped IPv6 preserved, pure IPv6 maps to None (0.0.0.0:0).
        assert_eq!(
            extract_client_ipv4(Some("198.51.100.77:54321".parse()?)),
            Some(SocketAddrV4::new(
                std::net::Ipv4Addr::new(198, 51, 100, 77),
                54321
            ))
        );
        assert_eq!(
            extract_client_ipv4(Some("[::ffff:198.51.100.42]:44444".parse()?)),
            Some(SocketAddrV4::new(
                std::net::Ipv4Addr::new(198, 51, 100, 42),
                44444
            ))
        );
        assert_eq!(
            extract_client_ipv4(Some("[2001:db8::1]:54321".parse()?)),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn me_proxy_v2_client_ip_and_ipv6_zero_address() -> Result<()> {
        let dir = make_temp_dir("pv2");
        let me_secret = vec![0x61; 128];
        let mock_me = spawn_test_mock_me(me_secret.clone()).await?;
        let conf_text = format!("default 2;\nproxy_for 2 {};\n", mock_me.addr);
        let (http_addr, http_task) = spawn_test_http_cfg(
            Arc::new(Mutex::new(me_secret.clone())),
            Arc::new(Mutex::new(conf_text.into_bytes())),
        )
        .await?;

        let counters = Arc::new(telemetry::Counters::default());
        let me_cfg = config::MeConfig {
            enabled: true,
            fallback_to_direct: false,
            send_client_ip: true,
            public_ipv4: None,
            pool_size: 1,
            refresh_interval_secs: 3600,
            drain_timeout_secs: 5,
            ad_tag_file: None,
            cache_dir: Some(dir.join("cache")),
            proxy_secret_url: format!("http://{http_addr}/secret"),
            proxy_config_url: format!("http://{http_addr}/conf"),
        };
        let me_rt = MeRuntime::start(me_cfg, dir.join("cache"), counters.clone()).await;
        for _ in 0..50 {
            if !me_rt.telemetry_snapshot().degraded {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!me_rt.telemetry_snapshot().degraded);

        let client_secret = [0x23; 16];
        let st = Arc::new(State {
            access: access_lock(
                vec![NamedSecret {
                    name: "default".into(),
                    key: Zeroizing::new(client_secret),
                }],
                "example.com",
            ),
            sni: "example.com".into(),
            cover_resolver: Arc::new(CoverResolver::new(
                "127.0.0.1:1".into(),
                Duration::from_secs(60),
            )),
            enable_dd: false,
            proxy_protocol: true,
            proxy_protocol_allow_from: Vec::new(),
            cover_permits: Semaphore::new(4),
            dcs: HashMap::new(),
            dc_media_overrides: HashMap::new(),
            egress_upstreams: Vec::new(),
            ws_pool: None,
            egress_strategy: EgressStrategy::RoundRobin,
            egress_token: [0; 16],
            egress_rr: std::sync::atomic::AtomicUsize::new(0),
            egress_health: std::sync::Mutex::new(EgressHealth::new(0)),
            mtv4_cooldown: std::sync::Mutex::new(Vec::new()),
            egress_probe_notify: Arc::new(tokio::sync::Notify::new()),
            egress_cooldown: Duration::from_secs(1),
            egress_cooldown_max: Duration::from_secs(5),
            egress_probe_interval: Duration::from_secs(30),
            egress_probe_degraded_interval: Duration::from_secs(5),
            egress_hedge_ms: 0,
            egress_use_mtv3: true,
            client_hello: Duration::from_secs(2),
            handshake: Duration::from_secs(2),
            idle: Duration::from_secs(5),
            drain: Duration::from_secs(1),
            flight: wire::ServerFlightProfile::default(),
            flight_cert_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(
                wire::DEFAULT_CERT_BYTES,
            )),
            flight_shaping: false,
            client_mss_bulk: None,
            replay: tokio::sync::Mutex::new(ReplayCache::new(1024, Duration::from_secs(300))),
            counters: counters.clone(),
            alert_webhook_url: None,
            alerts_file: None,
            diagnostics: false,
            me: Some(me_rt.clone()),
            edge_me: None,
        });

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(serve(listener, st.clone(), 16, async {
            let _ = stop_rx.await;
        }));

        let build_pv2_v4 = |src_ip: [u8; 4], src_port: u16| -> Vec<u8> {
            let mut h = Vec::with_capacity(28);
            h.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            h.push(0x21); // v2 PROXY
            h.push(0x11); // AF_INET STREAM
            h.extend_from_slice(&12u16.to_be_bytes());
            h.extend_from_slice(&src_ip);
            h.extend_from_slice(&[127, 0, 0, 1]);
            h.extend_from_slice(&src_port.to_be_bytes());
            h.extend_from_slice(&443u16.to_be_bytes());
            h
        };
        let build_pv2_v6 = |src_ip: [u8; 16], src_port: u16| -> Vec<u8> {
            let mut h = Vec::with_capacity(52);
            h.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            h.push(0x21); // v2 PROXY
            h.push(0x21); // AF_INET6 STREAM
            h.extend_from_slice(&36u16.to_be_bytes());
            h.extend_from_slice(&src_ip);
            h.extend_from_slice(&[0u8; 16]);
            h.extend_from_slice(&src_port.to_be_bytes());
            h.extend_from_slice(&443u16.to_be_bytes());
            h
        };

        for pv2 in [
            build_pv2_v4([198, 51, 100, 77], 54321),
            build_pv2_v6(
                std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets(),
                54322,
            ),
        ] {
            let mut s = TcpStream::connect(proxy_addr).await?;
            s.write_all(&pv2).await?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let (hello, _, _) = wire::build_client_hello(
                &client_secret,
                "example.com",
                now,
                &mut rand::rngs::OsRng,
            )?;
            s.write_all(&hello).await?;
            let mut hdr = [0u8; 5];
            for _ in 0..3 {
                s.read_exact(&mut hdr).await?;
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut body = vec![0u8; len];
                s.read_exact(&mut body).await?;
            }
            let (init, mut enc, mut dec) = wire::build_client_init_with_kind(
                &client_secret,
                2,
                wire::ClientProtoKind::Intermediate,
            )?;
            s.write_all(&wire::record(0x17, &init)?).await?;
            let payload = vec![0x99; 32];
            let mut frame =
                wire::encode_client_frame(wire::ClientProtoKind::Intermediate, &payload, &[])?;
            wire::crypt(&mut enc, &mut frame);
            s.write_all(&wire::record(0x17, &frame)?).await?;

            let mut tls_rd = TlsReader::default();
            let mut plain_buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let reply = timeout(Duration::from_secs(3), async {
                loop {
                    if let Some(f) = wire::decode_client_frame(
                        wire::ClientProtoKind::Intermediate,
                        &mut plain_buf,
                    )? {
                        return Ok::<_, anyhow::Error>(f.payload);
                    }
                    let n = tls_rd.read_into(&mut s, &mut tmp).await?;
                    ensure!(n > 0, "EOF");
                    wire::crypt(&mut dec, &mut tmp[..n]);
                    plain_buf.extend_from_slice(&tmp[..n]);
                }
            })
            .await??;
            assert_eq!(reply, payload);
        }

        {
            let obs = mock_me.observed.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(obs.len(), 2);
            // 1st connection: PROXY v2 IPv4 198.51.100.77:54321
            assert_eq!(
                obs[0].remote_ip,
                mtevil_me_pool::ipv4_mapped_16(std::net::Ipv4Addr::new(198, 51, 100, 77))
            );
            assert_eq!(obs[0].remote_port, 54321);
            // 2nd connection: pure IPv6 client -> deterministic 0.0.0.0:0
            assert_eq!(
                obs[1].remote_ip,
                mtevil_me_pool::ipv4_mapped_16(std::net::Ipv4Addr::UNSPECIFIED)
            );
            assert_eq!(obs[1].remote_port, 0);
        }

        let _ = stop_tx.send(());
        let _ = srv_task.await;
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_faketls_client_exchange(
        proxy_addr: SocketAddr,
        client_secret: &[u8; 16],
        sni: &str,
        dc: i16,
        kind: wire::ClientProtoKind,
        payload: &[u8],
        fragmented: bool,
        expect_quick_ack: bool,
    ) -> Result<(Vec<u8>, Option<[u8; 4]>)> {
        let mut s = TcpStream::connect(proxy_addr).await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let (hello, _, _) =
            wire::build_client_hello(client_secret, sni, now, &mut rand::rngs::OsRng)?;
        s.write_all(&hello).await?;

        // Read ServerHello flight (3 TLS records: ServerHello + CCS + AppData)
        let mut srv_buf = Vec::new();
        let mut hdr = [0u8; 5];
        for _ in 0..3 {
            s.read_exact(&mut hdr).await?;
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).await?;
            srv_buf.extend_from_slice(&hdr);
            srv_buf.extend_from_slice(&body);
        }

        // Send obfuscated2 init + encoded MTProto frame inside FakeTLS ApplicationData records
        let (init, mut enc, mut dec) = wire::build_client_init_with_kind(client_secret, dc, kind)?;
        let init_rec = wire::record(0x17, &init)?;
        s.write_all(&init_rec).await?;

        let pad = if kind == wire::ClientProtoKind::PaddedIntermediate {
            &[0x11, 0x22, 0x33][..]
        } else {
            &[][..]
        };
        let mut frame = wire::encode_client_frame(kind, payload, pad)?;
        wire::crypt(&mut enc, &mut frame);
        if fragmented {
            for ch in frame.chunks(7) {
                let rec = wire::record(0x17, ch)?;
                s.write_all(&rec).await?;
            }
        } else {
            for ch in frame.chunks(wire::MAX_RECORD) {
                let rec = wire::record(0x17, ch)?;
                s.write_all(&rec).await?;
            }
        }

        // Read response TLS ApplicationData records and decrypt client transport
        let mut tls_rd = TlsReader::default();
        let mut plain_buf = Vec::new();
        let mut tmp = [0u8; 16 * 1024];
        let mut quick_ack_seen = None;
        let reply = timeout(Duration::from_secs(5), async {
            loop {
                if expect_quick_ack && quick_ack_seen.is_none() && plain_buf.len() >= 4 {
                    let is_qa = match kind {
                        wire::ClientProtoKind::Abridged => (plain_buf[0] & 0x80) != 0,
                        wire::ClientProtoKind::Intermediate
                        | wire::ClientProtoKind::PaddedIntermediate => (plain_buf[3] & 0x80) != 0,
                    };
                    if is_qa {
                        let qa = [plain_buf[0], plain_buf[1], plain_buf[2], plain_buf[3]];
                        plain_buf.drain(..4);
                        quick_ack_seen = Some(qa);
                        continue;
                    }
                }
                if let Some(f) = wire::decode_client_frame(kind, &mut plain_buf)? {
                    return Ok::<_, anyhow::Error>(f.payload);
                }
                let n = tls_rd.read_into(&mut s, &mut tmp).await?;
                ensure!(n > 0, "EOF waiting for ME reply");
                wire::crypt(&mut dec, &mut tmp[..n]);
                plain_buf.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .context("client ME exchange timeout")??;
        Ok((reply, quick_ack_seen))
    }

    #[tokio::test]
    async fn me_e2e_all_three_transports_fragmentation_quick_ack_and_large_frames() -> Result<()> {
        let dir = make_temp_dir("e2e");
        let me_secret = vec![0x55; 128];
        let mock_me = spawn_test_mock_me(me_secret.clone()).await?;
        let conf_text = format!(
            "default 2;\nproxy_for 2 {};\nproxy_for -2 {};\n",
            mock_me.addr, mock_me.addr
        );
        let (http_addr, http_task) = spawn_test_http_cfg(
            Arc::new(Mutex::new(me_secret.clone())),
            Arc::new(Mutex::new(conf_text.into_bytes())),
        )
        .await?;

        let tag_path = dir.join("ad-tag");
        let tag_hex = "0123456789abcdef0123456789abcdef";
        write_ad_tag_0600(&tag_path, tag_hex)?;

        let counters = Arc::new(telemetry::Counters::default());
        let me_cfg = config::MeConfig {
            enabled: true,
            fallback_to_direct: false,
            send_client_ip: true,
            public_ipv4: None,
            pool_size: 1,
            refresh_interval_secs: 3600,
            drain_timeout_secs: 5,
            ad_tag_file: Some(tag_path.clone()),
            cache_dir: Some(dir.join("cache")),
            proxy_secret_url: format!("http://{http_addr}/secret"),
            proxy_config_url: format!("http://{http_addr}/conf"),
        };
        let me_rt = MeRuntime::start(me_cfg, dir.join("cache"), counters.clone()).await;
        for _ in 0..50 {
            if !me_rt.telemetry_snapshot().degraded {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!me_rt.telemetry_snapshot().degraded);

        let client_secret = [0x12; 16];
        let mut st_dcs = HashMap::new();
        st_dcs.insert(2, SocketAddr::from(([127, 0, 0, 1], 1)));
        let st = Arc::new(State {
            access: access_lock(
                vec![NamedSecret {
                    name: "default".into(),
                    key: Zeroizing::new(client_secret),
                }],
                "example.com",
            ),
            sni: "example.com".into(),
            cover_resolver: Arc::new(CoverResolver::new(
                "127.0.0.1:1".into(),
                Duration::from_secs(60),
            )),
            enable_dd: false,
            proxy_protocol: false,
            proxy_protocol_allow_from: Vec::new(),
            cover_permits: Semaphore::new(4),
            dcs: st_dcs,
            dc_media_overrides: HashMap::new(),
            egress_upstreams: Vec::new(),
            ws_pool: None,
            egress_strategy: EgressStrategy::RoundRobin,
            egress_token: [0; 16],
            egress_rr: std::sync::atomic::AtomicUsize::new(0),
            egress_health: std::sync::Mutex::new(EgressHealth::new(0)),
            mtv4_cooldown: std::sync::Mutex::new(Vec::new()),
            egress_probe_notify: Arc::new(tokio::sync::Notify::new()),
            egress_cooldown: Duration::from_secs(1),
            egress_cooldown_max: Duration::from_secs(5),
            egress_probe_interval: Duration::from_secs(30),
            egress_probe_degraded_interval: Duration::from_secs(5),
            egress_hedge_ms: 0,
            egress_use_mtv3: true,
            client_hello: Duration::from_secs(2),
            handshake: Duration::from_secs(2),
            idle: Duration::from_secs(5),
            drain: Duration::from_secs(1),
            flight: wire::ServerFlightProfile::default(),
            flight_cert_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(
                wire::DEFAULT_CERT_BYTES,
            )),
            flight_shaping: false,
            client_mss_bulk: None,
            replay: tokio::sync::Mutex::new(ReplayCache::new(1024, Duration::from_secs(300))),
            counters: counters.clone(),
            alert_webhook_url: None,
            alerts_file: None,
            diagnostics: false,
            me: Some(me_rt.clone()),
            edge_me: None,
        });

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(serve(listener, st.clone(), 32, async {
            let _ = stop_rx.await;
        }));

        // Test all 3 transports: Abridged (fragmented), Intermediate (quick-ack), PaddedIntermediate (64 KiB + media DC -2)
        let small_payload = vec![0xab; 64];
        let (r1, _) = run_faketls_client_exchange(
            proxy_addr,
            &client_secret,
            "example.com",
            2,
            wire::ClientProtoKind::Abridged,
            &small_payload,
            true,
            false,
        )
        .await?;
        assert_eq!(r1, small_payload);

        mock_me.send_quick_ack.store(true, Ordering::Relaxed);
        let (r2, qa) = run_faketls_client_exchange(
            proxy_addr,
            &client_secret,
            "example.com",
            2,
            wire::ClientProtoKind::Intermediate,
            &small_payload,
            false,
            true,
        )
        .await?;
        assert_eq!(r2, small_payload);
        assert_eq!(
            qa,
            Some(wire::encode_quick_ack(
                wire::ClientProtoKind::Intermediate,
                0x1234_5678
            ))
        );
        mock_me.send_quick_ack.store(false, Ordering::Relaxed);

        let large_payload: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        let (r3, _) = run_faketls_client_exchange(
            proxy_addr,
            &client_secret,
            "example.com",
            -2,
            wire::ClientProtoKind::PaddedIntermediate,
            &large_payload,
            false,
            false,
        )
        .await?;
        assert!(
            r3.len() >= large_payload.len() && r3.len() <= large_payload.len() + 12,
            "padded-intermediate reply length {} out of expected range",
            r3.len()
        );
        assert_eq!(&r3[..large_payload.len()], large_payload.as_slice());

        // Verify mock ME observed ad_tag and real client loopback IPv4 (send_client_ip = true)
        let expected_tag = mtevil_me_pool::parse_ad_tag_hex(tag_hex)?;
        {
            let obs = mock_me.observed.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(obs.len(), 3);
            for o in obs.iter() {
                assert_eq!(o.ad_tag, Some(expected_tag));
                assert_eq!(
                    o.remote_ip,
                    mtevil_me_pool::ipv4_mapped_16(std::net::Ipv4Addr::LOCALHOST)
                );
                assert!(o.remote_port > 0);
            }
        }

        // Verify Prometheus metrics and runtime-stats JSON expose ME fields without leaking ad_tag
        let snap = me_rt.telemetry_snapshot();
        let prom = counters.render_prometheus_with_me(&[], None, None, Some(&snap));
        assert!(prom.contains("mtevil_me_active_sessions"));
        assert!(prom.contains("mtevil_me_pool_degraded 0"));
        assert!(prom.contains("mtevil_me_config_age_seconds"));
        assert!(!prom.contains(tag_hex));
        let stats_json = counters.snapshot_json_with_me("direct", Some(&snap));
        assert_eq!(stats_json["me"]["mode"], "me");
        assert_eq!(stats_json["me"]["ad_tag"], "configured");
        assert!(!stats_json.to_string().contains(tag_hex));

        // Verify hot-reload of ad_tag_file without restart
        let new_tag_hex = "fedcba9876543210fedcba9876543210";
        tokio::time::sleep(Duration::from_millis(50)).await;
        write_ad_tag_0600(&tag_path, new_tag_hex)?;
        // Force mtime check
        *me_rt.ad_tag_mtime.lock().unwrap_or_else(|e| e.into_inner()) = None;
        me_rt.reload_ad_tag_if_changed();
        assert_eq!(
            me_rt.current_ad_tag(),
            Some(mtevil_me_pool::parse_ad_tag_hex(new_tag_hex)?)
        );

        // Simulate mid-session ME disconnect: client receives EOF cleanly (no fallback mid-session)
        mock_me.drop_after_first_req.store(true, Ordering::Relaxed);
        let mid_err = run_faketls_client_exchange(
            proxy_addr,
            &client_secret,
            "example.com",
            2,
            wire::ClientProtoKind::Intermediate,
            &small_payload,
            false,
            false,
        )
        .await;
        assert!(mid_err.is_err());

        let _ = stop_tx.send(());
        let _ = srv_task.await;
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn me_fallback_chaos_unavailable_empty_pool_and_corrupted_refresh() -> Result<()> {
        let dir = make_temp_dir("chaos");
        let counters = Arc::new(telemetry::Counters::default());

        // 1. ME config URL unreachable, no LKG cache, fallback_to_direct = true -> starts cleanly without crash-loop
        let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
        let dead_addr = dead_listener.local_addr()?;
        drop(dead_listener);

        let me_cfg = config::MeConfig {
            enabled: true,
            fallback_to_direct: true,
            send_client_ip: false,
            public_ipv4: None,
            pool_size: 1,
            refresh_interval_secs: 60,
            drain_timeout_secs: 5,
            ad_tag_file: None,
            cache_dir: Some(dir.join("cache-empty")),
            proxy_secret_url: format!("http://{dead_addr}/secret"),
            proxy_config_url: format!("http://{dead_addr}/conf"),
        };
        let me_rt = MeRuntime::start_with_backoff(
            me_cfg,
            dir.join("cache-empty"),
            counters.clone(),
            Duration::from_secs(60),
            Duration::from_secs(120),
        )
        .await;
        assert!(me_rt.telemetry_snapshot().degraded);
        assert!(counters.me_refresh_errors.load(Ordering::Relaxed) >= 1);

        // Spawn a mock Direct DC that echoes obfuscated2 stream
        let dc_listener = TcpListener::bind("127.0.0.1:0").await?;
        let dc_addr = dc_listener.local_addr()?;
        let dc_task = tokio::spawn(async move {
            let Ok((mut s, _)) = dc_listener.accept().await else {
                return;
            };
            let mut hdr = [0u8; 64];
            if s.read_exact(&mut hdr).await.is_err() {
                return;
            }
            let Ok(mut dec) = wire::client_transport(&hdr, &[0; 16]) else {
                // Direct DC header uses empty secret
                let mut d_plain = hdr;
                let Ok(mut d_dec) = mtevil_proto::client_transport(&hdr, &[0; 16]) else {
                    return;
                };
                let _ = (&mut d_plain, &mut d_dec);
                return;
            };
            let mut buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut buf).await {
                if n > 0 {
                    wire::crypt(&mut dec.decrypt, &mut buf[..n]);
                    wire::crypt(&mut dec.encrypt, &mut buf[..n]);
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let client_secret = [0x34; 16];
        let mut dcs = HashMap::new();
        dcs.insert(2, dc_addr);
        let st = Arc::new(State {
            access: access_lock(
                vec![NamedSecret {
                    name: "default".into(),
                    key: Zeroizing::new(client_secret),
                }],
                "example.com",
            ),
            sni: "example.com".into(),
            cover_resolver: Arc::new(CoverResolver::new(
                "127.0.0.1:1".into(),
                Duration::from_secs(60),
            )),
            enable_dd: false,
            proxy_protocol: false,
            proxy_protocol_allow_from: Vec::new(),
            cover_permits: Semaphore::new(4),
            dcs,
            dc_media_overrides: HashMap::new(),
            egress_upstreams: Vec::new(),
            ws_pool: None,
            egress_strategy: EgressStrategy::RoundRobin,
            egress_token: [0; 16],
            egress_rr: std::sync::atomic::AtomicUsize::new(0),
            egress_health: std::sync::Mutex::new(EgressHealth::new(0)),
            mtv4_cooldown: std::sync::Mutex::new(Vec::new()),
            egress_probe_notify: Arc::new(tokio::sync::Notify::new()),
            egress_cooldown: Duration::from_secs(1),
            egress_cooldown_max: Duration::from_secs(5),
            egress_probe_interval: Duration::from_secs(30),
            egress_probe_degraded_interval: Duration::from_secs(5),
            egress_hedge_ms: 0,
            egress_use_mtv3: true,
            client_hello: Duration::from_secs(2),
            handshake: Duration::from_secs(2),
            idle: Duration::from_secs(3),
            drain: Duration::from_secs(1),
            flight: wire::ServerFlightProfile::default(),
            flight_cert_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(
                wire::DEFAULT_CERT_BYTES,
            )),
            flight_shaping: false,
            client_mss_bulk: None,
            replay: tokio::sync::Mutex::new(ReplayCache::new(1024, Duration::from_secs(300))),
            counters: counters.clone(),
            alert_webhook_url: None,
            alerts_file: None,
            diagnostics: false,
            me: Some(me_rt.clone()),
            edge_me: None,
        });

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(serve(listener, st.clone(), 16, async {
            let _ = stop_rx.await;
        }));

        let payload = vec![0x77; 32];
        // Note: fallback to Direct succeeds and increments mtevil_me_fallback_direct_total!
        let _ = run_faketls_client_exchange(
            proxy_addr,
            &client_secret,
            "example.com",
            2,
            wire::ClientProtoKind::PaddedIntermediate,
            &payload,
            false,
            false,
        )
        .await;
        assert_eq!(counters.me_fallback_direct_total.load(Ordering::Relaxed), 1);
        let stats = counters.snapshot_json_with_me("direct", Some(&me_rt.telemetry_snapshot()));
        assert_eq!(stats["me"]["mode"], "me_degraded_fallback_direct");

        // 2. Corrupted refresh response never overwrites LKG cache
        let lkg_dir = dir.join("cache-lkg");
        let valid_secret = vec![0x88; 128];
        let valid_conf = b"default 2;\nproxy_for 2 127.0.0.1:1;\n".to_vec();
        let sec_shared = Arc::new(Mutex::new(valid_secret.clone()));
        let conf_shared = Arc::new(Mutex::new(valid_conf.clone()));
        let (http_addr, http_task) =
            spawn_test_http_cfg(sec_shared.clone(), conf_shared.clone()).await?;
        let me_lkg_cfg = config::MeConfig {
            enabled: true,
            fallback_to_direct: false,
            send_client_ip: true,
            public_ipv4: None,
            pool_size: 1,
            refresh_interval_secs: 60,
            drain_timeout_secs: 5,
            ad_tag_file: None,
            cache_dir: Some(lkg_dir.clone()),
            proxy_secret_url: format!("http://{http_addr}/secret"),
            proxy_config_url: format!("http://{http_addr}/conf"),
        };
        let me_lkg = MeRuntime::start(me_lkg_cfg, lkg_dir.clone(), counters.clone()).await;
        // Corrupt remote server response and trigger fetch_and_save_bundle
        *conf_shared.lock().unwrap_or_else(|e| e.into_inner()) = b"corrupted garbage".to_vec();
        assert!(me_lkg.fetch_and_save_bundle().await.is_err());
        // LKG disk cache must still load the original valid bundle
        let lkg_loaded = MeDiskCache::new(&lkg_dir).load()?;
        assert_eq!(lkg_loaded.proxy_secret, valid_secret);
        assert!(lkg_loaded.proxy_conf.dcs.contains_key(&2));

        let _ = stop_tx.send(());
        let _ = srv_task.await;
        me_rt.shutdown();
        me_lkg.shutdown();
        dc_task.abort();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    fn make_edge_state(
        client_secret: [u8; 16],
        egress_token: [u8; 16],
        upstreams: Vec<SocketAddr>,
        edge_me: Option<Arc<EdgeMeSettings>>,
        counters: Arc<telemetry::Counters>,
    ) -> Arc<State> {
        let count = upstreams.len();
        Arc::new(State {
            access: access_lock(
                vec![NamedSecret {
                    name: "default".into(),
                    key: Zeroizing::new(client_secret),
                }],
                "example.com",
            ),
            sni: "example.com".into(),
            cover_resolver: Arc::new(CoverResolver::new(
                "127.0.0.1:1".into(),
                Duration::from_secs(60),
            )),
            enable_dd: false,
            proxy_protocol: false,
            proxy_protocol_allow_from: Vec::new(),
            cover_permits: Semaphore::new(4),
            dcs: HashMap::new(),
            dc_media_overrides: HashMap::new(),
            egress_upstreams: upstreams.into_iter().map(Into::into).collect(),
            ws_pool: None,
            egress_strategy: EgressStrategy::Ordered,
            egress_token,
            egress_rr: std::sync::atomic::AtomicUsize::new(0),
            egress_health: std::sync::Mutex::new(EgressHealth::new(count)),
            mtv4_cooldown: std::sync::Mutex::new(vec![None; count]),
            egress_probe_notify: Arc::new(tokio::sync::Notify::new()),
            egress_cooldown: Duration::from_millis(200),
            egress_cooldown_max: Duration::from_secs(2),
            egress_probe_interval: Duration::from_secs(30),
            egress_probe_degraded_interval: Duration::from_secs(5),
            egress_hedge_ms: 150,
            egress_use_mtv3: true,
            client_hello: Duration::from_secs(2),
            handshake: Duration::from_secs(3),
            idle: Duration::from_secs(5),
            drain: Duration::from_secs(1),
            flight: wire::ServerFlightProfile::default(),
            flight_cert_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(
                wire::DEFAULT_CERT_BYTES,
            )),
            flight_shaping: false,
            client_mss_bulk: None,
            replay: tokio::sync::Mutex::new(ReplayCache::new(1024, Duration::from_secs(300))),
            counters,
            alert_webhook_url: None,
            alerts_file: None,
            diagnostics: false,
            me: None,
            edge_me,
        })
    }

    async fn tcp_pair_with_buffers(buffer: u32) -> Result<(TcpStream, TcpStream)> {
        let listener_socket = tokio::net::TcpSocket::new_v4()?;
        listener_socket.set_recv_buffer_size(buffer)?;
        listener_socket.set_send_buffer_size(buffer)?;
        listener_socket.bind("127.0.0.1:0".parse()?)?;
        let listener = listener_socket.listen(1)?;
        let addr = listener.local_addr()?;
        let client_socket = tokio::net::TcpSocket::new_v4()?;
        client_socket.set_recv_buffer_size(buffer)?;
        client_socket.set_send_buffer_size(buffer)?;
        let client = client_socket.connect(addr).await?;
        let (server, _) = listener.accept().await?;
        for stream in [&client, &server] {
            let sock = socket2::SockRef::from(stream);
            sock.set_recv_buffer_size(buffer as usize)?;
            sock.set_send_buffer_size(buffer as usize)?;
        }
        Ok((client, server))
    }

    fn edge_state_with_idle(
        mut state: Arc<State>,
        idle: Duration,
        drain: Duration,
    ) -> Result<Arc<State>> {
        let inner = Arc::get_mut(&mut state).context("unique test state")?;
        inner.idle = idle;
        inner.drain = drain;
        Ok(state)
    }

    #[tokio::test]
    async fn mtv4_split_e2e_and_client_ip_and_logic_and_quick_ack() -> Result<()> {
        let dir = make_temp_dir("mtv4-e2e");
        let me_secret = vec![0x71; 128];
        let mock_me = spawn_test_mock_me(me_secret.clone()).await?;
        let conf_text = format!(
            "default 2;\nproxy_for 2 {};\nproxy_for -2 {};\n",
            mock_me.addr, mock_me.addr
        );
        let (http_addr, http_task) = spawn_test_http_cfg(
            Arc::new(Mutex::new(me_secret.clone())),
            Arc::new(Mutex::new(conf_text.into_bytes())),
        )
        .await?;

        let egress_token = [0x44; 16];
        let client_secret = [0x55; 16];

        // Test AND-logic combinations: (edge_send_ip, egress_send_ip, expect_real_ip)
        for (idx, (edge_send, egress_send, expect_real)) in [
            (true, true, true),
            (false, true, false),
            (true, false, false),
        ]
        .into_iter()
        .enumerate()
        {
            mock_me
                .observed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            let eg_counters = Arc::new(telemetry::Counters::default());
            let me_cfg = config::MeConfig {
                enabled: true,
                fallback_to_direct: false,
                send_client_ip: egress_send,
                public_ipv4: None,
                pool_size: 1,
                refresh_interval_secs: 3600,
                drain_timeout_secs: 5,
                ad_tag_file: None,
                cache_dir: Some(dir.join(format!("cache-{idx}"))),
                proxy_secret_url: format!("http://{http_addr}/secret"),
                proxy_config_url: format!("http://{http_addr}/conf"),
            };
            let me_rt = MeRuntime::start(
                me_cfg,
                dir.join(format!("cache-{idx}")),
                eg_counters.clone(),
            )
            .await;
            for _ in 0..50 {
                if !me_rt.telemetry_snapshot().degraded {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(!me_rt.telemetry_snapshot().degraded);

            let eg_listener = TcpListener::bind("127.0.0.1:0").await?;
            let eg_addr = eg_listener.local_addr()?;
            let mut eg_sec = EgressSecurityConfig::default_for(16);
            eg_sec.me = Some(me_rt.clone());
            let (eg_stop_tx, eg_stop_rx) = tokio::sync::oneshot::channel::<()>();
            let eg_task = tokio::spawn(serve_egress_with_security(
                eg_listener,
                Arc::new(HashMap::new()),
                egress_token,
                16,
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_secs(1),
                eg_counters.clone(),
                eg_sec,
                async {
                    let _ = eg_stop_rx.await;
                },
            ));

            let edge_counters = Arc::new(telemetry::Counters::default());
            let edge_state = make_edge_state(
                client_secret,
                egress_token,
                vec![eg_addr],
                Some(Arc::new(EdgeMeSettings::new(false, edge_send))),
                edge_counters.clone(),
            );
            let edge_listener = TcpListener::bind("127.0.0.1:0").await?;
            let edge_addr = edge_listener.local_addr()?;
            let (ed_stop_tx, ed_stop_rx) = tokio::sync::oneshot::channel::<()>();
            let ed_task = tokio::spawn(serve(edge_listener, edge_state, 16, async {
                let _ = ed_stop_rx.await;
            }));

            mock_me.send_quick_ack.store(idx == 0, Ordering::Relaxed);
            let payload = vec![0xab; 64];
            let (reply, qa) = run_faketls_client_exchange(
                edge_addr,
                &client_secret,
                "example.com",
                if idx == 0 { -2 } else { 2 },
                wire::ClientProtoKind::Intermediate,
                &payload,
                false,
                idx == 0,
            )
            .await?;
            assert_eq!(reply, payload);
            if idx == 0 {
                assert_eq!(
                    qa,
                    Some(wire::encode_quick_ack(
                        wire::ClientProtoKind::Intermediate,
                        0x1234_5678
                    ))
                );
            }

            {
                let obs = mock_me.observed.lock().unwrap_or_else(|e| e.into_inner());
                assert_eq!(obs.len(), 1);
                if expect_real {
                    assert_eq!(
                        obs[0].remote_ip,
                        mtevil_me_pool::ipv4_mapped_16(std::net::Ipv4Addr::LOCALHOST)
                    );
                    assert!(obs[0].remote_port > 0);
                } else {
                    assert_eq!(
                        obs[0].remote_ip,
                        mtevil_me_pool::ipv4_mapped_16(std::net::Ipv4Addr::UNSPECIFIED)
                    );
                    assert_eq!(obs[0].remote_port, 0);
                }
            }

            let _ = ed_stop_tx.send(());
            let _ = ed_task.await;
            let _ = eg_stop_tx.send(());
            let _ = eg_task.await;
            me_rt.shutdown();
        }

        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn mtv4_security_tampered_hmac_replay_skew_and_oversize_frame() -> Result<()> {
        let dir = make_temp_dir("mtv4-sec");
        let me_secret = vec![0x72; 128];
        let mock_me = spawn_test_mock_me(me_secret.clone()).await?;
        let conf_text = format!("default 2;\nproxy_for 2 {};\n", mock_me.addr);
        let (http_addr, http_task) = spawn_test_http_cfg(
            Arc::new(Mutex::new(me_secret.clone())),
            Arc::new(Mutex::new(conf_text.into_bytes())),
        )
        .await?;

        let eg_counters = Arc::new(telemetry::Counters::default());
        let me_cfg = config::MeConfig {
            enabled: true,
            fallback_to_direct: false,
            send_client_ip: false,
            public_ipv4: None,
            pool_size: 1,
            refresh_interval_secs: 3600,
            drain_timeout_secs: 5,
            ad_tag_file: None,
            cache_dir: Some(dir.join("cache")),
            proxy_secret_url: format!("http://{http_addr}/secret"),
            proxy_config_url: format!("http://{http_addr}/conf"),
        };
        let me_rt = MeRuntime::start(me_cfg, dir.join("cache"), eg_counters.clone()).await;
        for _ in 0..50 {
            if !me_rt.telemetry_snapshot().degraded {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let token = [0x66; 16];
        let eg_listener = TcpListener::bind("127.0.0.1:0").await?;
        let eg_addr = eg_listener.local_addr()?;
        let mut eg_sec = EgressSecurityConfig::default_for(32);
        eg_sec.me = Some(me_rt.clone());
        let (eg_stop_tx, eg_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let eg_task = tokio::spawn(serve_egress_with_security(
            eg_listener,
            Arc::new(HashMap::new()),
            token,
            32,
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(1),
            eg_counters.clone(),
            eg_sec,
            async {
                let _ = eg_stop_rx.await;
            },
        ));

        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

        // 1. Tampered HMAC -> rejected (EOF without ACK_OK)
        let mut bad_hmac = wire::build_egress_preface_v4(&token, 2, now, &[1; 16], None)?;
        bad_hmac[69] ^= 0xff;
        let mut s = TcpStream::connect(eg_addr).await?;
        s.write_all(&bad_hmac).await?;
        let mut ack = [0u8; 1];
        assert!(s.read_exact(&mut ack).await.is_err());

        // 2. Timestamp skew > 30s -> rejected
        let skewed = wire::build_egress_preface_v4(&token, 2, now - 45, &[2; 16], None)?;
        let mut s = TcpStream::connect(eg_addr).await?;
        s.write_all(&skewed).await?;
        assert!(s.read_exact(&mut ack).await.is_err());

        // 3. Valid preface accepted, replay with same nonce rejected
        let valid = wire::build_egress_preface_v4(&token, 2, now, &[3; 16], None)?;
        let mut s1 = TcpStream::connect(eg_addr).await?;
        s1.write_all(&valid).await?;
        s1.read_exact(&mut ack).await?;
        assert_eq!(ack[0], EGRESS_ACK_OK);

        // 4. Oversize MTV4 frame header (> 1 MiB) closes connection before allocation (INV-08)
        let over_len = (wire::MAX_MTPROTO_FRAME_LEN as u32) + 4;
        let mut over_hdr = [0u8; wire::MTV4_FRAME_HEADER_LEN];
        over_hdr[0] = wire::MTV4_FRAME_PAYLOAD;
        over_hdr[1..5].copy_from_slice(&over_len.to_be_bytes());
        s1.write_all(&over_hdr).await?;
        let mut eof_buf = [0u8; 1];
        let n = timeout(Duration::from_secs(2), s1.read(&mut eof_buf)).await??;
        assert_eq!(n, 0, "egress must close immediately on oversize MTV4 frame");

        // Replay of the exact same valid preface must be rejected
        let mut s2 = TcpStream::connect(eg_addr).await?;
        s2.write_all(&valid).await?;
        assert!(s2.read_exact(&mut ack).await.is_err());

        let _ = eg_stop_tx.send(());
        let _ = eg_task.await;
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn mtv4_mixed_versions_failover_two_egresses_and_direct_fallback() -> Result<()> {
        let dir = make_temp_dir("mtv4-mix");
        let me_secret = vec![0x73; 128];
        let mock_me = spawn_test_mock_me(me_secret.clone()).await?;
        let conf_text = format!("default 2;\nproxy_for 2 {};\n", mock_me.addr);
        let (http_addr, http_task) = spawn_test_http_cfg(
            Arc::new(Mutex::new(me_secret.clone())),
            Arc::new(Mutex::new(conf_text.into_bytes())),
        )
        .await?;

        // Mock Direct DC listener (accepts DC obfuscated2 header and echoes encrypted stream)
        let dc_listener = TcpListener::bind("127.0.0.1:0").await?;
        let dc_addr = dc_listener.local_addr()?;
        let dc_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = dc_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut hdr = [0u8; 64];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    // Keep connection open and drain/echo raw bytes to confirm MTV3 Direct path reached DC
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                });
            }
        });

        let token = [0x88; 16];
        let client_secret = [0x99; 16];
        let mut eg_dcs = HashMap::new();
        eg_dcs.insert(2, dc_addr);
        let eg_dcs = Arc::new(eg_dcs);

        // Egress 1: v0.2-style (me.enabled = false -> rejects MTV4 with EGRESS_ACK_ERR, accepts MTV3)
        let eg1_listener = TcpListener::bind("127.0.0.1:0").await?;
        let eg1_addr = eg1_listener.local_addr()?;
        let eg1_counters = Arc::new(telemetry::Counters::default());
        let (eg1_stop_tx, eg1_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let eg1_task = tokio::spawn(serve_egress_with_security(
            eg1_listener,
            eg_dcs.clone(),
            token,
            16,
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(1),
            eg1_counters.clone(),
            EgressSecurityConfig::default_for(16),
            async {
                let _ = eg1_stop_rx.await;
            },
        ));

        // Egress 2: v0.3 with ME enabled (accepts both MTV4 and MTV3)
        let eg2_counters = Arc::new(telemetry::Counters::default());
        let me_cfg = config::MeConfig {
            enabled: true,
            fallback_to_direct: false,
            send_client_ip: false,
            public_ipv4: None,
            pool_size: 1,
            refresh_interval_secs: 3600,
            drain_timeout_secs: 5,
            ad_tag_file: None,
            cache_dir: Some(dir.join("cache-eg2")),
            proxy_secret_url: format!("http://{http_addr}/secret"),
            proxy_config_url: format!("http://{http_addr}/conf"),
        };
        let me_rt = MeRuntime::start(me_cfg, dir.join("cache-eg2"), eg2_counters.clone()).await;
        for _ in 0..50 {
            if !me_rt.telemetry_snapshot().degraded {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let eg2_listener = TcpListener::bind("127.0.0.1:0").await?;
        let eg2_addr = eg2_listener.local_addr()?;
        let mut eg2_sec = EgressSecurityConfig::default_for(16);
        eg2_sec.me = Some(me_rt.clone());
        let (eg2_stop_tx, eg2_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let eg2_task = tokio::spawn(serve_egress_with_security(
            eg2_listener,
            eg_dcs.clone(),
            token,
            16,
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(1),
            eg2_counters.clone(),
            eg2_sec,
            async {
                let _ = eg2_stop_rx.await;
            },
        ));

        // (a) Mixed versions: v0.2 edge (edge_me = None) connects to v0.3 egress2 via MTV3
        let v02_edge_counters = Arc::new(telemetry::Counters::default());
        let v02_edge_state = make_edge_state(
            client_secret,
            token,
            vec![eg2_addr],
            None,
            v02_edge_counters.clone(),
        );
        let dc_t = wire::dc_transport()?;
        let (_s, route) = connect_upstream(&v02_edge_state, 2, &dc_t.header).await?;
        assert_eq!(route, "egress");
        assert!(eg2_counters.egress_mtv3_connections.load(Ordering::Relaxed) >= 1);

        // (b) Failover with 2 egresses: primary eg1 returns EGRESS_ACK_ERR on MTV4 -> edge fails over to backup eg2!
        let edge_counters = Arc::new(telemetry::Counters::default());
        let edge_state = make_edge_state(
            client_secret,
            token,
            vec![eg1_addr, eg2_addr],
            Some(Arc::new(EdgeMeSettings::new(true, false))),
            edge_counters.clone(),
        );
        let edge_listener = TcpListener::bind("127.0.0.1:0").await?;
        let edge_addr = edge_listener.local_addr()?;
        let (ed_stop_tx, ed_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let ed_task = tokio::spawn(serve(edge_listener, edge_state, 16, async {
            let _ = ed_stop_rx.await;
        }));

        let payload = vec![0xcd; 48];
        let (rep, _) = run_faketls_client_exchange(
            edge_addr,
            &client_secret,
            "example.com",
            2,
            wire::ClientProtoKind::Intermediate,
            &payload,
            false,
            false,
        )
        .await?;
        assert_eq!(rep, payload);
        assert_eq!(
            edge_counters
                .me_fallback_direct_total
                .load(Ordering::Relaxed),
            0,
            "backup egress2 served ME via MTV4 without falling back to Direct"
        );

        // (c) Fallback to Direct by MTV3 when only ME-disabled egress1 is configured
        let fb_counters = Arc::new(telemetry::Counters::default());
        let fb_state = make_edge_state(
            client_secret,
            token,
            vec![eg1_addr],
            Some(Arc::new(EdgeMeSettings::new(true, false))),
            fb_counters.clone(),
        );
        let fb_listener = TcpListener::bind("127.0.0.1:0").await?;
        let fb_addr = fb_listener.local_addr()?;
        let (fb_stop_tx, fb_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let fb_task = tokio::spawn(serve(fb_listener, fb_state, 16, async {
            let _ = fb_stop_rx.await;
        }));
        let _ = run_faketls_client_exchange(
            fb_addr,
            &client_secret,
            "example.com",
            2,
            wire::ClientProtoKind::Intermediate,
            &payload,
            false,
            false,
        )
        .await;
        assert_eq!(
            fb_counters.me_fallback_direct_total.load(Ordering::Relaxed),
            1,
            "edge must fall back to Direct via MTV3 when all egresses reject MTV4"
        );
        assert!(eg1_counters.egress_mtv3_connections.load(Ordering::Relaxed) >= 1);

        // (d) Simulated v0.2.0 egress (closes immediately on unknown MTV4 magic with EOF,
        // accepts MTV3): MTV4 unsupported sets separate mtv4_cooldown WITHOUT putting the node
        // into EgressHealth cooldown, so immediate MTV3 fallback and subsequent calls stay healthy.
        let v02_sim_listener = TcpListener::bind("127.0.0.1:0").await?;
        let v02_sim_addr = v02_sim_listener.local_addr()?;
        let mtv4_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mtv3_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let m4_c = mtv4_hits.clone();
        let m3_c = mtv3_hits.clone();
        let v02_sim_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = v02_sim_listener.accept().await else {
                    break;
                };
                let m4 = m4_c.clone();
                let m3 = m3_c.clone();
                tokio::spawn(async move {
                    let mut magic = [0u8; 4];
                    if s.read_exact(&mut magic).await.is_err() {
                        return;
                    }
                    if magic == wire::EGRESS_MAGIC_V4 {
                        m4.fetch_add(1, Ordering::Relaxed);
                        // v0.2.0 closes immediately without sending an ACK byte
                        return;
                    }
                    if magic == wire::EGRESS_MAGIC_V3 {
                        m3.fetch_add(1, Ordering::Relaxed);
                        let mut rest = [0u8; wire::EGRESS_PREFACE_V3_LEN - 4];
                        if s.read_exact(&mut rest).await.is_ok() {
                            let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                        }
                    }
                });
            }
        });
        let compat_counters = Arc::new(telemetry::Counters::default());
        let compat_state = make_edge_state(
            client_secret,
            token,
            vec![v02_sim_addr],
            Some(Arc::new(EdgeMeSettings::new(true, false))),
            compat_counters,
        );
        // 1st MTV4 attempt hits v0.2.0 egress -> EOF -> Mtv4Unsupported (sets mtv4_cooldown, NOT EgressHealth!)
        assert!(connect_upstream_mtv4(
            &compat_state,
            2,
            wire::ClientProtoKind::PaddedIntermediate,
            None,
        )
        .await
        .is_err());
        assert_eq!(mtv4_hits.load(Ordering::Relaxed), 1);
        // Node must NOT be in EgressHealth cooldown (breaker state == 0 = healthy)
        let breaker = EgressHealth::snapshot_breaker_states(
            &compat_state.egress_health,
            &compat_state.egress_upstreams,
        );
        assert_eq!(
            breaker[0].1, 0,
            "MTV4 unsupported must not put node in EgressHealth cooldown"
        );
        // Immediate MTV3 fallback succeeds without delay
        let (_s_mtv3, r_mtv3) = connect_upstream(&compat_state, 2, &dc_t.header).await?;
        assert_eq!(r_mtv3, "egress");
        assert_eq!(mtv3_hits.load(Ordering::Relaxed), 1);
        // 2nd MTV4 attempt skips v0.2.0 in 0ms without sending another failing MTV4 preface (avoids v0.2.0 rate-limit!)
        assert!(connect_upstream_mtv4(
            &compat_state,
            2,
            wire::ClientProtoKind::PaddedIntermediate,
            None,
        )
        .await
        .is_err());
        assert_eq!(mtv4_hits.load(Ordering::Relaxed), 1);
        v02_sim_task.abort();

        let _ = ed_stop_tx.send(());
        let _ = ed_task.await;
        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = eg1_stop_tx.send(());
        let _ = eg1_task.await;
        let _ = eg2_stop_tx.send(());
        let _ = eg2_task.await;
        me_rt.shutdown();
        dc_task.abort();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn me_client_frames_verify_transport_encrypted_quickack_and_adtag_flags() -> Result<()> {
        let dir = make_temp_dir("client-flags");
        let me_secret = vec![0x55; 128];
        let mock_me = spawn_test_mock_me(me_secret.clone()).await?;
        let conf_text = format!("default 2;\nproxy_for 2 {};\n", mock_me.addr);
        let (http_addr, http_task) = spawn_test_http_cfg(
            Arc::new(Mutex::new(me_secret.clone())),
            Arc::new(Mutex::new(conf_text.into_bytes())),
        )
        .await?;

        let tag_path = dir.join("ad-tag");
        write_ad_tag_0600(&tag_path, "0123456789abcdef0123456789abcdef")?;

        let counters = Arc::new(telemetry::Counters::default());
        let me_cfg = config::MeConfig {
            enabled: true,
            fallback_to_direct: false,
            send_client_ip: true,
            public_ipv4: None,
            pool_size: 1,
            refresh_interval_secs: 3600,
            drain_timeout_secs: 5,
            ad_tag_file: Some(tag_path),
            cache_dir: Some(dir.join("cache")),
            proxy_secret_url: format!("http://{http_addr}/secret"),
            proxy_config_url: format!("http://{http_addr}/conf"),
        };
        let me_rt = MeRuntime::start(me_cfg, dir.join("cache"), counters.clone()).await;
        for _ in 0..50 {
            if !me_rt.telemetry_snapshot().degraded {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!me_rt.telemetry_snapshot().degraded);

        let client_secret = [0x34; 16];
        let mut st_dcs = HashMap::new();
        st_dcs.insert(2, SocketAddr::from(([127, 0, 0, 1], 1)));
        let st = Arc::new(State {
            access: access_lock(
                vec![NamedSecret {
                    name: "default".into(),
                    key: Zeroizing::new(client_secret),
                }],
                "example.com",
            ),
            sni: "example.com".into(),
            cover_resolver: Arc::new(CoverResolver::new(
                "127.0.0.1:1".into(),
                Duration::from_secs(60),
            )),
            enable_dd: false,
            proxy_protocol: false,
            proxy_protocol_allow_from: Vec::new(),
            cover_permits: Semaphore::new(4),
            dcs: st_dcs,
            dc_media_overrides: HashMap::new(),
            egress_upstreams: Vec::new(),
            ws_pool: None,
            egress_strategy: EgressStrategy::RoundRobin,
            egress_token: [0; 16],
            egress_rr: std::sync::atomic::AtomicUsize::new(0),
            egress_health: std::sync::Mutex::new(EgressHealth::new(0)),
            mtv4_cooldown: std::sync::Mutex::new(Vec::new()),
            egress_probe_notify: Arc::new(tokio::sync::Notify::new()),
            egress_cooldown: Duration::from_secs(1),
            egress_cooldown_max: Duration::from_secs(5),
            egress_probe_interval: Duration::from_secs(30),
            egress_probe_degraded_interval: Duration::from_secs(5),
            egress_hedge_ms: 0,
            egress_use_mtv3: true,
            client_hello: Duration::from_secs(2),
            handshake: Duration::from_secs(2),
            idle: Duration::from_secs(5),
            drain: Duration::from_secs(1),
            flight: wire::ServerFlightProfile::default(),
            flight_cert_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(
                wire::DEFAULT_CERT_BYTES,
            )),
            flight_shaping: false,
            client_mss_bulk: None,
            replay: tokio::sync::Mutex::new(ReplayCache::new(1024, Duration::from_secs(300))),
            counters: counters.clone(),
            alert_webhook_url: None,
            alerts_file: None,
            diagnostics: false,
            me: Some(me_rt.clone()),
            edge_me: None,
        });

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(serve(listener, st.clone(), 32, async {
            let _ = stop_rx.await;
        }));

        // 1. Unencrypted MTProto frame (auth_key_id == 0) over Abridged with client quick-ack bit
        let mut unenc_payload = vec![0u8; 24];
        unenc_payload[16..20].copy_from_slice(&4u32.to_le_bytes());
        unenc_payload[20..24].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        // 2. Encrypted MTProto client frame (non-zero 8-byte auth_key_id) over PaddedIntermediate without quick-ack
        let mut enc_payload = vec![0u8; 32];
        enc_payload[..8].copy_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18]);
        enc_payload[8..].fill(0x5a);
        // 3. Encrypted MTProto client frame over Intermediate with quick-ack bit
        let enc_inter = enc_payload.clone();

        let send_one = |kind: wire::ClientProtoKind, payload: Vec<u8>, set_qa: bool| async move {
            let mut s = TcpStream::connect(proxy_addr).await?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let (hello, _, _) = wire::build_client_hello(
                &client_secret,
                "example.com",
                now,
                &mut rand::rngs::OsRng,
            )?;
            s.write_all(&hello).await?;
            let mut hdr = [0u8; 5];
            for _ in 0..3 {
                s.read_exact(&mut hdr).await?;
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut body = vec![0u8; len];
                s.read_exact(&mut body).await?;
            }
            let (init, mut enc, mut dec) =
                wire::build_client_init_with_kind(&client_secret, 2, kind)?;
            s.write_all(&wire::record(0x17, &init)?).await?;
            let mut frame = wire::encode_client_frame(kind, &payload, &[])?;
            if set_qa {
                match kind {
                    wire::ClientProtoKind::Abridged => frame[0] |= 0x80,
                    wire::ClientProtoKind::Intermediate
                    | wire::ClientProtoKind::PaddedIntermediate => frame[3] |= 0x80,
                }
            }
            wire::crypt(&mut enc, &mut frame);
            s.write_all(&wire::record(0x17, &frame)?).await?;

            let mut tls_rd = TlsReader::default();
            let mut plain_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let reply = timeout(Duration::from_secs(3), async {
                loop {
                    let n = tls_rd.read_into(&mut s, &mut tmp).await?;
                    if n == 0 {
                        anyhow::bail!("unexpected EOF");
                    }
                    wire::crypt(&mut dec, &mut tmp[..n]);
                    plain_buf.extend_from_slice(&tmp[..n]);
                    if let Some(f) = wire::decode_client_frame(kind, &mut plain_buf)? {
                        return Ok::<_, anyhow::Error>(f.payload);
                    }
                }
            })
            .await??;
            if kind == wire::ClientProtoKind::PaddedIntermediate {
                assert!(
                    reply.len() >= payload.len()
                        && reply.len() <= payload.len() + 15
                        && reply[..payload.len()] == payload[..],
                    "padded-intermediate reply mismatch"
                );
            } else {
                assert_eq!(reply, payload);
            }
            Ok::<_, anyhow::Error>(())
        };

        send_one(wire::ClientProtoKind::Abridged, unenc_payload, true).await?;
        send_one(
            wire::ClientProtoKind::PaddedIntermediate,
            enc_payload,
            false,
        )
        .await?;
        send_one(wire::ClientProtoKind::Intermediate, enc_inter, true).await?;

        {
            let obs = mock_me.observed.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(obs.len(), 3);
            let base = mtevil_me_pool::FLAG_MAGIC
                | mtevil_me_pool::FLAG_EXTMODE2
                | mtevil_me_pool::FLAG_HAS_AD_TAG;
            assert_eq!(
                obs[0].flags,
                base | mtevil_me_pool::FLAG_ABRIDGED
                    | mtevil_me_pool::FLAG_NOT_ENCRYPTED
                    | mtevil_me_pool::FLAG_QUICKACK
            );
            assert_eq!(
                obs[1].flags,
                base | mtevil_me_pool::FLAG_INTERMEDIATE | mtevil_me_pool::FLAG_PAD
            );
            assert_eq!(
                obs[2].flags,
                base | mtevil_me_pool::FLAG_INTERMEDIATE | mtevil_me_pool::FLAG_QUICKACK
            );
            let exp_tag = mtevil_me_pool::parse_ad_tag_hex("0123456789abcdef0123456789abcdef")?;
            for o in obs.iter() {
                assert_eq!(o.ad_tag, Some(exp_tag));
            }
        }

        let _ = stop_tx.send(());
        let _ = srv_task.await;
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    async fn start_me_review_runtime(
        label: &str,
        reply_delay_ms: u64,
    ) -> Result<(
        Arc<MeRuntime>,
        TestMockMe,
        tokio::task::JoinHandle<()>,
        PathBuf,
        Arc<telemetry::Counters>,
    )> {
        let dir = make_temp_dir(label);
        let me_secret = vec![0x74; 128];
        let mock_me = spawn_test_mock_me(me_secret.clone()).await?;
        mock_me
            .reply_delay_ms
            .store(reply_delay_ms, Ordering::Relaxed);
        let conf_text = format!("default 2;\nproxy_for 2 {};\n", mock_me.addr);
        let (http_addr, http_task) = spawn_test_http_cfg(
            Arc::new(Mutex::new(me_secret.clone())),
            Arc::new(Mutex::new(conf_text.into_bytes())),
        )
        .await?;
        let counters = Arc::new(telemetry::Counters::default());
        let me_cfg = config::MeConfig {
            enabled: true,
            fallback_to_direct: false,
            send_client_ip: false,
            public_ipv4: None,
            pool_size: 1,
            refresh_interval_secs: 3600,
            drain_timeout_secs: 5,
            ad_tag_file: None,
            cache_dir: Some(dir.join("cache")),
            proxy_secret_url: format!("http://{http_addr}/secret"),
            proxy_config_url: format!("http://{http_addr}/conf"),
        };
        let me_rt = MeRuntime::start(me_cfg, dir.join("cache"), counters.clone()).await;
        for _ in 0..50 {
            if !me_rt.telemetry_snapshot().degraded {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        ensure!(!me_rt.telemetry_snapshot().degraded);
        Ok((me_rt, mock_me, http_task, dir, counters))
    }

    fn me_fin_test_state(
        client_secret: [u8; 16],
        me_rt: Arc<MeRuntime>,
        counters: Arc<telemetry::Counters>,
    ) -> Arc<State> {
        let mut dcs = HashMap::new();
        dcs.insert(2, SocketAddr::from(([127, 0, 0, 1], 1)));
        Arc::new(State {
            access: access_lock(
                vec![NamedSecret {
                    name: "default".into(),
                    key: Zeroizing::new(client_secret),
                }],
                "example.com",
            ),
            sni: "example.com".into(),
            cover_resolver: Arc::new(CoverResolver::new(
                "127.0.0.1:1".into(),
                Duration::from_secs(60),
            )),
            enable_dd: false,
            proxy_protocol: false,
            proxy_protocol_allow_from: Vec::new(),
            cover_permits: Semaphore::new(4),
            dcs,
            dc_media_overrides: HashMap::new(),
            egress_upstreams: Vec::new(),
            ws_pool: None,
            egress_strategy: EgressStrategy::RoundRobin,
            egress_token: [0; 16],
            egress_rr: std::sync::atomic::AtomicUsize::new(0),
            egress_health: std::sync::Mutex::new(EgressHealth::new(0)),
            mtv4_cooldown: std::sync::Mutex::new(Vec::new()),
            egress_probe_notify: Arc::new(tokio::sync::Notify::new()),
            egress_cooldown: Duration::from_secs(1),
            egress_cooldown_max: Duration::from_secs(5),
            egress_probe_interval: Duration::from_secs(30),
            egress_probe_degraded_interval: Duration::from_secs(5),
            egress_hedge_ms: 0,
            egress_use_mtv3: true,
            client_hello: Duration::from_secs(2),
            handshake: Duration::from_secs(2),
            idle: Duration::from_secs(5),
            drain: Duration::from_secs(1),
            flight: wire::ServerFlightProfile::default(),
            flight_cert_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(
                wire::DEFAULT_CERT_BYTES,
            )),
            flight_shaping: false,
            client_mss_bulk: None,
            replay: tokio::sync::Mutex::new(ReplayCache::new(1024, Duration::from_secs(300))),
            counters,
            alert_webhook_url: None,
            alerts_file: None,
            diagnostics: false,
            me: Some(me_rt),
            edge_me: None,
        })
    }

    async fn cancel_relay_task(
        task: tokio::task::JoinHandle<Result<()>>,
        label: &str,
    ) -> Result<()> {
        ensure!(
            !task.is_finished(),
            "{label} finished before explicit cancellation"
        );
        task.abort();
        match task.await {
            Err(error) if error.is_cancelled() => Ok(()),
            Ok(result) => bail!("{label} completed instead of being cancelled: {result:?}"),
            Err(error) => bail!("{label} task join failed: {error}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn mtv4_egress_slow_edge_reader_keeps_progress_and_counts_payload() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("mtv4-fin", 0).await?;
        let me_session = me_rt.open_session(2, None, wire::ClientProtoKind::Intermediate)?;
        let payload = vec![0x5a; 8192];
        let request = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload))?;
        let expected = request.clone();
        let expected_len = request.len();
        let eof_frame = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof)?;
        let (mut edge, mut peer) = tokio::io::duplex(1024);
        let relay_counters = counters.clone();
        let mut relay_task = tokio::spawn(async move {
            relay_egress_mtv4_me(
                &mut edge,
                me_session,
                Duration::from_secs(60),
                relay_counters,
            )
            .await
        });
        let peer_task = async move {
            peer.write_all(&request).await?;
            let mut got = vec![0u8; expected_len];
            let mut buf = [0u8; 1024];
            // Wait for the echoed reply to start before finishing the edge
            // upload, so the FIN drain timer overlaps the slow reply write.
            let n = peer.read(&mut buf).await?;
            let take = n.min(got.len());
            got[..take].copy_from_slice(&buf[..take]);
            let mut offset = take;
            peer.write_all(&eof_frame).await?;
            while offset < got.len() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let n = peer.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let take = n.min(got.len() - offset);
                got[offset..offset + take].copy_from_slice(&buf[..take]);
                offset += take;
            }
            ensure!(
                offset == got.len(),
                "short MTV4 reply {offset}/{}",
                got.len()
            );
            Ok::<_, anyhow::Error>(got)
        };
        // Relay may finish successfully while unread bytes are still in the
        // duplex buffer; keep draining the peer side before checking completion.
        let received = timeout(Duration::from_secs(30), peer_task).await??;
        ensure!(received == expected, "MTV4 echo mismatch");
        assert_eq!(
            counters.downstream_tx_bytes.load(Relaxed),
            expected_len as u64
        );
        let joined = timeout(Duration::from_secs(30), &mut relay_task)
            .await
            .context("MTV4 slow relay did not finish naturally")?;
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(error)) if error.is::<tokio::time::error::Elapsed>() => {}
            Ok(Err(error)) => bail!("unexpected MTV4 slow relay error: {error:#}"),
            Err(error) => bail!("MTV4 slow relay join failed: {error}"),
        }
        assert_eq!(counters.me_active_sessions.load(Relaxed), 0);
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// F-10, INV-04/05. Edge FIN immediately after the request must not drop a
    /// reply that has not reached the edge yet.
    #[tokio::test]
    async fn mtv4_egress_immediate_eof_preserves_pending_reply() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("mtv4-fin-eof", 40).await?;
        let me_session = me_rt.open_session(2, None, wire::ClientProtoKind::Intermediate)?;
        let request = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(vec![0x3c; 256]))?;
        let expected = request.clone();
        let expected_len = request.len();
        let eof_frame = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof)?;
        let (mut edge, mut peer) = tokio::io::duplex(4096);
        let relay_counters = counters.clone();
        let relay_task = tokio::spawn(async move {
            relay_egress_mtv4_me(
                &mut edge,
                me_session,
                Duration::from_secs(60),
                relay_counters,
            )
            .await
        });
        peer.write_all(&request).await?;
        peer.write_all(&eof_frame).await?;
        let mut got = vec![0u8; expected_len];
        timeout(Duration::from_secs(2), peer.read_exact(&mut got))
            .await
            .context("pending reply lost after immediate edge EOF")??;
        ensure!(got == expected, "MTV4 echo mismatch");
        assert_eq!(
            counters.downstream_tx_bytes.load(Relaxed),
            expected_len as u64
        );
        cancel_relay_task(relay_task, "MTV4 immediate EOF relay").await?;
        assert_eq!(counters.me_active_sessions.load(Relaxed), 0);
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// F-10, INV-04/05. Client FIN immediately after the request must not drop
    /// a pending ME reply on the direct ME relay path.
    #[tokio::test]
    async fn me_session_immediate_client_fin_preserves_pending_reply() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("me-fin-session", 40).await?;
        let kind = wire::ClientProtoKind::Intermediate;
        let client_secret = [0x12; 16];
        let (header, mut enc, mut dec) =
            wire::build_client_init_with_kind(&client_secret, 2, kind)?;
        let transport = wire::client_transport(&header, &client_secret)?;
        let me_session = me_rt.open_session(2, None, kind)?;
        let state = me_fin_test_state(client_secret, me_rt.clone(), counters.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            relay_me_session(
                &mut socket,
                &state,
                1,
                Instant::now(),
                "review".into(),
                transport,
                None,
                0,
                None,
                HelloDiag::default(),
                me_session,
                false,
                inactive_drain_rx(),
            )
            .await
        });
        let mut client = TcpStream::connect(addr).await?;
        let payload = vec![0x42u8; 64];
        let mut frame = wire::encode_client_frame(kind, &payload, &[])?;
        wire::crypt(&mut enc, &mut frame);
        client.write_all(&frame).await?;
        client.shutdown().await?;
        let mut plain = Vec::new();
        let mut tmp = [0u8; 1024];
        let reply = timeout(Duration::from_secs(2), async {
            loop {
                let n = client.read(&mut tmp).await?;
                ensure!(n > 0, "EOF before ME reply after immediate client FIN");
                let mut chunk = tmp[..n].to_vec();
                wire::crypt(&mut dec, &mut chunk);
                plain.extend_from_slice(&chunk);
                if let Some(frame) = wire::decode_client_frame(kind, &mut plain)? {
                    return Ok::<_, anyhow::Error>(frame.payload);
                }
            }
        })
        .await
        .context("ME reply timeout after immediate client FIN")??;
        assert_eq!(reply, payload);
        cancel_relay_task(server_task, "ME direct relay").await?;
        assert_eq!(counters.me_active_sessions.load(Relaxed), 0);
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// F-09/F-10, INV-03/04. Edge MTV4 relay with silent source and receiver
    /// closes by the idle timer without inventing media diagnostics.
    #[tokio::test]
    async fn edge_mtv4_source_silent_times_out_without_media_data() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let counters = Arc::new(telemetry::Counters::default());
        let secret = [0x31u8; 16];
        let token = [0x32u8; 16];
        let kind = wire::ClientProtoKind::Intermediate;
        let (header, _enc, _dec) = wire::build_client_init_with_kind(&secret, -2, kind)?;
        let transport = wire::client_transport(&header, &secret)?;
        let state = edge_state_with_idle(
            make_edge_state(secret, token, Vec::new(), None, counters.clone()),
            Duration::from_millis(120),
            Duration::from_millis(20),
        )?;
        let (_client_peer, client_server) = tcp_pair_with_buffers(4096).await?;
        let (_upstream_mock, upstream_relay) = tcp_pair_with_buffers(4096).await?;
        let mut client_server = client_server;
        let started = Instant::now();
        let result = relay_edge_mtv4_session(
            &mut client_server,
            UpstreamStream::Tcp(upstream_relay),
            "egress_me",
            &state,
            1,
            Instant::now(),
            "edge-silent".into(),
            transport,
            None,
            0,
            None,
            HelloDiag::default(),
            inactive_drain_rx(),
        )
        .await;
        let error = result
            .err()
            .context("silent edge MTV4 relay unexpectedly finished")?;
        assert!(
            format!("{error:#}").contains("session idle timeout"),
            "error={error:#}"
        );
        assert!(started.elapsed() >= Duration::from_millis(120));
        assert!(started.elapsed() < Duration::from_secs(3));
        crate::tests::media_zero(&counters);
        assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 0);
        assert_eq!(counters.upstream_tx_bytes.load(Relaxed), 0);
        Ok(())
    }

    /// F-09/F-10, INV-04/05. Edge MTV4 download resumes after a 3 s source pause,
    /// keeps exact payload bytes and reports no detailed ME media counters.
    #[tokio::test(start_paused = true)]
    async fn edge_mtv4_download_resume_after_pause_keeps_payload_and_media_absence() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncReadExt;
        use tokio::io::AsyncWriteExt;
        let counters = Arc::new(telemetry::Counters::default());
        let secret = [0x41u8; 16];
        let token = [0x42u8; 16];
        let kind = wire::ClientProtoKind::Intermediate;
        let (header, _enc, mut dec) = wire::build_client_init_with_kind(&secret, -2, kind)?;
        let transport = wire::client_transport(&header, &secret)?;
        let state = edge_state_with_idle(
            make_edge_state(secret, token, Vec::new(), None, counters.clone()),
            Duration::from_secs(60),
            Duration::from_millis(20),
        )?;
        let (mut client_peer, client_server) = tcp_pair_with_buffers(64 * 1024).await?;
        let (mut egress_peer, upstream_relay) = tcp_pair_with_buffers(64 * 1024).await?;
        let mut client_server = client_server;
        let payload1 = vec![0x11u8; 128];
        let payload2 = vec![0x22u8; 64];
        let expected1 = payload1.clone();
        let expected2 = payload2.clone();
        let egress = async move {
            let frame1 = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload1))?;
            egress_peer.write_all(&frame1).await?;
            tokio::time::sleep(Duration::from_secs(3)).await;
            let frame2 = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload2))?;
            egress_peer.write_all(&frame2).await?;
            let eof = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof)?;
            egress_peer.write_all(&eof).await?;
            egress_peer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let client = async move {
            let mut plain = Vec::new();
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = client_peer.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let mut chunk = buf[..n].to_vec();
                wire::crypt(&mut dec, &mut chunk);
                plain.extend_from_slice(&chunk);
                while let Some(frame) = wire::decode_client_frame(kind, &mut plain)? {
                    received.push(frame.payload);
                }
            }
            Ok::<_, anyhow::Error>(received)
        };
        let started = Instant::now();
        let relay_fut = relay_edge_mtv4_session(
            &mut client_server,
            UpstreamStream::Tcp(upstream_relay),
            "egress_me",
            &state,
            2,
            Instant::now(),
            "edge-resume".into(),
            transport,
            None,
            0,
            None,
            HelloDiag::default(),
            inactive_drain_rx(),
        );
        let (result, received, egress_result) = tokio::join!(relay_fut, client, egress);
        result?;
        egress_result?;
        assert_eq!(received?, vec![expected1, expected2]);
        assert!(started.elapsed() >= Duration::from_secs(3));
        assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 200);
        assert_eq!(counters.upstream_tx_bytes.load(Relaxed), 0);
        crate::tests::media_zero(&counters);
        Ok(())
    }

    /// F-09/F-10, INV-04/05. Edge MTV4 upload pauses between client frames,
    /// resumes and forwards both frames plus EOF exactly once.
    #[tokio::test(start_paused = true)]
    async fn edge_mtv4_upload_resume_after_pause_forwards_exact_frames() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncWriteExt;
        let counters = Arc::new(telemetry::Counters::default());
        let secret = [0x51u8; 16];
        let token = [0x52u8; 16];
        let kind = wire::ClientProtoKind::Intermediate;
        let (header, mut enc, _dec) = wire::build_client_init_with_kind(&secret, -2, kind)?;
        let transport = wire::client_transport(&header, &secret)?;
        let state = edge_state_with_idle(
            make_edge_state(secret, token, Vec::new(), None, counters.clone()),
            Duration::from_secs(60),
            Duration::from_millis(20),
        )?;
        let (mut client_peer, client_server) = tcp_pair_with_buffers(64 * 1024).await?;
        let (upstream_mock, upstream_relay) = tcp_pair_with_buffers(64 * 1024).await?;
        let mut client_server = client_server;
        let payload1 = vec![0x31u8; 128];
        let payload2 = vec![0x32u8; 64];
        let expected1 = payload1.clone();
        let expected2 = payload2.clone();
        let client = async move {
            let mut frame1 = wire::encode_client_frame(kind, &payload1, &[])?;
            wire::crypt(&mut enc, &mut frame1);
            client_peer.write_all(&frame1).await?;
            tokio::time::sleep(Duration::from_secs(3)).await;
            let mut frame2 = wire::encode_client_frame(kind, &payload2, &[])?;
            wire::crypt(&mut enc, &mut frame2);
            client_peer.write_all(&frame2).await?;
            client_peer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let egress = async move {
            let mut upstream_mock = upstream_mock;
            let mut payloads = Vec::new();
            while let Some(frame) = read_mtv4_frame(&mut upstream_mock).await? {
                match frame {
                    wire::Mtv4Frame::Payload(payload) => payloads.push(payload),
                    wire::Mtv4Frame::Eof => {
                        let eof = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof)?;
                        upstream_mock.write_all(&eof).await?;
                        break;
                    }
                    other => bail!("unexpected egress frame: {other:?}"),
                }
            }
            upstream_mock.shutdown().await?;
            Ok::<_, anyhow::Error>(payloads)
        };
        let started = Instant::now();
        let relay_fut = relay_edge_mtv4_session(
            &mut client_server,
            UpstreamStream::Tcp(upstream_relay),
            "egress_me",
            &state,
            3,
            Instant::now(),
            "edge-upload-resume".into(),
            transport,
            None,
            0,
            None,
            HelloDiag::default(),
            inactive_drain_rx(),
        );
        let (result, client_result, egress_result) = tokio::join!(relay_fut, client, egress);
        result?;
        client_result?;
        assert_eq!(egress_result?, vec![expected1, expected2]);
        assert!(started.elapsed() >= Duration::from_secs(3));
        assert_eq!(counters.upstream_tx_bytes.load(Relaxed), 202);
        assert_eq!(counters.downstream_rx_bytes.load(Relaxed), 200);
        crate::tests::media_zero(&counters);
        Ok(())
    }

    /// F-09/F-10/F-13, INV-03/05. Edge MTV4 upload into a stopped egress reader
    /// fails at the write deadline after counting only accepted wire bytes.
    #[tokio::test(start_paused = true)]
    async fn edge_mtv4_upload_stopped_receiver_times_out_with_partial_bytes() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncWriteExt;
        let counters = Arc::new(telemetry::Counters::default());
        let secret = [0x61u8; 16];
        let token = [0x62u8; 16];
        let kind = wire::ClientProtoKind::Intermediate;
        let (header, mut enc, _dec) = wire::build_client_init_with_kind(&secret, -2, kind)?;
        let transport = wire::client_transport(&header, &secret)?;
        let state = edge_state_with_idle(
            make_edge_state(secret, token, Vec::new(), None, counters.clone()),
            Duration::from_secs(60),
            Duration::from_millis(20),
        )?;
        let (mut client_peer, client_server) = tcp_pair_with_buffers(256 * 1024).await?;
        let (_upstream_mock, upstream_relay) = tcp_pair_with_buffers(1024).await?;
        let mut client_server = client_server;
        let payload = vec![0x6au8; 64 * 1024];
        let expected_len = payload.len();
        let client = async move {
            let mut frame = wire::encode_client_frame(kind, &payload, &[])?;
            wire::crypt(&mut enc, &mut frame);
            client_peer.write_all(&frame).await?;
            client_peer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let started = Instant::now();
        let relay_fut = relay_edge_mtv4_session(
            &mut client_server,
            UpstreamStream::Tcp(upstream_relay),
            "egress_me",
            &state,
            4,
            Instant::now(),
            "edge-upload-blocked".into(),
            transport,
            None,
            0,
            None,
            HelloDiag::default(),
            inactive_drain_rx(),
        );
        let (result, client_result) = tokio::join!(relay_fut, client);
        client_result?;
        let error = result
            .err()
            .context("blocked edge MTV4 upload unexpectedly succeeded")?;
        assert!(
            format!("{error:#}").contains("edge_mtv4_upload_timeout"),
            "error={error:#}"
        );
        assert!(started.elapsed() >= RELAY_WRITE_TIMEOUT);
        assert!(started.elapsed() <= RELAY_WRITE_TIMEOUT + Duration::from_secs(1));
        let accepted = counters.upstream_tx_bytes.load(Relaxed);
        assert!(accepted > 0, "no accepted bytes");
        assert!(
            accepted < (5 + expected_len) as u64,
            "accepted={accepted} full={}",
            5 + expected_len
        );
        assert_eq!(
            counters.downstream_rx_bytes.load(Relaxed),
            (expected_len + 4) as u64
        );
        crate::tests::media_zero(&counters);
        Ok(())
    }

    /// F-09/F-10, INV-03/05. A stopped client on the edge MTV4 download path
    /// times out with only accepted bytes counted and no media_* events.
    #[tokio::test(start_paused = true)]
    async fn edge_mtv4_download_stopped_receiver_times_out_at_deadline() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncWriteExt;
        let counters = Arc::new(telemetry::Counters::default());
        let secret = [0x71u8; 16];
        let token = [0x72u8; 16];
        let kind = wire::ClientProtoKind::Intermediate;
        let (header, _enc, _dec) = wire::build_client_init_with_kind(&secret, -2, kind)?;
        let transport = wire::client_transport(&header, &secret)?;
        let state = edge_state_with_idle(
            make_edge_state(secret, token, Vec::new(), None, counters.clone()),
            Duration::from_secs(60),
            Duration::from_millis(20),
        )?;
        let (_client_peer, client_server) = tcp_pair_with_buffers(1024).await?;
        let (mut egress_peer, upstream_relay) = tcp_pair_with_buffers(256 * 1024).await?;
        let mut client_server = client_server;
        let payload = vec![0x7au8; 32 * 1024];
        let payload_len = payload.len();
        let egress = async move {
            let frame = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload))?;
            egress_peer.write_all(&frame).await?;
            let eof = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof)?;
            egress_peer.write_all(&eof).await?;
            egress_peer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let started = Instant::now();
        let relay_fut = relay_edge_mtv4_session(
            &mut client_server,
            UpstreamStream::Tcp(upstream_relay),
            "egress_me",
            &state,
            5,
            Instant::now(),
            "edge-download-blocked".into(),
            transport,
            None,
            0,
            None,
            HelloDiag::default(),
            inactive_drain_rx(),
        );
        let (result, egress_result) = tokio::join!(relay_fut, egress);
        egress_result?;
        let error = result
            .err()
            .context("blocked edge MTV4 download unexpectedly succeeded")?;
        assert!(
            format!("{error:#}").contains("me_download_write_timeout"),
            "error={error:#}"
        );
        assert!(started.elapsed() >= RELAY_WRITE_TIMEOUT);
        assert!(started.elapsed() <= RELAY_WRITE_TIMEOUT + Duration::from_secs(1));
        let sent = counters.downstream_tx_bytes.load(Relaxed);
        assert!(sent > 0, "no bytes accepted by client socket");
        assert!(
            sent < (payload_len + 4) as u64,
            "sent={sent} full={}",
            payload_len + 4
        );
        crate::tests::media_zero(&counters);
        Ok(())
    }

    /// F-09/F-10, INV-04/05. A slow edge client on MTV4 download keeps exact
    /// payload and progress; detailed media counters stay absent for ME mode.
    #[tokio::test(start_paused = true)]
    async fn edge_mtv4_download_slow_receiver_keeps_progress_and_media_absence() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncReadExt;
        use tokio::io::AsyncWriteExt;
        let counters = Arc::new(telemetry::Counters::default());
        let secret = [0x81u8; 16];
        let token = [0x82u8; 16];
        let kind = wire::ClientProtoKind::Intermediate;
        let (header, _enc, mut dec) = wire::build_client_init_with_kind(&secret, -2, kind)?;
        let transport = wire::client_transport(&header, &secret)?;
        let state = edge_state_with_idle(
            make_edge_state(secret, token, Vec::new(), None, counters.clone()),
            Duration::from_secs(60),
            Duration::from_millis(20),
        )?;
        let (mut client_peer, mut client_server) = tcp_pair_with_buffers(4096).await?;
        let (mut egress_peer, upstream_relay) = tcp_pair_with_buffers(256 * 1024).await?;
        let payload = vec![0x8au8; 64 * 1024];
        let expected = payload.clone();
        let expected_wire = payload.len() + 4;
        let egress_task = tokio::spawn(async move {
            let frame = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload))?;
            egress_peer.write_all(&frame).await?;
            let eof = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof)?;
            egress_peer.write_all(&eof).await?;
            egress_peer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        let client_task = tokio::spawn(async move {
            let mut plain = Vec::new();
            let mut received = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let n = client_peer.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let mut chunk = buf[..n].to_vec();
                wire::crypt(&mut dec, &mut chunk);
                plain.extend_from_slice(&chunk);
                while let Some(frame) = wire::decode_client_frame(kind, &mut plain)? {
                    received.push(frame.payload);
                }
            }
            Ok::<_, anyhow::Error>(received)
        });
        let started = Instant::now();
        let result = relay_edge_mtv4_session(
            &mut client_server,
            UpstreamStream::Tcp(upstream_relay),
            "egress_me",
            &state,
            6,
            Instant::now(),
            "edge-download-slow".into(),
            transport,
            None,
            0,
            None,
            HelloDiag::default(),
            inactive_drain_rx(),
        )
        .await;
        drop(client_server);
        let received = tokio::time::timeout(Duration::from_secs(20), client_task).await??;
        egress_task.await??;
        result?;
        assert_eq!(received?, vec![expected]);
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert_eq!(
            counters.downstream_tx_bytes.load(Relaxed),
            expected_wire as u64
        );
        crate::tests::media_zero(&counters);
        Ok(())
    }

    /// F-09/F-10, INV-03/04. Egress MTV4 relay with silent edge and ME closes
    /// by the idle timer and records no media_* events.
    #[tokio::test]
    async fn egress_mtv4_me_source_silent_times_out_without_media_data() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("egress-mtv4-silent", 0).await?;
        let kind = wire::ClientProtoKind::Intermediate;
        let me_session = me_rt.open_session(2, None, kind)?;
        let (mut edge, _edge_peer) = tokio::io::duplex(1024);
        let started = Instant::now();
        let result = relay_egress_mtv4_me(
            &mut edge,
            me_session,
            Duration::from_millis(150),
            counters.clone(),
        )
        .await;
        let error = result.err().context("silent egress MTV4 relay finished")?;
        assert!(
            format!("{error:#}").contains("session idle timeout"),
            "error={error:#}"
        );
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 0);
        assert_eq!(counters.upstream_tx_bytes.load(Relaxed), 0);
        crate::tests::media_zero(&counters);
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// F-09/F-10/F-13, INV-03/05. Egress MTV4 reply to a stopped edge reader
    /// stops at the write deadline with partial accepted bytes and no media data.
    #[tokio::test(start_paused = true)]
    async fn egress_mtv4_me_stopped_edge_receiver_times_out_with_partial_bytes() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncWriteExt;
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("egress-mtv4-blocked", 0).await?;
        let kind = wire::ClientProtoKind::Intermediate;
        let me_session = me_rt.open_session(2, None, kind)?;
        let payload = vec![0x91u8; 16 * 1024];
        let payload_len = payload.len();
        let request = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload))?;
        let (mut edge, mut peer) = tokio::io::duplex(1024);
        let peer_task = tokio::spawn(async move {
            peer.write_all(&request).await?;
            std::future::pending::<()>().await;
            Ok::<_, std::io::Error>(())
        });
        let started = Instant::now();
        let result = relay_egress_mtv4_me(
            &mut edge,
            me_session,
            Duration::from_secs(60),
            counters.clone(),
        )
        .await;
        let error = result
            .err()
            .context("blocked egress MTV4 relay unexpectedly succeeded")?;
        assert!(
            format!("{error:#}").contains("egress_mtv4_edge_write_timeout"),
            "error={error:#}"
        );
        assert!(started.elapsed() >= RELAY_WRITE_TIMEOUT);
        assert!(started.elapsed() <= RELAY_WRITE_TIMEOUT + Duration::from_secs(1));
        peer_task.abort();
        assert_eq!(counters.upstream_tx_bytes.load(Relaxed), payload_len as u64);
        assert_eq!(counters.upstream_rx_bytes.load(Relaxed), payload_len as u64);
        let sent = counters.downstream_tx_bytes.load(Relaxed);
        assert!(sent > 0, "no reply header/payload accepted");
        assert!(sent < (payload_len + 5) as u64, "sent={sent}");
        crate::tests::media_zero(&counters);
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// F-09/F-10, INV-04/05. Slow edge reader on egress MTV4 keeps writing the
    /// whole reply; ME mode still has no detailed media counters.
    #[tokio::test(start_paused = true)]
    async fn egress_mtv4_me_slow_edge_receiver_keeps_progress_and_media_absence() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncReadExt;
        use tokio::io::AsyncWriteExt;
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("egress-mtv4-slow", 0).await?;
        let kind = wire::ClientProtoKind::Intermediate;
        let me_session = me_rt.open_session(2, None, kind)?;
        let payload = vec![0x92u8; 4096];
        let payload_len = payload.len();
        let request = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload))?;
        let response_len = request.len();
        let (mut edge, mut peer) = tokio::io::duplex(1024);
        let peer_task = tokio::spawn(async move {
            peer.write_all(&request).await?;
            let eof = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof)?;
            peer.write_all(&eof).await?;
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while received.len() < response_len {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let n = peer.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            Ok::<_, anyhow::Error>(received)
        });
        let started = Instant::now();
        let result = relay_egress_mtv4_me(
            &mut edge,
            me_session,
            Duration::from_secs(60),
            counters.clone(),
        )
        .await;
        match result {
            Ok(()) => {}
            Err(error) if error.is::<tokio::time::error::Elapsed>() => {}
            Err(error) => bail!("unexpected slow egress MTV4 error: {error:#}"),
        }
        let received = peer_task.await??;
        assert_eq!(received.len(), response_len);
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert_eq!(counters.upstream_tx_bytes.load(Relaxed), payload_len as u64);
        assert_eq!(
            counters.downstream_tx_bytes.load(Relaxed),
            response_len as u64
        );
        crate::tests::media_zero(&counters);
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// F-09/F-10, INV-04/05. Edge source resumes after a 3 s pause on egress
    /// MTV4; both replies arrive exactly once and media_* stays absent.
    #[tokio::test(start_paused = true)]
    async fn egress_mtv4_me_resume_after_pause_keeps_exact_replies() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncReadExt;
        use tokio::io::AsyncWriteExt;
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("egress-mtv4-resume", 0).await?;
        let kind = wire::ClientProtoKind::Intermediate;
        let me_session = me_rt.open_session(2, None, kind)?;
        let payload1 = vec![0x93u8; 64];
        let payload2 = vec![0x94u8; 64];
        let expected_len = 2 * (5 + 64);
        let frame1 = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload1.clone()))?;
        let frame2 = wire::encode_mtv4_frame(&wire::Mtv4Frame::Payload(payload2.clone()))?;
        let expected = [frame1.clone(), frame2.clone()].concat();
        let (mut edge, mut peer) = tokio::io::duplex(1024);
        let peer_task = tokio::spawn(async move {
            peer.write_all(&frame1).await?;
            tokio::time::sleep(Duration::from_secs(3)).await;
            peer.write_all(&frame2).await?;
            let eof = wire::encode_mtv4_frame(&wire::Mtv4Frame::Eof)?;
            peer.write_all(&eof).await?;
            let mut received = vec![0u8; expected_len];
            peer.read_exact(&mut received).await?;
            Ok::<_, anyhow::Error>(received)
        });
        let started = Instant::now();
        let result = relay_egress_mtv4_me(
            &mut edge,
            me_session,
            Duration::from_secs(60),
            counters.clone(),
        )
        .await;
        match result {
            Ok(()) => {}
            Err(error) if error.is::<tokio::time::error::Elapsed>() => {}
            Err(error) => bail!("unexpected egress MTV4 resume error: {error:#}"),
        }
        let received = peer_task.await??;
        assert!(started.elapsed() >= Duration::from_secs(3));
        assert_eq!(received, expected);
        assert_eq!(
            counters.downstream_tx_bytes.load(Relaxed),
            expected_len as u64
        );
        assert_eq!(counters.upstream_tx_bytes.load(Relaxed), 128);
        crate::tests::media_zero(&counters);
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
    use serde_json::Value;

    fn bench_rss_kb() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("VmRSS:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    }

    fn bench_quantile(sorted: &[f64], p: usize) -> f64 {
        if sorted.is_empty() {
            return 0.0;
        }
        let idx = (sorted.len() * p)
            .div_ceil(100)
            .saturating_sub(1)
            .min(sorted.len() - 1);
        sorted[idx]
    }

    async fn run_me_queue_memory_child(
        exe: &std::path::Path,
        payload_bytes: usize,
    ) -> Result<Value> {
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "me::tests::pr6_me_queue_memory_measurement",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("MTEVIL_ME_QUEUE_CHILD", "1")
            .env("MTEVIL_ME_QUEUE_PAYLOAD", payload_bytes.to_string())
            .output()
            .context("spawn ME queue benchmark child")?;
        ensure!(
            output.status.success(),
            "ME queue benchmark child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout
            .lines()
            .find_map(|l| l.find("PERF_ME_CHILD ").map(|pos| &l[pos..]))
            .context("ME queue benchmark child produced no PERF_ME_CHILD line")?;
        let val: Value = serde_json::from_str(line.trim_start_matches("PERF_ME_CHILD ").trim())?;
        Ok(val)
    }

    async fn me_queue_memory_child() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let payload_bytes: usize = std::env::var("MTEVIL_ME_QUEUE_PAYLOAD")
            .unwrap_or_else(|_| "16384".into())
            .parse()
            .context("parse MTEVIL_ME_QUEUE_PAYLOAD")?;
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("me-queue-bench", 0).await?;
        let session = me_rt.open_session(2, None, wire::ClientProtoKind::Intermediate)?;
        let payload = vec![0x5au8; payload_bytes];
        tokio::time::sleep(Duration::from_millis(20)).await;
        let rss_before = bench_rss_kb();
        for _ in 0..65 {
            session.send_frame(&payload).await?;
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while me_rt.telemetry_snapshot().backpressure_drops == 0 {
            ensure!(Instant::now() < deadline, "ME queue did not overflow");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let rss_after = bench_rss_kb();
        let snap = me_rt.telemetry_snapshot();
        let val = json!({
            "payload_bytes": payload.len(),
            "frames_sent": 65,
            "queue_cap_frames": mtevil_me_pool::conn::SESSION_INBOUND_QUEUE_CAP,
            "queue_cap_bytes": mtevil_me_pool::conn::SESSION_INBOUND_QUEUE_BYTES,
            "rss_before_kb": rss_before,
            "rss_after_kb": rss_after,
            "rss_delta_kb": rss_after.saturating_sub(rss_before),
            "backpressure_drops": snap.backpressure_drops,
            "dropped_close_ext": snap.dropped_close_ext,
            "active_sessions": counters.me_active_sessions.load(Relaxed),
        });
        println!("PERF_ME_CHILD {}", serde_json::to_string(&val)?);
        let _ = std::io::Write::flush(&mut std::io::stdout());
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "manual reproducible ME queue memory benchmark"]
    async fn pr6_me_queue_memory_measurement() -> Result<()> {
        if std::env::var_os("MTEVIL_ME_QUEUE_CHILD").is_some() {
            return me_queue_memory_child().await;
        }
        let payloads = [4096usize, 16 * 1024, 64 * 1024];
        let runs = 3usize;
        let exe = std::env::current_exe().context("current bench test executable")?;
        let mut scenarios = Vec::new();
        for payload_bytes in payloads {
            let _ = run_me_queue_memory_child(&exe, payload_bytes).await?;
            let mut deltas = Vec::new();
            let mut raw_runs = Vec::new();
            for _ in 0..runs {
                let val = run_me_queue_memory_child(&exe, payload_bytes).await?;
                ensure!(
                    val.get("backpressure_drops")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        >= 1,
                    "ME queue did not drop on overflow: {val}"
                );
                let delta = val
                    .get("rss_delta_kb")
                    .and_then(Value::as_u64)
                    .context("rss_delta_kb")? as f64;
                deltas.push(delta);
                raw_runs.push(val);
            }
            deltas.sort_by(f64::total_cmp);
            let sc = json!({
                "payload_bytes": payload_bytes,
                "samples": runs,
                "runs": runs,
                "warmup": true,
                "queue_cap_frames": mtevil_me_pool::conn::SESSION_INBOUND_QUEUE_CAP,
                "queue_cap_bytes": mtevil_me_pool::conn::SESSION_INBOUND_QUEUE_BYTES,
                "frames_sent": 65,
                "rss_delta_kb": {
                    "p50": bench_quantile(&deltas, 50),
                    "p95": bench_quantile(&deltas, 95),
                    "p99": bench_quantile(&deltas, 99),
                    "min": deltas.first().copied().unwrap_or(0.0),
                    "max": deltas.last().copied().unwrap_or(0.0),
                },
                "raw_runs": raw_runs,
            });
            eprintln!("PERF_BENCH_ME {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);
        }
        let out = std::path::PathBuf::from(
            std::env::var_os("MTEVIL_ME_BENCH_OUT")
                .unwrap_or_else(|| "/tmp/opencode/perf-me-queue.json".into()),
        );
        if let Some(parent) = out.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let result = json!({
            "environment": {
                "benchmark": "local isolated ME queue memory (fresh child process per run)",
                "mock_external_services": ["loopback mock ME", "loopback mock config HTTP"],
                "queue_cap_frames": mtevil_me_pool::conn::SESSION_INBOUND_QUEUE_CAP,
                "queue_cap_bytes": mtevil_me_pool::conn::SESSION_INBOUND_QUEUE_BYTES,
                "frames_sent": 65,
                "payload_sizes": payloads,
                "runs": runs,
                "warmup": true,
                "quantile_method": "nearest-rank (ceil(n*p/100)-1)",
                "note": "RSS delta is process RSS before sending replies minus after the 65th frame; the child process contains the ME runtime, in-process mock ME and test harness, so this is measured process impact rather than an exact queue allocation size",
            },
            "scenarios": scenarios,
        });
        std::fs::write(&out, serde_json::to_string_pretty(&result)? + "\n")?;
        eprintln!("PERF_BENCH_ME_WROTE {}", out.display());
        Ok(())
    }

    async fn run_me_budget_child() -> Result<()> {
        let scenario =
            std::env::var("MTEVIL_ME_BUDGET_SCENARIO").unwrap_or_else(|_| "pause".into());
        let payload_bytes: usize = std::env::var("MTEVIL_ME_BUDGET_PAYLOAD")
            .unwrap_or_else(|_| (64 * 1024).to_string())
            .parse()
            .context("parse MTEVIL_ME_BUDGET_PAYLOAD")?;
        let frames: usize = std::env::var("MTEVIL_ME_BUDGET_FRAMES")
            .unwrap_or_else(|_| "64".into())
            .parse()
            .context("parse MTEVIL_ME_BUDGET_FRAMES")?;
        let budget = match std::env::var("MTEVIL_ME_BUDGET_BYTES") {
            Ok(v) if v == "unlimited" => usize::MAX,
            Ok(v) => v.parse::<usize>().context("parse MTEVIL_ME_BUDGET_BYTES")?,
            Err(_) => mtevil_me_pool::conn::SESSION_INBOUND_QUEUE_BYTES,
        };
        ensure!(frames <= 64, "frames must not exceed ME queue frame cap");
        let pause_ms: u64 = std::env::var("MTEVIL_ME_BUDGET_PAUSE_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300);
        let (me_rt, _mock_me, http_task, dir, counters) =
            start_me_review_runtime("me-budget-matrix", 0).await?;
        let pool = {
            let guard = me_rt.pool.lock().unwrap_or_else(|e| e.into_inner());
            guard.clone().context("ME pool not initialized")?
        };
        let mut session = pool.open_session_with_budget(
            2,
            None,
            to_me_proto(wire::ClientProtoKind::Intermediate),
            me_rt.current_ad_tag(),
            budget,
        )?;
        let payload = vec![0x5au8; payload_bytes];
        tokio::time::sleep(Duration::from_millis(20)).await;
        let rss_before = bench_rss_kb();
        let send_started = Instant::now();
        for _ in 0..frames {
            session.send_frame(&payload).await?;
        }
        let send_ms = send_started.elapsed().as_secs_f64() * 1000.0;
        let queued_target = frames.saturating_mul(payload_bytes);
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut disconnected = false;
        let mut fill_timeout = false;
        loop {
            if me_rt.telemetry_snapshot().backpressure_drops > 0 {
                disconnected = true;
                break;
            }
            if session.queued_bytes() >= queued_target {
                break;
            }
            if Instant::now() >= deadline {
                fill_timeout = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let fill_ms = send_started.elapsed().as_secs_f64() * 1000.0;
        let accepted_bytes = session.queued_bytes();
        let rss_queued = bench_rss_kb();
        if scenario == "pause" {
            tokio::time::sleep(Duration::from_millis(pause_ms)).await;
        }
        let resume_started = Instant::now();
        let mut read_frames = 0usize;
        let mut read_bytes = 0usize;
        let mut integrity_ok = true;
        let drain_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if read_frames >= frames {
                break;
            }
            let remaining = drain_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match timeout(remaining, session.recv_event()).await {
                Ok(Some(MeInboundEvent::Payload(data))) => {
                    if data.len() != payload_bytes || data.iter().any(|&b| b != 0x5a) {
                        integrity_ok = false;
                    }
                    read_bytes += data.len();
                    read_frames += 1;
                }
                Ok(Some(MeInboundEvent::QuickAck(_))) => {}
                Ok(None) => break,
                Err(_) => break,
            }
        }
        let resume_ms = resume_started.elapsed().as_secs_f64() * 1000.0;
        let rss_after_read = bench_rss_kb();
        let snap = me_rt.telemetry_snapshot();
        let val = json!({
        "scenario": scenario,
        "budget_bytes": if budget == usize::MAX { Value::Null } else { json!(budget) },
        "payload_bytes": payload_bytes,
        "frames": frames,
        "burst_bytes": frames.saturating_mul(payload_bytes),
        "pause_ms": pause_ms,
        "send_ms": send_ms,
        "fill_ms": fill_ms,
        "resume_ms": resume_ms,
        "accepted_bytes": accepted_bytes,
        "read_frames": read_frames,
        "read_bytes": read_bytes,
        "disconnected": disconnected,
        "fill_timeout": fill_timeout,
        "integrity_ok": integrity_ok,
        "rss_before_kb": rss_before,
        "rss_queued_kb": rss_queued,
        "rss_delta_queued_kb": rss_queued.saturating_sub(rss_before),
        "rss_after_read_kb": rss_after_read,
        "backpressure_drops": snap.backpressure_drops,
        "dropped_close_ext": snap.dropped_close_ext,
        "active_sessions": counters.me_active_sessions.load(std::sync::atomic::Ordering::Relaxed),
        "queued_bytes_after": session.queued_bytes(),
        });
        println!("ME_BUDGET_CHILD {}", serde_json::to_string(&val)?);
        let _ = std::io::Write::flush(&mut std::io::stdout());
        me_rt.shutdown();
        http_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    async fn run_me_budget_child_process(
        exe: &std::path::Path,
        scenario: &str,
        budget: usize,
        payload_bytes: usize,
        frames: usize,
        pause_ms: u64,
    ) -> Result<Value> {
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "me::tests::me_queue_budget_matrix",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("MTEVIL_ME_BUDGET_CHILD", "1")
            .env("MTEVIL_ME_BUDGET_SCENARIO", scenario)
            .env(
                "MTEVIL_ME_BUDGET_BYTES",
                if budget == usize::MAX {
                    "unlimited".to_string()
                } else {
                    budget.to_string()
                },
            )
            .env("MTEVIL_ME_BUDGET_PAYLOAD", payload_bytes.to_string())
            .env("MTEVIL_ME_BUDGET_FRAMES", frames.to_string())
            .env("MTEVIL_ME_BUDGET_PAUSE_MS", pause_ms.to_string())
            .output()
            .context("spawn ME budget child")?;
        ensure!(
            output.status.success(),
            "ME budget child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout
            .lines()
            .find_map(|l| l.find("ME_BUDGET_CHILD ").map(|pos| &l[pos..]))
            .context("ME budget child produced no result (zero tests?)")?;
        let val: Value = serde_json::from_str(line.trim_start_matches("ME_BUDGET_CHILD ").trim())?;
        Ok(val)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "manual ME queue budget matrix benchmark"]
    async fn me_queue_budget_matrix() -> Result<()> {
        if std::env::var_os("MTEVIL_ME_BUDGET_CHILD").is_some() {
            return run_me_budget_child().await;
        }
        let exe = std::env::current_exe().context("current bench test executable")?;
        let budgets: [usize; 5] = [
            usize::MAX,
            1024 * 1024,
            2 * 1024 * 1024,
            4 * 1024 * 1024,
            8 * 1024 * 1024,
        ];
        let runs = 3usize;
        let mut scenarios = Vec::new();
        let configs = [
            ("memory_64k", "fill", 64 * 1024usize, 64usize, 0u64),
            ("memory_256k", "fill", 256 * 1024usize, 64usize, 0u64),
            (
                "video_pause_4mib_burst",
                "pause",
                64 * 1024usize,
                64usize,
                300u64,
            ),
        ];
        for (label, scenario, payload_bytes, frames, pause_ms) in configs {
            for budget in budgets {
                let _ = run_me_budget_child_process(
                    &exe,
                    scenario,
                    budget,
                    payload_bytes,
                    frames,
                    pause_ms,
                )
                .await?;
                let mut raw_runs = Vec::new();
                let mut deltas = Vec::new();
                let mut resume = Vec::new();
                let mut accepted = Vec::new();
                let mut disconnects = 0u64;
                for _ in 0..runs {
                    let val = run_me_budget_child_process(
                        &exe,
                        scenario,
                        budget,
                        payload_bytes,
                        frames,
                        pause_ms,
                    )
                    .await?;
                    let delta = val
                        .get("rss_delta_queued_kb")
                        .and_then(Value::as_u64)
                        .context("rss_delta_queued_kb")? as f64;
                    let accepted_bytes = val
                        .get("accepted_bytes")
                        .and_then(Value::as_u64)
                        .context("accepted_bytes")? as f64;
                    let resume_ms = val
                        .get("resume_ms")
                        .and_then(Value::as_f64)
                        .context("resume_ms")?;
                    if val
                        .get("disconnected")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        disconnects += 1;
                    }
                    deltas.push(delta);
                    resume.push(resume_ms);
                    accepted.push(accepted_bytes);
                    raw_runs.push(val);
                }
                deltas.sort_by(f64::total_cmp);
                resume.sort_by(f64::total_cmp);
                accepted.sort_by(f64::total_cmp);
                let q = |v: &[f64], p: usize| bench_quantile(v, p);
                let sc = json!({
                    "scenario": label,
                    "budget_label": if budget == usize::MAX { "main_unlimited".to_string() } else { format!("{}mib", budget / (1024 * 1024)) },
                    "budget_bytes": if budget == usize::MAX { Value::Null } else { json!(budget) },
                    "payload_bytes": payload_bytes,
                    "frames": frames,
                    "burst_bytes": frames.saturating_mul(payload_bytes),
                    "pause_ms": pause_ms,
                    "runs": runs,
                    "warmup": true,
                    "disconnect_count": disconnects,
                    "samples": runs,
                    "rss_delta_queued_kb": {
                        "p50": q(&deltas, 50), "p95": q(&deltas, 95), "p99": q(&deltas, 99),
                        "min": deltas.first().copied().unwrap_or(0.0),
                        "max": deltas.last().copied().unwrap_or(0.0),
                    },
                    "accepted_bytes": {
                        "p50": q(&accepted, 50), "p95": q(&accepted, 95), "p99": q(&accepted, 99),
                    },
                    "resume_ms": {
                        "p50": q(&resume, 50), "p95": q(&resume, 95), "p99": q(&resume, 99),
                    },
                    "raw_runs": raw_runs,
                });
                eprintln!("ME_BUDGET_SCENARIO {}", serde_json::to_string(&sc)?);
                scenarios.push(sc);
            }
        }
        let out = std::path::PathBuf::from(
            std::env::var_os("MTEVIL_ME_BUDGET_OUT")
                .unwrap_or_else(|| "/tmp/opencode/me-queue-budget-matrix.json".into()),
        );
        if let Some(parent) = out.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let result = json!({
            "environment": {
                "benchmark": "ME queue budget matrix (fresh child process per run)",
                "budgets": ["main_unlimited", "1mib", "2mib", "4mib", "8mib"],
                "runs": runs,
                "warmup": true,
                "note": "RSS delta measured in a fresh process containing ME runtime, mock ME and test harness; accepted_bytes measured before draining",
            },
            "scenarios": scenarios,
        });
        std::fs::write(&out, serde_json::to_string_pretty(&result)? + "\n")?;
        eprintln!("ME_BUDGET_MATRIX_WROTE {}", out.display());
        Ok(())
    }
}

/// F-09/F-10, INV-04/05. Review reproduction: slow reader on framed ME reply
/// must keep the FIN drain window alive and count only payload bytes.
#[tokio::test(start_paused = true)]
async fn review_me_fin_progress() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    use tokio::io::AsyncReadExt;
    let stats = RelayStats::default();
    let (writer, mut peer) = tokio::io::duplex(1024);
    let data = vec![1u8; 8192];
    let relay =
        crate::relay::relay_until_end(&stats, Duration::from_secs(60), async { Ok(()) }, async {
            let mut writer = writer;
            write_client_encrypted(&mut writer, &data, true, RELAY_WRITE_TIMEOUT, &stats).await
        });
    let reader = async {
        let mut total = 0;
        let mut chunk = [0; 1024];
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let n = peer.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok::<_, std::io::Error>(total)
    };
    let (result, total) = tokio::join!(relay, reader);
    let total = total?;
    anyhow::ensure!(
        result.is_ok() && total == 8197,
        "relay={result:?}, received={total}/8197"
    );
    assert_eq!(stats.downloaded.load(Relaxed), 8192);
    assert_eq!(stats.client_writes.load(Relaxed), 1);
    assert_eq!(stats.client_write_progress.load(Relaxed), 8197);
    let first_dn = stats.first_dn_us.load(Relaxed);
    let last_dn = stats.last_dn_us.load(Relaxed);
    assert_ne!(first_dn, NONE_US);
    assert!(last_dn > first_dn);
    Ok(())
}

#[cfg(test)]
mod me_fin_review_tests {
    use super::*;

    /// F-09/F-10, INV-04/05. Both ME reply modes keep partial-write progress alive
    /// across FIN windows and count payload without the FakeTLS header.
    #[tokio::test(start_paused = true)]
    async fn me_write_client_encrypted_both_modes_slow_reader() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncReadExt;
        let data: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        for framed in [false, true] {
            let counters = Arc::new(telemetry::Counters::default());
            let stats = RelayStats {
                counters: Some(counters.clone()),
                ..RelayStats::default()
            };
            let (writer, mut peer) = tokio::io::duplex(1024);
            let expected_data = data.clone();
            let relay = crate::relay::relay_until_end(
                &stats,
                Duration::from_secs(60),
                async { Ok(()) },
                async {
                    let mut writer = writer;
                    write_client_encrypted(&mut writer, &data, framed, RELAY_WRITE_TIMEOUT, &stats)
                        .await
                },
            );
            let reader = async {
                let mut received = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let n = peer.read(&mut chunk).await?;
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&chunk[..n]);
                }
                Ok::<_, std::io::Error>(received)
            };
            let (result, received) = tokio::join!(relay, reader);
            result?;
            let received = received?;
            let expected_len = expected_data.len() + if framed { 5 } else { 0 };
            assert_eq!(received.len(), expected_len, "framed={framed}");
            if framed {
                assert_eq!(&received[..5], &[0x17, 3, 3, 0x20, 0x00]);
                assert_eq!(&received[5..], expected_data.as_slice());
            } else {
                assert_eq!(received, expected_data);
            }
            assert_eq!(stats.downloaded.load(Relaxed), 8192, "framed={framed}");
            assert_eq!(stats.client_writes.load(Relaxed), 1, "framed={framed}");
            assert_eq!(
                stats.client_write_progress.load(Relaxed),
                expected_len as u64,
                "framed={framed}"
            );
            assert_eq!(
                counters.downstream_tx_bytes.load(Relaxed),
                expected_len as u64,
                "framed={framed}"
            );
            let first_dn = stats.first_dn_us.load(Relaxed);
            let last_dn = stats.last_dn_us.load(Relaxed);
            assert_ne!(first_dn, NONE_US, "framed={framed}");
            assert!(last_dn > first_dn, "framed={framed}");
        }
        Ok(())
    }

    /// F-09/F-11, INV-05. Partial failure and zero writes on both ME reply modes
    /// report only accepted payload bytes and preserve the error context.
    #[tokio::test]
    async fn me_write_client_encrypted_partial_failure_and_zero_write() -> Result<()> {
        use crate::tests::{ResetAfterWriter, ZeroAfterWriter};
        use std::sync::atomic::Ordering::Relaxed;
        for framed in [false, true] {
            let counters = Arc::new(telemetry::Counters::default());
            let stats = RelayStats {
                counters: Some(counters.clone()),
                ..RelayStats::default()
            };
            let mut writer = ResetAfterWriter {
                out: Vec::new(),
                reset_after: 6,
            };
            let error = write_client_encrypted(
                &mut writer,
                b"abcdefgh",
                framed,
                Duration::from_secs(5),
                &stats,
            )
            .await
            .err()
            .context("expected reset error")?;
            let expected_tag = if framed {
                "me_download_tls_write_failed"
            } else {
                "me_download_write_failed"
            };
            ensure!(
                format!("{error:#}").contains(expected_tag),
                "error={error:#}"
            );
            assert_eq!(io_kind(&error), "reset");
            assert_eq!(writer.out.len(), 6);
            let payload = if framed { 1 } else { 6 };
            assert_eq!(stats.downloaded.load(Relaxed), payload);
            assert_eq!(stats.client_writes.load(Relaxed), 0);
            assert_eq!(stats.client_write_progress.load(Relaxed), 6);
            assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 6);
            assert_ne!(stats.first_dn_us.load(Relaxed), NONE_US);
            assert_ne!(stats.last_dn_us.load(Relaxed), NONE_US);

            let stats = RelayStats::default();
            let mut writer = ZeroAfterWriter {
                out: Vec::new(),
                zero_after: 2,
            };
            let error = write_client_encrypted(
                &mut writer,
                b"abcde",
                framed,
                Duration::from_secs(1),
                &stats,
            )
            .await
            .err()
            .context("expected WriteZero error")?;
            assert_eq!(io_kind(&error), "write_zero");
            let payload = if framed { 0 } else { 2 };
            assert_eq!(stats.downloaded.load(Relaxed), payload);
            assert_eq!(stats.client_writes.load(Relaxed), 0);
            assert_eq!(stats.client_write_progress.load(Relaxed), 2);
            assert_eq!(stats.first_dn_us.load(Relaxed) != NONE_US, !framed);
        }
        Ok(())
    }

    struct InterruptedOnceWriter {
        out: Vec<u8>,
        interrupted: bool,
    }

    impl AsyncWrite for InterruptedOnceWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if !self.interrupted {
                self.interrupted = true;
                return std::task::Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()));
            }
            self.out.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct InterruptedUntilWriter {
        out: Vec<u8>,
        until: Instant,
    }

    impl AsyncWrite for InterruptedUntilWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if Instant::now() < self.until {
                return std::task::Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()));
            }
            self.out.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// F-09, INV-05. An isolated EINTR is retried, while repeated immediate
    /// Interrupted results never busy-spin past the shared write deadline.
    #[tokio::test(start_paused = true)]
    async fn me_write_interrupted_retry_and_deadline_regression() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        for framed in [false, true] {
            let stats = RelayStats::default();
            let mut writer = InterruptedOnceWriter {
                out: Vec::new(),
                interrupted: false,
            };
            write_client_encrypted(
                &mut writer,
                b"hello",
                framed,
                Duration::from_millis(5),
                &stats,
            )
            .await?;
            let mut expected = Vec::new();
            if framed {
                expected.extend_from_slice(&[0x17, 3, 3, 0, 5]);
            }
            expected.extend_from_slice(b"hello");
            assert_eq!(writer.out, expected);
            assert_eq!(stats.downloaded.load(Relaxed), 5);
            assert_eq!(stats.client_writes.load(Relaxed), 1);
        }

        let stats = RelayStats::default();
        let started = Instant::now();
        let mut writer = InterruptedUntilWriter {
            out: Vec::new(),
            until: started + Duration::from_secs(60),
        };
        let result =
            write_client_encrypted(&mut writer, b"ok", false, Duration::from_millis(5), &stats)
                .await;
        let error = result.err().context("expected deadline error")?;
        assert!(error.is::<tokio::time::error::Elapsed>());
        assert_eq!(started.elapsed(), Duration::from_millis(5));
        assert!(writer.out.is_empty());
        assert_eq!(stats.downloaded.load(Relaxed), 0);
        assert_eq!(stats.client_writes.load(Relaxed), 0);
        Ok(())
    }

    /// F-09, INV-05. Real-time variant of the review case: immediate Interrupted
    /// for 50 ms must fail at a 5 ms deadline and accept no bytes.
    #[tokio::test]
    async fn me_write_immediate_interrupted_stops_at_real_deadline() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let stats = RelayStats::default();
        let mut writer = InterruptedUntilWriter {
            out: Vec::new(),
            until: Instant::now() + Duration::from_millis(50),
        };
        let result =
            write_client_encrypted(&mut writer, b"ok", false, Duration::from_millis(5), &stats)
                .await;
        let error = result.err().context("accepted bytes after deadline")?;
        assert!(error.is::<tokio::time::error::Elapsed>());
        assert!(writer.out.is_empty());
        assert_eq!(stats.downloaded.load(Relaxed), 0);
        Ok(())
    }

    /// F-09/F-10/F-13, INV-03/05. The ME reply write path stops exactly at the
    /// frame deadline when the receiver stops reading, keeps partial accepted
    /// payload separate and does not invent media gap/slow-write counters.
    #[tokio::test(start_paused = true)]
    async fn me_write_client_encrypted_stopped_receiver_partial_payload() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        for framed in [false, true] {
            let counters = Arc::new(telemetry::Counters::default());
            let stats = RelayStats {
                counters: Some(counters.clone()),
                media_dc: true,
                ..RelayStats::default()
            };
            let (mut writer, _peer) = tokio::io::duplex(8);
            let data = vec![0xab; 64];
            let started = Instant::now();
            let result = write_client_encrypted(
                &mut writer,
                &data,
                framed,
                Duration::from_millis(2500),
                &stats,
            )
            .await;
            let error = result
                .err()
                .context("blocked ME write unexpectedly succeeded")?;
            assert!(error.is::<tokio::time::error::Elapsed>());
            assert_eq!(started.elapsed(), Duration::from_millis(2500));
            let expected_tag = if framed {
                "me_download_tls_write_timeout"
            } else {
                "me_download_write_timeout"
            };
            ensure!(
                format!("{error:#}").contains(expected_tag),
                "error={error:#}"
            );
            let payload = if framed { 3 } else { 8 };
            assert_eq!(stats.downloaded.load(Relaxed), payload);
            assert_eq!(stats.client_writes.load(Relaxed), 0);
            assert_eq!(stats.client_write_progress.load(Relaxed), 8);
            assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 8);
            assert_ne!(stats.first_dn_us.load(Relaxed), NONE_US);
            assert_ne!(stats.last_dn_us.load(Relaxed), NONE_US);
            for key in [
                "media_delivered_bytes",
                "media_completed_frames",
                "media_completed_bytes",
                "media_read_gaps",
                "media_slow_writes",
                "media_write_failures",
            ] {
                assert_eq!(
                    counters.snapshot_json("direct")[key],
                    0,
                    "{key} framed={framed}"
                );
            }
        }
        Ok(())
    }

    /// F-09/F-10, INV-03/05. Slow ME receiver keeps byte progress and stamps
    /// first/last payload timestamps; ME/MTV4 paths remain outside media_*.
    #[tokio::test(start_paused = true)]
    async fn me_write_client_encrypted_slow_receiver_progress_and_media_absence() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncReadExt;
        let data = vec![0x5c; 8192];
        for framed in [false, true] {
            let counters = Arc::new(telemetry::Counters::default());
            let stats = RelayStats {
                counters: Some(counters.clone()),
                media_dc: true,
                ..RelayStats::default()
            };
            let (writer, mut peer) = tokio::io::duplex(1024);
            let started = Instant::now();
            let payload = data.clone();
            let stats_ref = &stats;
            let writer_task = async move {
                let mut writer = writer;
                write_client_encrypted(
                    &mut writer,
                    &payload,
                    framed,
                    Duration::from_secs(30),
                    stats_ref,
                )
                .await
            };
            let reader_task = async {
                let mut total = 0usize;
                let mut buf = [0u8; 1024];
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let n = peer.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                Ok::<_, std::io::Error>(total)
            };
            let (result, total) = tokio::join!(writer_task, reader_task);
            result?;
            let wire_len = data.len() + if framed { 5 } else { 0 };
            assert_eq!(total?, wire_len, "framed={framed}");
            assert!(started.elapsed() >= Duration::from_secs(2));
            assert_eq!(stats.downloaded.load(Relaxed), 8192, "framed={framed}");
            assert_eq!(stats.client_writes.load(Relaxed), 1, "framed={framed}");
            assert_eq!(
                stats.client_write_progress.load(Relaxed),
                wire_len as u64,
                "framed={framed}"
            );
            assert_ne!(stats.first_dn_us.load(Relaxed), NONE_US);
            assert_ne!(stats.last_dn_us.load(Relaxed), NONE_US);
            for key in [
                "media_delivered_bytes",
                "media_completed_frames",
                "media_completed_bytes",
                "media_read_gaps",
                "media_read_gap_ms",
                "media_slow_writes",
                "media_slow_write_ms",
                "media_write_failures",
            ] {
                assert_eq!(
                    counters.snapshot_json("direct")[key],
                    0,
                    "{key} framed={framed}"
                );
            }
        }
        Ok(())
    }

    /// F-09/F-10, INV-03/05. A pause between ME replies does not reset the
    /// first timestamp or double-count bytes; the ME mode has no media gap data.
    #[tokio::test(start_paused = true)]
    async fn me_write_client_encrypted_resume_after_pause_keeps_first_timestamp() -> Result<()> {
        use crate::tests::ShortWriter;
        use std::sync::atomic::Ordering::Relaxed;
        let counters = Arc::new(telemetry::Counters::default());
        let stats = RelayStats {
            counters: Some(counters.clone()),
            media_dc: true,
            ..RelayStats::default()
        };
        let mut writer = ShortWriter {
            out: Vec::new(),
            max_write: 4,
        };
        let started = Instant::now();
        write_client_encrypted(
            &mut writer,
            &[1u8; 128],
            true,
            Duration::from_secs(1),
            &stats,
        )
        .await?;
        let first = stats.first_dn_us.load(Relaxed);
        let first_last = stats.last_dn_us.load(Relaxed);
        assert_ne!(first, NONE_US);
        assert_ne!(first_last, NONE_US);
        tokio::time::sleep(Duration::from_secs(3)).await;
        write_client_encrypted(
            &mut writer,
            &[2u8; 64],
            true,
            Duration::from_secs(1),
            &stats,
        )
        .await?;
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        assert_eq!(stats.first_dn_us.load(Relaxed), first);
        assert_ne!(stats.last_dn_us.load(Relaxed), NONE_US);
        assert_eq!(stats.downloaded.load(Relaxed), 192);
        assert_eq!(stats.client_writes.load(Relaxed), 2);
        assert_eq!(stats.client_write_progress.load(Relaxed), 202);
        assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 202);
        assert_eq!(writer.out.len(), 202);
        for key in [
            "media_delivered_bytes",
            "media_completed_frames",
            "media_completed_bytes",
            "media_read_gaps",
            "media_read_gap_ms",
            "media_slow_writes",
            "media_slow_write_ms",
            "media_write_failures",
        ] {
            assert_eq!(counters.snapshot_json("direct")[key], 0, "{key}");
        }
        Ok(())
    }
}
