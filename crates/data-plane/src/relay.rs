use crate::access::UserSession;
use crate::connect::{connect_upstream, connect_upstream_mtv4};
use crate::me;
use crate::serve::{
    apply_bulk_mss, graceful_fin_close, inactive_drain_rx, wait_for_drain, DrainRx,
};
use crate::{telemetry, wire, State};
use anyhow::{bail, ensure, Context, Result};
use mtevil_proto::AesCtr;
use serde_json::json;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, Instant},
};

// Query TCP_INFO on Linux to measure TCP retransmissions on mtevil's own sockets only,
// excluding unrelated VPS traffic even when running with network_mode: host.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn sample_fd_retrans(
    fd: Option<std::os::fd::RawFd>,
    prev: &mut u32,
    acc: &std::sync::atomic::AtomicU64,
) {
    #[cfg(target_os = "linux")]
    {
        let Some(raw_fd) = fd else {
            return;
        };
        #[repr(C)]
        #[derive(Default)]
        struct LinuxTcpInfoPrefix {
            tcpi_state: u8,
            tcpi_ca_state: u8,
            tcpi_retransmits: u8,
            tcpi_probes: u8,
            tcpi_backoff: u8,
            tcpi_options: u8,
            tcpi_snd_rcv_wscale: u8,
            tcpi_delivery_rate_app_limited: u8,
            tcpi_rto: u32,
            tcpi_ato: u32,
            tcpi_snd_mss: u32,
            tcpi_rcv_mss: u32,
            tcpi_unacked: u32,
            tcpi_sacked: u32,
            tcpi_lost: u32,
            tcpi_retrans: u32,
            tcpi_fackets: u32,
            tcpi_last_data_sent: u32,
            tcpi_last_ack_sent: u32,
            tcpi_last_data_recv: u32,
            tcpi_last_ack_recv: u32,
            tcpi_pmtu: u32,
            tcpi_rcv_ssthresh: u32,
            tcpi_rtt: u32,
            tcpi_rttvar: u32,
            tcpi_snd_ssthresh: u32,
            tcpi_snd_cwnd: u32,
            tcpi_advmss: u32,
            tcpi_reordering: u32,
            tcpi_rcv_rtt: u32,
            tcpi_rcv_space: u32,
            tcpi_total_retrans: u32,
        }
        extern "C" {
            fn getsockopt(
                sockfd: i32,
                level: i32,
                optname: i32,
                optval: *mut std::ffi::c_void,
                optlen: *mut u32,
            ) -> i32;
        }
        const IPPROTO_TCP: i32 = 6;
        const TCP_INFO: i32 = 11;
        let mut info = LinuxTcpInfoPrefix::default();
        let mut len = std::mem::size_of::<LinuxTcpInfoPrefix>() as u32;
        let rc = unsafe {
            getsockopt(
                raw_fd,
                IPPROTO_TCP,
                TCP_INFO,
                (&mut info as *mut LinuxTcpInfoPrefix).cast::<std::ffi::c_void>(),
                &mut len,
            )
        };
        if rc == 0 && (len as usize) >= std::mem::size_of::<LinuxTcpInfoPrefix>() {
            let cur = info.tcpi_total_retrans;
            if cur >= *prev {
                let delta = cur - *prev;
                if delta > 0 {
                    acc.fetch_add(u64::from(delta), std::sync::atomic::Ordering::Relaxed);
                }
                *prev = cur;
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, prev, acc);
    }
}

#[cfg(not(unix))]
pub(crate) fn sample_fd_retrans(
    _fd: Option<i32>,
    _prev: &mut u32,
    _acc: &std::sync::atomic::AtomicU64,
) {
}

#[cfg(unix)]
pub(crate) fn stream_raw_fd(stream: &TcpStream) -> Option<std::os::fd::RawFd> {
    use std::os::fd::{AsFd, AsRawFd};
    Some(stream.as_fd().as_raw_fd())
}

#[cfg(not(unix))]
pub(crate) fn stream_raw_fd(_stream: &TcpStream) -> Option<i32> {
    None
}

pub(crate) struct ClientSession {
    pub(crate) user: UserSession,
    pub(crate) transport: wire::ClientTransport,
    pub(crate) tls: Option<TlsReader>,
    /// Client peer address from PROXY protocol v2 when enabled; otherwise `None` (falls back to `TcpStream::peer_addr`).
    pub(crate) client_peer: Option<SocketAddr>,
    pub(crate) hello_read_us: u64,
    pub(crate) flight_written_us: Option<u64>,
    pub(crate) diag: HelloDiag,
}

/// Shape of the accepted ClientHello and of the flight we answered with.
/// It identifies the client template without exposing key material.
#[derive(Default, Clone)]
pub(crate) struct HelloDiag {
    pub(crate) client_hello_bytes: usize,
    pub(crate) client_hello_records: usize,
    pub(crate) record_version: Option<u8>,
    pub(crate) client_template: String,
    pub(crate) cipher_suite: u16,
    pub(crate) flight_bytes: usize,
    pub(crate) fake_tls_cert_bytes: usize,
}

pub(crate) async fn relay_client(
    client: &mut TcpStream,
    state: &State,
    session_id: u64,
    t0: Instant,
    session: ClientSession,
    drain_rx: DrainRx,
) -> Result<()> {
    let ClientSession {
        user,
        transport,
        tls,
        client_peer,
        hello_read_us,
        flight_written_us,
        diag,
    } = session;
    apply_bulk_mss(client, state.client_mss_bulk);
    if let Some(me_rt) = &state.me {
        let effective_peer = client_peer.or_else(|| client.peer_addr().ok());
        let remote_addr = if me_rt.send_client_ip() {
            me::extract_client_ipv4(effective_peer)
        } else {
            None
        };
        match me_rt.open_session(transport.dc, remote_addr, transport.kind) {
            Ok(me_session) => {
                let ad_tag_configured = me_rt.current_ad_tag().is_some();
                return me::relay_me_session(
                    client,
                    state,
                    session_id,
                    t0,
                    user,
                    transport,
                    tls,
                    hello_read_us,
                    flight_written_us,
                    diag,
                    me_session,
                    ad_tag_configured,
                    drain_rx,
                )
                .await;
            }
            Err(err) => {
                if me_rt.fallback_to_direct() {
                    me_rt.record_fallback_to_direct(session_id, transport.dc, &err.to_string());
                } else {
                    return Err(err.context("me_strict_no_healthy_connection"));
                }
            }
        }
    }
    if let Some(edge_me) = &state.edge_me {
        let effective_peer = client_peer.or_else(|| client.peer_addr().ok());
        let remote_addr = if edge_me.send_client_ip {
            me::extract_client_ipv4(effective_peer)
        } else {
            None
        };
        match connect_upstream_mtv4(state, transport.dc, transport.kind, remote_addr).await {
            Ok((upstream, route)) => {
                return me::relay_edge_mtv4_session(
                    client,
                    upstream,
                    route,
                    state,
                    session_id,
                    t0,
                    user,
                    transport,
                    tls,
                    hello_read_us,
                    flight_written_us,
                    diag,
                    drain_rx,
                )
                .await;
            }
            Err(err) => {
                if edge_me.fallback_to_direct {
                    edge_me.record_fallback_to_direct(
                        &state.counters,
                        session_id,
                        transport.dc,
                        &err.to_string(),
                    );
                } else {
                    return Err(err.context("edge_me_strict_no_healthy_egress"));
                }
            }
        }
    }
    let us = || t0.elapsed().as_micros() as u64;
    let framed = tls.is_some();
    let inner_header_us = us();
    let dc = wire::dc_transport_for(transport.kind)?;
    let (mut upstream, route) = connect_upstream(state, transport.dc, &dc.header).await?;
    let dc_connected_us = us();
    telemetry::event(
        "authenticated",
        session_id,
        json!({
            "user":user.name.as_ref(),
            "dc":transport.dc,
            "route":route,
            "transport":transport.kind.as_str(),
            "mode": if framed { "ee" } else { "dd" },
            "hello_read_us":hello_read_us,
            "flight_written_us":flight_written_us,
            "inner_header_us":inner_header_us,
            "dc_connected_us":dc_connected_us,
            "dc_header_written_us":us(),
            "client_hello_bytes":diag.client_hello_bytes,
            "client_hello_records":diag.client_hello_records,
            "record_version":diag.record_version,
            "client_template":diag.client_template,
            "cipher_suite":diag.cipher_suite,
            "flight_bytes":diag.flight_bytes,
            "fake_tls_cert_bytes":diag.fake_tls_cert_bytes,
        }),
    );
    let client_fd = stream_raw_fd(client);
    let upstream_fd = stream_raw_fd(upstream.tcp_ref());
    let relay = RelayStats {
        counters: Some(state.counters.clone()),
        client_fd,
        media_dc: transport.dc < 0,
        upstream_fd,
        user: Some(user),
        diagnostics: state.live_diagnostics(),
        ..RelayStats::default()
    };
    let relay_start_us = us();
    let result = {
        let (cr, cw) = client.split();
        let (ur, mut uw) = tokio::io::split(&mut upstream);
        relay_until_end_with_drain(
            &relay,
            state.idle,
            drain_rx,
            async {
                upload(
                    cr,
                    &mut uw,
                    tls,
                    transport.decrypt,
                    dc.encrypt,
                    RELAY_WRITE_TIMEOUT,
                    &relay,
                )
                .await
                .context("client_to_dc_relay_failed")
            },
            async {
                download(
                    ur,
                    cw,
                    dc.decrypt,
                    transport.encrypt,
                    framed,
                    RELAY_WRITE_TIMEOUT,
                    &relay,
                )
                .await
                .context("dc_to_client_relay_failed")
            },
        )
        .await
    };
    let dc_close_reason = match &result {
        Ok(RelayOutcome::Completed) => {
            // Download already sent FIN. Give the peer a short window to close
            // its write half and consume late bytes without forwarding them.
            Some(
                match timeout(
                    DC_EOF_SHUTDOWN_TIMEOUT,
                    tokio::io::copy(client, &mut tokio::io::sink()),
                )
                .await
                {
                    Ok(Ok(_)) => "dc_eof",
                    Ok(Err(_)) => "client_drain_read_error",
                    Err(_) => "client_drain_timeout",
                },
            )
        }
        Ok(RelayOutcome::Drained) => {
            let _ = timeout(Duration::from_millis(150), upstream.shutdown()).await;
            graceful_fin_close(client, state.drain / 2).await;
            Some("server_drain")
        }
        Err(_) => {
            if relay
                .idle_timed_out
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                let _ = timeout(Duration::from_millis(150), upstream.shutdown()).await;
                graceful_fin_close(client, DC_EOF_SHUTDOWN_TIMEOUT).await;
            }
            None
        }
    };
    let mut summary = relay.summary();
    if let Some(reason) = dc_close_reason {
        summary["final_reason"] = json!(reason);
    }
    summary["relay_start_us"] = json!(relay_start_us);
    telemetry::event("relay_summary", session_id, summary);
    result.map(|_| ())
}

pub(crate) const NONE_US: u64 = u64::MAX;
pub(crate) const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DC_EOF_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
pub(crate) const CLIENT_EOF_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayOutcome {
    Completed,
    Drained,
}

#[allow(dead_code)]
pub(crate) async fn relay_until_end(
    stats: &RelayStats,
    idle: Duration,
    upload: impl std::future::Future<Output = Result<()>>,
    download: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    relay_until_end_with_drain(stats, idle, inactive_drain_rx(), upload, download)
        .await
        .map(|_| ())
}

pub(crate) async fn relay_until_end_with_drain(
    stats: &RelayStats,
    idle: Duration,
    mut drain_rx: DrainRx,
    upload: impl std::future::Future<Output = Result<()>>,
    download: impl std::future::Future<Output = Result<()>>,
) -> Result<RelayOutcome> {
    tokio::pin!(upload, download);
    let transfer = async {
        tokio::select! {
            // Download completes only after the last reply has been written
            // and the client's write half has been shut down.
            biased;
            result = &mut download => result,
            result = &mut upload => {
                result?;
                // A client FIN still allows the DC to finish its reply.
                // Keep the same download future across windows. Recreating it
                // would lose partially written records and cipher state.
                // F-09/F-10. Track accepted client-write bytes internally so
                // partial records are progress without changing the external
                // downloaded/client_writes counters.
                let mut previous = stats.reply_progress();
                let mut paced = stats.flow_delay();
                let mut window = CLIENT_EOF_REPLY_TIMEOUT;
                loop {
                    match timeout(window, &mut download).await {
                        Ok(result) => break result,
                        Err(error) => {
                            let current = stats.reply_progress();
                            let delay = stats.flow_delay();
                            // INV-03/04. Reimburse only the local queue time
                            // since the last check. Each turn still has its own
                            // deadline, and idle and server drain stay armed.
                            window = if current != previous {
                                CLIENT_EOF_REPLY_TIMEOUT
                            } else if delay > paced {
                                (delay - paced).min(CLIENT_EOF_REPLY_TIMEOUT)
                            } else {
                                break stats.failed("dc_reply_drain_timeout", error.into());
                            };
                            paced = delay;
                            previous = current;
                        }
                    }
                }
            }
        }
    };
    tokio::select! {
        biased;
        result = transfer => result.map(|()| RelayOutcome::Completed),
        () = wait_for_drain(&mut drain_rx) => {
            stats.timeline.close("server_drain", "fin");
            Ok(RelayOutcome::Drained)
        }
        () = stats.wait_for_idle(idle) => {
            stats.idle_timed_out.store(true, std::sync::atomic::Ordering::Relaxed);
            stats.timeline.close("session_idle", "timed_out");
            bail!("session idle timeout")
        }
    }
}

/// Counters here measure bytes handed to a socket or read from it. A
/// successful write does not prove the peer received the data.
pub(crate) struct RelayStats {
    /// Only client-facing relays know the authenticated account.
    pub(crate) user: Option<UserSession>,
    pub(crate) flow_epoch: Instant,
    pub(crate) flow_wait_started_ns: std::sync::atomic::AtomicU64,
    pub(crate) flow_wait_ns: std::sync::atomic::AtomicU64,
    pub(crate) uploaded: std::sync::atomic::AtomicU64,
    pub(crate) downloaded: std::sync::atomic::AtomicU64,
    pub(crate) first_eof: std::sync::atomic::AtomicU64,
    pub(crate) transport_error: std::sync::atomic::AtomicI32,
    pub(crate) client_reads: std::sync::atomic::AtomicU64,
    pub(crate) dc_writes: std::sync::atomic::AtomicU64,
    pub(crate) dc_reads: std::sync::atomic::AtomicU64,
    pub(crate) client_writes: std::sync::atomic::AtomicU64,
    /// Bytes accepted by client-socket writes, including TLS record headers.
    /// Internal progress signal for FIN reply windows; not exported.
    pub(crate) client_write_progress: std::sync::atomic::AtomicU64,
    pub(crate) first_up_us: std::sync::atomic::AtomicU64,
    pub(crate) last_up_us: std::sync::atomic::AtomicU64,
    pub(crate) first_dn_us: std::sync::atomic::AtomicU64,
    pub(crate) last_dn_us: std::sync::atomic::AtomicU64,
    pub(crate) last_activity_us: std::sync::atomic::AtomicU64,
    pub(crate) timeline: telemetry::Timeline,
    pub(crate) first_up_kind: std::sync::atomic::AtomicU64,
    pub(crate) first_dn_kind: std::sync::atomic::AtomicU64,
    pub(crate) first_up_frame_len: std::sync::atomic::AtomicU64,
    pub(crate) first_dn_frame_len: std::sync::atomic::AtomicU64,
    pub(crate) counters: Option<Arc<telemetry::Counters>>,
    pub(crate) media_dc: bool,
    pub(crate) client_fd: Option<i32>,
    pub(crate) upstream_fd: Option<i32>,
    pub(crate) diagnostics: bool,
    pub(crate) idle_timed_out: std::sync::atomic::AtomicBool,
}

impl Default for RelayStats {
    fn default() -> Self {
        use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64};
        Self {
            user: None,
            flow_epoch: Instant::now(),
            flow_wait_started_ns: AtomicU64::new(u64::MAX),
            flow_wait_ns: AtomicU64::new(0),
            uploaded: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            first_eof: AtomicU64::new(0),
            transport_error: AtomicI32::new(0),
            client_reads: AtomicU64::new(0),
            dc_writes: AtomicU64::new(0),
            dc_reads: AtomicU64::new(0),
            client_writes: AtomicU64::new(0),
            client_write_progress: AtomicU64::new(0),
            first_up_us: AtomicU64::new(NONE_US),
            last_up_us: AtomicU64::new(NONE_US),
            first_dn_us: AtomicU64::new(NONE_US),
            last_dn_us: AtomicU64::new(NONE_US),
            last_activity_us: AtomicU64::new(0),
            timeline: telemetry::Timeline::new(),
            first_up_kind: AtomicU64::new(0),
            first_dn_kind: AtomicU64::new(0),
            first_up_frame_len: AtomicU64::new(0),
            first_dn_frame_len: AtomicU64::new(0),
            counters: None,
            media_dc: false,
            client_fd: None,
            upstream_fd: None,
            diagnostics: false,
            idle_timed_out: AtomicBool::new(false),
        }
    }
}

pub(crate) fn io_kind(error: &anyhow::Error) -> &'static str {
    use std::io::ErrorKind::*;
    match error.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
        None => "protocol",
        Some(ConnectionReset) => "reset",
        Some(BrokenPipe) => "broken_pipe",
        Some(WriteZero) => "write_zero",
        Some(UnexpectedEof) => "unexpected_eof",
        Some(TimedOut) => "timed_out",
        Some(ConnectionAborted) => "aborted",
        Some(_) => "other",
    }
}

// A session has a single downstream writer. Its FIN monitor polls the same
// future, so it can sample both completed and pending turns without a lock.
struct WaitingForFlow<'a>(&'a RelayStats);

impl Drop for WaitingForFlow<'_> {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::Relaxed;
        let start = self.0.flow_wait_started_ns.swap(u64::MAX, Relaxed);
        self.0
            .flow_wait_ns
            .fetch_add(self.0.flow_now_ns().saturating_sub(start), Relaxed);
    }
}

impl RelayStats {
    /// The socket counter includes TLS headers and read-ahead, while the
    /// account receives only payload returned after the handshake.
    pub(crate) async fn read_client<R: AsyncRead + Unpin>(
        &self,
        r: &mut R,
        tls: &mut Option<TlsReader>,
        buf: &mut [u8],
    ) -> Result<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        let (read, wire) = if let Some(reader) = tls {
            let before = reader.consumed;
            let read = reader.read_into(r, buf).await;
            (read, reader.consumed.saturating_sub(before))
        } else {
            let n = r.read(buf).await?;
            (Ok(n), n as u64)
        };
        if wire > 0 {
            if let Some(counters) = &self.counters {
                counters.downstream_rx_bytes.fetch_add(wire, Relaxed);
            }
        }
        let n = read?;
        if n > 0 {
            self.client_reads.fetch_add(1, Relaxed);
            if let Some(user) = &self.user {
                user.received(n);
            }
        }
        Ok(n)
    }

    fn flow_now_ns(&self) -> u64 {
        self.flow_epoch.elapsed().as_nanos() as u64
    }

    fn flow_delay(&self) -> Duration {
        use std::sync::atomic::Ordering::Relaxed;
        let mut ns = self.flow_wait_ns.load(Relaxed);
        let started = self.flow_wait_started_ns.load(Relaxed);
        if started != u64::MAX {
            ns += self.flow_now_ns().saturating_sub(started);
        }
        Duration::from_nanos(ns)
    }

    /// Record client-bound write progress for the FIN reply drain timer.
    pub(crate) fn note_client_write(&self, bytes: usize) {
        self.client_write_progress
            .fetch_add(bytes as u64, std::sync::atomic::Ordering::Relaxed);
    }

    /// Progress inputs for the FIN drain windows. The internal byte counter
    /// detects partial-frame writes; downloaded/client_writes also cover paths
    /// whose progress is reported through those existing counters.
    fn reply_progress(&self) -> (u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.client_write_progress.load(Relaxed),
            self.downloaded.load(Relaxed),
            self.client_writes.load(Relaxed),
        )
    }

    pub(crate) async fn wait_for_idle(&self, idle: Duration) {
        use std::sync::atomic::Ordering::Relaxed;
        let mut wait = idle;
        loop {
            tokio::time::sleep(wait).await;
            let last_activity = self.last_activity_us.load(Relaxed);
            let elapsed =
                Duration::from_micros(self.timeline.now_us().saturating_sub(last_activity));
            wait = idle.saturating_sub(elapsed);
            if wait.is_zero() {
                return;
            }
        }
    }

    pub(crate) fn record_activity(&self) {
        self.last_activity_us
            .store(self.timeline.now_us(), std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn observe_prefix(&self, prefix: &[u8], upload: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        let (kind, length) = if upload {
            (&self.first_up_kind, &self.first_up_frame_len)
        } else {
            (&self.first_dn_kind, &self.first_dn_frame_len)
        };
        if prefix.len() < 4 {
            return;
        }
        let frame_length =
            u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) & 0x7fff_ffff;
        if !(8..=16 * 1024 * 1024).contains(&frame_length) {
            return;
        }
        length.store(u64::from(frame_length), Relaxed);
        if prefix.len() < 12 {
            return;
        }
        if prefix[4..12] != [0; 8] {
            kind.store(1, Relaxed);
            return;
        }
        kind.store(2, Relaxed);
        if prefix.len() >= 28 {
            let expected = if upload {
                [0xf1, 0x8e, 0x7e, 0xbe]
            } else {
                [0x63, 0x24, 0x16, 0x05]
            };
            if prefix[24..28] == expected {
                kind.store(3, Relaxed);
            }
        }
    }

    pub(crate) fn stamp(
        &self,
        first: &std::sync::atomic::AtomicU64,
        last: &std::sync::atomic::AtomicU64,
    ) {
        use std::sync::atomic::Ordering::Relaxed;
        let now = self.timeline.now_us();
        let _ = first.compare_exchange(NONE_US, now, Relaxed, Relaxed);
        last.store(now, Relaxed);
        self.last_activity_us.store(now, Relaxed);
    }

    pub(crate) fn failed<T>(&self, tag: &'static str, error: anyhow::Error) -> Result<T> {
        let detail = if error.is::<tokio::time::error::Elapsed>() {
            "timed_out"
        } else {
            io_kind(&error)
        };
        self.timeline.close(tag, detail);
        Err(error)
    }

    pub(crate) fn summary(&self) -> serde_json::Value {
        use std::sync::atomic::Ordering::Relaxed;
        let end = self.timeline.now_us();
        let opt = |v: u64| if v == NONE_US { None } else { Some(v) };
        let (first_up, last_up) = (
            opt(self.first_up_us.load(Relaxed)),
            opt(self.last_up_us.load(Relaxed)),
        );
        let (first_dn, last_dn) = (
            opt(self.first_dn_us.load(Relaxed)),
            opt(self.last_dn_us.load(Relaxed)),
        );
        let reply_seen = self.downloaded.load(Relaxed) > 0;
        let closer = self.timeline.closer();
        let class = match closer.map(|c| c.1) {
            Some("client_eof") | Some("client_eof_mid_record") if reply_seen => {
                "client_closed_after_dc_reply"
            }
            Some("client_eof") | Some("client_eof_mid_record") => {
                "client_closed_before_any_dc_reply"
            }
            Some("dc_eof") if reply_seen => "dc_closed_after_reply",
            Some("dc_eof") => "dc_closed_without_reply",
            Some(t) if t.ends_with("_idle") => "idle_timeout",
            Some(t) if t.starts_with("client_") => "client_socket_error",
            Some(t) if t.starts_with("dc_") => "dc_socket_error",
            Some(_) => "other",
            None => "none",
        };
        let error_code = self.transport_error.load(Relaxed);
        json!({
            "uploaded_bytes":self.uploaded.load(Relaxed),
            "downloaded_bytes":self.downloaded.load(Relaxed),
            "client_reads":self.client_reads.load(Relaxed),
            "dc_writes":self.dc_writes.load(Relaxed),
            "dc_reads":self.dc_reads.load(Relaxed),
            "client_writes":self.client_writes.load(Relaxed),
            "first_up_us":first_up,
            "last_up_us":last_up,
            "first_dn_us":first_dn,
            "last_dn_us":last_dn,
            "end_us":end,
            "final_reason":self.timeline.final_reason(),
            "final_at_us":end,
            "idle_since_last_up_us":last_up.map(|t| end.saturating_sub(t)),
            "idle_since_last_dn_us":last_dn.map(|t| end.saturating_sub(t)),
            "first_eof":match self.first_eof.load(Relaxed) {1=>"client",2=>"dc",_=>"none"},
            "initiator":closer.map(|c| c.1),
            "initiator_detail":closer.map(|c| c.2),
            "initiator_at_us":closer.map(|c| c.0),
            "class":class,
            "dc_transport_error":if error_code==0 {None}else{Some(error_code)},
            "first_up_frame_len":self.first_up_frame_len.load(Relaxed),
            "first_dn_frame_len":self.first_dn_frame_len.load(Relaxed),
            "first_up_kind":match self.first_up_kind.load(Relaxed) {1=>"encrypted",2=>"unencrypted_other",3=>"unencrypted_req_pq_multi",_=>"unknown"},
            "first_dn_kind":match self.first_dn_kind.load(Relaxed) {1=>"encrypted",2=>"unencrypted_other",3=>"unencrypted_res_pq",_=>"unknown"},
            "timeline":self.timeline.snapshot(),
        })
    }
}

// Telegram iOS emits FakeTLS application records with up to 16,408 payload bytes.
pub(crate) const MAX_CLIENT_RECORD: usize = 16_408;
pub(crate) const TLS_READER_CHUNK: usize = 5 + MAX_CLIENT_RECORD;

#[derive(Default)]
pub(crate) struct TlsReader {
    pub(crate) pending: Vec<u8>,
    pub(crate) offset: usize,
    pub(crate) raw: Vec<u8>,
    pub(crate) raw_offset: usize,
    /// Wire bytes read from the socket, including TLS headers and partial records.
    pub(crate) consumed: u64,
}
impl TlsReader {
    pub(crate) async fn read_wire_some<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        dst: &mut [u8],
    ) -> std::io::Result<usize> {
        if self.raw_offset < self.raw.len() {
            let avail = self.raw.len() - self.raw_offset;
            let n = dst.len().min(avail);
            dst[..n].copy_from_slice(&self.raw[self.raw_offset..self.raw_offset + n]);
            self.raw_offset += n;
            if self.raw_offset == self.raw.len() {
                self.raw.clear();
                self.raw_offset = 0;
            }
            return Ok(n);
        }
        if self.raw.capacity() == 0 {
            self.raw.reserve_exact(TLS_READER_CHUNK);
        }
        self.raw.resize(TLS_READER_CHUNK, 0);
        let got = r.read(&mut self.raw).await?;
        self.raw.truncate(got);
        self.raw_offset = 0;
        if got == 0 {
            return Ok(0);
        }
        self.consumed += got as u64;
        let n = dst.len().min(got);
        dst[..n].copy_from_slice(&self.raw[..n]);
        self.raw_offset = n;
        if self.raw_offset == self.raw.len() {
            self.raw.clear();
            self.raw_offset = 0;
        }
        Ok(n)
    }

    pub(crate) async fn read_wire_exact<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        mut bytes: &mut [u8],
    ) -> std::io::Result<()> {
        while !bytes.is_empty() {
            let n = self.read_wire_some(r, bytes).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    }

    pub(crate) async fn read_into<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        out: &mut [u8],
    ) -> Result<usize> {
        if self.offset == self.pending.len() {
            self.pending.clear();
            self.offset = 0;
            // Permit only one CCS before an application record. No unbounded empty-record loop.
            for _ in 0..2 {
                let mut h = [0u8; 5];
                let first = self.read_wire_some(r, &mut h).await?;
                if first == 0 {
                    return Ok(0);
                }
                if first < 5 {
                    self.read_wire_exact(r, &mut h[first..]).await?;
                }
                ensure!(h[1..3] == [3, 3], "TLS record version");
                let n = usize::from(u16::from_be_bytes([h[3], h[4]]));
                let limit = if h[0] == 0x17 {
                    MAX_CLIENT_RECORD
                } else {
                    wire::MAX_RECORD
                };
                ensure!(n > 0 && n <= limit, "TLS record limit");
                let mut pending = std::mem::take(&mut self.pending);
                pending.resize(n, 0);
                let read_res = self.read_wire_exact(r, &mut pending).await;
                self.pending = pending;
                read_res?;
                if h[0] == 0x14 {
                    ensure!(self.pending == [1], "invalid CCS");
                    self.pending.clear();
                    continue;
                }
                ensure!(h[0] == 0x17, "unexpected post-commit record");
                break;
            }
            ensure!(!self.pending.is_empty(), "repeated CCS");
        }
        let n = out.len().min(self.pending.len() - self.offset);
        out[..n].copy_from_slice(&self.pending[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

pub(crate) async fn upload<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut r: R,
    mut w: W,
    mut tls: Option<TlsReader>,
    mut decrypt: AesCtr,
    mut encrypt: AesCtr,
    write_timeout: Duration,
    stats: &RelayStats,
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    const RETRANS_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
    let mut buf = [0u8; wire::MAX_RECORD];
    let mut prefix = [0u8; 28];
    let mut prefix_len = 0;
    let mut prev_retrans = 0u32;
    let mut last_retrans_sample = Instant::now();
    loop {
        let n = match stats.read_client(&mut r, &mut tls, &mut buf).await {
            Ok(n) => n,
            Err(error) => {
                let tag = if io_kind(&error) == "unexpected_eof" {
                    "client_eof_mid_record"
                } else {
                    "client_read_error"
                };
                return stats.failed(tag, error);
            }
        };
        if n == 0 {
            let _ = stats.first_eof.compare_exchange(0, 1, Relaxed, Relaxed);
            stats.timeline.close("client_eof", "fin");
            let res = match timeout(write_timeout, w.shutdown()).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => stats.failed("dc_write_error", error.into()),
                Err(error) => stats.failed("dc_write_idle", error.into()),
            };
            if let Some(counters) = &stats.counters {
                sample_fd_retrans(
                    stats.upstream_fd,
                    &mut prev_retrans,
                    &counters.upstream_retrans_segs,
                );
            }
            return res;
        }
        stats.record_activity();
        if stats.diagnostics {
            stats.timeline.mark("client_read", n as u64);
        }
        wire::crypt(&mut decrypt, &mut buf[..n]);
        let take = n.min(prefix.len() - prefix_len);
        prefix[prefix_len..prefix_len + take].copy_from_slice(&buf[..take]);
        prefix_len += take;
        stats.observe_prefix(&prefix[..prefix_len], true);
        wire::crypt(&mut encrypt, &mut buf[..n]);
        // F-09/F-10, INV-03/05. Upstream writes use the same short-write
        // progress contract as downstream writes: accepted bytes advance
        // counters/timestamps and keep the outer idle timer from treating a
        // slow DC as a silent client.
        let write = write_all_counted(&mut w, &buf[..n], 0, write_timeout, |wire, _payload| {
            if let Some(counters) = &stats.counters {
                counters.upstream_tx_bytes.fetch_add(wire as u64, Relaxed);
            }
            stats.uploaded.fetch_add(wire as u64, Relaxed);
            stats.stamp(&stats.first_up_us, &stats.last_up_us);
        })
        .await;
        match write {
            Ok(()) => {}
            Err(error) if error.is::<tokio::time::error::Elapsed>() => {
                if let Some(counters) = &stats.counters {
                    sample_fd_retrans(
                        stats.upstream_fd,
                        &mut prev_retrans,
                        &counters.upstream_retrans_segs,
                    );
                }
                return stats.failed("dc_write_idle", error);
            }
            Err(error) => {
                if let Some(counters) = &stats.counters {
                    sample_fd_retrans(
                        stats.upstream_fd,
                        &mut prev_retrans,
                        &counters.upstream_retrans_segs,
                    );
                }
                return stats.failed("dc_write_error", error);
            }
        }
        if let Some(counters) = &stats.counters {
            if last_retrans_sample.elapsed() >= RETRANS_SAMPLE_INTERVAL {
                sample_fd_retrans(
                    stats.upstream_fd,
                    &mut prev_retrans,
                    &counters.upstream_retrans_segs,
                );
                last_retrans_sample = Instant::now();
            }
        }
        stats.dc_writes.fetch_add(1, Relaxed);
        if stats.diagnostics {
            stats.timeline.mark("dc_write", n as u64);
        }
    }
}
/// Write prepared downstream bytes with one deadline and exact short-write
/// progress. Header bytes count as progress but are reported separately from
/// payload bytes to `on_accepted(wire_bytes, payload_bytes)`.
pub(crate) async fn write_all_counted<W, F>(
    w: &mut W,
    bytes: &[u8],
    header_len: usize,
    write_timeout: Duration,
    mut on_accepted: F,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
    F: FnMut(usize, usize),
{
    // F-09/F-10, INV-05. Keep the prepared buffer and one deadline for the
    // whole write; only accepted bytes advance the offset.
    match timeout(write_timeout, async {
        let mut offset = 0;
        let mut interrupted = 0u32;
        while offset < bytes.len() {
            let sent = match w.write(&bytes[offset..]).await {
                Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
                Ok(sent) => sent,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    interrupted = interrupted.saturating_add(1);
                    // First interrupt gets a cooperative yield so an isolated
                    // EINTR retries immediately. Repeated interrupts back off
                    // asynchronously so the shared timeout can fire without a
                    // busy loop (and works with paused virtual time too).
                    if interrupted == 1 {
                        tokio::task::yield_now().await;
                    } else {
                        let shift = (interrupted - 1).min(4);
                        tokio::time::sleep(Duration::from_millis(1u64 << shift)).await;
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            interrupted = 0;
            let header = header_len.saturating_sub(offset).min(sent);
            let payload = sent - header;
            offset += sent;
            on_accepted(sent, payload);
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(error) => Err(error.into()),
    }
}

/// Common downstream progress accounting for client/edge writes. Keeps
/// `downloaded` payload-only, stamps first/last delivery on accepted payload
/// bytes and records partial progress for the FIN drain timer.
pub(crate) async fn write_client_bytes<W, F>(
    w: &mut W,
    bytes: &[u8],
    header_len: usize,
    write_timeout: Duration,
    stats: &RelayStats,
    mut on_payload: F,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
    F: FnMut(usize),
{
    use std::sync::atomic::Ordering::Relaxed;
    let mut account = |wire: usize, payload: usize| {
        if let Some(counters) = &stats.counters {
            counters.downstream_tx_bytes.fetch_add(wire as u64, Relaxed);
        }
        stats.note_client_write(wire);
        stats.record_activity();
        if payload > 0 {
            if let Some(user) = &stats.user {
                user.sent(payload);
            }
            stats.downloaded.fetch_add(payload as u64, Relaxed);
            stats.stamp(&stats.first_dn_us, &stats.last_dn_us);
            on_payload(payload);
        }
    };
    let Some(flow) = stats.counters.as_ref().and_then(|c| c.flow.as_ref()) else {
        return write_all_counted(w, bytes, header_len, write_timeout, account).await;
    };
    if flow.mbps() == 0 {
        return write_all_counted(w, bytes, header_len, write_timeout, account).await;
    }
    // Count only socket time against the write budget. Bound each turn separately.
    let mut budget = write_timeout;
    let mut header = header_len;
    let mut pending = bytes;
    while !pending.is_empty() {
        let (chunk, rest) = pending.split_at(pending.len().min(flow.quantum()));
        {
            stats
                .flow_wait_started_ns
                .store(stats.flow_now_ns(), Relaxed);
            let _waiting = WaitingForFlow(stats);
            timeout(
                write_timeout.max(Duration::from_secs(60)),
                flow.turn(
                    stats
                        .user
                        .as_ref()
                        .map_or_else(|| Arc::from("default"), |u| u.name.clone()),
                    chunk.len(),
                    bytes.len() <= 1024,
                ),
            )
            .await
            .context(FlowQueueTimeout)?;
        }
        let started = Instant::now();
        let mut accepted = 0;
        let result = write_all_counted(
            w,
            chunk,
            header.min(chunk.len()),
            budget,
            |wire, payload| {
                accepted += wire;
                account(wire, payload);
            },
        )
        .await;
        let elapsed = started.elapsed();
        if accepted != 0 {
            flow.written(accepted, elapsed);
        }
        result?;
        budget = budget.saturating_sub(elapsed);
        if budget.is_zero() && !rest.is_empty() {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
        }
        header = header.saturating_sub(chunk.len());
        pending = rest;
    }
    Ok(())
}

#[derive(Debug)]
struct FlowQueueTimeout;

impl std::fmt::Display for FlowQueueTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Flow queue timeout")
    }
}

/// Observe only transfers routed to a media DC. Do not retain client identifiers
/// or payload. A read gap ends on the next nonempty read, never on EOF.
struct MediaProgress<'a> {
    counters: &'a telemetry::Counters,
    last_write: Option<Instant>,
    burst_bytes: usize,
}

impl<'a> MediaProgress<'a> {
    const PAUSE: Duration = Duration::from_secs(2);
    const BULK: usize = 64 * 1024;

    fn new(counters: &'a telemetry::Counters) -> Self {
        Self {
            counters,
            last_write: None,
            burst_bytes: 0,
        }
    }

    fn received(&mut self, now: Instant) {
        use std::sync::atomic::Ordering::Relaxed;
        if let Some(last) = self.last_write {
            let gap = now.saturating_duration_since(last);
            if gap >= Self::PAUSE {
                if self.burst_bytes >= Self::BULK {
                    self.counters.media_read_gaps.fetch_add(1, Relaxed);
                    self.counters
                        .media_read_gap_ms
                        .fetch_add(gap.as_millis() as u64, Relaxed);
                }
                self.burst_bytes = 0;
            }
        }
    }

    fn delivered(&mut self, bytes: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        if bytes == 0 {
            return;
        }
        let now = Instant::now();
        self.last_write = Some(now);
        self.burst_bytes = self.burst_bytes.saturating_add(bytes);
        self.counters
            .media_delivered_bytes
            .fetch_add(bytes as u64, Relaxed);
    }

    fn finished(&mut self, started: Instant, bytes: usize, success: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(started);
        if elapsed >= Self::PAUSE {
            self.counters.media_slow_writes.fetch_add(1, Relaxed);
            self.counters
                .media_slow_write_ms
                .fetch_add(elapsed.as_millis() as u64, Relaxed);
            self.burst_bytes = if success { bytes } else { 0 };
        }
        if success {
            self.counters.media_completed_frames.fetch_add(1, Relaxed);
            self.counters
                .media_completed_bytes
                .fetch_add(bytes as u64, Relaxed);
            self.last_write = Some(now);
        } else {
            self.counters.media_write_failures.fetch_add(1, Relaxed);
        }
        // Accepted bytes stay in media_delivered_bytes; media_completed_bytes
        // contains only fully written frames, so their difference is the
        // payload accepted as part of an unfinished/failed frame.
    }
}

pub(crate) async fn download<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut r: R,
    mut w: W,
    mut decrypt: AesCtr,
    mut encrypt: AesCtr,
    framed: bool,
    write_timeout: Duration,
    stats: &RelayStats,
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    const RETRANS_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
    let mut media = stats
        .counters
        .as_deref()
        .filter(|_| stats.media_dc)
        .map(MediaProgress::new);
    let mut frame_buf = vec![0u8; 5 + wire::MAX_RECORD];
    frame_buf[0] = 0x17;
    frame_buf[1] = 3;
    frame_buf[2] = 3;
    let mut prefix = [0u8; 28];
    let mut prefix_len = 0;
    let mut prev_retrans = 0u32;
    let mut last_retrans_sample = Instant::now();
    loop {
        let n = match r.read(&mut frame_buf[5..]).await {
            Ok(n) => n,
            Err(error) => return stats.failed("dc_read_error", error.into()),
        };
        if n == 0 {
            let _ = stats.first_eof.compare_exchange(0, 2, Relaxed, Relaxed);
            stats.timeline.close("dc_eof", "fin");
            let res = match timeout(write_timeout.min(DC_EOF_SHUTDOWN_TIMEOUT), w.shutdown()).await
            {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => stats.failed("client_write_error", error.into()),
                Err(error) => stats.failed("client_write_idle", error.into()),
            };
            if let Some(counters) = &stats.counters {
                sample_fd_retrans(
                    stats.client_fd,
                    &mut prev_retrans,
                    &counters.downstream_retrans_segs,
                );
            }
            return res;
        }
        if let Some(counters) = &stats.counters {
            counters.upstream_rx_bytes.fetch_add(n as u64, Relaxed);
        }
        if let Some(progress) = &mut media {
            progress.received(Instant::now());
        }
        stats.dc_reads.fetch_add(1, Relaxed);
        stats.record_activity();
        if stats.diagnostics {
            stats.timeline.mark("dc_read", n as u64);
        }
        {
            let buf = &mut frame_buf[5..5 + n];
            wire::crypt(&mut decrypt, buf);
            // Transient prefix only: recognize public unencrypted handshake types
            // and transport errors; never emit prefix bytes, key IDs or payload.
            let take = n.min(prefix.len() - prefix_len);
            prefix[prefix_len..prefix_len + take].copy_from_slice(&buf[..take]);
            prefix_len += take;
            stats.observe_prefix(&prefix[..prefix_len], false);
            if prefix_len >= 4 {
                let word = i32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
                let code = if word == 4 && prefix_len >= 8 {
                    i32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]])
                } else {
                    word
                };
                if [-404, -429, -444, -500].contains(&code) {
                    stats.transport_error.store(code, Relaxed);
                }
            }
            wire::crypt(&mut encrypt, buf);
        }
        let bytes = if framed {
            let len_bytes = (n as u16).to_be_bytes();
            frame_buf[3] = len_bytes[0];
            frame_buf[4] = len_bytes[1];
            &frame_buf[..5 + n]
        } else {
            &frame_buf[5..5 + n]
        };
        let header_len = bytes.len() - n;
        let started = media.as_ref().map(|_| (Instant::now(), stats.flow_delay()));
        let write =
            write_client_bytes(&mut w, bytes, header_len, write_timeout, stats, |payload| {
                if let Some(progress) = &mut media {
                    progress.delivered(payload);
                }
            })
            .await;
        let write = match write {
            Err(error) if error.is::<FlowQueueTimeout>() => {
                return stats.failed("flow_queue_timeout", error);
            }
            other => other,
        };
        if let (Some(progress), Some((start, paced))) = (&mut media, started) {
            let queued = stats.flow_delay().saturating_sub(paced);
            progress.finished(start + queued, n, write.is_ok());
        }
        match write {
            Ok(()) => {}
            Err(error) if error.is::<tokio::time::error::Elapsed>() => {
                if let Some(counters) = &stats.counters {
                    sample_fd_retrans(
                        stats.client_fd,
                        &mut prev_retrans,
                        &counters.downstream_retrans_segs,
                    );
                }
                return stats.failed("client_write_idle", error);
            }
            Err(error) => {
                if let Some(counters) = &stats.counters {
                    sample_fd_retrans(
                        stats.client_fd,
                        &mut prev_retrans,
                        &counters.downstream_retrans_segs,
                    );
                }
                return stats.failed("client_write_error", error);
            }
        }
        if let Some(counters) = &stats.counters {
            if last_retrans_sample.elapsed() >= RETRANS_SAMPLE_INTERVAL {
                sample_fd_retrans(
                    stats.client_fd,
                    &mut prev_retrans,
                    &counters.downstream_retrans_segs,
                );
                last_retrans_sample = Instant::now();
            }
        }
        stats.client_writes.fetch_add(1, Relaxed);
        if stats.diagnostics {
            stats.timeline.mark("client_write", n as u64);
        }
    }
}
pub(crate) async fn plain_copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut r: R,
    mut w: W,
    idle: Duration,
) -> Result<()> {
    let mut buf = [0; wire::MAX_RECORD];
    loop {
        let n = timeout(idle, r.read(&mut buf)).await??;
        if n == 0 {
            timeout(idle, w.shutdown()).await??;
            return Ok(());
        }
        timeout(idle, w.write_all(&buf[..n])).await??;
    }
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn counted_copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut r: R,
    mut w: W,
    idle: Duration,
    session_start: Instant,
    last_activity_ms: &std::sync::atomic::AtomicU64,
    rx_counter: &std::sync::atomic::AtomicU64,
    tx_counter: &std::sync::atomic::AtomicU64,
    write_fd: Option<i32>,
    retrans_counter: &std::sync::atomic::AtomicU64,
    media_counters: Option<&telemetry::Counters>,
) -> Result<()> {
    let mut media = media_counters.map(MediaProgress::new);
    use std::sync::atomic::Ordering::Relaxed;
    const RETRANS_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
    let mut buf = [0; wire::MAX_RECORD];
    let mut prev_retrans = 0u32;
    let mut last_retrans_sample = Instant::now();
    let idle_ms = idle.as_millis().min(u128::from(u64::MAX)) as u64;
    loop {
        let n = loop {
            let now_ms = session_start
                .elapsed()
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            let last_ms = last_activity_ms.load(Relaxed);
            let since_ms = now_ms.saturating_sub(last_ms);
            if since_ms >= idle_ms {
                bail!("egress_relay_idle_timeout");
            }
            let wait = Duration::from_millis(idle_ms.saturating_sub(since_ms).max(1));
            match timeout(wait, r.read(&mut buf)).await {
                Ok(res) => break res?,
                Err(_) => continue,
            }
        };
        let now_ms = session_start
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        last_activity_ms.store(now_ms, Relaxed);
        if n == 0 {
            let res = timeout(idle, w.shutdown()).await;
            sample_fd_retrans(write_fd, &mut prev_retrans, retrans_counter);
            res??;
            return Ok(());
        }
        rx_counter.fetch_add(n as u64, Relaxed);
        let started = media.as_mut().map(|progress| {
            let now = Instant::now();
            progress.received(now);
            now
        });
        let res = write_all_counted(&mut w, &buf[..n], 0, idle, |wire, _payload| {
            tx_counter.fetch_add(wire as u64, Relaxed);
            if let Some(progress) = &mut media {
                progress.delivered(wire);
            }
        })
        .await;
        if let (Some(progress), Some(start)) = (&mut media, started) {
            progress.finished(start, n, res.is_ok());
        }
        if res.is_err() || last_retrans_sample.elapsed() >= RETRANS_SAMPLE_INTERVAL {
            sample_fd_retrans(write_fd, &mut prev_retrans, retrans_counter);
            last_retrans_sample = Instant::now();
        }
        res?;
        let done_ms = session_start
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        last_activity_ms.store(done_ms, Relaxed);
    }
}

#[cfg(test)]
mod media_progress_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn gaps_require_bulk_and_resume_and_exclude_slow_writes() {
        let c = telemetry::Counters::default();
        let mut p = MediaProgress::new(&c);
        let pause = MediaProgress::PAUSE;
        tokio::time::advance(pause).await;
        p.received(Instant::now());
        p.delivered(128);
        p.finished(Instant::now(), 128, true);
        tokio::time::advance(pause).await;
        p.received(Instant::now());
        for _ in 0..4 {
            p.delivered(16384);
            p.finished(Instant::now(), 16384, true);
        }
        tokio::time::advance(pause).await;
        assert_eq!(c.snapshot_json("direct")["media_read_gaps"], 0);
        p.received(Instant::now());
        let start = Instant::now();
        tokio::time::advance(pause).await;
        p.delivered(1024);
        p.finished(start, 1024, true);
        p.received(Instant::now());
        p.finished(Instant::now(), 88, false);
        let snap = c.snapshot_json("direct");
        assert_eq!(snap["media_read_gaps"], 1);
        assert_eq!(snap["media_read_gap_ms"], 2000);
        assert_eq!(snap["media_slow_writes"], 1);
        assert_eq!(snap["media_slow_write_ms"], 2000);
        assert_eq!(snap["media_write_failures"], 1);
        assert_eq!(snap["media_delivered_bytes"], 66688);
        assert_eq!(snap["media_completed_frames"], 6);
        assert_eq!(snap["media_completed_bytes"], 66688);
    }
}
