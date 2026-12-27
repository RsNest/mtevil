//! Reproducible local media streaming benchmark and user-space bad-network
//! emulator. All traffic stays on loopback against mock DC; no public servers
//! are contacted. Heavy scenarios are `#[ignore]`d and run manually or through
//! `.github/workflows/media-bench.yml`.
use super::bench::{
    bind_mock_listener, detect_clock_tick_hz, read_proc_cpu_ticks, read_proc_fds, read_proc_rss_kb,
    ProxyChild,
};
use super::secret;
use crate::{wire, AesCtr};
use aes::cipher::KeyIvInit;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::{sleep_until, timeout, Instant},
};

const KIND: wire::ClientProtoKind = wire::ClientProtoKind::Intermediate;
const REQ_LEN: usize = 32;
const DEFAULT_CHUNK: usize = 64 * 1024;
const PROXY_REPLAY_ENTRIES: usize = 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const MAX_RECORD_BODY: usize = 64 * 1024;

fn pattern_byte(offset: u64) -> u8 {
    (offset
        .wrapping_mul(37)
        .wrapping_add(offset >> 8)
        .wrapping_add(0x5b)
        & 0xff) as u8
}

fn fill_pattern(buf: &mut [u8], offset: u64) {
    for (i, byte) in buf.iter_mut().enumerate() {
        *byte = pattern_byte(offset.wrapping_add(i as u64));
    }
}

fn verify_pattern(buf: &[u8], offset: u64) -> bool {
    buf.iter()
        .enumerate()
        .all(|(i, byte)| *byte == pattern_byte(offset.wrapping_add(i as u64)))
}

#[derive(Clone, Debug)]
struct MockDcConfig {
    total_bytes: u64,
    chunk_size: usize,
    rate_mbps: Option<f64>,
}

impl MockDcConfig {
    fn new(total_bytes: u64, rate_mbps: Option<f64>) -> Self {
        Self {
            total_bytes,
            chunk_size: DEFAULT_CHUNK,
            rate_mbps,
        }
    }
}

struct MockDc {
    addr: SocketAddr,
    bytes_sent: Arc<AtomicU64>,
    connections: Arc<AtomicU64>,
    write_errors: Arc<AtomicU64>,
    active: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for MockDc {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_mock_dc(config: MockDcConfig) -> Result<MockDc> {
    ensure!(
        config.chunk_size >= 4
            && config.chunk_size.is_multiple_of(4)
            && config.chunk_size <= wire::MAX_MTPROTO_FRAME_LEN,
        "invalid mock DC chunk size"
    );
    ensure!(
        config.total_bytes >= 4 && config.total_bytes.is_multiple_of(4),
        "mock DC total bytes must be a positive multiple of 4"
    );
    if let Some(rate) = config.rate_mbps {
        ensure!(rate > 0.0, "mock DC rate must be positive");
    }
    let listener = bind_mock_listener("127.0.0.1:0".parse()?)?;
    let addr = listener.local_addr()?;
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let connections = Arc::new(AtomicU64::new(0));
    let write_errors = Arc::new(AtomicU64::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let bytes_sent_c = bytes_sent.clone();
    let conns_c = connections.clone();
    let we_c = write_errors.clone();
    let active_c = active.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut peer, _)) = listener.accept().await else {
                break;
            };
            let cfg = config.clone();
            let bytes_sent = bytes_sent_c.clone();
            let conns = conns_c.clone();
            let write_errors = we_c.clone();
            let active = active_c.clone();
            tokio::spawn(async move {
                let _ = peer.set_nodelay(true);
                active.fetch_add(1, Ordering::Relaxed);
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::Relaxed);
                    }
                }
                let _guard = ActiveGuard(active);
                conns.fetch_add(1, Ordering::Relaxed);
                let mut header = [0u8; 64];
                if peer.read_exact(&mut header).await.is_err() {
                    return;
                }
                let Ok(mut dec) = AesCtr::new_from_slices(&header[8..40], &header[40..56]) else {
                    return;
                };
                let mut plain = header;
                wire::crypt(&mut dec, &mut plain);
                let reversed: Vec<u8> = header[8..56].iter().rev().copied().collect();
                let Ok(mut enc) = AesCtr::new_from_slices(&reversed[..32], &reversed[32..]) else {
                    return;
                };
                let mut len_b = [0u8; 4];
                if peer.read_exact(&mut len_b).await.is_err() {
                    return;
                }
                wire::crypt(&mut dec, &mut len_b);
                let flen = (u32::from_le_bytes(len_b) & 0x7fff_ffff) as usize;
                if !(4..=wire::MAX_MTPROTO_FRAME_LEN).contains(&flen) {
                    return;
                }
                let mut request = vec![0u8; flen];
                if peer.read_exact(&mut request).await.is_err() {
                    return;
                }
                let rate_bps = cfg
                    .rate_mbps
                    .map(|mbps| (mbps * 1_000_000.0 / 8.0).max(1.0));
                let started = Instant::now();
                let mut offset = 0u64;
                while offset < cfg.total_bytes {
                    let remaining = cfg.total_bytes - offset;
                    let n = (cfg.chunk_size as u64).min(remaining) as usize;
                    let mut payload = vec![0u8; n];
                    fill_pattern(&mut payload, offset);
                    let Ok(mut frame) = wire::encode_client_frame(KIND, &payload, &[]) else {
                        return;
                    };
                    wire::crypt(&mut enc, &mut frame);
                    if peer.write_all(&frame).await.is_err() {
                        write_errors.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    bytes_sent.fetch_add(n as u64, Ordering::Relaxed);
                    offset += n as u64;
                    if let Some(bps) = rate_bps {
                        let target = Duration::from_secs_f64(offset as f64 / bps);
                        let elapsed = started.elapsed();
                        if target > elapsed {
                            tokio::time::sleep(target - elapsed).await;
                        }
                    }
                }
                let _ = peer.shutdown().await;
            });
        }
    });
    Ok(MockDc {
        addr,
        bytes_sent,
        connections,
        write_errors,
        active,
        task,
    })
}

#[derive(Clone, Debug, Default)]
struct StreamOptions {
    expected_bytes: Option<u64>,
    duration_limit: Option<Duration>,
    shutdown_write_half: bool,
    pauses: Vec<(u64, Duration)>,
    cancel_after_bytes: Option<u64>,
    recv_buffer_bytes: Option<usize>,
    client_rate_mbps: Option<f64>,
    verify: bool,
}

impl StreamOptions {
    fn exact(bytes: u64) -> Self {
        Self {
            expected_bytes: Some(bytes),
            verify: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug)]
struct StreamResult {
    connect_ms: f64,
    handshake_ms: f64,
    ttfb_ms: Option<f64>,
    total_ms: f64,
    bytes: u64,
    expected_bytes: Option<u64>,
    frames: u64,
    integrity_ok: bool,
    completed: bool,
    cancelled: bool,
    duration_reached: bool,
    errors: Vec<String>,
    pause_events: Vec<Value>,
    recovery_after_last_pause_ms: Option<f64>,
    read_stall_count: u64,
    read_stall_ms: f64,
    client_limited_ms: f64,
    throughput_mib_s: f64,
}

impl StreamResult {
    fn to_json(&self) -> Value {
        json!({
            "connect_ms": self.connect_ms,
            "handshake_ms": self.handshake_ms,
            "ttfb_ms": self.ttfb_ms,
            "total_ms": self.total_ms,
            "bytes": self.bytes,
            "expected_bytes": self.expected_bytes,
            "frames": self.frames,
            "integrity_ok": self.integrity_ok,
            "completed": self.completed,
            "cancelled": self.cancelled,
            "duration_reached": self.duration_reached,
            "errors": self.errors,
            "pause_events": self.pause_events,
            "recovery_after_last_pause_ms": self.recovery_after_last_pause_ms,
            "read_stall_count": self.read_stall_count,
            "read_stall_ms": self.read_stall_ms,
            "client_limited_ms": self.client_limited_ms,
            "throughput_mib_s": self.throughput_mib_s,
        })
    }

    fn validate_success(&self, expected: u64) -> Result<()> {
        ensure!(self.errors.is_empty(), "stream errors: {:?}", self.errors);
        ensure!(self.integrity_ok, "stream integrity mismatch");
        ensure!(self.completed, "stream did not complete: {self:?}");
        ensure!(
            self.bytes == expected,
            "stream bytes {} != expected {expected}",
            self.bytes
        );
        Ok(())
    }
}

async fn read_one_record(stream: &mut TcpStream) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 5];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(error)
            if error.kind() == std::io::ErrorKind::UnexpectedEof
                || error.kind() == std::io::ErrorKind::ConnectionReset =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    }
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if len > MAX_RECORD_BODY {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("record too large: {len}"),
        ));
    }
    let mut body = vec![0u8; len];
    match stream.read_exact(&mut body).await {
        Ok(_) => Ok(Some((hdr[0], body))),
        Err(error)
            if error.kind() == std::io::ErrorKind::UnexpectedEof
                || error.kind() == std::io::ErrorKind::ConnectionReset =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

async fn run_stream_inner(proxy: SocketAddr, opts: StreamOptions) -> Result<StreamResult> {
    let t_tcp = Instant::now();
    let mut stream = TcpStream::connect(proxy)
        .await
        .with_context(|| format!("connect to proxy {proxy}"))?;
    stream.set_nodelay(true)?;
    if let Some(cap) = opts.recv_buffer_bytes {
        socket2::SockRef::from(&stream)
            .set_recv_buffer_size(cap)
            .with_context(|| format!("set SO_RCVBUF={cap}"))?;
    }
    let tcp_connect_ms = t_tcp.elapsed().as_secs_f64() * 1000.0;

    let t_hs = Instant::now();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (hello, _, _) =
        wire::build_client_hello(&secret(), "example.com", now, &mut rand::rngs::OsRng)?;
    timeout(HANDSHAKE_TIMEOUT, stream.write_all(&hello))
        .await
        .context("handshake write timeout")??;
    for _ in 0..3 {
        let rec = timeout(HANDSHAKE_TIMEOUT, read_one_record(&mut stream))
            .await
            .context("handshake read timeout")??;
        ensure!(rec.is_some(), "EOF during handshake flight");
    }
    let handshake_ms = t_hs.elapsed().as_secs_f64() * 1000.0;

    let t_req = Instant::now();
    let (init, mut enc, mut dec) = wire::build_client_init_with_kind(&secret(), 2, KIND)?;
    timeout(
        HANDSHAKE_TIMEOUT,
        stream.write_all(&wire::record(0x17, &init)?),
    )
    .await
    .context("request init write timeout")??;
    let mut frame = wire::encode_client_frame(KIND, &[0x41u8; REQ_LEN], &[])?;
    wire::crypt(&mut enc, &mut frame);
    timeout(
        HANDSHAKE_TIMEOUT,
        stream.write_all(&wire::record(0x17, &frame)?),
    )
    .await
    .context("request frame write timeout")??;
    if opts.shutdown_write_half {
        stream.shutdown().await?;
    }

    let deadline = opts.duration_limit.map(|d| Instant::now() + d);
    let mut plain: Vec<u8> = Vec::with_capacity(128 * 1024);
    let mut received = 0u64;
    let mut frames = 0u64;
    let mut ttfb_ms = None;
    let mut integrity_ok = true;
    let mut completed = false;
    let mut cancelled = false;
    let mut duration_reached = false;
    let mut errors = Vec::new();
    let mut pause_events = Vec::new();
    let mut pause_index = 0usize;
    let mut recovery_pending: Option<Instant> = None;
    let mut recovery_after_last_pause_ms = None;
    let mut last_record_at: Option<Instant> = None;
    let mut read_stall_count = 0u64;
    let mut read_stall_ms = 0.0f64;
    let mut client_limited_ms = 0.0f64;
    let mut first_byte = false;
    let rate_bytes_per_sec = opts
        .client_rate_mbps
        .map(|mbps| (mbps * 1_000_000.0 / 8.0).max(1.0));
    let mut loop_error: Option<String> = None;

    'read_loop: loop {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                duration_reached = true;
                break;
            }
        }
        if let Some(cancel_at) = opts.cancel_after_bytes {
            if received >= cancel_at {
                cancelled = true;
                break;
            }
        }
        if pause_index < opts.pauses.len() {
            let (at_bytes, pause_for) = opts.pauses[pause_index];
            if received >= at_bytes {
                let started = Instant::now();
                tokio::time::sleep(pause_for).await;
                let actual = started.elapsed();
                pause_events.push(json!({
                    "at_bytes": received,
                    "requested_ms": pause_for.as_millis() as u64,
                    "actual_ms": actual.as_secs_f64() * 1000.0,
                }));
                pause_index += 1;
                let resumed = Instant::now();
                recovery_pending = Some(resumed);
                last_record_at = Some(resumed);
                continue;
            }
        }
        let budget = match deadline {
            Some(dl) => {
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    duration_reached = true;
                    break;
                }
                remaining.min(READ_TIMEOUT)
            }
            None => READ_TIMEOUT,
        };
        let record = match timeout(budget, read_one_record(&mut stream)).await {
            Ok(Ok(Some(record))) => record,
            Ok(Ok(None)) => {
                if opts.expected_bytes.is_some_and(|exp| received == exp) {
                    completed = true;
                } else {
                    errors.push(format!("unexpected_eof after {received} bytes"));
                }
                break;
            }
            Ok(Err(error)) => {
                errors.push(format!("read_error: {error}"));
                break;
            }
            Err(_) => {
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    duration_reached = true;
                } else {
                    errors.push("read_timeout".into());
                    let _ = stream.shutdown().await;
                }
                break;
            }
        };
        let (kind, mut body) = record;
        if !first_byte {
            first_byte = true;
            ttfb_ms = Some(t_req.elapsed().as_secs_f64() * 1000.0);
        }
        let now = Instant::now();
        if let Some(resumed) = recovery_pending.take() {
            recovery_after_last_pause_ms = Some(resumed.elapsed().as_secs_f64() * 1000.0);
        }
        if let Some(previous) = last_record_at {
            let gap = now.saturating_duration_since(previous);
            if gap > Duration::from_millis(200) {
                read_stall_count += 1;
                read_stall_ms += gap.as_secs_f64() * 1000.0;
            }
        }
        last_record_at = Some(now);
        if kind == 0x17 {
            wire::crypt(&mut dec, &mut body);
            plain.extend_from_slice(&body);
        } else if kind != 0x15 {
            errors.push(format!("unexpected record type {kind}"));
            break;
        }
        loop {
            match wire::decode_client_frame(KIND, &mut plain) {
                Err(error) => {
                    loop_error = Some(format!("frame_decode: {error:#}"));
                    break;
                }
                Ok(None) => break,
                Ok(Some(frame)) => {
                    if opts.verify && !verify_pattern(&frame.payload, received) {
                        integrity_ok = false;
                        if !errors.iter().any(|e| e == "integrity_mismatch") {
                            errors.push("integrity_mismatch".into());
                        }
                        break;
                    }
                    received += frame.payload.len() as u64;
                    frames += 1;
                    if let Some(expected) = opts.expected_bytes {
                        if received > expected {
                            errors.push(format!("overrun {received} > {expected}"));
                            break;
                        }
                        if received == expected {
                            completed = true;
                            break 'read_loop;
                        }
                    }
                    if let Some(cancel_at) = opts.cancel_after_bytes {
                        if received >= cancel_at {
                            cancelled = true;
                            break 'read_loop;
                        }
                    }
                }
            }
        }
        if let Some(error) = loop_error.take() {
            errors.push(error);
        }
        if !errors.is_empty() {
            break;
        }
        if let Some(bps) = rate_bytes_per_sec {
            let target = Duration::from_secs_f64(received as f64 / bps);
            let elapsed = t_req.elapsed();
            if target > elapsed {
                let sleep_for = target - elapsed;
                let started = Instant::now();
                tokio::time::sleep(sleep_for).await;
                client_limited_ms += started.elapsed().as_secs_f64() * 1000.0;
                last_record_at = Some(Instant::now());
            }
        }
    }
    let total_ms = t_req.elapsed().as_secs_f64() * 1000.0;
    let throughput_mib_s = if total_ms > 0.0 {
        (received as f64 / (1024.0 * 1024.0)) / (total_ms / 1000.0)
    } else {
        0.0
    };
    let result = StreamResult {
        connect_ms: tcp_connect_ms,
        handshake_ms,
        ttfb_ms,
        total_ms,
        bytes: received,
        expected_bytes: opts.expected_bytes,
        frames,
        integrity_ok,
        completed,
        cancelled,
        duration_reached,
        errors,
        pause_events,
        recovery_after_last_pause_ms,
        read_stall_count,
        read_stall_ms,
        client_limited_ms,
        throughput_mib_s,
    };
    Ok(result)
}

async fn run_stream(proxy: SocketAddr, opts: StreamOptions) -> StreamResult {
    let expected_bytes = opts.expected_bytes;
    match run_stream_inner(proxy, opts).await {
        Ok(result) => result,
        Err(error) => StreamResult {
            connect_ms: 0.0,
            handshake_ms: 0.0,
            ttfb_ms: None,
            total_ms: 0.0,
            bytes: 0,
            expected_bytes,
            frames: 0,
            integrity_ok: false,
            completed: false,
            cancelled: false,
            duration_reached: false,
            errors: vec![format!("{error:#}")],
            pause_events: Vec::new(),
            recovery_after_last_pause_ms: None,
            read_stall_count: 0,
            read_stall_ms: 0.0,
            client_limited_ms: 0.0,
            throughput_mib_s: 0.0,
        },
    }
}

#[derive(Clone, Debug)]
struct ShapeConfig {
    rtt_ms: f64,
    jitter_ms: f64,
    rate_mbps: Option<f64>,
    pause_s2c_after_bytes: Option<(u64, Duration)>,
}

impl ShapeConfig {
    fn to_json(&self) -> Value {
        json!({
            "rtt_ms": self.rtt_ms,
            "jitter_ms": self.jitter_ms,
            "rate_mbps": self.rate_mbps,
            "pause_s2c_after_bytes": self.pause_s2c_after_bytes.map(|(bytes, d)| json!({
                "bytes": bytes,
                "duration_ms": d.as_millis() as u64,
            })),
        })
    }
}

struct ShapingProxy {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for ShapingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn next_seed(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *seed
}

async fn copy_shaped<R, W>(
    mut reader: R,
    mut writer: W,
    config: ShapeConfig,
    apply_pause: bool,
    seed: u64,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let rate_bps = config
        .rate_mbps
        .map(|mbps| (mbps * 1_000_000.0 / 8.0).max(1.0));
    let capacity = match (rate_bps, config.rtt_ms) {
        (Some(bps), rtt) if rtt > 0.0 => {
            let bdp = bps * (rtt / 1000.0);
            ((bdp / (16.0 * 1024.0)).ceil() as usize).clamp(4, 256)
        }
        (Some(_), _) => 16,
        (None, _) => 64,
    };
    let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(capacity);
    let reader_fut = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if tx.send((Instant::now(), buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    let writer_fut = async move {
        let mut last_release = Instant::now();
        let mut forwarded = 0u64;
        let mut paused = false;
        let mut rng = seed;
        while let Some((arrived, data)) = rx.recv().await {
            let jitter = if config.jitter_ms > 0.0 {
                let frac = (next_seed(&mut rng) >> 11) as f64 / (1u64 << 53) as f64;
                (frac * 2.0 - 1.0) * config.jitter_ms
            } else {
                0.0
            };
            let one_way_ms = (config.rtt_ms / 2.0 + jitter).max(0.0);
            let earliest = arrived + Duration::from_secs_f64(one_way_ms / 1000.0);
            let pacing = rate_bps
                .map(|bps| Duration::from_secs_f64(data.len() as f64 / bps))
                .unwrap_or_default();
            let release = earliest.max(last_release + pacing);
            let now = Instant::now();
            if release > now {
                sleep_until(release).await;
            }
            if apply_pause && !paused {
                if let Some((threshold, duration)) = config.pause_s2c_after_bytes {
                    if forwarded >= threshold {
                        paused = true;
                        tokio::time::sleep(duration).await;
                    }
                }
            }
            writer.write_all(&data).await?;
            forwarded += data.len() as u64;
            last_release = Instant::now();
        }
        let _ = writer.shutdown().await;
        Ok::<(), std::io::Error>(())
    };
    let (reader_result, writer_result) = tokio::join!(reader_fut, writer_fut);
    reader_result?;
    writer_result?;
    Ok(())
}

async fn spawn_shaping_proxy(target: SocketAddr, config: ShapeConfig) -> Result<ShapingProxy> {
    ensure!(
        config.rtt_ms >= 0.0 && config.jitter_ms >= 0.0,
        "invalid shape latency"
    );
    if let Some(rate) = config.rate_mbps {
        ensure!(rate > 0.0, "shape rate must be positive");
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let mut seed = 0x1234_5678_9abc_def0u64;
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            let config_c = config.clone();
            let conn_seed = next_seed(&mut seed);
            tokio::spawn(async move {
                let Ok(upstream) = TcpStream::connect(target).await else {
                    return;
                };
                let _ = client.set_nodelay(true);
                let _ = upstream.set_nodelay(true);
                let (client_r, client_w) = client.into_split();
                let (upstream_r, upstream_w) = upstream.into_split();
                let c2s = copy_shaped(
                    client_r,
                    upstream_w,
                    ShapeConfig {
                        rate_mbps: None,
                        pause_s2c_after_bytes: None,
                        ..config_c.clone()
                    },
                    false,
                    conn_seed,
                );
                let s2c = copy_shaped(
                    upstream_r,
                    client_w,
                    config_c,
                    true,
                    conn_seed.wrapping_add(1),
                );
                let _ = tokio::join!(c2s, s2c);
            });
        }
    });
    Ok(ShapingProxy { addr, task })
}

fn merge_json(mut base: Value, extra: Value) -> Value {
    if let (Some(base_obj), Some(extra_obj)) = (base.as_object_mut(), extra.as_object()) {
        for (key, value) in extra_obj {
            base_obj.insert(key.clone(), value.clone());
        }
    }
    base
}

async fn measure_proxy<F, Fut>(
    mut proxy: ProxyChild,
    base_metrics: Value,
    client_addr: SocketAddr,
    mock: Option<&MockDc>,
    run: F,
) -> Result<(Value, Value)>
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<Value>>,
{
    let pid = proxy.pid;
    let hz = detect_clock_tick_hz().0;
    let baseline = proxy.command("report_reset", "BENCH_REPORT ").await?;
    let tasks_baseline = baseline
        .get("tasks_now")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rss_before = read_proc_rss_kb(pid);
    let fds_before = read_proc_fds(pid);
    let cpu_before = read_proc_cpu_ticks(pid);
    let _ = proxy.command("alloc_reset", "BENCH_OK ").await?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_sampler = stop.clone();
    let sampler = tokio::spawn(async move {
        let mut peak_rss = 0u64;
        let mut peak_fds = 0usize;
        loop {
            peak_rss = peak_rss.max(read_proc_rss_kb(pid));
            peak_fds = peak_fds.max(read_proc_fds(pid));
            if stop_sampler.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (peak_rss, peak_fds)
    });
    let run_result = run(client_addr).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let cpu_after = read_proc_cpu_ticks(pid);
    let fds_after = read_proc_fds(pid);
    stop.store(true, Ordering::Relaxed);
    let (peak_rss, peak_fds) = sampler.await.context("media metrics sampler join")?;
    let alloc_profile = proxy.command("alloc_report", "BENCH_ALLOC ").await?;
    let report = proxy.command("report_reset", "BENCH_REPORT ").await?;
    let tasks_after = report.get("tasks_now").and_then(Value::as_u64).unwrap_or(0);
    let tasks_peak = report
        .get("tasks_peak")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let (summary, exit_ms) = proxy.shutdown().await?;
    let client_value = run_result?;
    let serve_ok = summary
        .get("serve_ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    ensure!(serve_ok, "proxy serve returned error: {summary}");
    let mock_metrics = mock
        .map(|mock| {
            json!({
                "mock_bytes_sent": mock.bytes_sent.load(Ordering::Relaxed),
                "mock_connections": mock.connections.load(Ordering::Relaxed),
                "mock_write_errors": mock.write_errors.load(Ordering::Relaxed),
                "mock_active_at_end": mock.active.load(Ordering::Relaxed),
            })
        })
        .unwrap_or_else(|| json!({}));
    let metrics = merge_json(
        merge_json(base_metrics, mock_metrics),
        json!({
            "rss_before_kb": rss_before,
            "rss_peak_kb": peak_rss,
            "rss_delta_kb": peak_rss.saturating_sub(rss_before),
            "fds_before": fds_before,
            "fds_after": fds_after,
            "fds_peak": peak_fds,
            "cpu_ms": cpu_after.saturating_sub(cpu_before) as f64 * 1000.0 / hz,
            "tasks_baseline": tasks_baseline,
            "tasks_after": tasks_after,
            "tasks_peak": tasks_peak,
            "serve_shutdown_ms": summary.get("serve_shutdown_ms").and_then(Value::as_f64).unwrap_or(0.0),
            "child_exit_ms": exit_ms,
            "alloc_profile": alloc_profile,
        }),
    );
    Ok((client_value, metrics))
}

async fn with_proxy_metrics<F, Fut>(mock: MockDc, run: F) -> Result<(Value, Value)>
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<Value>>,
{
    let proxy = ProxyChild::spawn(mock.addr, PROXY_REPLAY_ENTRIES).await?;
    let proxy_addr = proxy.addr;
    let base = json!({
        "mock_bytes_sent": mock.bytes_sent.load(Ordering::Relaxed),
        "mock_connections": mock.connections.load(Ordering::Relaxed),
        "mock_write_errors": mock.write_errors.load(Ordering::Relaxed),
        "mock_active_at_end": mock.active.load(Ordering::Relaxed),
    });
    measure_proxy(proxy, base, proxy_addr, Some(&mock), run).await
}

async fn scenario_single(
    label: &str,
    mock_config: MockDcConfig,
    opts: StreamOptions,
) -> Result<Value> {
    let expected = opts.expected_bytes.unwrap_or(0);
    let mock = spawn_mock_dc(mock_config).await?;
    let (client, server) = with_proxy_metrics(mock, |addr| async move {
        let result = run_stream(addr, opts).await;
        result.validate_success(expected)?;
        Ok(result.to_json())
    })
    .await?;
    Ok(json!({
        "scenario": label,
        "client": client,
        "server": server,
    }))
}

async fn scenario_parallel(
    label: &str,
    mock_config: MockDcConfig,
    specs: Vec<(&'static str, StreamOptions)>,
) -> Result<Value> {
    let mock = spawn_mock_dc(mock_config).await?;
    let (clients, server) = with_proxy_metrics(mock, move |addr| async move {
        let started = Instant::now();
        let mut set = tokio::task::JoinSet::new();
        for (name, opts) in specs {
            set.spawn(async move {
                let result = run_stream(addr, opts).await;
                (name, result)
            });
        }
        let mut items = Vec::new();
        while let Some(joined) = set.join_next().await {
            let (name, result) = joined.context("parallel media client join")?;
            let expected = result.expected_bytes.unwrap_or(0);
            result.validate_success(expected)?;
            items.push(json!({"client": name, "result": result.to_json()}));
        }
        let wall_ms = started.elapsed().as_secs_f64() * 1000.0;
        Ok(json!({
            "wall_ms": wall_ms,
            "clients": items,
        }))
    })
    .await?;
    Ok(json!({
        "scenario": label,
        "clients": clients,
        "server": server,
    }))
}

async fn scenario_client_cancel(label: &str, total: u64, cancel_after: u64) -> Result<Value> {
    let mock = spawn_mock_dc(MockDcConfig::new(total, None)).await?;
    let opts = StreamOptions {
        expected_bytes: Some(total),
        cancel_after_bytes: Some(cancel_after),
        verify: true,
        ..StreamOptions::default()
    };
    let (client, server) = with_proxy_metrics(mock, |addr| async move {
        let result = run_stream(addr, opts).await;
        ensure!(
            result.cancelled,
            "expected client cancellation, got {result:?}"
        );
        ensure!(
            result.errors.is_empty(),
            "unexpected errors after cancel: {:?}",
            result.errors
        );
        ensure!(result.integrity_ok, "integrity failed before cancel");
        ensure!(
            result.bytes >= cancel_after && result.bytes < total,
            "unexpected bytes after cancel: {}",
            result.bytes
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(result.to_json())
    })
    .await?;
    Ok(json!({
        "scenario": label,
        "client": client,
        "server": server,
    }))
}

async fn scenario_server_stop_active(
    label: &str,
    mock_config: MockDcConfig,
    active_clients: usize,
) -> Result<Value> {
    let total_bytes_for_clients = mock_config.total_bytes;
    let mock = spawn_mock_dc(mock_config).await?;
    let mut proxy = ProxyChild::spawn(mock.addr, PROXY_REPLAY_ENTRIES).await?;
    let addr = proxy.addr;
    let baseline_report = proxy.command("report_reset", "BENCH_REPORT ").await?;
    let tasks_baseline = baseline_report
        .get("tasks_now")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rss_before = read_proc_rss_kb(proxy.pid);
    let fds_before = read_proc_fds(proxy.pid);
    let started = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..active_clients {
        let opts = StreamOptions {
            expected_bytes: Some(total_bytes_for_clients),
            duration_limit: Some(Duration::from_secs(30)),
            verify: true,
            ..StreamOptions::default()
        };
        let started_c = started.clone();
        handles.push(tokio::spawn(async move {
            started_c.fetch_add(1, Ordering::Relaxed);
            let result = run_stream(addr, opts).await;
            (i, result)
        }));
    }
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while started.load(Ordering::Relaxed) < active_clients {
        ensure!(
            Instant::now() < wait_deadline,
            "active media clients did not start"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    let shutdown_started = Instant::now();
    let (summary, exit_ms) = proxy.shutdown().await?;
    let shutdown_wall_ms = shutdown_started.elapsed().as_secs_f64() * 1000.0;
    ensure!(
        summary
            .get("serve_ok")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "proxy shutdown returned error: {summary}"
    );
    let mut clients = Vec::new();
    for handle in handles {
        let (idx, result) = timeout(Duration::from_secs(10), handle)
            .await
            .context("active client did not finish after server shutdown")?
            .context("active client join")?;
        clients.push(json!({
            "index": idx,
            "bytes_before_close": result.bytes,
            "errors": result.errors,
            "integrity_ok": result.integrity_ok,
            "terminated": !result.completed || result.duration_reached,
        }));
    }
    let serve_shutdown_ms = summary
        .get("serve_shutdown_ms")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let tasks_after = summary
        .get("tasks_after")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok(json!({
        "scenario": label,
        "active_clients": active_clients,
        "shutdown_wall_ms": shutdown_wall_ms,
        "serve_shutdown_ms": serve_shutdown_ms,
        "child_exit_ms": exit_ms,
        "tasks_baseline": tasks_baseline,
        "tasks_after": tasks_after,
        "fds_before": fds_before,
        "rss_before_kb": rss_before,
        "clients": clients,
        "mock_write_errors": mock.write_errors.load(Ordering::Relaxed),
    }))
}

async fn scenario_soak(seconds: u64, rate_mbps: f64) -> Result<Value> {
    ensure!(seconds >= 1, "soak duration must be >= 1s");
    ensure!(rate_mbps > 0.0, "soak rate must be positive");
    let total_bytes = 1024 * GIB;
    let mock = spawn_mock_dc(MockDcConfig::new(total_bytes, Some(rate_mbps))).await?;
    let opts = StreamOptions {
        expected_bytes: None,
        duration_limit: Some(Duration::from_secs(seconds)),
        verify: true,
        ..StreamOptions::default()
    };
    let (client, server) = with_proxy_metrics(mock, |addr| async move {
        let result = run_stream(addr, opts).await;
        ensure!(
            result.duration_reached,
            "soak stream did not reach configured duration: {result:?}"
        );
        ensure!(
            result.errors.is_empty(),
            "soak stream errors: {:?}",
            result.errors
        );
        ensure!(result.integrity_ok, "soak integrity mismatch");
        ensure!(result.bytes > 0, "soak transferred zero bytes: {result:?}");
        Ok(result.to_json())
    })
    .await?;
    Ok(json!({
        "scenario": format!("continuous_soak_{seconds}s_{rate_mbps}mbps"),
        "duration_seconds": seconds,
        "configured_rate_mbps": rate_mbps,
        "client": client,
        "server": server,
    }))
}

fn network_namespace_probe() -> bool {
    std::process::Command::new("unshare")
        .args(["-n", "true"])
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

async fn scenario_bad_network(
    label: &str,
    mock_config: MockDcConfig,
    opts: StreamOptions,
    client_shape: Option<ShapeConfig>,
    upstream_shape: Option<ShapeConfig>,
) -> Result<Value> {
    let expected = opts.expected_bytes.unwrap_or(0);
    let mock = spawn_mock_dc(mock_config).await?;
    let upstream_shaper = match upstream_shape.clone() {
        Some(shape) => Some(spawn_shaping_proxy(mock.addr, shape).await?),
        None => None,
    };
    let proxy_target = upstream_shaper
        .as_ref()
        .map(|shaper| shaper.addr)
        .unwrap_or(mock.addr);
    let proxy = ProxyChild::spawn(proxy_target, PROXY_REPLAY_ENTRIES).await?;
    let client_shaper = match client_shape.clone() {
        Some(shape) => Some(spawn_shaping_proxy(proxy.addr, shape.clone()).await?),
        None => None,
    };
    let client_target = client_shaper
        .as_ref()
        .map(|shaper| shaper.addr)
        .unwrap_or(proxy.addr);
    let base = json!({
        "mock_bytes_sent": mock.bytes_sent.load(Ordering::Relaxed),
        "mock_connections": mock.connections.load(Ordering::Relaxed),
        "mock_write_errors": mock.write_errors.load(Ordering::Relaxed),
        "mock_active_at_end": mock.active.load(Ordering::Relaxed),
        "client_shape": client_shape.as_ref().map(ShapeConfig::to_json),
        "upstream_shape": upstream_shape.as_ref().map(ShapeConfig::to_json),
        "emulation": "user-space byte-stream shaper on loopback (latency, bounded BDP queue, token-bucket rate, pauses)",
        "network_namespace_available": network_namespace_probe(),
    });
    let (client, server) = measure_proxy(
        proxy,
        base,
        client_target,
        Some(&mock),
        |proxy_addr| async move {
            let result = run_stream(proxy_addr, opts).await;
            result.validate_success(expected)?;
            Ok(result.to_json())
        },
    )
    .await?;
    drop(client_shaper);
    drop(upstream_shaper);
    Ok(json!({
        "scenario": label,
        "client": client,
        "server": server,
    }))
}

async fn run_bad_network_suite() -> Result<()> {
    let mut scenarios = Vec::new();
    for rtt_ms in [20.0f64, 80.0, 150.0, 300.0] {
        let shape = ShapeConfig {
            rtt_ms,
            jitter_ms: 0.0,
            rate_mbps: Some(50.0),
            pause_s2c_after_bytes: None,
        };
        let sc = scenario_bad_network(
            &format!("rtt_{}ms_4mib_50mbps", rtt_ms as u64),
            MockDcConfig::new(4 * MIB, None),
            StreamOptions::exact(4 * MIB),
            Some(shape),
            None,
        )
        .await?;
        let ttfb = sc["client"]["ttfb_ms"].as_f64().unwrap_or(0.0);
        ensure!(
            ttfb >= rtt_ms * 0.4,
            "RTT emulation did not affect TTFB: rtt={rtt_ms} ttfb={ttfb} scenario={sc}"
        );
        eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
        scenarios.push(sc);
    }
    for (rate_mbps, size) in [
        (1.0f64, MIB),
        (5.0, 2 * MIB),
        (20.0, 5 * MIB),
        (100.0, 10 * MIB),
    ] {
        let shape = ShapeConfig {
            rtt_ms: 80.0,
            jitter_ms: 10.0,
            rate_mbps: Some(rate_mbps),
            pause_s2c_after_bytes: None,
        };
        let sc = scenario_bad_network(
            &format!(
                "rate_{}mbps_{}mib_rtt80_jitter10",
                rate_mbps as u64,
                size / MIB
            ),
            MockDcConfig::new(size, None),
            StreamOptions::exact(size),
            Some(shape),
            None,
        )
        .await?;
        eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
        scenarios.push(sc);
    }
    let jitter = ShapeConfig {
        rtt_ms: 150.0,
        jitter_ms: 40.0,
        rate_mbps: Some(20.0),
        pause_s2c_after_bytes: None,
    };
    let sc = scenario_bad_network(
        "rtt150_jitter40_rate20_limited_buffer_pause",
        MockDcConfig::new(4 * MIB, None),
        StreamOptions {
            pauses: vec![(MIB, Duration::from_millis(800))],
            recv_buffer_bytes: Some(64 * 1024),
            ..StreamOptions::exact(4 * MIB)
        },
        Some(jitter),
        None,
    )
    .await?;
    eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
    scenarios.push(sc);

    let sc = scenario_bad_network(
        "slow_upstream_5mbps_2mib",
        MockDcConfig::new(2 * MIB, None),
        StreamOptions::exact(2 * MIB),
        None,
        Some(ShapeConfig {
            rtt_ms: 40.0,
            jitter_ms: 0.0,
            rate_mbps: Some(5.0),
            pause_s2c_after_bytes: None,
        }),
    )
    .await?;
    eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
    scenarios.push(sc);

    let sc = scenario_bad_network(
        "slow_downstream_5mbps_2mib",
        MockDcConfig::new(2 * MIB, None),
        StreamOptions::exact(2 * MIB),
        Some(ShapeConfig {
            rtt_ms: 40.0,
            jitter_ms: 0.0,
            rate_mbps: Some(5.0),
            pause_s2c_after_bytes: None,
        }),
        None,
    )
    .await?;
    eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
    scenarios.push(sc);

    let sc = scenario_bad_network(
        "temporary_upstream_outage_1500ms",
        MockDcConfig::new(4 * MIB, None),
        StreamOptions::exact(4 * MIB),
        None,
        Some(ShapeConfig {
            rtt_ms: 40.0,
            jitter_ms: 0.0,
            rate_mbps: Some(20.0),
            pause_s2c_after_bytes: Some((512 * 1024, Duration::from_millis(1500))),
        }),
    )
    .await?;
    let stalls = sc["client"]["read_stall_count"].as_u64().unwrap_or(0);
    let stall_ms = sc["client"]["read_stall_ms"].as_f64().unwrap_or(0.0);
    ensure!(
        stalls >= 1 && stall_ms >= 1000.0,
        "upstream outage did not produce a measured transfer stall: {sc}"
    );
    eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
    scenarios.push(sc);

    write_suite_result(
        "bad-network",
        &scenarios,
        json!({
            "matrix": "RTT 20/80/150/300ms; rate 1/5/20/100Mbps; jitter; bounded buffers; pauses; slow upstream/downstream; temporary upstream outage",
            "network_namespace_available": network_namespace_probe(),
        }),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual bad-network emulation matrix; run scripts/run_media_bench.sh bad-network"]
async fn media_bench_bad_network() -> Result<()> {
    run_bad_network_suite().await
}

async fn write_suite_result(
    suite: &str,
    scenarios: &[Value],
    extra_environment: Value,
) -> Result<()> {
    let out = std::env::var_os("MTEVIL_MEDIA_BENCH_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/opencode/media-bench-{suite}.json")));
    if let Some(parent) = out.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let result = json!({
        "environment": {
            "suite": suite,
            "transport": "local loopback, isolated child proxy process, mock DC",
            "chunk_size": DEFAULT_CHUNK,
            "request_bytes": REQ_LEN,
            "no_public_network": true,
            "extra": extra_environment,
        },
        "scenarios": scenarios,
    });
    std::fs::write(&out, serde_json::to_string_pretty(&result)? + "\n")?;
    eprintln!("MEDIA_BENCH_WROTE {}", out.display());
    Ok(())
}

async fn run_media_suite(suite: &str) -> Result<()> {
    let mut scenarios = Vec::new();
    match suite {
        "quick" => {
            let sc = scenario_single(
                "stream_10mib",
                MockDcConfig::new(10 * MIB, None),
                StreamOptions::exact(10 * MIB),
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let sc = scenario_parallel(
                "parallel_4x10mib",
                MockDcConfig::new(10 * MIB, None),
                vec![
                    ("c1", StreamOptions::exact(10 * MIB)),
                    ("c2", StreamOptions::exact(10 * MIB)),
                    ("c3", StreamOptions::exact(10 * MIB)),
                    ("c4", StreamOptions::exact(10 * MIB)),
                ],
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let slow_opts = StreamOptions {
                client_rate_mbps: Some(16.0),
                ..StreamOptions::exact(4 * MIB)
            };
            let sc = scenario_parallel(
                "fast_and_slow_2fast_2slow",
                MockDcConfig::new(4 * MIB, None),
                vec![
                    ("fast1", StreamOptions::exact(4 * MIB)),
                    ("fast2", StreamOptions::exact(4 * MIB)),
                    ("slow1", slow_opts.clone()),
                    ("slow2", slow_opts),
                ],
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let pause_opts = StreamOptions {
                pauses: vec![(512 * 1024, Duration::from_millis(800))],
                recv_buffer_bytes: Some(64 * 1024),
                ..StreamOptions::exact(8 * MIB)
            };
            let sc = scenario_single(
                "pause_resume_limited_buffer",
                MockDcConfig::new(8 * MIB, None),
                pause_opts,
            )
            .await?;
            let recovery = sc["client"]
                .get("recovery_after_last_pause_ms")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            ensure!(recovery > 0.0, "pause recovery time was not measured");
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let fin_opts = StreamOptions {
                shutdown_write_half: true,
                ..StreamOptions::exact(10 * MIB)
            };
            let sc = scenario_single(
                "client_half_close_fin",
                MockDcConfig::new(10 * MIB, None),
                fin_opts,
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let sc = scenario_client_cancel("client_cancel_midstream", 64 * MIB, MIB).await?;
            let fds_after = sc["server"]["fds_after"].as_u64().unwrap_or(u64::MAX);
            let fds_before = sc["server"]["fds_before"].as_u64().unwrap_or(0);
            ensure!(
                fds_before <= fds_after && fds_after <= fds_before + 4,
                "FD leak after client cancel: before={fds_before} after={fds_after}"
            );
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let sc = scenario_server_stop_active(
                "server_stop_active_connections",
                MockDcConfig::new(256 * MIB, Some(64.0)),
                1,
            )
            .await?;
            ensure!(
                sc["shutdown_wall_ms"].as_f64().unwrap_or(f64::MAX) < 10_000.0,
                "shutdown exceeded bound: {sc}"
            );
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);
        }
        "standard" => {
            let sc = scenario_single(
                "stream_100mib",
                MockDcConfig::new(100 * MIB, None),
                StreamOptions::exact(100 * MIB),
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let sc = scenario_parallel(
                "parallel_4x100mib",
                MockDcConfig::new(100 * MIB, None),
                vec![
                    ("c1", StreamOptions::exact(100 * MIB)),
                    ("c2", StreamOptions::exact(100 * MIB)),
                    ("c3", StreamOptions::exact(100 * MIB)),
                    ("c4", StreamOptions::exact(100 * MIB)),
                ],
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let sc = scenario_single(
                "upstream_rate_20mib_80mbps",
                MockDcConfig::new(20 * MIB, Some(80.0)),
                StreamOptions::exact(20 * MIB),
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let slow_download = StreamOptions {
                client_rate_mbps: Some(32.0),
                ..StreamOptions::exact(10 * MIB)
            };
            let sc = scenario_single(
                "client_rate_10mib_32mbps",
                MockDcConfig::new(10 * MIB, None),
                slow_download,
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let pauses = StreamOptions {
                pauses: vec![
                    (MIB, Duration::from_millis(1000)),
                    (8 * MIB, Duration::from_millis(500)),
                ],
                recv_buffer_bytes: Some(64 * 1024),
                ..StreamOptions::exact(32 * MIB)
            };
            let sc = scenario_single(
                "multi_pause_32mib_limited_buffer",
                MockDcConfig::new(32 * MIB, None),
                pauses,
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let slow_opts = StreamOptions {
                client_rate_mbps: Some(16.0),
                ..StreamOptions::exact(4 * MIB)
            };
            let sc = scenario_parallel(
                "fast_and_slow_parallel_standard",
                MockDcConfig::new(4 * MIB, None),
                vec![
                    ("fast1", StreamOptions::exact(4 * MIB)),
                    ("fast2", StreamOptions::exact(4 * MIB)),
                    ("slow1", slow_opts.clone()),
                    ("slow2", slow_opts.clone()),
                    ("slow3", slow_opts.clone()),
                    ("slow4", slow_opts),
                ],
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);
        }
        "stress" => {
            let sc = scenario_single(
                "stream_1gib",
                MockDcConfig::new(GIB, None),
                StreamOptions::exact(GIB),
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let sc = scenario_parallel(
                "parallel_8x64mib",
                MockDcConfig::new(64 * MIB, None),
                vec![
                    ("c1", StreamOptions::exact(64 * MIB)),
                    ("c2", StreamOptions::exact(64 * MIB)),
                    ("c3", StreamOptions::exact(64 * MIB)),
                    ("c4", StreamOptions::exact(64 * MIB)),
                    ("c5", StreamOptions::exact(64 * MIB)),
                    ("c6", StreamOptions::exact(64 * MIB)),
                    ("c7", StreamOptions::exact(64 * MIB)),
                    ("c8", StreamOptions::exact(64 * MIB)),
                ],
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let slow_opts = StreamOptions {
                client_rate_mbps: Some(8.0),
                ..StreamOptions::exact(2 * MIB)
            };
            let sc = scenario_parallel(
                "parallel_4fast_8slow_2mib",
                MockDcConfig::new(2 * MIB, None),
                vec![
                    ("fast1", StreamOptions::exact(2 * MIB)),
                    ("fast2", StreamOptions::exact(2 * MIB)),
                    ("fast3", StreamOptions::exact(2 * MIB)),
                    ("fast4", StreamOptions::exact(2 * MIB)),
                    ("slow1", slow_opts.clone()),
                    ("slow2", slow_opts.clone()),
                    ("slow3", slow_opts.clone()),
                    ("slow4", slow_opts.clone()),
                    ("slow5", slow_opts.clone()),
                    ("slow6", slow_opts.clone()),
                    ("slow7", slow_opts.clone()),
                    ("slow8", slow_opts),
                ],
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let pauses = StreamOptions {
                pauses: vec![
                    (MIB, Duration::from_millis(1000)),
                    (16 * MIB, Duration::from_millis(1500)),
                    (48 * MIB, Duration::from_millis(1000)),
                ],
                recv_buffer_bytes: Some(64 * 1024),
                ..StreamOptions::exact(64 * MIB)
            };
            let sc = scenario_single(
                "pause_resume_64mib_limited_buffer",
                MockDcConfig::new(64 * MIB, None),
                pauses,
            )
            .await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let sc = scenario_client_cancel("client_cancel_64mib", 128 * MIB, 2 * MIB).await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);

            let sc = scenario_server_stop_active(
                "server_stop_active_stress_4clients",
                MockDcConfig::new(512 * MIB, Some(128.0)),
                4,
            )
            .await?;
            ensure!(
                sc["shutdown_wall_ms"].as_f64().unwrap_or(f64::MAX) < 10_000.0,
                "stress shutdown exceeded bound: {sc}"
            );
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);
        }
        "soak" => {
            let seconds = std::env::var("MTEVIL_MEDIA_SOAK_SECONDS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(600);
            let rate_mbps = std::env::var("MTEVIL_MEDIA_SOAK_RATE_MBPS")
                .ok()
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(80.0);
            let sc = scenario_soak(seconds, rate_mbps).await?;
            eprintln!("MEDIA_BENCH {}", serde_json::to_string(&sc)?);
            scenarios.push(sc);
        }
        other => bail!("unknown media benchmark suite: {other}"),
    }
    write_suite_result(suite, &scenarios, json!({})).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual media benchmark suite (quick); run scripts/run_media_bench.sh quick"]
async fn media_bench_quick() -> Result<()> {
    run_media_suite("quick").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual media benchmark suite (standard); run scripts/run_media_bench.sh standard"]
async fn media_bench_standard() -> Result<()> {
    run_media_suite("standard").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual media benchmark suite (stress); run scripts/run_media_bench.sh stress"]
async fn media_bench_stress() -> Result<()> {
    run_media_suite("stress").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual media benchmark suite (soak, default 10 minutes); run scripts/run_media_bench.sh soak"]
async fn media_bench_soak() -> Result<()> {
    run_media_suite("soak").await
}
