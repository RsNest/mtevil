//! Reproducible local performance bench (ignored by default):
//!   scripts/run_local_bench.sh
//! or directly:
//!   MTEVIL_BENCH_OUT=/tmp/opencode/perf-bench.json \
//!   cargo test --release -p mtevil-data-plane --locked --bin mtevil \
//!     perf_bench_local_isolated -- --ignored --nocapture --test-threads=1
//!
//! The proxied server runs in a separate child process (the same unit-test
//! executable in a child mode) so CPU, RSS, open FDs and Tokio task metrics
//! belong to the server process, while the mock DC and load clients run in the
//! parent process over loopback. All external services are local mocks.
use super::{secret, state};
use crate::{serve, wire, AesCtr};
use aes::cipher::KeyIvInit;
use anyhow::{bail, ensure, Context, Result};
use mtevil_guard::replay::{Decision, ReplayCache};
use serde_json::{json, Value};
use std::{
    io::{BufRead, Write as StdWrite},
    net::SocketAddr,
    path::PathBuf,
    process::Stdio,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, ChildStdin, Command as TokioCommand},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{timeout, Instant},
};

const KIND: wire::ClientProtoKind = wire::ClientProtoKind::Intermediate;
const REQ_LEN: usize = 32;
const RESP_LEN: usize = 64 * 1024;
const SIZES: [usize; 4] = [10, 100, 500, 1000];
const RUNS: usize = 5;
const SERVER_WORKERS: usize = 4;
const PROXY_MAX_CONNECTIONS: usize = 2048;
const REPLAY_SEED_ENTRIES: usize = 65_536;
const REPLAY_CAPACITY_MARGIN: usize = 16_000;
const SLOW_TOTAL: usize = 100;
const SLOW_CLIENTS: usize = 10;
const SLOW_DELAY_MS: u64 = 200;
const SNAPSHOT_DISTURB_INTERVAL_MS: u64 = 2;
const PRODUCTION_REPLAY_FLUSH_INTERVAL_MS: u64 = 5000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Default)]
struct Sample {
    tcp_connect_ms: f64,
    handshake_ready_ms: f64,
    ttfb_ms: f64,
    total_ms: f64,
    slow: bool,
}

#[derive(Default)]
struct Batch {
    samples: Vec<Sample>,
    wall_ms: f64,
    cpu_ms: f64,
    rss_before_kb: u64,
    peak_rss_kb: u64,
    peak_fds: usize,
    tasks_peak: usize,
}

#[derive(Default)]
struct Aggregate {
    samples: Vec<Sample>,
    wall_ms_sum: f64,
    cpu_ms_sum: f64,
    rss_before_kb_min: u64,
    peak_rss_kb: u64,
    rss_delta_kb_max: u64,
    peak_fds: usize,
    tasks_peak: usize,
    runs: usize,
    raw_runs: Vec<Value>,
}

impl Aggregate {
    fn add(&mut self, batch: Batch) {
        let rss_delta_kb = batch.peak_rss_kb.saturating_sub(batch.rss_before_kb);
        self.raw_runs.push(json!({
            "run": self.runs + 1,
            "wall_ms": batch.wall_ms,
            "cpu_ms": batch.cpu_ms,
            "rss_before_kb": batch.rss_before_kb,
            "peak_rss_kb": batch.peak_rss_kb,
            "rss_delta_kb": rss_delta_kb,
            "peak_fds": batch.peak_fds,
            "tokio_alive_tasks_peak": batch.tasks_peak,
        }));
        self.rss_before_kb_min = if self.runs == 0 {
            batch.rss_before_kb
        } else {
            self.rss_before_kb_min.min(batch.rss_before_kb)
        };
        self.rss_delta_kb_max = self.rss_delta_kb_max.max(rss_delta_kb);
        self.samples.extend(batch.samples);
        self.wall_ms_sum += batch.wall_ms;
        self.cpu_ms_sum += batch.cpu_ms;
        self.peak_rss_kb = self.peak_rss_kb.max(batch.peak_rss_kb);
        self.peak_fds = self.peak_fds.max(batch.peak_fds);
        self.tasks_peak = self.tasks_peak.max(batch.tasks_peak);
        self.runs += 1;
    }

    fn resources(&self) -> Value {
        let runs = self.runs.max(1) as f64;
        let total_mib = self.samples.len() as f64 * RESP_LEN as f64 / (1024.0 * 1024.0);
        let wall_secs = self.wall_ms_sum / 1000.0;
        json!({
            "runs": self.runs,
            "total_samples": self.samples.len(),
            "wall_ms_avg": self.wall_ms_sum / runs,
            "cpu_ms_avg": self.cpu_ms_sum / runs,
            "rss_before_kb_min": self.rss_before_kb_min,
            "peak_rss_kb": self.peak_rss_kb,
            "rss_delta_kb_max": self.rss_delta_kb_max,
            "peak_fds": self.peak_fds,
            "tokio_alive_tasks_peak": self.tasks_peak,
            "aggregate_mib_s": if wall_secs > 0.0 { total_mib / wall_secs } else { 0.0 },
            "response_bytes_total": self.samples.len() as u64 * RESP_LEN as u64,
            "raw_runs": self.raw_runs,
        })
    }
}

fn quantile(sorted: &[f64], p: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (sorted.len() * p)
        .div_ceil(100)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn dist<I: IntoIterator<Item = f64>>(values: I) -> Value {
    let mut sorted: Vec<f64> = values.into_iter().collect();
    sorted.sort_by(f64::total_cmp);
    json!({
        "p50": quantile(&sorted, 50),
        "p95": quantile(&sorted, 95),
        "p99": quantile(&sorted, 99),
    })
}

fn stats(samples: &[Sample]) -> Value {
    let mut tcp = Vec::with_capacity(samples.len());
    let mut handshake = Vec::with_capacity(samples.len());
    let mut ttfb = Vec::with_capacity(samples.len());
    let mut total = Vec::with_capacity(samples.len());
    let mut tput = Vec::with_capacity(samples.len());
    for s in samples {
        tcp.push(s.tcp_connect_ms);
        handshake.push(s.handshake_ready_ms);
        ttfb.push(s.ttfb_ms);
        total.push(s.total_ms);
        let secs = (s.total_ms / 1000.0).max(1e-9);
        tput.push(RESP_LEN as f64 / (1024.0 * 1024.0) / secs);
    }
    json!({
        "samples": samples.len(),
        "tcp_connect_ms": dist(tcp),
        "handshake_ready_ms": dist(handshake),
        "ttfb_ms": dist(ttfb),
        "total_ms": dist(total),
        "throughput_mib_s": dist(tput),
    })
}

fn merge(mut base: Value, extra: Value) -> Value {
    if let (Some(base_obj), Some(extra_obj)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            base_obj.insert(k.clone(), v.clone());
        }
    }
    base
}

fn emit(prefix: &str, value: &Value) -> Result<()> {
    println!("{prefix} {}", serde_json::to_string(value)?);
    std::io::stdout().flush()?;
    Ok(())
}

pub(super) fn read_proc_cpu_ticks(pid: u32) -> u64 {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0;
    };
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return 0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime = fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    utime.saturating_add(stime)
}

pub(super) fn read_proc_rss_kb(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

pub(super) fn read_proc_fds(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|d| d.count())
        .unwrap_or(0)
}

pub(super) fn detect_clock_tick_hz() -> (f64, &'static str) {
    let parsed = std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| *v > 0.0);
    match parsed {
        Some(hz) => (hz, "getconf CLK_TCK"),
        None => (100.0, "fallback 100"),
    }
}

pub(super) fn bind_mock_listener(addr: SocketAddr) -> Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
}

async fn spawn_mock_dc() -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = bind_mock_listener("127.0.0.1:0".parse()?)?;
    let addr = listener.local_addr()?;
    let payload = vec![0x5au8; RESP_LEN];
    let template = Arc::new(wire::encode_client_frame(KIND, &payload, &[])?);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut peer, _)) = listener.accept().await else {
                break;
            };
            let frame = template.clone();
            tokio::spawn(async move {
                let _ = peer.set_nodelay(true);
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
                if !(4..=1024 * 1024).contains(&flen) {
                    return;
                }
                let mut request = vec![0u8; flen];
                if peer.read_exact(&mut request).await.is_err() {
                    return;
                }
                let mut resp = (*frame).clone();
                wire::crypt(&mut enc, &mut resp);
                let _ = peer.write_all(&resp).await;
                let _ = peer.shutdown().await;
            });
        }
    });
    Ok((addr, task))
}

async fn bench_client(proxy: SocketAddr, slow_ms: u64) -> Result<Sample> {
    let t_tcp = Instant::now();
    let mut stream = TcpStream::connect(proxy).await?;
    stream.set_nodelay(true)?;
    let tcp_connect_ms = t_tcp.elapsed().as_secs_f64() * 1000.0;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (hello, _, _) =
        wire::build_client_hello(&secret(), "example.com", now, &mut rand::rngs::OsRng)?;
    stream.write_all(&hello).await?;
    for _ in 0..3 {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await?;
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
    }
    let handshake_ready_ms = t_tcp.elapsed().as_secs_f64() * 1000.0;
    let t_req = Instant::now();
    let (init, mut enc, mut dec) = wire::build_client_init_with_kind(&secret(), 2, KIND)?;
    stream.write_all(&wire::record(0x17, &init)?).await?;
    let payload = vec![0x41u8; REQ_LEN];
    let mut frame = wire::encode_client_frame(KIND, &payload, &[])?;
    wire::crypt(&mut enc, &mut frame);
    stream.write_all(&wire::record(0x17, &frame)?).await?;
    if slow_ms > 0 {
        tokio::time::sleep(Duration::from_millis(slow_ms)).await;
    }
    let mut plain = Vec::new();
    let mut ttfb_ms = None;
    let mut done = false;
    while !done {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await?;
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
        if ttfb_ms.is_none() {
            ttfb_ms = Some(t_req.elapsed().as_secs_f64() * 1000.0);
        }
        wire::crypt(&mut dec, &mut body);
        plain.extend_from_slice(&body);
        while let Some(f) = wire::decode_client_frame(KIND, &mut plain)? {
            ensure!(
                f.payload.len() == RESP_LEN && f.payload.iter().all(|&b| b == 0x5a),
                "unexpected mock DC response"
            );
            done = true;
        }
    }
    let total_ms = t_req.elapsed().as_secs_f64() * 1000.0;
    Ok(Sample {
        tcp_connect_ms,
        handshake_ready_ms,
        ttfb_ms: ttfb_ms.context("missing response bytes")?,
        total_ms,
        slow: slow_ms > 0,
    })
}

struct SnapshotSession {
    stop: Arc<AtomicBool>,
    holds: Arc<StdMutex<Vec<f64>>>,
    hold_task: JoinHandle<()>,
    wait_task: JoinHandle<Vec<f64>>,
}

impl SnapshotSession {
    fn start(state: Arc<crate::State>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let holds = Arc::new(StdMutex::new(Vec::new()));
        let hold_state = state.clone();
        let hold_stop = stop.clone();
        let hold_sink = holds.clone();
        let hold_task = tokio::spawn(async move {
            while !hold_stop.load(Ordering::Relaxed) {
                let guard = hold_state.replay.lock().await;
                let started = Instant::now();
                let _ = guard.dirty_snapshot();
                let elapsed_us = started.elapsed().as_secs_f64() * 1_000_000.0;
                hold_sink
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(elapsed_us);
                drop(guard);
                tokio::time::sleep(Duration::from_millis(SNAPSHOT_DISTURB_INTERVAL_MS)).await;
            }
        });
        let wait_state = state;
        let wait_stop = stop.clone();
        let wait_task = tokio::spawn(async move {
            let mut waits = Vec::new();
            while !wait_stop.load(Ordering::Relaxed) {
                let started = Instant::now();
                let guard = wait_state.replay.lock().await;
                waits.push(started.elapsed().as_secs_f64() * 1_000_000.0);
                drop(guard);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            waits
        });
        Self {
            stop,
            holds,
            hold_task,
            wait_task,
        }
    }

    async fn finish(self) -> Result<Value> {
        self.stop.store(true, Ordering::Relaxed);
        self.hold_task.await.context("snapshot hold task join")?;
        let waits = self.wait_task.await.context("snapshot wait task join")?;
        let holds = self.holds.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Ok(json!({
            "snapshot_holds": holds.len(),
            "waiter_samples": waits.len(),
            "snapshot_hold_us": dist(holds),
            "lock_wait_us": dist(waits),
            "snapshot_disturb_interval_ms": SNAPSHOT_DISTURB_INTERVAL_MS,
            "production_replay_flush_interval_ms": PRODUCTION_REPLAY_FLUSH_INTERVAL_MS,
        }))
    }
}

/// Internal child-process server used by `perf_bench_local_isolated`. It runs
/// `serve()` with the test `State` and mock DC address from environment
/// variables, reports Tokio task peaks on request, and exits when stdin closes
/// or receives `stop`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "internal child process for local benchmark; launched by perf_bench_local_isolated"]
async fn bench_proxy_child() -> Result<()> {
    if std::env::var_os("MTEVIL_BENCH_CHILD_MODE").is_none() {
        eprintln!("bench_proxy_child is launched internally by perf_bench_local_isolated");
        return Ok(());
    }
    let dc_addr: SocketAddr = std::env::var("MTEVIL_BENCH_DC")
        .context("MTEVIL_BENCH_DC")?
        .parse()
        .context("parse MTEVIL_BENCH_DC")?;
    let replay_entries: usize = std::env::var("MTEVIL_BENCH_REPLAY_ENTRIES")
        .unwrap_or_else(|_| REPLAY_SEED_ENTRIES.to_string())
        .parse()
        .context("parse MTEVIL_BENCH_REPLAY_ENTRIES")?;
    let mut st = state("127.0.0.1:1".parse()?, dc_addr);
    let replay_dir = std::env::temp_dir().join(format!(
        "mtevil-bench-child-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&replay_dir)?;
    let replay_path = replay_dir.join("replay.bin");
    let capacity = replay_entries
        .saturating_add(REPLAY_CAPACITY_MARGIN)
        .max(1024);
    let (mut cache, _) =
        ReplayCache::load_with_status(replay_path, capacity, Duration::from_secs(300));
    let now = Instant::now();
    for i in 0..replay_entries {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        ensure!(
            cache.check_and_insert(key, now) == Decision::Fresh,
            "replay seed insert failed"
        );
    }
    let idle_secs = std::env::var("MTEVIL_BENCH_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(30);
    let drain_ms = std::env::var("MTEVIL_BENCH_DRAIN_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(20);
    {
        let sm = Arc::get_mut(&mut st).context("unique bench state")?;
        sm.idle = Duration::from_secs(idle_secs);
        sm.drain = Duration::from_millis(drain_ms);
        sm.handshake = Duration::from_secs(10);
        sm.client_hello = Duration::from_secs(10);
        sm.replay = tokio::sync::Mutex::new(cache);
    }
    let listener = crate::bind_listener("127.0.0.1:0".parse()?, None)?;
    let addr = listener.local_addr()?;
    emit("BENCH_CHILD_READY", &json!({"addr": addr.to_string()}))?;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let mut stop_tx = Some(stop_tx);
    let mut server_task = tokio::spawn(serve(
        listener,
        st.clone(),
        PROXY_MAX_CONNECTIONS,
        async move {
            let _ = stop_rx.await;
        },
    ));
    let handle = tokio::runtime::Handle::current();
    let peak_tasks = Arc::new(AtomicUsize::new(handle.metrics().num_alive_tasks()));
    let sampler_stop = Arc::new(AtomicBool::new(false));
    let sampler_peak = peak_tasks.clone();
    let sampler_stop_c = sampler_stop.clone();
    let sampler_handle = handle.clone();
    let task_sampler = tokio::spawn(async move {
        while !sampler_stop_c.load(Ordering::Relaxed) {
            sampler_peak.fetch_max(
                sampler_handle.metrics().num_alive_tasks(),
                Ordering::Relaxed,
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<String>();
    let _stdin_thread = std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    if cmd_tx.send(l.trim().to_string()).is_err() {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = cmd_tx.send("eof".to_string());
    });

    let mut snapshot: Option<SnapshotSession> = None;
    let mut shutdown_started: Option<Instant> = None;
    loop {
        match cmd_rx.recv().await.as_deref() {
            Some("report_reset") => {
                let now_tasks = handle.metrics().num_alive_tasks();
                let peak = peak_tasks.swap(now_tasks, Ordering::Relaxed);
                emit(
                    "BENCH_REPORT",
                    &json!({"tasks_now": now_tasks, "tasks_peak": peak}),
                )?;
            }
            Some("alloc_reset") => {
                crate::alloc_profile::reset_and_enable();
                emit("BENCH_OK", &json!({"command": "alloc_reset"}))?;
            }
            Some("alloc_report") => {
                let profile = crate::alloc_profile::snapshot();
                emit("BENCH_ALLOC", &profile)?;
            }
            Some("snapshot-on") => {
                ensure!(snapshot.is_none(), "snapshot session already active");
                snapshot = Some(SnapshotSession::start(st.clone()));
                emit("BENCH_OK", &json!({"command": "snapshot-on"}))?;
            }
            Some("snapshot-off") => {
                let session = snapshot.take().context("snapshot session not active")?;
                let lock = session.finish().await?;
                emit("BENCH_LOCK", &lock)?;
            }
            Some("stop") | Some("eof") | None => {
                if shutdown_started.is_none() {
                    shutdown_started = Some(Instant::now());
                    if let Some(tx) = stop_tx.take() {
                        let _ = tx.send(());
                    }
                }
                break;
            }
            Some(other) => {
                emit(
                    "BENCH_ERROR",
                    &json!({"error": format!("unknown command: {other}")}),
                )?;
            }
        }
    }
    let serve_result = timeout(Duration::from_secs(30), &mut server_task)
        .await
        .context("proxy shutdown timeout")?
        .context("proxy server task join")?;
    let serve_shutdown_ms = shutdown_started
        .map(|t| t.elapsed().as_secs_f64() * 1000.0)
        .unwrap_or(0.0);
    sampler_stop.store(true, Ordering::Relaxed);
    let _ = task_sampler.await;
    let tasks_after = handle.metrics().num_alive_tasks();
    emit(
        "BENCH_SUMMARY",
        &json!({
            "serve_shutdown_ms": serve_shutdown_ms,
            "serve_ok": serve_result.is_ok(),
            "tasks_after": tasks_after,
        }),
    )?;
    let _ = std::fs::remove_dir_all(&replay_dir);
    serve_result
}

pub(super) struct ProxyChild {
    child: Child,
    stdin: ChildStdin,
    events: mpsc::UnboundedReceiver<String>,
    pub(super) pid: u32,
    pub(super) addr: SocketAddr,
    _stdout_task: JoinHandle<()>,
    _stderr_task: JoinHandle<()>,
}

async fn wait_event(events: &mut mpsc::UnboundedReceiver<String>, prefix: &str) -> Result<Value> {
    loop {
        let line = events
            .recv()
            .await
            .context("bench child event stream closed")?;
        if let Some(rest) = line.strip_prefix("BENCH_ERROR ") {
            let val: Value = serde_json::from_str(rest.trim()).unwrap_or(Value::Null);
            bail!("bench child error: {val}");
        }
        if let Some(rest) = line.strip_prefix(prefix) {
            return serde_json::from_str(rest.trim())
                .with_context(|| format!("parse bench event: {line}"));
        }
    }
}

impl ProxyChild {
    pub(super) async fn spawn(dc_addr: SocketAddr, replay_entries: usize) -> Result<Self> {
        let exe = std::env::current_exe().context("current bench test executable")?;
        let mut command = TokioCommand::new(exe);
        command
            .args([
                "--exact",
                "tests::bench::bench_proxy_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("MTEVIL_BENCH_CHILD_MODE", "1")
            .env("MTEVIL_BENCH_DC", dc_addr.to_string())
            .env("MTEVIL_BENCH_REPLAY_ENTRIES", replay_entries.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().context("spawn bench child")?;
        let pid = child.id().context("bench child pid")?;
        let stdin = child.stdin.take().context("bench child stdin")?;
        let stdout = child.stdout.take().context("bench child stdout")?;
        let stderr = child.stderr.take().context("bench child stderr")?;
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let stdout_task = tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(pos) = line.find("BENCH_") {
                    if tx.send(line[pos..].to_string()).is_err() {
                        break;
                    }
                }
            }
        });
        let stderr_task = tokio::spawn(async move {
            let mut stderr = stderr;
            let mut buf = [0u8; 8192];
            loop {
                match stderr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let ready = match timeout(
            Duration::from_secs(30),
            wait_event(&mut rx, "BENCH_CHILD_READY "),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => bail!("bench child did not become ready within 30s"),
        };
        let addr: SocketAddr = ready
            .get("addr")
            .and_then(Value::as_str)
            .context("bench child addr")?
            .parse()
            .context("parse bench child addr")?;
        Ok(Self {
            child,
            stdin,
            events: rx,
            pid,
            addr,
            _stdout_task: stdout_task,
            _stderr_task: stderr_task,
        })
    }

    pub(super) async fn command(&mut self, cmd: &str, prefix: &str) -> Result<Value> {
        self.stdin.write_all(cmd.as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        match timeout(REQUEST_TIMEOUT, wait_event(&mut self.events, prefix)).await {
            Ok(res) => res,
            Err(_) => bail!("bench child command `{cmd}` timed out"),
        }
    }

    pub(super) async fn shutdown(mut self) -> Result<(Value, f64)> {
        let started = Instant::now();
        self.stdin.write_all(b"stop\n").await?;
        self.stdin.flush().await?;
        let summary = match timeout(
            REQUEST_TIMEOUT,
            wait_event(&mut self.events, "BENCH_SUMMARY "),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => bail!("bench child shutdown summary timeout"),
        };
        let status = match timeout(Duration::from_secs(30), self.child.wait()).await {
            Ok(res) => res.context("wait bench child")?,
            Err(_) => {
                let _ = self.child.start_kill();
                bail!("bench child exit timeout");
            }
        };
        let wall_ms = started.elapsed().as_secs_f64() * 1000.0;
        ensure!(status.success(), "bench child exited with {status}");
        self._stdout_task.abort();
        self._stderr_task.abort();
        Ok((summary, wall_ms))
    }
}

async fn run_batch(
    child: &mut ProxyChild,
    n: usize,
    slow_count: usize,
    slow_ms: u64,
    clock_tick_hz: f64,
) -> Result<Batch> {
    let _ = child.command("report_reset", "BENCH_REPORT ").await?;
    let pid = child.pid;
    let proxy = child.addr;
    let stop = Arc::new(AtomicBool::new(false));
    let sampler_stop = stop.clone();
    let sampler = tokio::spawn(async move {
        let mut peak_rss = 0u64;
        let mut peak_fds = 0usize;
        loop {
            peak_rss = peak_rss.max(read_proc_rss_kb(pid));
            peak_fds = peak_fds.max(read_proc_fds(pid));
            if sampler_stop.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        (peak_rss, peak_fds)
    });
    let before = read_proc_cpu_ticks(pid);
    let rss_before_kb = read_proc_rss_kb(pid);
    let started = Instant::now();
    let mut handles = Vec::with_capacity(n);
    for i in 0..n {
        let delay = if i < slow_count { slow_ms } else { 0 };
        handles.push(tokio::spawn(async move {
            match timeout(REQUEST_TIMEOUT, bench_client(proxy, delay)).await {
                Ok(result) => result,
                Err(_) => bail!("bench client timed out"),
            }
        }));
    }
    let mut samples = Vec::with_capacity(n);
    for handle in handles {
        samples.push(handle.await.context("bench client task join")??);
    }
    let wall_ms = started.elapsed().as_secs_f64() * 1000.0;
    let after = read_proc_cpu_ticks(pid);
    stop.store(true, Ordering::Relaxed);
    let (peak_rss_kb, peak_fds) = sampler.await.context("bench sampler join")?;
    let report = child.command("report_reset", "BENCH_REPORT ").await?;
    let tasks_peak = report
        .get("tasks_peak")
        .and_then(Value::as_u64)
        .context("bench child tasks_peak")? as usize;
    let cpu_ms = after.saturating_sub(before) as f64 * 1000.0 / clock_tick_hz;
    Ok(Batch {
        samples,
        wall_ms,
        cpu_ms,
        rss_before_kb,
        peak_rss_kb,
        peak_fds,
        tasks_peak,
    })
}

async fn measure_runs(
    child: &mut ProxyChild,
    n: usize,
    slow_count: usize,
    slow_ms: u64,
    runs: usize,
    clock_tick_hz: f64,
    warmup: bool,
) -> Result<Aggregate> {
    if warmup {
        let _ = run_batch(child, n, slow_count, slow_ms, clock_tick_hz).await?;
    }
    let mut agg = Aggregate::default();
    for run in 0..runs {
        let batch = run_batch(child, n, slow_count, slow_ms, clock_tick_hz).await?;
        agg.add(batch);
        if run + 1 < runs {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    Ok(agg)
}

// A batch creates two short TCP connections for each sample. Repeated
// invocations can exhaust the host's TIME_WAIT table even with idle workers.
// Wait outside the measured interval. Never change host network settings.
fn loopback_ready(sockstat: &str, limit: usize) -> bool {
    let count = sockstat
        .lines()
        .find(|line| line.starts_with("TCP:"))
        .and_then(|line| {
            let mut words = line.split_ascii_whitespace();
            words.find(|word| *word == "tw")?;
            words.next()?.parse::<usize>().ok()
        });
    let requests = (SIZES.iter().sum::<usize>() + 3 * SLOW_TOTAL) * (RUNS + 1);
    count.is_none_or(|n| n.saturating_add(2 * requests) < limit)
}

async fn wait_for_loopback() -> Result<()> {
    let Some(limit) = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_max_tw_buckets")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
    else {
        return Ok(());
    };
    let start = Instant::now();
    while let Ok(stats) = std::fs::read_to_string("/proc/net/sockstat") {
        if loopback_ready(&stats, limit) {
            break;
        }
        ensure!(start.elapsed() < Duration::from_secs(90),
            "TIME_WAIT table has insufficient space for this benchmark. Stop other load tests and retry.");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(())
}

#[test]
fn inv10_benchmark_needs_time_wait_headroom_before_timing_starts() {
    assert!(!loopback_ready(
        "TCP: inuse 124 orphan 0 tw 131072 alloc 127 mem 400",
        131072
    ));
    assert!(loopback_ready(
        "TCP: inuse 124 orphan 0 tw 888 alloc 127 mem 400",
        131072
    ));
    assert!(loopback_ready("unknown", 131072));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual reproducible local benchmark; see scripts/run_local_bench.sh"]
async fn perf_bench_local_isolated() -> Result<()> {
    wait_for_loopback().await?;
    let (dc_addr, dc_task) = spawn_mock_dc().await?;
    let mut proxy = ProxyChild::spawn(dc_addr, REPLAY_SEED_ENTRIES).await?;
    let (clock_tick_hz, clock_tick_source) = detect_clock_tick_hz();
    let idle_fds_before = read_proc_fds(proxy.pid);
    let baseline_report = proxy.command("report_reset", "BENCH_REPORT ").await?;
    let tasks_baseline = baseline_report
        .get("tasks_now")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut scenarios = Vec::new();

    for n in SIZES {
        let agg = measure_runs(&mut proxy, n, 0, 0, RUNS, clock_tick_hz, true).await?;
        let sc = merge(
            merge(stats(&agg.samples), agg.resources()),
            json!({
                "scenario": "connections",
                "n": n,
                "runs": RUNS,
                "warmup": true,
            }),
        );
        eprintln!("PERF_BENCH {}", serde_json::to_string(&sc)?);
        scenarios.push(sc);
    }

    let agg = measure_runs(
        &mut proxy,
        SLOW_TOTAL,
        SLOW_CLIENTS,
        SLOW_DELAY_MS,
        RUNS,
        clock_tick_hz,
        true,
    )
    .await?;
    let normal: Vec<Sample> = agg.samples.iter().copied().filter(|s| !s.slow).collect();
    let slow: Vec<Sample> = agg.samples.iter().copied().filter(|s| s.slow).collect();
    let slow_sc = merge(
        merge(stats(&normal), agg.resources()),
        json!({
            "scenario": "slow_client_100_10_slow_200ms",
            "n": SLOW_TOTAL,
            "runs": RUNS,
            "warmup": true,
            "slow_clients_per_run": SLOW_CLIENTS,
            "slow_read_delay_ms": SLOW_DELAY_MS,
            "slow_client_samples": stats(&slow),
        }),
    );
    eprintln!("PERF_BENCH {}", serde_json::to_string(&slow_sc)?);
    scenarios.push(slow_sc);

    let baseline = measure_runs(&mut proxy, 100, 0, 0, RUNS, clock_tick_hz, true).await?;
    let baseline_sc = merge(
        merge(stats(&baseline.samples), baseline.resources()),
        json!({
            "scenario": "replay_baseline_100",
            "n": 100,
            "runs": RUNS,
            "warmup": true,
        }),
    );
    eprintln!("PERF_BENCH {}", serde_json::to_string(&baseline_sc)?);
    scenarios.push(baseline_sc);

    let _ = proxy.command("snapshot-on", "BENCH_OK ").await?;
    let _ = measure_runs(&mut proxy, 100, 0, 0, 1, clock_tick_hz, false).await?;
    let _ = proxy.command("snapshot-off", "BENCH_LOCK ").await?;
    let _ = proxy.command("snapshot-on", "BENCH_OK ").await?;
    let contended = measure_runs(&mut proxy, 100, 0, 0, RUNS, clock_tick_hz, false).await?;
    let lock_stats = proxy.command("snapshot-off", "BENCH_LOCK ").await?;
    let contended_sc = merge(
        merge(
            merge(stats(&contended.samples), contended.resources()),
            lock_stats,
        ),
        json!({
            "scenario": "replay_snapshot_contention_100",
            "n": 100,
            "runs": RUNS,
            "warmup": true,
        }),
    );
    eprintln!("PERF_BENCH {}", serde_json::to_string(&contended_sc)?);
    scenarios.push(contended_sc);

    let idle_fds_after = read_proc_fds(proxy.pid);
    let (summary, exit_wall_ms) = proxy.shutdown().await?;
    dc_task.abort();
    ensure!(
        summary
            .get("serve_ok")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "proxy serve reported an error: {summary}"
    );
    let serve_shutdown_ms = summary
        .get("serve_shutdown_ms")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let tasks_after = summary
        .get("tasks_after")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let out = std::env::var_os("MTEVIL_BENCH_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/opencode/perf-bench-results.json"));
    if let Some(parent) = out.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let result = json!({
        "environment": {
            "benchmark": "local isolated child process with loopback mock DC",
            "server_process": "separate child process running serve() with test State",
            "mock_external_services": ["loopback mock DC"],
            "workers": SERVER_WORKERS,
            "client_protocol": "intermediate",
            "request_bytes": REQ_LEN,
            "response_bytes": RESP_LEN,
            "sizes": SIZES,
            "runs": RUNS,
            "warmup": true,
            "quantile_method": "nearest-rank (ceil(n*p/100)-1)",
            "clock_tick_hz": clock_tick_hz,
            "clock_tick_source": clock_tick_source,
            "replay_seed_entries": REPLAY_SEED_ENTRIES,
            "replay_seed_capacity": REPLAY_SEED_ENTRIES.saturating_add(REPLAY_CAPACITY_MARGIN),
            "snapshot_disturb_interval_ms": SNAPSHOT_DISTURB_INTERVAL_MS,
            "production_replay_flush_interval_ms": PRODUCTION_REPLAY_FLUSH_INTERVAL_MS,
            "idle_fds_before": idle_fds_before,
            "idle_fds_after": idle_fds_after,
            "tasks_baseline": tasks_baseline,
            "tasks_after_shutdown": tasks_after,
            "serve_shutdown_ms": serve_shutdown_ms,
            "child_exit_after_stop_ms": exit_wall_ms,
        },
        "scenarios": scenarios,
    });
    std::fs::write(&out, serde_json::to_string_pretty(&result)? + "\n")?;
    eprintln!("PERF_BENCH_WROTE {}", out.display());
    Ok(())
}
