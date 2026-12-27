use super::*;

fn stats_test_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "mtevil-stats-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ))
}

struct SlowStatsIo {
    delay: Duration,
    calls: std::sync::atomic::AtomicUsize,
    active: std::sync::atomic::AtomicUsize,
    max_active: std::sync::atomic::AtomicUsize,
    started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    finished: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    fail: std::sync::atomic::AtomicBool,
}

impl SlowStatsIo {
    fn new(
        delay: Duration,
        started: Option<tokio::sync::oneshot::Sender<()>>,
        finished: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        Self {
            delay,
            calls: std::sync::atomic::AtomicUsize::new(0),
            active: std::sync::atomic::AtomicUsize::new(0),
            max_active: std::sync::atomic::AtomicUsize::new(0),
            started: std::sync::Mutex::new(started),
            finished: std::sync::Mutex::new(finished),
            fail: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl RuntimeStatsIo for SlowStatsIo {
    fn publish(
        &self,
        path: &std::path::Path,
        tmp: &std::path::Path,
        encoded: &[u8],
    ) -> std::io::Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        let active = self.active.fetch_add(1, SeqCst) + 1;
        self.max_active.fetch_max(active, SeqCst);
        let call = self.calls.fetch_add(1, SeqCst);
        if call == 0 {
            if let Some(tx) = self
                .started
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = tx.send(());
            }
        }
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        let result = if self.fail.load(SeqCst) {
            Err(std::io::Error::other("injected stats write failure"))
        } else {
            RealRuntimeStatsIo.publish(path, tmp, encoded)
        };
        self.active.fetch_sub(1, SeqCst);
        if call == 0 {
            if let Some(tx) = self
                .finished
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = tx.send(());
            }
        }
        result
    }
}

struct GatedStatsIo {
    started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    finished: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    active: Arc<std::sync::atomic::AtomicBool>,
}

impl RuntimeStatsIo for GatedStatsIo {
    fn publish(
        &self,
        _path: &std::path::Path,
        _tmp: &std::path::Path,
        _encoded: &[u8],
    ) -> std::io::Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        self.active.store(true, SeqCst);
        if let Some(tx) = self
            .started
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(());
        }
        let (lock, cv) = &*self.gate;
        let mut released = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*released {
            released = cv.wait(released).unwrap_or_else(|e| e.into_inner());
        }
        drop(released);
        self.active.store(false, SeqCst);
        if let Some(tx) = self
            .finished
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(());
        }
        Ok(())
    }
}

pub(crate) fn prometheus_metric_value(prometheus: &str, prefix: &str) -> Option<f64> {
    prometheus.lines().find_map(|line| {
        line.strip_prefix(prefix)
            .and_then(|rest| rest.trim().parse::<f64>().ok())
    })
}

async fn measure_local_transfer_latency() -> Result<Duration> {
    let started = Instant::now();
    let payload = vec![0x5au8; 32 * 1024];
    let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
    let sender = tokio::spawn(async move {
        writer.write_all(&payload).await?;
        writer.shutdown().await?;
        Ok::<_, std::io::Error>(())
    });
    let mut received = Vec::new();
    reader.read_to_end(&mut received).await?;
    sender.await??;
    ensure!(received.len() == 32 * 1024);
    Ok(started.elapsed())
}

#[tokio::test(flavor = "current_thread")]
async fn runtime_stats_slow_disk_does_not_stall_single_worker_timer_or_transfer() -> Result<()> {
    let dir = stats_test_dir("slow");
    std::fs::create_dir_all(&dir)?;
    let normal_path = dir.join("normal.json");
    let normal_stop = tokio::sync::oneshot::channel::<()>();
    let normal_writer = spawn_stats_writer(
        Arc::new(telemetry::Counters::default()),
        "direct",
        normal_path.clone(),
        Duration::from_millis(50),
        None,
        normal_stop.1,
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    while !normal_path.exists() {
        ensure!(Instant::now() < deadline, "initial stats file missing");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let t_normal = Instant::now();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let normal_timer = t_normal.elapsed();
    let normal_transfer = measure_local_transfer_latency().await?;
    let _ = normal_stop.0.send(());
    timeout(Duration::from_secs(1), normal_writer).await??;

    let slow_path = dir.join("slow.json");
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let slow_io = Arc::new(SlowStatsIo::new(
        Duration::from_secs(2),
        Some(started_tx),
        Some(finished_tx),
    ));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let slow_writer = spawn_stats_writer_with_io(
        Arc::new(telemetry::Counters::default()),
        "direct",
        slow_path,
        Duration::from_millis(50),
        None,
        stop_rx,
        slow_io,
    );
    timeout(Duration::from_secs(1), started_rx)
        .await
        .context("slow stats write did not start")??;
    let t_slow = Instant::now();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let slow_timer = t_slow.elapsed();
    let slow_transfer = measure_local_transfer_latency().await?;

    let stop_started = Instant::now();
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), slow_writer)
        .await
        .context("stats writer task did not stop")??;
    let shutdown_wait = stop_started.elapsed();
    let mut finished_rx = finished_rx;
    ensure!(
        matches!(
            finished_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ),
        "blocking write must still be running after bounded stop wait"
    );
    timeout(Duration::from_secs(3), finished_rx)
        .await
        .context("slow blocking write did not finish")??;
    ensure!(shutdown_wait < Duration::from_secs(1));
    ensure!(slow_timer < Duration::from_millis(500));
    ensure!(slow_transfer < Duration::from_millis(500));
    eprintln!(
        "PR4A_MEASURE normal_timer_ms={:.1} normal_transfer_ms={:.1} slow_timer_ms={:.1} slow_transfer_ms={:.1} shutdown_wait_ms={:.1}",
        normal_timer.as_secs_f64() * 1000.0,
        normal_transfer.as_secs_f64() * 1000.0,
        slow_timer.as_secs_f64() * 1000.0,
        slow_transfer.as_secs_f64() * 1000.0,
        shutdown_wait.as_secs_f64() * 1000.0
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn runtime_stats_writer_reports_missing_dir_write_failure_and_recovers() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let dir = stats_test_dir("recover");
    std::fs::create_dir_all(&dir)?;
    let missing_parent = dir.join("missing");
    let path = missing_parent.join("runtime-stats.json");
    let counters = Arc::new(telemetry::Counters::default());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let writer = spawn_stats_writer(
        counters.clone(),
        "direct",
        path.clone(),
        Duration::from_millis(20),
        None,
        stop_rx,
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while counters.runtime_stats_missing_dir.load(Relaxed) == 0 {
        ensure!(Instant::now() < deadline, "missing_dir was not recorded");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let prom = counters.render_prometheus_with_me(&[], None, None, None);
    ensure!(prometheus_metric_value(
        &prom,
        "mtevil_runtime_stats_writes_total{kind=\"missing_dir\"} "
    )
    .is_some_and(|v| v >= 1.0));
    ensure!(
        prometheus_metric_value(&prom, "mtevil_runtime_stats_last_success_age_seconds ")
            == Some(-1.0)
    );
    ensure!(
        prometheus_metric_value(
            &prom,
            "mtevil_runtime_stats_last_success_timestamp_seconds "
        ) == Some(0.0)
    );
    ensure!(!path.exists());

    std::fs::create_dir_all(&missing_parent)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !path.exists() || counters.runtime_stats_published.load(Relaxed) == 0 {
        ensure!(Instant::now() < deadline, "recovery publication missing");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let first_published = counters.runtime_stats_published.load(Relaxed);
    let first_success_ms = counters.runtime_stats_last_success_unix_ms.load(Relaxed);
    ensure!(first_success_ms > 0);
    let parsed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    ensure!(parsed["role"] == "direct");

    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::create_dir(&tmp)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while counters.runtime_stats_write_failed.load(Relaxed) == 0 {
        ensure!(Instant::now() < deadline, "write failure was not recorded");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let published_during_failure = counters.runtime_stats_published.load(Relaxed);
    ensure!(published_during_failure == first_published);
    ensure!(counters.runtime_stats_last_success_unix_ms.load(Relaxed) == first_success_ms);
    let prom = counters.render_prometheus_with_me(&[], None, None, None);
    ensure!(prometheus_metric_value(
        &prom,
        "mtevil_runtime_stats_writes_total{kind=\"write_failed\"} "
    )
    .is_some_and(|v| v >= 1.0));
    ensure!(
        prometheus_metric_value(&prom, "mtevil_runtime_stats_last_success_age_seconds ")
            .is_some_and(|v| v >= 0.0)
    );
    // The destination file stays readable and valid while publication fails.
    let parsed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    ensure!(parsed["role"] == "direct");

    counters.active.store(7, Relaxed);
    std::fs::remove_dir(&tmp)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if counters.runtime_stats_published.load(Relaxed) > published_during_failure {
            let parsed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            if parsed["active_sessions"].as_u64() == Some(7) {
                break;
            }
        }
        ensure!(
            Instant::now() < deadline,
            "disk recovery did not publish fresh snapshot"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ensure!(counters.runtime_stats_last_success_unix_ms.load(Relaxed) >= first_success_ms);
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), writer).await??;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn runtime_stats_error_logs_are_rate_limited_and_recovery_is_logged() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let mut reporter = RuntimeStatsReporter::new(counters.clone(), Duration::from_secs(60));
    let start = Instant::now();
    let mut logged = Vec::new();
    for i in 0..5 {
        if let Some(event) = reporter.record_missing_directory(start + Duration::from_secs(i)) {
            logged.push(event);
        }
    }
    ensure!(logged.len() == 1, "error log must be rate-limited");
    ensure!(matches!(
        &logged[0],
        RuntimeStatsLogEvent::Error {
            kind: "missing_dir",
            suppressed: 0,
            ..
        }
    ));
    ensure!(reporter
        .record_write_failed(start + Duration::from_secs(10), "disk".into())
        .is_none());
    let event = reporter
        .record_missing_directory(start + Duration::from_secs(61))
        .context("expected repeated error after log interval")?;
    ensure!(
        matches!(
            &event,
            RuntimeStatsLogEvent::Error {
                kind: "missing_dir",
                suppressed: 5,
                ..
            }
        ),
        "unexpected rate-limit event: {event:?}"
    );
    let event = reporter
        .record_published(start + Duration::from_secs(62), 12_345)
        .context("expected recovery event")?;
    ensure!(
        matches!(
            &event,
            RuntimeStatsLogEvent::Recovered {
                previous_kind: "missing_dir",
                suppressed: 0
            }
        ),
        "unexpected recovery event: {event:?}"
    );
    ensure!(reporter
        .record_published(start + Duration::from_secs(63), 12_346)
        .is_none());
    // Flapping error/recovery inside the log interval stays suppressed.
    ensure!(reporter
        .record_missing_directory(start + Duration::from_secs(64))
        .is_none());
    ensure!(reporter
        .record_published(start + Duration::from_secs(65), 12_347)
        .is_none());
    ensure!(counters.runtime_stats_missing_dir.load(Relaxed) == 7);
    ensure!(counters.runtime_stats_write_failed.load(Relaxed) == 1);
    ensure!(counters.runtime_stats_published.load(Relaxed) == 3);
    ensure!(counters.runtime_stats_last_success_unix_ms.load(Relaxed) == 12_347);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn runtime_stats_deadline_skips_accumulated_ticks_without_burst() {
    let start = Instant::now();
    let period = Duration::from_millis(500);
    assert_eq!(next_stats_deadline(start, start, period), start + period);
    assert_eq!(
        next_stats_deadline(start, start + Duration::from_millis(200), period),
        start + period
    );
    assert_eq!(
        next_stats_deadline(start, start + Duration::from_millis(1400), period),
        start + Duration::from_millis(1500)
    );
    assert_eq!(
        next_stats_deadline(start + period, start + Duration::from_millis(600), period),
        start + Duration::from_millis(1000)
    );
}

#[tokio::test]
async fn runtime_stats_writer_keeps_one_write_in_flight() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let dir = stats_test_dir("serialize");
    std::fs::create_dir_all(&dir)?;
    let io = Arc::new(SlowStatsIo::new(Duration::from_millis(80), None, None));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let writer = spawn_stats_writer_with_io(
        Arc::new(telemetry::Counters::default()),
        "direct",
        dir.join("runtime-stats.json"),
        Duration::from_millis(10),
        None,
        stop_rx,
        io.clone(),
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while io.calls.load(Relaxed) < 2 {
        ensure!(Instant::now() < deadline, "writer did not publish twice");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ensure!(io.max_active.load(Relaxed) == 1);
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), writer).await??;
    ensure!(io.max_active.load(Relaxed) == 1);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn runtime_stats_atomic_replace_keeps_json_readable_for_concurrent_reader() -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = stats_test_dir("reader");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("runtime-stats.json");
    let counters = telemetry::Counters::default();
    ensure!(
        write_runtime_stats_atomic(&path, &counters, "direct", None)?
            == RuntimeStatsOutcome::Published
    );
    let stop = Arc::new(AtomicBool::new(false));
    let reader_path = path.clone();
    let reader_stop = stop.clone();
    let reader = std::thread::spawn(move || -> Result<usize> {
        let mut reads = 0usize;
        while !reader_stop.load(Ordering::Relaxed) {
            let raw = std::fs::read_to_string(&reader_path)?;
            let parsed: serde_json::Value = serde_json::from_str(&raw)?;
            ensure!(parsed.get("role").is_some());
            reads += 1;
        }
        Ok(reads)
    });
    for value in 1..=300u64 {
        counters.active.store(value, Ordering::Relaxed);
        ensure!(
            write_runtime_stats_atomic(&path, &counters, "direct", None)?
                == RuntimeStatsOutcome::Published
        );
    }
    stop.store(true, Ordering::Relaxed);
    let reads = reader
        .join()
        .map_err(|_| anyhow::anyhow!("reader thread panicked"))??;
    ensure!(reads > 0);
    let parsed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    ensure!(parsed["active_sessions"].as_u64() == Some(300));
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    ensure!(!tmp.exists());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn runtime_stats_writer_shutdown_is_bounded_while_blocking_write_continues() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let dir = stats_test_dir("shutdown");
    std::fs::create_dir_all(&dir)?;
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let active = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let io = Arc::new(GatedStatsIo {
        started: std::sync::Mutex::new(Some(started_tx)),
        finished: std::sync::Mutex::new(Some(finished_tx)),
        gate: gate.clone(),
        active: active.clone(),
    });
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let writer = spawn_stats_writer_with_io(
        Arc::new(telemetry::Counters::default()),
        "direct",
        dir.join("runtime-stats.json"),
        Duration::from_millis(50),
        None,
        stop_rx,
        io,
    );
    timeout(Duration::from_secs(1), started_rx)
        .await
        .context("gated stats write did not start")??;
    let stop_started = Instant::now();
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), writer)
        .await
        .context("stats writer task did not honor bounded shutdown")??;
    let wait = stop_started.elapsed();
    ensure!(
        wait < Duration::from_secs(1),
        "shutdown wait too long: {wait:?}"
    );
    ensure!(active.load(Relaxed), "blocking write must still be running");
    let mut finished_rx = finished_rx;
    ensure!(matches!(
        finished_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    {
        let (lock, cv) = &*gate;
        let mut released = lock.lock().unwrap_or_else(|e| e.into_inner());
        *released = true;
        cv.notify_all();
    }
    timeout(Duration::from_secs(1), finished_rx)
        .await
        .context("blocking write did not finish after release")??;
    ensure!(!active.load(Relaxed));
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn runtime_stats_file_tracks_edge_and_egress_byte_counters() -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc.local_addr()?;
    let token = [0x77u8; 16];

    let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress_addr = egress_listener.local_addr()?;
    let egress_counters = Arc::new(telemetry::Counters::default());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let egress_task = tokio::spawn(serve_egress(
        egress_listener,
        Arc::new(HashMap::from([(2, dc_addr)])),
        token,
        8,
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(50),
        egress_counters.clone(),
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let mut edge_state = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut edge_state).context("unique state")?;
        sm.dcs.clear();
        sm.egress_upstreams = vec![egress_addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_token = token;
        sm.handshake = Duration::from_secs(1);
    }

    let dc_task = tokio::spawn(async move {
        let (mut peer, _) = dc.accept().await?;
        let mut header = [0u8; 64];
        peer.read_exact(&mut header).await?;
        let mut decode = AesCtr::new_from_slices(&header[8..40], &header[40..56])?;
        let mut plain = header;
        wire::crypt(&mut decode, &mut plain);
        let mut payload = vec![0; CLIENT_PAYLOAD.len()];
        peer.read_exact(&mut payload).await?;
        wire::crypt(&mut decode, &mut payload);
        assert_eq!(payload, CLIENT_PAYLOAD);
        let reversed: Vec<_> = header[8..56].iter().rev().copied().collect();
        let mut encode = AesCtr::new_from_slices(&reversed[..32], &reversed[32..])?;
        let mut reply = DC_REPLY.to_vec();
        wire::crypt(&mut encode, &mut reply);
        peer.write_all(&reply).await?;
        peer.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let (mut client, task) = proxy(edge_state.clone()).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    let mut bytes = fixture("init")?;
    bytes.extend_from_slice(&fixture("payload")?);
    client.write_all(&wire::record(0x17, &bytes)?).await?;
    client.shutdown().await?;
    let mut reply = Vec::new();
    while reply.len() < DC_REPLY.len() {
        let (kind, part) = read_record(&mut client).await?;
        assert_eq!(kind, 0x17);
        reply.extend_from_slice(&part);
    }
    assert_eq!(reply, fixture("reply")?);
    timeout(Duration::from_secs(2), task).await???;
    timeout(Duration::from_secs(2), dc_task).await???;

    let edge_snap = edge_state.counters.snapshot_json("edge");
    assert_eq!(edge_snap["completed_sessions"].as_u64(), Some(1));
    assert_eq!(edge_snap["failed_sessions"].as_u64(), Some(0));
    assert!(
        edge_snap["downstream_rx_bytes"].as_u64().unwrap_or(0) > (raw.len() + bytes.len()) as u64
    );
    assert!(edge_snap["downstream_tx_bytes"].as_u64().unwrap_or(0) > DC_REPLY.len() as u64);
    assert_eq!(
        edge_snap["upstream_tx_bytes"].as_u64(),
        Some((88 + CLIENT_PAYLOAD.len()) as u64)
    );
    assert_eq!(
        edge_snap["upstream_rx_bytes"].as_u64(),
        Some((1 + DC_REPLY.len()) as u64)
    );

    let dir = std::env::temp_dir().join(format!("mtevil-stats-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let stats_file = dir.join("runtime-stats.json");
    write_runtime_stats_atomic(&stats_file, &edge_state.counters, "edge", None)?;
    let parsed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&stats_file)?)?;
    assert_eq!(parsed["role"].as_str(), Some("edge"));
    assert_eq!(
        parsed["upstream_tx_bytes"].as_u64(),
        Some((88 + CLIENT_PAYLOAD.len()) as u64)
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = shutdown_tx.send(());
    timeout(Duration::from_secs(2), egress_task).await???;
    Ok(())
}

#[tokio::test]
async fn maintenance_preserves_live_relay_and_rejects_next_before_dc_dial() -> Result<()> {
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let token = [0x33; 16];
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let counters = Arc::new(telemetry::Counters::default());
    let server = tokio::spawn(serve_egress(
        l,
        Arc::new(HashMap::from([(2, dc.local_addr()?)])),
        token,
        8,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(1),
        counters.clone(),
        std::future::pending(),
    ));
    let dir = std::env::temp_dir().join(format!("mtevil-maint-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir)?;
    let path = dir.join("runtime-stats.json");
    let started = counters.ensure_started();
    let marker = dir.join(format!("drain-{started}"));
    let dial = || async {
        let mut c = TcpStream::connect(addr).await?;
        let preface = crate::connect::build_egress_wire_preface(&token, 2, &[0x01; 64], true)?;
        c.write_all(&preface).await?;
        let ack = c.read_u8().await?;
        Ok::<_, anyhow::Error>((c, ack))
    };
    timeout(Duration::from_secs(4), async {
        let (mut original, ack) = dial().await?;
        assert_eq!(ack, EGRESS_ACK_OK);
        let (mut peer, _) = dc.accept().await?;
        let mut header = [0; 64];
        peer.read_exact(&mut header).await?;
        std::fs::create_dir(&marker)?;
        assert_eq!(counters.admission.refresh(&path, started), (true, 1));
        assert_eq!(dial().await?.1, EGRESS_ACK_ERR);
        original.write_all(b"old").await?;
        let mut data = [0; 3];
        peer.read_exact(&mut data).await?;
        assert_eq!(&data, b"old");
        std::fs::remove_dir(&marker)?;
        assert_eq!(counters.admission.refresh(&path, started), (false, 1));
        assert_eq!(dial().await?.1, EGRESS_ACK_OK);
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    server.abort();
    std::fs::remove_dir(dir)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn inv08_panel_private_files_survive_stale_temporary_file() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = stats_test_dir("private");
    std::fs::create_dir_all(&dir)?;
    for file in ["users.json", "runtime-stats.json"] {
        let path = dir.join(file);
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        std::fs::write(&tmp, "orphan")?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
        if file == "users.json" {
            write_users_map_atomic(&path, &std::collections::BTreeMap::new())?;
        } else {
            write_runtime_stats_atomic(&path, &telemetry::Counters::default(), "direct", None)?;
        }
        let mode = path.metadata()?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{file}");
    }
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn inv06_panel_reload_errors_clear_independently_without_disclosing_input() -> Result<()> {
    let dir = stats_test_dir("reload");
    std::fs::create_dir_all(&dir)?;
    let users = dir.join("users.json");
    let policy = dir.join("traffic-policy.json");
    let cfg: Config = serde_json::from_value(json!({
        "role":"direct", "listen":"127.0.0.1:0", "users_file":users, "sni":"example.com",
        "cover":"127.0.0.1:1", "dc":["2=127.0.0.1:1"]
    }))?;
    let mut st = state("127.0.0.1:1".parse()?, "127.0.0.1:1".parse()?);
    Arc::get_mut(&mut st).context("unique state")?.counters =
        Arc::new(telemetry::Counters::with_flow(17));
    let bad = "synthetic-private-value-192.0.2.45";
    std::fs::write(&users, bad)?;
    std::fs::write(&policy, bad)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = spawn_users_reloader(st.clone(), cfg, Duration::from_millis(20), rx);
    for (access, traffic) in [(true, true), (false, true), (false, false)] {
        if !access {
            std::fs::write(&users, "{}")?;
        }
        if !traffic {
            std::fs::write(&policy, r#"{"revision":7,"ceiling":19}"#)?;
        }
        timeout(Duration::from_secs(2), async {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let snap = st.counters.snapshot_json("direct");
                assert!(!snap.to_string().contains(bad));
                if snap["access_reload_failed"] == access && snap["policy_reload_failed"] == traffic
                {
                    break;
                }
            }
        })
        .await?;
        assert_eq!(st.current_secrets().len(), usize::from(access));
        assert_eq!(
            st.counters.flow.as_ref().context("flow")?.mbps(),
            if traffic { 17 } else { 19 }
        );
    }
    let _ = tx.send(());
    task.await?;
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn inv08_panel_writer_persists_last_delta_and_reopens_without_duplication() -> Result<()> {
    let dir = stats_test_dir("panel-restart");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("runtime-stats.json");
    for pass in 1..=2 {
        let st = state("127.0.0.1:1".parse()?, "127.0.0.1:2".parse()?);
        let (stop, rx) = tokio::sync::oneshot::channel();
        let writer = spawn_stats_writer(
            crate::background::StatsSource::client(&st, true),
            "direct",
            path.clone(),
            Duration::from_secs(60),
            None,
            rx,
        );
        timeout(Duration::from_secs(3), async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        let user = st.current_access().session(0)?;
        user.received(17);
        user.sent(13);
        st.counters
            .downstream_rx_bytes
            .fetch_add(52, std::sync::atomic::Ordering::Relaxed);
        drop(user);
        ensure!(stop.send(()).is_ok());
        timeout(Duration::from_secs(3), writer).await??;
        let raw = std::fs::read_to_string(&path)?;
        ensure!(!raw.contains(&hex::encode(secret())) && !raw.contains("127.0.0.1"));
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(val["access_generation"], 1);
        assert_eq!(val["access_checked_unix_ms"], 0);
        assert_eq!(val["users"][0]["primary"], true);
        assert_eq!(val["users"][0]["bytes_24h"], json!([17 * pass, 13 * pass]));
        assert_eq!(val["users"][0]["to_client_bytes"], 13);
        assert_eq!(val["users"][0]["active"], 0);
        let mut rx = 0;
        for point in val["history"]["days"].as_array().context("missing days")? {
            rx += point[1].as_u64().context("missing total")?;
        }
        assert_eq!(rx, 52 * pass);
        std::fs::remove_file(&path)?;
    }
    std::fs::remove_dir_all(dir)?;
    Ok(())
}
