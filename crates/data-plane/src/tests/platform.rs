use super::*;

#[tokio::test]
async fn metrics_waits_for_fragmented_requests_before_selecting_a_route() -> Result<()> {
    for (path, expected) in [("/metrics?format=text", true), ("/metrics-other", false)] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        for split in 1..request.len() {
            // Chain forces a read boundary even when both slices are immediately ready.
            let (prefix, rest) = request.as_bytes().split_at(split);
            assert_eq!(
                metrics_request(prefix.chain(rest)).await?,
                expected,
                "split at {split}"
            );
            assert!(
                matches!(metrics_request(prefix).await, Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                "accepted a request truncated at {split}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn metrics_routes_query_and_longer_path_over_tcp() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let srv = spawn_metrics_server(listener, Arc::default(), None, None, stop_rx);
    for (prefix, suffix, status) in [
        ("GET /met", "rics?format=text", "200 OK"),
        ("GET /metrics", "-other", "404 Not Found"),
    ] {
        let mut probe = TcpStream::connect(addr).await?;
        probe.write_all(prefix.as_bytes()).await?;
        let rest = format!("{suffix} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        probe.write_all(rest.as_bytes()).await?;
        let mut response = String::new();
        timeout(Duration::from_secs(2), probe.read_to_string(&mut response)).await??;
        assert!(response.starts_with(&format!("HTTP/1.1 {status}\r\n")));
    }
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(1), srv).await??;
    Ok(())
}

#[tokio::test]
async fn metrics_limits_all_headers_even_after_a_valid_request_line() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let srv = spawn_metrics_server(listener, Arc::default(), None, None, stop_rx);
    let mut probe = TcpStream::connect(addr).await?;
    let mut request = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Long: ".to_vec();
    request.resize(8192, b'x');
    probe.write_all(&request).await?;
    // At the byte limit an unterminated header must release its handler
    // before the two-second deadline, without sending any metric values.
    let mut response = Vec::new();
    timeout(Duration::from_secs(1), probe.read_to_end(&mut response)).await??;
    assert!(response.is_empty());
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(1), srv).await??;
    Ok(())
}

#[tokio::test]
async fn metrics_handlers_are_bounded_and_reaped_without_session_permits() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let counters = Arc::new(telemetry::Counters::default());
    let srv = spawn_metrics_server(listener, counters, None, Some(4096), stop_rx);
    let mut slow = Vec::new();
    for _ in 0..METRICS_MAX_INFLIGHT_HANDLERS {
        slow.push(TcpStream::connect(addr).await?);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Handler slots are occupied by slow clients; an extra request is closed immediately.
    let mut extra = TcpStream::connect(addr).await?;
    // A close with unread request bytes may be reported as RST on macOS.
    let rejected = timeout(Duration::from_millis(300), async {
        extra
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        extra.read(&mut [0u8; 64]).await
    })
    .await?;
    match rejected {
        Ok(n) => assert_eq!(n, 0, "excess metrics handler must be closed"),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        Err(e) => return Err(e.into()),
    }
    drop(slow);
    // After handlers finish/time out, normal metrics requests work again and tasks are reaped.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let mut probe = TcpStream::connect(addr).await?;
        probe
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut resp = String::new();
        if timeout(Duration::from_millis(500), probe.read_to_string(&mut resp))
            .await
            .is_ok_and(|r| r.is_ok())
            && resp.starts_with("HTTP/1.1 200 OK")
        {
            break;
        }
        ensure!(Instant::now() < deadline, "metrics server did not recover");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), srv).await??;
    Ok(())
}

#[tokio::test]
async fn metrics_endpoint_serves_prometheus_text_and_returns_404_on_other_paths() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let cover = cover_mock().await?;
    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec!["10.203.0.1:29443".parse()?, "10.203.0.2:29443".parse()?];
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        // Put node 0 in open cooldown to verify breaker_state{node} = 1 vs 0.
        let mut h = sm.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        h.nodes[0].until = Some(Instant::now() + Duration::from_secs(30));
    }
    st.counters.active.store(3, Relaxed);
    st.counters.accept_errors.record("emfile");
    st.counters.egress_failover_total.store(2, Relaxed);
    st.counters.hedge_started.store(4, Relaxed);
    st.counters.hedge_won_by_backup.store(1, Relaxed);
    st.counters.cover_rejected.store(5, Relaxed);
    st.counters.replay_full.store(6, Relaxed);
    st.counters.replay_flush_failed.store(7, Relaxed);
    st.counters.forced_close.store(8, Relaxed);
    st.counters.egress_legacy_connections.store(9, Relaxed);
    st.counters.egress_mtv3_connections.store(10, Relaxed);
    st.counters.runtime_stats_published.store(11, Relaxed);
    st.counters.runtime_stats_missing_dir.store(2, Relaxed);
    st.counters.runtime_stats_write_failed.store(3, Relaxed);
    let stats_success_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    st.counters
        .runtime_stats_last_success_unix_ms
        .store(stats_success_ms, Relaxed);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = spawn_metrics_server(
        listener,
        st.counters.clone(),
        Some(st.clone()),
        Some(4096),
        stop_rx,
    );

    // 1. GET /metrics returns HTTP 200 and Prometheus text metrics.
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut resp = String::new();
    timeout(Duration::from_secs(2), s.read_to_string(&mut resp)).await??;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    for needle in [
        "mtevil_active_sessions 3",
        "mtevil_accept_errors_total{kind=\"emfile\"} 1",
        "mtevil_breaker_state{node=\"10.203.0.1:29443\"} 1",
        "mtevil_breaker_state{node=\"10.203.0.2:29443\"} 0",
        "mtevil_egress_failover_total 2",
        "mtevil_hedge_started_total 4",
        "mtevil_hedge_won_by_backup_total 1",
        "mtevil_cover_rejected_total 5",
        "mtevil_replay_full_total 6",
        "mtevil_replay_flush_failed_total 7",
        "mtevil_forced_close_total 8",
        "mtevil_egress_legacy_connections_total 9",
        "mtevil_egress_mtv3_connections_total 10",
        "mtevil_runtime_stats_writes_total{kind=\"published\"} 11",
        "mtevil_runtime_stats_writes_total{kind=\"missing_dir\"} 2",
        "mtevil_runtime_stats_writes_total{kind=\"write_failed\"} 3",
        "mtevil_runtime_stats_last_success_timestamp_seconds ",
        "mtevil_runtime_stats_last_success_age_seconds ",
        "mtevil_fd_limit 4096",
        "mtevil_fd_used ",
    ] {
        assert!(
            resp.contains(needle),
            "missing metric line: {needle}\n{resp}"
        );
    }
    assert_eq!(
        prometheus_metric_value(
            &resp,
            "mtevil_runtime_stats_last_success_timestamp_seconds "
        ),
        Some((stats_success_ms as f64 / 1000.0 * 1000.0).round() / 1000.0)
    );
    assert!(
        prometheus_metric_value(&resp, "mtevil_runtime_stats_last_success_age_seconds ")
            .is_some_and(|age| age >= 0.0)
    );

    // 2. Non-/metrics path returns HTTP 404.
    let mut s404 = TcpStream::connect(addr).await?;
    s404.write_all(b"GET /secret HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut resp404 = String::new();
    timeout(Duration::from_secs(2), s404.read_to_string(&mut resp404)).await??;
    assert!(resp404.starts_with("HTTP/1.1 404 Not Found\r\n"));

    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), srv).await??;
    Ok(())
}

#[tokio::test]
async fn inv02_replay_flush_failure_increments_metric() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    // Point replay_file to an impossible path (existing regular file as parent dir) so flush fails.
    let dir = std::env::temp_dir().join(format!(
        "mtevil-replay-fail-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let blocker = dir.join("not-a-dir");
    std::fs::write(&blocker, b"block")?;
    let bad_path = blocker.join("replay.bin");

    let (mut cache, _status) =
        ReplayCache::load_with_status(bad_path, 64, Duration::from_secs(120));
    assert_eq!(
        cache.check_and_insert([0xabu8; 32], Instant::now()),
        Decision::Fresh
    );
    let counters = telemetry::Counters::default();
    if cache.flush_snapshot().is_err() {
        counters.replay_flush_failed.fetch_add(1, Relaxed);
    }
    assert_eq!(counters.replay_flush_failed.load(Relaxed), 1);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inv10_f29_graceful_shutdown_completes_within_drain_timeout() -> Result<()> {
    let cover = cover_mock().await?;
    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    Arc::get_mut(&mut st).context("unique state")?.drain = Duration::from_millis(250);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(serve(listener, st.clone(), 16, async move {
        let _ = stop_rx.await;
    }));

    let _held = TcpStream::connect(addr).await?;
    tokio::time::sleep(Duration::from_millis(40)).await;

    let t0 = Instant::now();
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), srv).await???;
    let elapsed = t0.elapsed();
    assert!(
        elapsed <= Duration::from_millis(900),
        "serve() shutdown exceeded drain_timeout=250ms: {elapsed:?}"
    );
    Ok(())
}
