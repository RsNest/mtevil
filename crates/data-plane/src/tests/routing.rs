use super::*;

#[tokio::test]
async fn media_dc_negative_ids_route_to_dedicated_address_with_fallback_and_zero_dc_ping_skips_dc(
) -> Result<()> {
    let main_dc2 = TcpListener::bind("127.0.0.1:0").await?;
    let main_dc2_addr = main_dc2.local_addr()?;
    let media_dc2 = TcpListener::bind("127.0.0.1:0").await?;
    let media_dc2_addr = media_dc2.local_addr()?;
    let main_dc4 = TcpListener::bind("127.0.0.1:0").await?;
    let main_dc4_addr = main_dc4.local_addr()?;

    let mut dcs = HashMap::new();
    dcs.insert(2, main_dc2_addr);
    dcs.insert(-2, media_dc2_addr);
    dcs.insert(4, main_dc4_addr);

    // 1. lookup_dc_addr routes -2 to dedicated media DC, 2 to main DC, and -4 falls back to 4.
    assert_eq!(lookup_dc_addr(&dcs, -2), Some(media_dc2_addr));
    assert_eq!(lookup_dc_addr(&dcs, 2), Some(main_dc2_addr));
    assert_eq!(lookup_dc_addr(&dcs, -4), Some(main_dc4_addr));

    // 2. Real egress server handles dc_id=0 MTV2 health probe with EGRESS_ACK_OK WITHOUT dialing Telegram DC.
    let token = [0x55u8; 16];
    let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress_addr = egress_listener.local_addr()?;
    let counters = Arc::new(telemetry::Counters::default());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let egress_task = tokio::spawn(serve_egress(
        egress_listener,
        Arc::new(dcs),
        token,
        16,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(1),
        counters,
        async {
            let _ = stop_rx.await;
        },
    ));

    let probe = probe_egress_endpoint(egress_addr, 0, &token, Duration::from_secs(2)).await;
    assert!(probe.tcp_reachable);
    assert_eq!(probe.token_status, "accepted");
    assert!(probe.dc_reachable);

    // Verify no connection was made to main_dc2 or media_dc2 during dc_id=0 probe.
    assert!(
        timeout(Duration::from_millis(40), main_dc2.accept())
            .await
            .is_err(),
        "dc_id=0 ping must not dial Telegram DC"
    );

    let _ = stop_tx.send(());
    let _ = egress_task.await;
    Ok(())
}

#[tokio::test]
async fn allowed_sni_file_accepts_previous_and_current_sni_without_breaking_links() -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc.local_addr()?;

    let dir = std::env::temp_dir().join(format!(
        "mtevil-allowed-sni-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let sec_path = dir.join("proxy-secret");
    std::fs::write(&sec_path, format!("{}\n", hex::encode(secret())))?;
    let allowed_path = dir.join("allowed-sni.txt");
    std::fs::write(&allowed_path, "example.com\nvk.com\n")?;

    let cfg = Config {
        flow_mbps: 0,
        role: Role::Direct,
        listen: "127.0.0.1:24443".parse()?,
        secret_file: Some(sec_path),
        users_file: None,
        replay_file: None,
        sni: "ya.ru".into(),
        cover: cover.addr.to_string(),
        enable_dd: false,
        proxy_protocol: false,
        proxy_protocol_allow_from: Vec::new(),
        dc: vec![format!("2={dc_addr}")],
        egress_upstreams: Vec::new(),
        egress_strategy: EgressStrategy::RoundRobin,
        egress_token_file: None,
        egress_ws_path: None,
        egress_ws_pool_size: 4,
        egress_tls_ca_file: None,
        max_connections: 16,
        client_hello_timeout_secs: 2,
        handshake_timeout_secs: 2,
        idle_timeout_secs: 5,
        drain_timeout_secs: 1,
        fake_tls_cert_bytes: wire::DEFAULT_CERT_BYTES,
        fake_tls_cert_bytes_explicit: false,
        fake_tls_cert_jitter: 0,
        flight_shaping: false,
        client_mss: None,
        client_mss_bulk: None,
        alert_webhook_url: None,
        egress_cooldown_base_ms: config::default_egress_cooldown_base_ms(),
        egress_cooldown_max_ms: config::default_egress_cooldown_max_ms(),
        egress_probe_interval_secs: config::default_egress_probe_interval_secs(),
        egress_probe_degraded_interval_secs: config::default_egress_probe_degraded_interval_secs(),
        egress_hedge_ms: config::default_egress_hedge_ms(),
        egress_accept_legacy: config::default_egress_accept_legacy(),
        egress_mptcp: false,
        egress_use_mtv3: config::default_egress_use_mtv3(),
        egress_allow_from: Vec::new(),
        egress_max_failed_per_ip: config::default_egress_max_failed_per_ip(),
        egress_nonce_cache_capacity: None,
        dc_media_override: config::default_dc_media_override(),
        dc_probe_interval_secs: config::default_dc_probe_interval_secs(),
        cover_dns_ttl_secs: config::default_cover_dns_ttl_secs(),
        diagnostics: false,
        metrics_listen: None,
        me: config::MeConfig::default(),
    };
    assert_eq!(cfg.allowed_snis()?, "ya.ru,example.com,vk.com");

    let mut proxy_state = state(cover.addr, dc_addr);
    {
        let sm = Arc::get_mut(&mut proxy_state).context("unique state")?;
        sm.sni = "ya.ru".into();
        let secrets = sm.current_access().secrets.clone();
        let generation = sm.current_access().generation + 1;
        sm.access = crate::access::AccessStore::from_snapshot(AccessSnapshot {
            generation,
            users: sm.current_access().users.clone(),
            secrets,
            allowed_snis: Arc::new(cfg.allowed_snis()?),
        });
    }

    // Client connecting with old SNI "example.com" still authenticates even though primary sni is "ya.ru".
    let (mut client, task) = proxy(proxy_state.clone()).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    client.shutdown().await?;
    assert!(timeout(Duration::from_secs(1), task).await??.is_err());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn dc_candidates_fail_over_when_first_candidate_unreachable() -> Result<()> {
    let dead_addr = closed_port().await?;
    let live_dc = TcpListener::bind("127.0.0.1:0").await?;
    let live_addr = live_dc.local_addr()?;

    let dc_task = tokio::spawn(async move {
        let (_peer, _) = live_dc.accept().await?;
        Ok::<_, anyhow::Error>(())
    });

    let counters = telemetry::Counters::default();
    let stream =
        connect_dc_candidates(&[dead_addr, live_addr], Duration::from_secs(2), &counters).await?;
    assert_eq!(
        counters
            .dc_backup_won
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(stream.peer_addr()?, live_addr);
    timeout(Duration::from_secs(1), dc_task).await???;

    let mut std_dcs = HashMap::new();
    std_dcs.insert(2, SocketAddr::from(([149, 154, 167, 51], 443)));
    std_dcs.insert(4, SocketAddr::from(([149, 154, 167, 91], 443)));
    let c_neg2_0 = lookup_dc_candidates(&std_dcs, -2, 0);
    let c_neg2_1 = lookup_dc_candidates(&std_dcs, -2, 1);
    assert_eq!(c_neg2_0.len(), 3);
    assert_eq!(c_neg2_0[0], SocketAddr::from(([149, 154, 167, 151], 443)));
    assert_eq!(c_neg2_1[0], SocketAddr::from(([149, 154, 167, 220], 443)));
    let c_pos2 = lookup_dc_candidates(&std_dcs, 2, 0);
    assert_eq!(
        c_pos2,
        vec![
            SocketAddr::from(([149, 154, 167, 51], 443)),
            SocketAddr::from(([149, 154, 167, 220], 443)),
        ]
    );
    Ok(())
}

struct FaultInjectingAcceptor {
    inner: TcpListener,
    injected: std::collections::VecDeque<std::io::Error>,
}

impl Acceptor for FaultInjectingAcceptor {
    async fn accept_conn(&mut self) -> std::io::Result<(TcpStream, SocketAddr)> {
        if let Some(err) = self.injected.pop_front() {
            return Err(err);
        }
        self.inner.accept().await
    }
}

#[tokio::test(start_paused = true)]
async fn metrics_accept_backoff_is_interruptible_on_shutdown() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let acceptor = FaultInjectingAcceptor {
        inner: TcpListener::bind("127.0.0.1:0").await?,
        injected: [24, 24, 24].map(std::io::Error::from_raw_os_error).into(),
    };
    let counters = Arc::new(telemetry::Counters::default());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let srv = spawn_metrics_server(acceptor, counters.clone(), None, None, stop_rx);
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(counters.accept_errors.emfile.load(Relaxed), 1);
    tokio::time::sleep(Duration::from_millis(18)).await;
    assert_eq!(counters.accept_errors.emfile.load(Relaxed), 2);
    let start = Instant::now();
    let _ = stop_tx.send(());
    timeout(Duration::from_millis(5), srv).await??;
    assert_eq!(Instant::now(), start, "shutdown waited for backoff");
    assert_eq!(counters.accept_errors.emfile.load(Relaxed), 2);
    Ok(())
}

#[tokio::test]
async fn metrics_listener_stops_on_fatal_accept() -> Result<()> {
    let acceptor = FaultInjectingAcceptor {
        inner: TcpListener::bind("127.0.0.1:0").await?,
        injected: [std::io::Error::from_raw_os_error(9)].into(), // EBADF
    };
    let counters = Arc::new(telemetry::Counters::default());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let srv = spawn_metrics_server(acceptor, counters.clone(), None, None, stop_rx);
    timeout(Duration::from_secs(1), srv).await??;
    assert!(stop_tx.is_closed());
    assert_eq!(
        counters
            .accept_errors
            .fatal
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    Ok(())
}

#[test]
fn metrics_fatal_event_identifies_the_listener_without_request_data() -> Result<()> {
    // Capture the real structured stderr stream without redirecting concurrent tests.
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "tests::routing::metrics_listener_stops_on_fatal_accept",
            "--nocapture",
        ])
        .output()?;
    ensure!(output.status.success(), "fatal accept test failed");
    let events: Vec<_> = String::from_utf8(output.stderr)?
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["event"] == "metrics_listener_stopped")
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["session_id"], 0);
    assert_eq!(
        events[0]["details"],
        serde_json::json!({"reason":"fatal_accept"})
    );
    Ok(())
}

#[tokio::test]
async fn metrics_accept_recovers_after_resource_errors() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let acceptor = FaultInjectingAcceptor {
        inner: listener,
        injected: [24, 23].map(std::io::Error::from_raw_os_error).into(),
    };
    let counters = Arc::new(telemetry::Counters::default());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let srv = spawn_metrics_server(acceptor, counters, None, None, stop_rx);
    let mut probe = TcpStream::connect(addr).await?;
    probe
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut response = String::new();
    timeout(Duration::from_secs(2), probe.read_to_string(&mut response)).await??;
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.contains("mtevil_accept_errors_total{kind=\"emfile\"} 1"));
    assert!(response.contains("mtevil_accept_errors_total{kind=\"enfile\"} 1"));
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(1), srv).await??;
    Ok(())
}

#[tokio::test]
async fn accept_loop_survives_emfile_and_econnaborted_bursts_and_shuts_down_cleanly() -> Result<()>
{
    use std::collections::VecDeque;
    use std::sync::atomic::Ordering::Relaxed;

    // 1. Direct/Edge serve() survives a series of EMFILE, ENFILE, ENOBUFS, ENOMEM, and ECONNABORTED
    let mut cover = cover_mock().await?;
    let proxy_state = state(cover.addr, closed_port().await?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;

    let mut injected = VecDeque::new();
    injected.push_back(std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "peer aborted before accept",
    ));
    injected.push_back(std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        "peer reset",
    ));
    injected.push_back(std::io::Error::new(
        std::io::ErrorKind::Interrupted,
        "eintr",
    ));
    injected.push_back(std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        "eagain",
    ));
    // Burst of 3 EMFILE + 1 ENFILE + 1 ENOBUFS + 1 ENOMEM
    injected.push_back(std::io::Error::from_raw_os_error(24)); // EMFILE
    injected.push_back(std::io::Error::from_raw_os_error(24)); // EMFILE
    injected.push_back(std::io::Error::from_raw_os_error(24)); // EMFILE
    injected.push_back(std::io::Error::from_raw_os_error(23)); // ENFILE
    injected.push_back(std::io::Error::from_raw_os_error(105)); // ENOBUFS
    injected.push_back(std::io::Error::from_raw_os_error(12)); // ENOMEM

    let acceptor = FaultInjectingAcceptor {
        inner: listener,
        injected,
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_state = proxy_state.clone();
    let srv_task = tokio::spawn(serve(acceptor, srv_state, 8, async move {
        let _ = stop_rx.await;
    }));

    // Real client connection must succeed after the error burst is absorbed!
    let mut client = TcpStream::connect(proxy_addr).await?;
    client.write_all(b"GET / HTTP/1.1\r\n\r\n").await?;
    client.shutdown().await?;
    let mut reply = Vec::new();
    timeout(Duration::from_secs(2), client.read_to_end(&mut reply)).await??;
    assert_eq!(reply, COVER_REPLY);
    let _ = timeout(Duration::from_secs(1), cover.received.recv()).await?;

    // Verify per-kind accept_errors counters recorded every injected error.
    let ae = &proxy_state.counters.accept_errors;
    assert_eq!(ae.connection_aborted.load(Relaxed), 1);
    assert_eq!(ae.connection_reset.load(Relaxed), 1);
    assert_eq!(ae.interrupted.load(Relaxed), 1);
    assert_eq!(ae.would_block.load(Relaxed), 1);
    assert_eq!(ae.emfile.load(Relaxed), 3);
    assert_eq!(ae.enfile.load(Relaxed), 1);
    assert_eq!(ae.enobufs.load(Relaxed), 1);
    assert_eq!(ae.enomem.load(Relaxed), 1);
    assert_eq!(ae.fatal.load(Relaxed), 0);
    assert_eq!(ae.total(), 10);

    // Shutdown still works cleanly.
    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), srv_task).await???;

    // 2. serve_egress() also survives EMFILE + ECONNABORTED and continues serving MTV2 health probes.
    let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress_addr = egress_listener.local_addr()?;
    let egress_counters = Arc::new(telemetry::Counters::default());
    let token = [0x42u8; 16];
    let mut eg_injected = VecDeque::new();
    eg_injected.push_back(std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "aborted",
    ));
    eg_injected.push_back(std::io::Error::from_raw_os_error(24)); // EMFILE
    let eg_acceptor = FaultInjectingAcceptor {
        inner: egress_listener,
        injected: eg_injected,
    };
    let (eg_stop_tx, eg_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let eg_task = tokio::spawn(serve_egress(
        eg_acceptor,
        Arc::new(HashMap::from([(2, closed_port().await?)])),
        token,
        8,
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(50),
        egress_counters.clone(),
        async move {
            let _ = eg_stop_rx.await;
        },
    ));

    let probe = probe_egress_endpoint(egress_addr, 0, &token, Duration::from_secs(2)).await;
    assert!(probe.dc_reachable);
    assert_eq!(egress_counters.accept_errors.emfile.load(Relaxed), 1);
    assert_eq!(
        egress_counters
            .accept_errors
            .connection_aborted
            .load(Relaxed),
        1
    );
    let _ = eg_stop_tx.send(());
    timeout(Duration::from_secs(2), eg_task).await???;

    // 3. Fatal error (EBADF = 9) terminates the listener with Err and increments fatal counter.
    let fatal_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fatal_state = state(cover.addr, closed_port().await?);
    let mut fatal_injected = VecDeque::new();
    fatal_injected.push_back(std::io::Error::from_raw_os_error(9)); // EBADF
    let fatal_acceptor = FaultInjectingAcceptor {
        inner: fatal_listener,
        injected: fatal_injected,
    };
    let res = serve(
        fatal_acceptor,
        fatal_state.clone(),
        4,
        std::future::pending(),
    )
    .await;
    assert!(res.is_err());
    assert_eq!(fatal_state.counters.accept_errors.fatal.load(Relaxed), 1);
    Ok(())
}

#[test]
fn fd_budget_clamps_effective_max_connections_and_fails_fast_below_16() -> Result<()> {
    let sample_proc_limits = "\
Limit                     Soft Limit           Hard Limit           Units     
Max cpu time              unlimited            unlimited            seconds   
Max open files            4096                 4096                 files     
Max processes             128                  128                  processes 
";
    assert_eq!(
        parse_proc_self_limits_nofile(sample_proc_limits),
        Some(4096)
    );
    let unlimited_limits =
        "Max open files            unlimited            unlimited            files\n";
    assert_eq!(
        parse_proc_self_limits_nofile(unlimited_limits),
        Some(usize::MAX)
    );

    // configured 4096 with nofile 4096 -> (4096 - 128) / 2 = 1984
    assert_eq!(compute_effective_max_connections(4096, Some(4096))?, 1984);
    // configured 256 with nofile 4096 -> min(256, 1984) = 256
    assert_eq!(compute_effective_max_connections(256, Some(4096))?, 256);
    // configured 4096 with nofile 8704 (4096*2 + 512) -> min(4096, (8704-128)/2=4288) = 4096
    assert_eq!(compute_effective_max_connections(4096, Some(8704))?, 4096);
    // Boundary: nofile = 160 -> (160 - 128) / 2 = 16 -> ok
    assert_eq!(compute_effective_max_connections(256, Some(160))?, 16);
    // Below 16: nofile = 159 -> (159 - 128) / 2 = 15 -> fail-fast Err
    assert!(compute_effective_max_connections(256, Some(159)).is_err());
    // Configured < 16 -> fail-fast Err
    assert!(compute_effective_max_connections(15, Some(4096)).is_err());
    assert!(compute_effective_max_connections(15, None).is_err());
    let plain: Config = serde_json::from_value(json!({
        "secret_file": "secret", "sni": "example.com", "cover": "example.com:443",
        "dc": ["2=149.154.167.51:443"]
    }))?;
    assert_eq!(configured_fd_reserve(&plain), MIN_FD_RESERVE);
    assert_eq!(
        compute_effective_max_connections_with_reserve(
            256,
            Some(160),
            configured_fd_reserve(&plain)
        )?,
        16
    );
    let heavy: Config = serde_json::from_value(json!({
        "role": "edge", "secret_file": "secret", "sni": "example.com",
        "cover": "example.com:443",
        "egress_upstreams": ["ws://a.example/ws/x", "ws://b.example/ws/y"],
        "egress_ws_pool_size": 64,
        "metrics_listen": "127.0.0.1:9108",
        "me": {"enabled": true, "pool_size": 16}
    }))?;
    let reserve = configured_fd_reserve(&heavy);
    assert!(reserve > MIN_FD_RESERVE, "reserve={reserve}");
    assert_eq!(
        compute_effective_max_connections_with_reserve(4096, Some(reserve + 200), reserve)?,
        100
    );
    assert!(
        compute_effective_max_connections_with_reserve(256, Some(reserve + 30), reserve).is_err()
    );
    Ok(())
}
