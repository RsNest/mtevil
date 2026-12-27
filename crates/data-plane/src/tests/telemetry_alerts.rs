use super::*;

#[test]
fn owner_alerts_distinguish_missing_measurements_from_healthy() {
    let snapshot = telemetry::Counters::default().snapshot_json("direct");
    for key in [
        "disk_low",
        "certificate_expiring",
        "certificate_unavailable",
        "clock_jump",
    ] {
        assert!(snapshot.get(key).is_some_and(serde_json::Value::is_null));
    }
}

#[tokio::test]
async fn probe_telegram_e2e_verifies_handshake_and_res_pq_reply() -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc.local_addr()?;

    // Mock Telegram DC responding to req_pq_multi#be7e8ef1 with resPQ#05162463 echoing nonce.
    let dc_task = tokio::spawn(async move {
        let (mut peer, _) = dc.accept().await?;
        let mut header = [0u8; 64];
        peer.read_exact(&mut header).await?;
        let mut decode = AesCtr::new_from_slices(&header[8..40], &header[40..56])?;
        let mut plain = header;
        wire::crypt(&mut decode, &mut plain);
        let mut len_buf = [0u8; 4];
        peer.read_exact(&mut len_buf).await?;
        wire::crypt(&mut decode, &mut len_buf);
        let req_len = (u32::from_le_bytes(len_buf) & 0x7fff_ffff) as usize;
        assert_eq!(req_len, 40);
        let mut req_payload = vec![0u8; req_len];
        peer.read_exact(&mut req_payload).await?;
        wire::crypt(&mut decode, &mut req_payload);
        assert_eq!(&req_payload[20..24], &[0xf1, 0x8e, 0x7e, 0xbe]);
        let nonce: [u8; 16] = req_payload[24..40].try_into()?;

        let reversed: Vec<_> = header[8..56].iter().rev().copied().collect();
        let mut encode = AesCtr::new_from_slices(&reversed[..32], &reversed[32..])?;
        let mut resp = Vec::with_capacity(44);
        resp.extend_from_slice(&40u32.to_le_bytes());
        resp.extend_from_slice(&0u64.to_le_bytes()); // auth_key_id = 0
        resp.extend_from_slice(&1u64.to_le_bytes()); // msg_id
        resp.extend_from_slice(&20u32.to_le_bytes()); // msg_len
        resp.extend_from_slice(&[0x63, 0x24, 0x16, 0x05]); // resPQ#05162463
        resp.extend_from_slice(&nonce);
        wire::crypt(&mut encode, &mut resp);
        peer.write_all(&resp).await?;
        peer.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let proxy_state = state(cover.addr, dc_addr);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(serve(listener, proxy_state, 8, async move {
        let _ = stop_rx.await;
    }));

    let dir = std::env::temp_dir().join(format!(
        "mtevil-probe-e2e-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let sec_path = dir.join("proxy-secret");
    std::fs::write(&sec_path, format!("{}\n", hex::encode(secret())))?;

    let cfg = Config {
        flow_mbps: 0,
        role: Role::Direct,
        listen: proxy_addr,
        secret_file: Some(sec_path),
        users_file: None,
        replay_file: None,
        sni: "example.com".into(),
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

    let rtt_ms = probe_telegram_e2e(&cfg, proxy_addr, 2, Duration::from_secs(3)).await?;
    assert!(rtt_ms < 3000);

    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), srv_task).await???;
    timeout(Duration::from_secs(2), dc_task).await???;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn alert_webhook_requires_a_success_response() -> Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/alerts", listener.local_addr()?);
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        for status in ["503 Unavailable", "204 No Content"] {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                    break;
                }
            }
            let mut body = [0; 2];
            reader.read_exact(&mut body)?;
            assert_eq!(&body, b"{}");
            write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n")?;
        }
        Ok(())
    });
    assert!(send_http_alert_webhook(&url, "{}").is_err());
    send_http_alert_webhook(&url, "{}")?;
    server
        .join()
        .map_err(|_| anyhow::anyhow!("webhook server panicked"))??;
    Ok(())
}

#[tokio::test]
async fn background_egress_alerts_without_client_traffic() -> Result<()> {
    let primary = TcpListener::bind("127.0.0.1:0").await?;
    let primary_addr = primary.local_addr()?;
    let backup = TcpListener::bind("127.0.0.1:0").await?;
    let backup_addr = backup.local_addr()?;
    let primary_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = primary_up.clone();
    let primary_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = primary.accept().await {
            let mut preface = [0; 88];
            if stream.read_exact(&mut preface).await.is_ok() {
                let ack = if flag.load(std::sync::atomic::Ordering::Relaxed) {
                    EGRESS_ACK_OK
                } else {
                    EGRESS_ACK_ERR
                };
                let _ = stream.write_all(&[ack]).await;
            }
        }
    });
    let backup_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = backup.accept().await {
            let mut preface = [0; 88];
            if stream.read_exact(&mut preface).await.is_ok() {
                let _ = stream.write_all(&[EGRESS_ACK_OK]).await;
            }
        }
    });

    let mut cfg = state(primary_addr, backup_addr);
    let inner = Arc::get_mut(&mut cfg).context("unique state")?;
    inner.egress_upstreams = vec![primary_addr.into(), backup_addr.into()];
    inner.egress_strategy = EgressStrategy::Ordered;
    inner.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
    let monitor = tokio::spawn(monitor_edge_egress(cfg.clone(), Duration::from_millis(25)));

    let wait_for_route = |expected| {
        let cfg = cfg.clone();
        async move {
            timeout(Duration::from_secs(2), async {
                loop {
                    if cfg
                        .egress_health
                        .lock()
                        .map(|health| health.route_state)
                        .ok()
                        == Some(expected)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
        }
    };
    wait_for_route(EdgeRouteState::FailoverBackup(1)).await?;
    {
        let health = cfg.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        assert!(health.nodes[0].until.is_none());
        assert!(!health.node_failed[0]);
        assert!(health
            .dc_slots
            .get(&(0, 2))
            .is_some_and(|s| s.until.is_some()));
        assert!(health
            .dc_slots
            .get(&(0, 4))
            .is_some_and(|s| s.until.is_some()));
    }
    primary_up.store(true, std::sync::atomic::Ordering::Relaxed);
    wait_for_route(EdgeRouteState::PrimaryOk).await?;

    for task in [monitor, primary_task, backup_task] {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn edge_route_alerts_emit_once_per_state_transition() -> Result<()> {
    let cover = cover_mock().await?;
    let token = [0x99u8; 16];

    let primary_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backup_up = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let make_egress = |flag: Arc<std::sync::atomic::AtomicBool>| async move {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                if !flag.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = s.shutdown().await;
                    continue;
                }
                tokio::spawn(async move {
                    let mut buf = [0u8; 88];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                    }
                });
            }
        });
        Ok::<_, anyhow::Error>((addr, task))
    };

    let (primary_addr, p_task) = make_egress(primary_up.clone()).await?;
    let (backup_addr, b_task) = make_egress(backup_up.clone()).await?;

    let dir = std::env::temp_dir().join(format!(
        "mtevil-edge-alerts-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let alerts_path = dir.join("edge-alerts.jsonl");

    let mut cfg = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut cfg).context("unique state")?;
        sm.dcs.clear();
        sm.egress_upstreams = vec![primary_addr.into(), backup_addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_token = token;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_cooldown = Duration::from_millis(80);
        sm.egress_cooldown_max = Duration::from_millis(160);
        sm.handshake = Duration::from_secs(2);
        sm.alerts_file = Some(alerts_path.clone());
    }

    let hdr = [0u8; 64];
    // 1. Primary down, backup up -> 3 consecutive connections must emit ONLY ONE failover_backup alert.
    for _ in 0..3 {
        let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    }
    // 2. Both down -> 2 consecutive failures must emit ONLY ONE all_down alert.
    backup_up.store(false, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        assert!(connect_upstream(&cfg, 2, &hdr).await.is_err());
    }
    // 3. Wait for cooldown, primary recovers -> 2 consecutive connections must emit ONLY ONE primary_ok alert.
    tokio::time::sleep(Duration::from_millis(250)).await;
    primary_up.store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    }

    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&alerts_path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let states: Vec<&str> = lines.iter().filter_map(|v| v["state"].as_str()).collect();
    assert_eq!(states, vec!["failover_backup", "all_down", "primary_ok"]);

    p_task.abort();
    b_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn edge_round_robin_alerts_ignore_healthy_alternation_and_track_availability() -> Result<()> {
    let cover = cover_mock().await?;
    let token = [0x88u8; 16];

    let node1_up = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let node2_up = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let make_egress = |flag: Arc<std::sync::atomic::AtomicBool>| async move {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                if !flag.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = s.shutdown().await;
                    continue;
                }
                tokio::spawn(async move {
                    let mut buf = [0u8; 88];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                    }
                });
            }
        });
        Ok::<_, anyhow::Error>((addr, task))
    };

    let (addr1, t1) = make_egress(node1_up.clone()).await?;
    let (addr2, t2) = make_egress(node2_up.clone()).await?;

    let dir = std::env::temp_dir().join(format!(
        "mtevil-rr-alerts-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let alerts_path = dir.join("edge-alerts.jsonl");

    let mut cfg = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut cfg).context("unique state")?;
        sm.dcs.clear();
        sm.egress_upstreams = vec![addr1.into(), addr2.into()];
        sm.egress_strategy = EgressStrategy::RoundRobin;
        sm.egress_token = token;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_cooldown = Duration::from_millis(80);
        sm.egress_cooldown_max = Duration::from_millis(80);
        sm.handshake = Duration::from_secs(2);
        sm.alerts_file = Some(alerts_path.clone());
    }

    let hdr = [0u8; 64];
    // 1. Healthy alternation across 6 connections must emit ZERO alerts!
    for _ in 0..6 {
        let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    }
    assert!(
        !alerts_path.exists(),
        "healthy round-robin alternation must not emit any alerts"
    );

    // 2. Genuine failure of node 2 while node 1 stays healthy -> emits exactly ONE degraded alert.
    node2_up.store(false, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..4 {
        let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    }

    // 3. Both nodes down -> emits exactly ONE all_down alert.
    node1_up.store(false, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        assert!(connect_upstream(&cfg, 2, &hdr).await.is_err());
    }

    // 4. Both nodes recover after cooldown -> after both nodes handle traffic, emits primary_ok (all recovered).
    tokio::time::sleep(Duration::from_millis(130)).await;
    node1_up.store(true, std::sync::atomic::Ordering::SeqCst);
    node2_up.store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..4 {
        let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    }

    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&alerts_path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let states: Vec<&str> = lines.iter().filter_map(|v| v["state"].as_str()).collect();
    assert_eq!(
        states,
        vec!["degraded", "all_down", "degraded", "primary_ok"]
    );

    t1.abort();
    t2.abort();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
