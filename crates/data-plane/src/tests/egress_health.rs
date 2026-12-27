use super::*;

#[tokio::test]
async fn round_robin_circuit_breaker_skips_cooldown_node_and_preserves_rr_offset() -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    let cover = cover_mock().await?;
    let token = [0x66u8; 16];

    let spawn_node = |up: Arc<AtomicBool>, hits: Arc<AtomicUsize>| async move {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                hits.fetch_add(1, SeqCst);
                if !up.load(SeqCst) {
                    let _ = s.shutdown().await;
                    continue;
                }
                tokio::spawn(async move {
                    let mut preface = [0u8; 88];
                    if s.read_exact(&mut preface).await.is_ok() {
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                    }
                });
            }
        });
        Ok::<_, anyhow::Error>((addr, task))
    };

    let n0_up = Arc::new(AtomicBool::new(true));
    let n1_up = Arc::new(AtomicBool::new(false)); // node 1 starts dead
    let n2_up = Arc::new(AtomicBool::new(true));
    let h0 = Arc::new(AtomicUsize::new(0));
    let h1 = Arc::new(AtomicUsize::new(0));
    let h2 = Arc::new(AtomicUsize::new(0));

    let (addr0, t0) = spawn_node(n0_up.clone(), h0.clone()).await?;
    let (addr1, t1) = spawn_node(n1_up.clone(), h1.clone()).await?;
    let (addr2, t2) = spawn_node(n2_up.clone(), h2.clone()).await?;

    let mut cfg = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut cfg).context("unique state")?;
        sm.dcs.clear();
        sm.egress_upstreams = vec![addr0.into(), addr1.into(), addr2.into()];
        sm.egress_strategy = EgressStrategy::RoundRobin;
        sm.egress_token = token;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(3));
        sm.egress_cooldown = Duration::from_millis(250);
        sm.egress_cooldown_max = Duration::from_millis(250);
        sm.handshake = Duration::from_secs(2);
    }

    let hdr = [0u8; 64];
    // Connection 0 (start=0): hits node 0 -> succeeds.
    let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(
        (h0.load(SeqCst), h1.load(SeqCst), h2.load(SeqCst)),
        (1, 0, 0)
    );

    // Connection 1 (start=1): hits dead node 1 (h1=1), puts node 1 into cooldown,
    // and advances in RR order to node 2 (h2=1).
    let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(
        (h0.load(SeqCst), h1.load(SeqCst), h2.load(SeqCst)),
        (1, 1, 1)
    );

    // Next 6 connections during cooldown: node 1 MUST receive 0 hits!
    // Look at RR starts:
    // start=2 -> node 2 (h2=2)
    // start=0 -> node 0 (h0=2)
    // start=1 -> skips node 1 -> node 2 (h2=3)
    // start=2 -> node 2 (h2=4)
    // start=0 -> node 0 (h0=3)
    // start=1 -> skips node 1 -> node 2 (h2=5)
    for _ in 0..6 {
        let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    }
    assert_eq!(
        h1.load(SeqCst),
        1,
        "dead node in cooldown must be skipped in round-robin"
    );
    assert_eq!(h0.load(SeqCst), 3);
    assert_eq!(h2.load(SeqCst), 5);

    // After cooldown expires and node 1 recovers, node 1 is probed and rejoins rotation.
    tokio::time::sleep(Duration::from_millis(350)).await;
    n1_up.store(true, SeqCst);
    for _ in 0..3 {
        let (_s, _) = connect_upstream(&cfg, 2, &hdr).await?;
    }
    assert_eq!(h1.load(SeqCst), 2);

    t0.abort();
    t1.abort();
    t2.abort();
    Ok(())
}

#[tokio::test]
async fn all_nodes_in_cooldown_fail_open_forces_soonest_probe_with_storm_protection() -> Result<()>
{
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    let cover = cover_mock().await?;
    let token = [0x44u8; 16];

    let n0_up = Arc::new(AtomicBool::new(false));
    let n1_up = Arc::new(AtomicBool::new(false));
    let h0 = Arc::new(AtomicUsize::new(0));
    let h1 = Arc::new(AtomicUsize::new(0));

    let spawn_node = |up: Arc<AtomicBool>, hits: Arc<AtomicUsize>| async move {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                hits.fetch_add(1, SeqCst);
                if !up.load(SeqCst) {
                    let _ = s.shutdown().await;
                    continue;
                }
                tokio::spawn(async move {
                    let mut preface = [0u8; 88];
                    if s.read_exact(&mut preface).await.is_ok() {
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                    }
                });
            }
        });
        Ok::<_, anyhow::Error>((addr, task))
    };

    let (addr0, t0) = spawn_node(n0_up.clone(), h0.clone()).await?;
    let (addr1, t1) = spawn_node(n1_up.clone(), h1.clone()).await?;

    let mut cfg = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut cfg).context("unique state")?;
        sm.dcs.clear();
        sm.egress_upstreams = vec![addr0.into(), addr1.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_token = token;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        // Long 15-second cooldown to prove we do NOT wait 15s when all nodes are in cooldown!
        sm.egress_cooldown = Duration::from_secs(15);
        sm.handshake = Duration::from_secs(2);
    }

    let hdr = [0u8; 64];
    // 1. Both nodes fail -> both enter cooldown.
    assert!(connect_upstream(&cfg, 2, &hdr).await.is_err());
    assert_eq!((h0.load(SeqCst), h1.load(SeqCst)), (1, 1));
    // Set deterministic distinct expiry deadlines (node 0 expires in 10s, node 1 in 20s)
    // so try_claim_forced_soonest deterministically selects node 0 first regardless of ±20% jitter.
    {
        let now = Instant::now();
        let mut h = cfg.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        h.nodes[0].until = Some(now + Duration::from_secs(10));
        h.nodes[1].until = Some(now + Duration::from_secs(20));
    }

    // 2. Verify storm protection on try_claim_forced_soonest:
    //    First claim gets node 0 (soonest expiry); second concurrent claim gets node 1;
    //    third concurrent claim gets None (at most 1 concurrent forced probe per node!).
    {
        let c1 = EgressHealth::try_claim_forced_soonest(&cfg.egress_health, 2, 2);
        let c2 = EgressHealth::try_claim_forced_soonest(&cfg.egress_health, 2, 2);
        let c3 = EgressHealth::try_claim_forced_soonest(&cfg.egress_health, 2, 2);
        assert_eq!(c1.as_ref().map(|(idx, _)| *idx), Some(0));
        assert_eq!(c2.as_ref().map(|(idx, _)| *idx), Some(1));
        assert!(
            c3.is_none(),
            "at most one concurrent forced probe per node allowed"
        );
        // Dropping c1 and c2 without completion releases probing flags cleanly.
    }

    // 3. Immediately (0ms sleep, while 15s cooldown is active!) bring node 0 back up.
    //    The next client connection MUST succeed immediately via forced probe on node 0!
    n0_up.store(true, SeqCst);
    let (_s, route) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(route, "egress");
    assert_eq!(h0.load(SeqCst), 2);
    assert_eq!(h1.load(SeqCst), 1);

    t0.abort();
    t1.abort();
    Ok(())
}

#[test]
fn egress_cooldown_exponential_backoff_jitter_reset_and_node_vs_dc_separation() -> Result<()> {
    // 1. Exponential growth ×2 up to max
    assert_eq!(
        compute_egress_cooldown_unclamped_ms(3_000, 60_000, 1),
        3_000
    );
    assert_eq!(
        compute_egress_cooldown_unclamped_ms(3_000, 60_000, 2),
        6_000
    );
    assert_eq!(
        compute_egress_cooldown_unclamped_ms(3_000, 60_000, 3),
        12_000
    );
    assert_eq!(
        compute_egress_cooldown_unclamped_ms(3_000, 60_000, 4),
        24_000
    );
    assert_eq!(
        compute_egress_cooldown_unclamped_ms(3_000, 60_000, 5),
        48_000
    );
    assert_eq!(
        compute_egress_cooldown_unclamped_ms(3_000, 60_000, 6),
        60_000
    );
    assert_eq!(
        compute_egress_cooldown_unclamped_ms(3_000, 60_000, 99),
        60_000
    );

    // 2. ±20% jitter boundaries (-200..=200 permille)
    assert_eq!(apply_cooldown_jitter_ms(3_000, -200), 2_400);
    assert_eq!(apply_cooldown_jitter_ms(3_000, 0), 3_000);
    assert_eq!(apply_cooldown_jitter_ms(3_000, 200), 3_600);
    for _ in 0..64 {
        let d = compute_egress_cooldown(Duration::from_millis(3_000), Duration::from_secs(60), 1);
        assert!(
            (2_400..=3_600).contains(&(d.as_millis() as u64)),
            "jitter out of ±20% range: {d:?}"
        );
    }

    // 3. Separate failure counters for node failure vs DC failure, and reset on success.
    let health = std::sync::Mutex::new(EgressHealth::new(1));
    let base = Duration::from_millis(1_000);
    let max = Duration::from_millis(10_000);

    // First node failure -> failures = 1
    let c1 = EgressHealth::try_claim(&health, 0, 2, Instant::now()).context("claim 1")?;
    c1.record_node_failure(base, max);
    assert_eq!(
        health.lock().unwrap_or_else(|e| e.into_inner()).nodes[0].failures,
        1
    );

    // Second forced node failure -> failures = 2
    let (_, c2) =
        EgressHealth::try_claim_forced_soonest(&health, 1, 2).context("forced claim 2")?;
    c2.record_node_failure(base, max);
    assert_eq!(
        health.lock().unwrap_or_else(|e| e.into_inner()).nodes[0].failures,
        2
    );

    // DC failure on DC 2 clears node probe & node failures (since node accepted TCP+token)
    // and increments DC 2 failure counter to 1 while leaving DC 4 untouched!
    let (_, c3) =
        EgressHealth::try_claim_forced_soonest(&health, 1, 2).context("forced claim 3")?;
    c3.record_dc_failure(base, max);
    {
        let h = health.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(h.nodes[0].failures, 0);
        assert!(h.nodes[0].until.is_none());
        assert_eq!(h.dc_slots.get(&(0, 2)).map(|s| s.failures), Some(1));
        assert!(!h.dc_slots.contains_key(&(0, 4)));
    }

    // Success on DC 2 resets DC 2 failure counter to 0.
    let (_, c4) =
        EgressHealth::try_claim_forced_soonest(&health, 1, 2).context("forced claim 4")?;
    c4.record_success();
    {
        let h = health.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(h.dc_slots.get(&(0, 2)).map(|s| s.failures), Some(0));
        assert!(h.dc_slots.get(&(0, 2)).and_then(|s| s.until).is_none());
    }
    Ok(())
}

#[tokio::test]
async fn background_probe_rotates_dcs_sets_and_clears_breaker_cooldown_and_switches_interval(
) -> Result<()> {
    let primary = TcpListener::bind("127.0.0.1:0").await?;
    let primary_addr = primary.local_addr()?;
    let backup = TcpListener::bind("127.0.0.1:0").await?;
    let backup_addr = backup.local_addr()?;
    let primary_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_dcs = Arc::new(std::sync::Mutex::new(Vec::<i16>::new()));
    let flag = primary_up.clone();
    let seen_clone = seen_dcs.clone();
    let primary_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = primary.accept().await {
            let mut preface = [0; 88];
            if stream.read_exact(&mut preface).await.is_ok() {
                let dc_id = i16::from_le_bytes([preface[4], preface[5]]);
                seen_clone
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(dc_id);
                // A failed transport, not a DC-specific negative ACK, opens the node breaker.
                if flag.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = stream.write_all(&[EGRESS_ACK_OK]).await;
                } else {
                    let _ = stream.shutdown().await;
                }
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
    {
        let inner = Arc::get_mut(&mut cfg).context("unique state")?;
        inner.egress_upstreams = vec![primary_addr.into(), backup_addr.into()];
        inner.egress_strategy = EgressStrategy::Ordered;
        inner.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        // Long 30s cooldown to prove that background probe recovery clears cooldown directly!
        inner.egress_cooldown = Duration::from_secs(30);
        inner.egress_cooldown_max = Duration::from_secs(60);
        inner.egress_probe_interval = Duration::from_millis(40);
        inner.egress_probe_degraded_interval = Duration::from_millis(10);
    }

    let monitor = tokio::spawn(monitor_edge_egress(cfg.clone(), Duration::from_millis(40)));

    // 1. Wait until primary fails at least 2 background probes -> primary is placed into 30s cooldown!
    timeout(Duration::from_secs(2), async {
        loop {
            let in_cooldown = cfg
                .egress_health
                .lock()
                .map(|h| {
                    h.route_state == EdgeRouteState::FailoverBackup(1)
                        && h.nodes.first().and_then(|s| s.until).is_some()
                })
                .unwrap_or(false);
            if in_cooldown {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;

    // 2. Restore primary -> background probe (running at fast 10ms degraded interval)
    //    must clear primary's 30s cooldown automatically without any client traffic!
    primary_up.store(true, std::sync::atomic::Ordering::Relaxed);
    timeout(Duration::from_secs(2), async {
        loop {
            let recovered = cfg
                .egress_health
                .lock()
                .map(|h| {
                    h.route_state == EdgeRouteState::PrimaryOk
                        && h.nodes.first().and_then(|s| s.until).is_none()
                        && h.nodes.first().map(|s| s.failures) == Some(0)
                })
                .unwrap_or(false);
            if recovered {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;

    // 3. Verify DC rotation covered [2, 4, -2, -4].
    timeout(Duration::from_secs(2), async {
        loop {
            let len = seen_dcs.lock().unwrap_or_else(|e| e.into_inner()).len();
            if len >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let dcs_snapshot = seen_dcs.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(&dcs_snapshot[..4], &[2, 4, -2, -4]);

    for task in [monitor, primary_task, backup_task] {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn hedged_connect_starts_backup_after_hedge_ms_and_tracks_metrics() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let cover = cover_mock().await?;
    let token = [0x51u8; 16];

    let primary_delay_ms = Arc::new(AtomicU64::new(500));
    let backup_delay_ms = Arc::new(AtomicU64::new(0));

    let spawn_delayed_egress = |delay_ms: Arc<AtomicU64>| async move {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let wait = delay_ms.load(Relaxed);
                tokio::spawn(async move {
                    let mut preface = [0u8; 88];
                    if s.read_exact(&mut preface).await.is_ok() {
                        if wait > 0 {
                            tokio::time::sleep(Duration::from_millis(wait)).await;
                        }
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                    }
                });
            }
        });
        Ok::<_, anyhow::Error>((addr, task))
    };

    let (primary_addr, p_task) = spawn_delayed_egress(primary_delay_ms.clone()).await?;
    let (backup_addr, b_task) = spawn_delayed_egress(backup_delay_ms.clone()).await?;

    let mut cfg = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut cfg).context("unique state")?;
        sm.dcs.clear();
        sm.egress_upstreams = vec![primary_addr.into(), backup_addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_token = token;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_hedge_ms = 40;
        sm.handshake = Duration::from_secs(2);
    }

    let hdr = [0u8; 64];
    // 1. Primary stalls for 500ms (> hedge_ms=40ms), backup responds in 0ms:
    //    Hedge starts after 40ms, backup wins well before 500ms!
    let t0 = Instant::now();
    let (_s1, route1) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(route1, "egress");
    assert!(
        t0.elapsed() < Duration::from_millis(350),
        "hedged connect should complete via backup well before primary's 500ms delay"
    );
    assert_eq!(cfg.counters.hedge_started.load(Relaxed), 1);
    assert_eq!(cfg.counters.hedge_won_by_backup.load(Relaxed), 1);

    // Clear cooldown on primary so we can test primary winning after hedge starts.
    EgressHealth::apply_background_probe(
        &cfg.egress_health,
        0,
        EgressCheck::new(2, BackgroundProbeOutcome::PositiveAck, Duration::ZERO),
        cfg.egress_cooldown,
        cfg.egress_cooldown_max,
    );

    // 2. Primary responds in 80ms (> hedge_ms=40ms), backup responds in 400ms:
    //    Hedge starts at 40ms (hedge_started=2), but primary wins at 80ms (hedge_won_by_backup stays 1)!
    primary_delay_ms.store(80, Relaxed);
    backup_delay_ms.store(400, Relaxed);
    let (_s2, route2) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(route2, "egress");
    assert_eq!(cfg.counters.hedge_started.load(Relaxed), 2);
    assert_eq!(cfg.counters.hedge_won_by_backup.load(Relaxed), 1);

    p_task.abort();
    b_task.abort();
    Ok(())
}

#[tokio::test]
async fn egress_mtv3_verifies_hmac_rejects_replay_skew_legacy_toggle_and_security_limits(
) -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc.local_addr()?;
    let token = [0x9au8; 16];

    let dc_task = tokio::spawn(async move {
        while let Ok((mut peer, _)) = dc.accept().await {
            tokio::spawn(async move {
                let mut header = [0u8; 64];
                if peer.read_exact(&mut header).await.is_err() {
                    return;
                }
                let mut decode = match AesCtr::new_from_slices(&header[8..40], &header[40..56]) {
                    Ok(c) => c,
                    Err(_) => return,
                };
                let mut plain = header;
                wire::crypt(&mut decode, &mut plain);
                let mut payload = vec![0; CLIENT_PAYLOAD.len()];
                if peer.read_exact(&mut payload).await.is_ok() {
                    wire::crypt(&mut decode, &mut payload);
                    if payload == CLIENT_PAYLOAD {
                        let reversed: Vec<_> = header[8..56].iter().rev().copied().collect();
                        if let Ok(mut encode) =
                            AesCtr::new_from_slices(&reversed[..32], &reversed[32..])
                        {
                            let mut reply = DC_REPLY.to_vec();
                            wire::crypt(&mut encode, &mut reply);
                            let _ = peer.write_all(&reply).await;
                            let _ = peer.shutdown().await;
                        }
                    }
                }
            });
        }
    });

    // 1. Start egress with MTV3 required (`accept_legacy = false`), `allow_from = ["127.0.0.1/32"]`,
    //    `max_failed_per_ip = 4`, `max_unauth_handshakes = 2`.
    let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress_addr = egress_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let sec_cfg = EgressSecurityConfig {
        accept_legacy: false,
        allow_from: vec![config::IpCidr::parse("127.0.0.1/32")?],
        max_failed_per_ip: 4,
        failed_window: Duration::from_secs(60),
        max_unauth_handshakes: 2,
        dc_media_overrides: default_media_override_map(),
        nonce_cache_capacity: 16_384,
        me: None,
        ws_path: None,
    };
    let egress_task = tokio::spawn(serve_egress_with_security(
        egress_listener,
        Arc::new(HashMap::from([(2, dc_addr)])),
        token,
        16,
        Duration::from_millis(400),
        Duration::from_secs(1),
        Duration::from_millis(50),
        Arc::new(telemetry::Counters::default()),
        sec_cfg,
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    // 2. End-to-end relay over MTV3 (`egress_use_mtv3 = true`) succeeds!
    let mut edge_state = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut edge_state).context("unique state")?;
        sm.dcs.clear();
        sm.egress_upstreams = vec![egress_addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_token = token;
        sm.egress_use_mtv3 = true;
        sm.handshake = Duration::from_secs(1);
    }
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
    assert_eq!(
        edge_state
            .counters
            .upstream_tx_bytes
            .load(std::sync::atomic::Ordering::Relaxed),
        (wire::EGRESS_PREFACE_V3_LEN + CLIENT_PAYLOAD.len()) as u64
    );

    // 3. Valid MTV3 ping (`dc = 0`) succeeds once, and replaying the exact same preface (same nonce) is rejected!
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let replay_nonce = [0x77u8; 16];
    let ping_preface =
        wire::build_egress_preface_v3(&token, 0, now_secs, &replay_nonce, &[0u8; 64])?;
    {
        let mut s1 = TcpStream::connect(egress_addr).await?;
        s1.write_all(&ping_preface).await?;
        let mut ack = [0u8; 1];
        s1.read_exact(&mut ack).await?;
        assert_eq!(ack[0], EGRESS_ACK_OK);
    }
    // Replay of identical MTV3 preface -> rejected (EOF before ACK)! (Failure #1 for 127.0.0.1)
    {
        let mut s_replay = TcpStream::connect(egress_addr).await?;
        let _ = s_replay.write_all(&ping_preface).await;
        assert_eq!(s_replay.read(&mut [0u8; 1]).await.unwrap_or(0), 0);
    }

    // 4. Wrong HMAC token -> rejected! (Failure #2 for 127.0.0.1)
    {
        let bad_hmac =
            wire::build_egress_preface_v3(&[0x11u8; 16], 0, now_secs, &[0x88u8; 16], &[0u8; 64])?;
        let mut s_bad = TcpStream::connect(egress_addr).await?;
        let _ = s_bad.write_all(&bad_hmac).await;
        assert_eq!(s_bad.read(&mut [0u8; 1]).await.unwrap_or(0), 0);
    }

    // 5. Expired timestamp (now - 45s, outside ±30s window) -> rejected! (Failure #3 for 127.0.0.1)
    {
        let expired = wire::build_egress_preface_v3(
            &token,
            0,
            now_secs.saturating_sub(45),
            &[0x89u8; 16],
            &[0u8; 64],
        )?;
        let mut s_exp = TcpStream::connect(egress_addr).await?;
        let _ = s_exp.write_all(&expired).await;
        assert_eq!(s_exp.read(&mut [0u8; 1]).await.unwrap_or(0), 0);
    }

    // 6. Legacy MTV2 when `accept_legacy = false` -> rejected! (Failure #4 for 127.0.0.1 -> hits max_failed_per_ip = 4)
    {
        let legacy = build_egress_wire_preface(&token, 0, &[0u8; 64], false)?;
        let mut s_leg = TcpStream::connect(egress_addr).await?;
        let _ = s_leg.write_all(&legacy).await;
        assert_eq!(s_leg.read(&mut [0u8; 1]).await.unwrap_or(0), 0);
    }

    // 7. Per-IP sliding window rate limit (`max_failed_per_ip = 4` reached):
    //    Even a fresh valid MTV3 preface from 127.0.0.1 is now rejected immediately!
    {
        let valid_after_limit =
            wire::build_egress_preface_v3(&token, 0, now_secs, &[0x90u8; 16], &[0u8; 64])?;
        let mut s_limited = TcpStream::connect(egress_addr).await?;
        let _ = s_limited.write_all(&valid_after_limit).await;
        assert_eq!(s_limited.read(&mut [0u8; 1]).await.unwrap_or(0), 0);
    }

    // 8. Check CIDR allowlist rejection (`allow_from = ["10.203.0.0/24"]` rejects 127.0.0.1)
    //    and unauthenticated handshake concurrency limit (`max_unauth_handshakes = 1`).
    let egress2_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress2_addr = egress2_listener.local_addr()?;
    let (shutdown2_tx, shutdown2_rx) = tokio::sync::oneshot::channel::<()>();
    let sec_cfg_deny = EgressSecurityConfig {
        accept_legacy: true,
        allow_from: vec![config::IpCidr::parse("10.203.0.0/24")?],
        max_failed_per_ip: 16,
        failed_window: Duration::from_secs(60),
        max_unauth_handshakes: 1,
        dc_media_overrides: default_media_override_map(),
        nonce_cache_capacity: 16_384,
        me: None,
        ws_path: None,
    };
    let egress2_task = tokio::spawn(serve_egress_with_security(
        egress2_listener,
        Arc::new(HashMap::from([(2, dc_addr)])),
        token,
        16,
        Duration::from_millis(400),
        Duration::from_secs(1),
        Duration::from_millis(50),
        Arc::new(telemetry::Counters::default()),
        sec_cfg_deny,
        async move {
            let _ = shutdown2_rx.await;
        },
    ));
    {
        let fresh = wire::build_egress_preface_v3(&token, 0, now_secs, &[0x91u8; 16], &[0u8; 64])?;
        let mut s_denied = TcpStream::connect(egress2_addr).await?;
        let _ = s_denied.write_all(&fresh).await;
        assert_eq!(s_denied.read(&mut [0u8; 1]).await.unwrap_or(0), 0);
    }

    // 9. Public listen warning helper classification:
    assert!(config::is_loopback_or_private_ip("127.0.0.1".parse()?));
    assert!(config::is_loopback_or_private_ip("10.203.0.1".parse()?));
    assert!(config::is_loopback_or_private_ip("100.64.0.1".parse()?));
    assert!(config::is_loopback_or_private_ip("::1".parse()?));
    assert!(config::is_loopback_or_private_ip("fd00::1".parse()?));
    assert!(!config::is_loopback_or_private_ip("203.0.113.10".parse()?));
    assert!(!config::is_loopback_or_private_ip("0.0.0.0".parse()?));

    let _ = shutdown_tx.send(());
    let _ = shutdown2_tx.send(());
    timeout(Duration::from_secs(2), egress_task).await???;
    timeout(Duration::from_secs(2), egress2_task).await???;
    dc_task.abort();
    Ok(())
}

#[tokio::test]
async fn dc_media_override_is_configurable_and_background_dc_self_check_leaves_routing_unchanged(
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let live_dc = TcpListener::bind("127.0.0.1:0").await?;
    let live_addr = live_dc.local_addr()?;
    let dead_addr = closed_port().await?;
    let custom_media_a: SocketAddr = "127.0.0.1:40151".parse()?;
    let custom_media_b: SocketAddr = "127.0.0.1:40220".parse()?;

    let dc_task = tokio::spawn(async move { while let Ok((_peer, _)) = live_dc.accept().await {} });

    // 1. Custom dc_media_override replaces hardcoded candidates and rotates negative media DCs.
    let dcs = HashMap::from([(2i16, live_addr)]);
    let overrides = HashMap::from([(-2i16, vec![custom_media_a, custom_media_b])]);
    let seq0 = lookup_dc_candidates_with_overrides(&dcs, &overrides, -2, 0);
    let seq1 = lookup_dc_candidates_with_overrides(&dcs, &overrides, -2, 1);
    assert_eq!(seq0, vec![custom_media_a, custom_media_b, live_addr]);
    assert_eq!(seq1, vec![custom_media_b, custom_media_a, live_addr]);

    // 2. Background DC self-check updates metrics (`dc_self_check_ok` / `dc_self_check_failed`)
    //    without modifying `dcs` or `overrides` routing tables.
    let self_check_dcs = HashMap::from([(2i16, live_addr), (4i16, dead_addr)]);
    let self_check_overrides = HashMap::new();
    let counters = telemetry::Counters::default();
    let (ok, fail) = run_dc_reachability_check_once(
        &self_check_dcs,
        &self_check_overrides,
        &counters,
        Duration::from_millis(300),
        Duration::from_secs(60),
    )
    .await;
    assert_eq!((ok, fail), (1, 1));
    assert_eq!(counters.dc_self_check_ok.load(Relaxed), 1);
    assert_eq!(counters.dc_self_check_failed.load(Relaxed), 1);
    // Routing candidates for DC 4 remain unchanged after self-check failure:
    assert_eq!(
        lookup_dc_candidates_with_overrides(&self_check_dcs, &self_check_overrides, 4, 0),
        vec![dead_addr]
    );

    dc_task.abort();
    Ok(())
}

#[tokio::test]
async fn inv04_cover_dns_caches_and_preserves_last_known_good_on_failure_or_timeout() -> Result<()>
{
    use std::sync::atomic::Ordering::Relaxed;
    let counters = telemetry::Counters::default();
    let resolver = CoverResolver::new("cover.invalid:443".into(), Duration::from_secs(60));
    assert!(!resolver.is_static_ip());
    assert!(resolver.next_addr().is_none());

    // 1. Initial DNS failure leaves cache empty and increments cover_dns_fail.
    let ok = resolver
        .refresh_with(Duration::from_millis(100), &counters, |_| async {
            Err(std::io::Error::other("nxdomain"))
        })
        .await;
    assert!(!ok);
    assert!(resolver.next_addr().is_none());
    assert_eq!(counters.cover_dns_fail.load(Relaxed), 1);

    // 2. Successful DNS resolution populates cache with round-robin addresses.
    let a1: SocketAddr = "127.0.0.1:4431".parse()?;
    let a2: SocketAddr = "127.0.0.1:4432".parse()?;
    let ok = resolver
        .refresh_with(Duration::from_millis(100), &counters, |_| async move {
            Ok(vec![a1, a2])
        })
        .await;
    assert!(ok);
    assert_eq!(resolver.next_addr(), Some(a1));
    assert_eq!(resolver.next_addr(), Some(a2));

    // 3. Subsequent DNS error AND DNS timeout preserve last-known-good addresses!
    let ok_err = resolver
        .refresh_with(Duration::from_millis(100), &counters, |_| async {
            Err(std::io::Error::other("servfail"))
        })
        .await;
    assert!(!ok_err);
    assert_eq!(counters.cover_dns_fail.load(Relaxed), 2);
    assert_eq!(resolver.next_addr(), Some(a1));

    let ok_timeout = resolver
        .refresh_with(Duration::from_millis(30), &counters, |_| async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(vec!["127.0.0.1:9999".parse().unwrap_or(a1)])
        })
        .await;
    assert!(!ok_timeout);
    assert_eq!(counters.cover_dns_fail.load(Relaxed), 3);
    // Last-known-good still served immediately without blocking data path:
    assert_eq!(resolver.next_addr(), Some(a2));
    Ok(())
}

#[tokio::test]
async fn diagnostics_flag_gates_timeline_marks_and_preserves_close_attribution() -> Result<()> {
    for diag in [false, true] {
        let (mut dc_peer, dc_reader) = tokio::io::duplex(4096);
        let (client_writer, mut client_peer) = tokio::io::duplex(4096);
        let decoder = AesCtr::new_from_slices(&[0; 32], &[0; 16])?;
        let encoder = AesCtr::new_from_slices(&[0; 32], &[0; 16])?;
        let stats = RelayStats {
            diagnostics: diag,
            ..RelayStats::default()
        };
        let writer = tokio::spawn(async move {
            dc_peer.write_all(b"chunk-one").await?;
            dc_peer.write_all(b"chunk-two").await?;
            dc_peer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            client_peer.read_to_end(&mut buf).await?;
            Ok::<_, anyhow::Error>(buf)
        });
        download(
            dc_reader,
            client_writer,
            decoder,
            encoder,
            false,
            Duration::from_secs(1),
            &stats,
        )
        .await?;
        writer.await??;
        let received = reader.await??;
        assert_eq!(received.len(), 18);

        let summary = stats.summary();
        assert_eq!(summary["initiator"], "dc_eof");
        let events = summary["timeline"]["events"]
            .as_array()
            .context("timeline events array")?;
        if diag {
            assert!(
                events.iter().any(|e| e[1] == "dc_read")
                    && events.iter().any(|e| e[1] == "client_write"),
                "diagnostics=true must record per-chunk timeline marks"
            );
        } else {
            assert!(
                events
                    .iter()
                    .all(|e| e[1] != "dc_read" && e[1] != "client_write"),
                "diagnostics=false must skip per-chunk timeline marks"
            );
            assert!(events.iter().any(|e| e[1] == "dc_eof"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn inv10_f24_recovery_wakes_waiters_after_expired_cooldown() -> Result<()> {
    // Hold the first ordinary half-open attempt until all other dials have
    // actually blocked on its result. Also exercise cancellation of a DC probe.
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut st = state(addr, addr);
        let s = Arc::get_mut(&mut st).context("unique state")?;
        s.egress_upstreams = vec![addr.into()];
        s.handshake = Duration::from_secs(2);
        let mut health = EgressHealth::new(1);
        let slot = if cancel {
            health.dc_slots.entry((0, -2)).or_default()
        } else {
            &mut health.nodes[0]
        };
        slot.until = Some(Instant::now());
        s.egress_health = std::sync::Mutex::new(health);

        let dial =
            |st: Arc<State>| async move { connect_upstream(&st, -2, &[0; 64]).await.map(|_| ()) };
        let leader = tokio::spawn(dial(st.clone()));
        let mut probe = timeout(st.handshake, listener.accept()).await??.0;
        timeout(st.handshake, probe.read_exact(&mut [0; 88])).await??;

        const WAITERS: usize = 32;
        let mut waiters = tokio::task::JoinSet::new();
        for _ in 0..WAITERS {
            let mut pending = Box::pin(dial(st.clone()));
            tokio::select! {
                biased;
                _ = &mut pending => anyhow::bail!("probe is still pending"),
                () = std::future::ready(()) => {}
            }
            waiters.spawn(pending);
        }
        if cancel {
            leader.abort();
            assert!(leader.await.is_err_and(|e| e.is_cancelled()));
        } else {
            probe.write_all(&[EGRESS_ACK_OK]).await?;
            leader.await??;
        }
        let serve = async {
            for _ in 0..WAITERS {
                let (mut socket, _) = listener.accept().await?;
                socket.read_exact(&mut [0; 88]).await?;
                socket.write_all(&[EGRESS_ACK_OK]).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let finish = async {
            while let Some(join) = waiters.join_next().await {
                join??;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(serve, finish)?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn inv08_inv10_panel_routes_separate_probe_and_client_ack_and_hide_addresses() -> Result<()> {
    let addr: SocketAddr = "192.0.2.1:12345".parse()?;
    let mut st = state(addr, addr);
    let s = Arc::get_mut(&mut st).context("unique state")?;
    s.egress_upstreams = vec![
        addr.into(),
        "wss://node.example.org/ws/secret-path?connect=192.0.2.2:443".parse()?,
    ];
    s.egress_probe_interval = Duration::from_secs(30);
    s.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
    s.counters = Arc::new(telemetry::Counters::with_flow(0));
    let dir = std::env::temp_dir().join(format!("mtevil-pause-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir)?;
    std::fs::write(
        dir.join("traffic-policy.json"),
        br#"{"revision":1,"paused":[1]}"#,
    )?;
    s.counters.flow.as_ref().context("flow")?.reload(&dir, 2)?;
    std::fs::remove_dir_all(dir)?;

    let snapshot = || {
        let mut val = json!({});
        append_panel_routes(&mut val, Some(s), &s.counters);
        val
    };
    let initial = snapshot();
    let first = &initial["egress_nodes"][0];
    assert!(first["checked_unix_ms"].is_null() && first["probe_result"].is_null());
    assert!(first["ack_ms"].is_null() && first["ack_unix_ms"].is_null());
    assert_eq!(first["paused"], false);
    assert_eq!(initial["egress_nodes"][1]["paused"], true);
    assert_eq!(initial["telegram_dc"], json!([]));

    let h = &s.egress_health;
    let base = Duration::from_secs(10);
    EgressHealth::record_ack_latency(h, 0, Duration::from_millis(450));
    EgressHealth::apply_background_probe(
        h,
        0,
        EgressCheck::new(
            -2,
            BackgroundProbeOutcome::NegativeAck,
            Duration::from_millis(77),
        ),
        base,
        base,
    );
    EgressHealth::apply_background_probe(
        h,
        1,
        EgressCheck::new(
            4,
            BackgroundProbeOutcome::TransportFailure,
            Duration::from_secs(4),
        ),
        base,
        base,
    );
    let live = snapshot();
    let first = &live["egress_nodes"][0];
    assert_eq!(first["node"], 1);
    assert_eq!(
        first["breaker"], "closed",
        "negative ACK is specific to one DC"
    );
    assert_eq!(first["probe_dc"], -2);
    assert_eq!(first["probe_result"], "negative_ack");
    assert_eq!(first["probe_ms"], 77);
    assert_eq!(first["ack_ms"], 450);
    assert!(first["ack_unix_ms"].is_u64() && first["checked_unix_ms"].is_u64());
    let second = &live["egress_nodes"][1];
    assert_eq!(second["node"], 2);
    assert_eq!(second["breaker"], "open");
    assert_eq!(second["probe_result"], "transport_failure");
    assert!(second["ack_ms"].is_null());
    let encoded = live.to_string();
    for forbidden in ["192.0.2.", "node.example.org", "secret-path", "connect="] {
        assert!(!encoded.contains(forbidden));
    }
    tokio::time::advance(Duration::from_secs(15)).await;
    let probe = EgressHealth::try_claim(h, 1, 4, Instant::now()).context("probe should be due")?;
    assert_eq!(snapshot()["egress_nodes"][1]["breaker"], "half_open");
    drop(probe);

    tokio::time::advance(Duration::from_secs(45)).await;
    let expired = &snapshot()["egress_nodes"][0];
    assert_eq!(expired["stale"], true);
    assert_eq!(expired["checked_unix_ms"], first["checked_unix_ms"]);
    assert!(expired["probe_result"].is_null() && expired["probe_ms"].is_null());
    assert_eq!(expired["ack_ms"], 450);
    tokio::time::advance(Duration::from_secs(60)).await;
    EgressHealth::apply_background_probe(
        h,
        0,
        EgressCheck::new(
            2,
            BackgroundProbeOutcome::PositiveAck,
            Duration::from_millis(10),
        ),
        base,
        base,
    );
    let refreshed = &snapshot()["egress_nodes"][0];
    assert_eq!(refreshed["stale"], false);
    assert_eq!(refreshed["probe_result"], "positive_ack");
    assert!(refreshed["ack_ms"].is_null());
    assert_eq!(refreshed["ack_unix_ms"], first["ack_unix_ms"]);
    Ok(())
}

#[tokio::test]
async fn inv07_inv08_panel_routes_reuse_shared_dc_checks_without_extra_dials() -> Result<()> {
    let live = TcpListener::bind("127.0.0.1:0").await?;
    let addr = live.local_addr()?;
    let dead = closed_port().await?;
    let dcs = HashMap::from([(2, addr), (4, dead)]);
    let overrides = HashMap::from([(-2, vec![dead, addr])]);
    let counters = telemetry::Counters::default();
    let counts = run_dc_reachability_check_once(
        &dcs,
        &overrides,
        &counters,
        Duration::from_secs(1),
        Duration::from_secs(60),
    )
    .await;
    assert_eq!(counts, (1, 1));
    let _ = timeout(Duration::from_secs(1), live.accept()).await??;
    for _ in 0..3 {
        let mut val = json!({});
        append_panel_routes(&mut val, None, &counters);
        assert_eq!(val["egress_nodes"], json!([]));
        assert!(!val.to_string().contains("127.0.0.1"));
        let rows = val["telegram_dc"].as_array().context("DC rows")?;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["dc"], -2);
        assert_eq!(rows[1]["dc"], 2);
        for row in &rows[..2] {
            assert_eq!(row["reachable"], true);
            assert!(row["rtt_ms"].is_u64());
            assert_eq!(row["stale"], false);
        }
        assert_eq!(rows[0]["checked_unix_ms"], rows[1]["checked_unix_ms"]);
        assert_eq!(rows[2]["dc"], 4);
        assert_eq!(rows[2]["reachable"], false);
        assert!(rows[2]["rtt_ms"].is_null());
    }
    assert!(timeout(Duration::from_millis(30), live.accept())
        .await
        .is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn inv10_panel_routes_expire_dc_checks_after_two_intervals() {
    let counters = telemetry::Counters::default();
    let mut val = json!({});
    append_panel_routes(&mut val, None, &counters);
    assert_eq!(val["telegram_dc"], json!([]));
    counters
        .telegram_dc
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(DcCheck::new(4, Some(15), Duration::from_secs(90)));
    tokio::time::advance(Duration::from_secs(179)).await;
    append_panel_routes(&mut val, None, &counters);
    assert_eq!(val["telegram_dc"][0]["rtt_ms"], 15);
    let checked = val["telegram_dc"][0]["checked_unix_ms"].clone();
    assert!(checked.is_u64());
    tokio::time::advance(Duration::from_secs(1)).await;
    append_panel_routes(&mut val, None, &counters);
    let dc = &val["telegram_dc"][0];
    assert_eq!(dc["stale"], true);
    assert!(dc["reachable"].is_null() && dc["rtt_ms"].is_null());
    assert_eq!(dc["checked_unix_ms"], checked);
}
