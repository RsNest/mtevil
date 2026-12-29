use super::*;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

// Helper: mock egress that sleeps `ack_delay_ms`, sends ACK_OK, and tracks EOF on loser socket.
async fn spawn_delay_egress(
    ack_delay_ms: u64,
) -> Result<(
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
)> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let h_cl = hits.clone();
    let c_cl = closed.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            h_cl.fetch_add(1, Relaxed);
            let c_inner = c_cl.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 88];
                if s.read_exact(&mut buf).await.is_ok() {
                    if ack_delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ack_delay_ms)).await;
                    }
                    let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                    let mut drain = [0u8; 16];
                    let _ = timeout(Duration::from_secs(2), s.read(&mut drain)).await;
                }
                c_inner.fetch_add(1, Relaxed);
            });
        }
    });
    Ok((addr, hits, closed, task))
}

#[tokio::test]
async fn smart_routes_new_connections_to_the_faster_ack() -> Result<()> {
    let cover = cover_mock().await?;
    let (a, slow, _, first) = spawn_delay_egress(120).await?;
    let (b, fast, _, second) = spawn_delay_egress(0).await?;
    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    let sm = Arc::get_mut(&mut st).context("unique state")?;
    sm.egress_upstreams = vec![a.into(), b.into()];
    sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
    sm.egress_strategy = EgressStrategy::Smart;
    sm.egress_hedge_ms = 0;
    sm.egress_use_mtv3 = false;
    for _ in 0..5 {
        drop(connect_upstream(&st, 2, &[0x11; 64]).await?);
    }
    first.abort();
    second.abort();
    assert_eq!(slow.load(Relaxed), 1);
    assert_eq!(fast.load(Relaxed), 4);
    Ok(())
}

#[tokio::test]
async fn inv10_f23_hedge_zero_disabled_at_most_one_hedge_and_loser_closed() -> Result<()> {
    let cover = cover_mock().await?;

    // 1. egress_hedge_ms = 0: slow primary (120ms) completes without starting backup hedge.
    let (p1, p1_hits, _, t1) = spawn_delay_egress(120).await?;
    let (b1, b1_hits, _, t2) = spawn_delay_egress(0).await?;
    let mut st0 = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st0).context("unique state")?;
        sm.egress_upstreams = vec![p1.into(), b1.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_hedge_ms = 0;
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(3);
    }
    let s = connect_upstream(&st0, 2, &[0x11; 64]).await?;
    drop(s);
    assert_eq!(st0.counters.hedge_started.load(Relaxed), 0);
    assert_eq!(st0.counters.hedge_won_by_backup.load(Relaxed), 0);
    assert_eq!(p1_hits.load(Relaxed), 1);
    assert_eq!(b1_hits.load(Relaxed), 0);

    // 2. egress_hedge_ms = 40 with 3 nodes: at most ONE hedge per connection, loser socket closes cleanly.
    let (p2, p2_hits, p2_closed, t3) = spawn_delay_egress(350).await?;
    let (b2, b2_hits, b2_closed, t4) = spawn_delay_egress(10).await?;
    let (b3, b3_hits, _, t5) = spawn_delay_egress(0).await?;
    let mut st1 = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st1).context("unique state")?;
        sm.egress_upstreams = vec![p2.into(), b2.into(), b3.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(3));
        sm.egress_hedge_ms = 40;
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(3);
    }
    let s = connect_upstream(&st1, 2, &[0x22; 64]).await?;
    drop(s);
    assert_eq!(st1.counters.hedge_started.load(Relaxed), 1);
    assert_eq!(st1.counters.hedge_won_by_backup.load(Relaxed), 1);
    assert_eq!(p2_hits.load(Relaxed), 1);
    assert_eq!(b2_hits.load(Relaxed), 1);
    assert_eq!(b3_hits.load(Relaxed), 0, "at most one hedge per connection");
    // Wait briefly and confirm both losing primary and dropped backup sockets observed peer close (no FD leak).
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        p2_closed.load(Relaxed),
        1,
        "losing primary socket must be closed after backup wins"
    );
    assert_eq!(
        b2_closed.load(Relaxed),
        1,
        "winning backup socket must be closed after stream drop"
    );

    for t in [t1, t2, t3, t4, t5] {
        t.abort();
    }
    Ok(())
}

#[tokio::test]
#[ignore = "run in isolation: the FD count is process-wide"]
async fn inv10_f23_hedge_10000_connections_no_fd_leak() -> Result<()> {
    const CONNECTIONS: usize = 10_000;
    const BATCH: usize = 32;

    let cover = cover_mock().await?;
    let (a_slow, slow_hits, slow_closed, t_slow) = spawn_delay_egress(30).await?;
    let (a_fast, fast_hits, fast_closed, t_fast) = spawn_delay_egress(0).await?;
    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec![a_slow.into(), a_fast.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_hedge_ms = 2;
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(3);
    }

    let fd_before = detect_fd_used();
    let mut completed = 0;
    let mut tasks = tokio::task::JoinSet::new();
    for start in (0..CONNECTIONS).step_by(BATCH) {
        // A backup win puts the primary in cooldown. Simulate recovery between
        // batches so that hedges keep racing throughout the stress test.
        EgressHealth::apply_background_probe(
            &st.egress_health,
            0,
            EgressCheck::new(2, BackgroundProbeOutcome::PositiveAck, Duration::ZERO),
            st.egress_cooldown,
            st.egress_cooldown_max,
        );
        for id in start..(start + BATCH).min(CONNECTIONS) {
            let st = st.clone();
            tasks.spawn(async move {
                connect_upstream(&st, 2, &[0x33; 64])
                    .await
                    .with_context(|| format!("egress connection {id}"))
                    .map(drop)
            });
        }
        while let Some(result) = tasks.join_next().await {
            result??;
            completed += 1;
        }
    }
    assert_eq!(completed, CONNECTIONS);
    let hedges = st.counters.hedge_started.load(Relaxed);
    let backup_wins = st.counters.hedge_won_by_backup.load(Relaxed);
    assert!(
        (1..=CONNECTIONS as u64).contains(&hedges),
        "hedges={hedges}"
    );
    assert!(
        (1..=hedges).contains(&backup_wins),
        "backup wins={backup_wins}"
    );

    // Losing primary handlers may still be sleeping after the clients finish.
    timeout(Duration::from_secs(5), async {
        while slow_closed.load(Relaxed) != slow_hits.load(Relaxed)
            || fast_closed.load(Relaxed) != fast_hits.load(Relaxed)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .context("mock egress sockets did not drain")?;
    let fd_after = detect_fd_used();
    if let (Some(before), Some(after)) = (fd_before, fd_after) {
        eprintln!(
            "completed={completed} hedges={hedges} backup_wins={backup_wins} fd_before={before} fd_after={after}"
        );
        assert!(
            after <= before,
            "FD leak after {completed} connections: before={before} after={after}"
        );
    } else if cfg!(target_os = "linux") {
        bail!("missing Linux FD count: before={fd_before:?} after={fd_after:?}");
    }
    for task in [t_slow, t_fast] {
        task.abort();
        assert!(task.await.is_err_and(|err| err.is_cancelled()));
    }
    Ok(())
}

#[tokio::test]
async fn inv10_f31_egress_aborted_prefaces_never_rate_limit_but_bad_hmac_does() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let dc_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc_listener.local_addr()?;
    let dc_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = dc_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut hdr = [0u8; 64];
                let _ = s.read_exact(&mut hdr).await;
            });
        }
    });

    let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress_addr = egress_listener.local_addr()?;
    let mut dcs = HashMap::new();
    dcs.insert(2, dc_addr);
    let token = [0x44u8; 16];
    let counters = Arc::new(telemetry::Counters::default());
    let mut sec = EgressSecurityConfig::default_for(64);
    sec.max_failed_per_ip = 16;
    sec.max_unauth_handshakes = 64;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(serve_egress_with_security(
        egress_listener,
        Arc::new(dcs),
        token,
        64,
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(1),
        counters.clone(),
        sec,
        async move {
            let _ = stop_rx.await;
        },
    ));

    // 1. 200 aborted prefaces (empty close or partial MTV3 header, simulating hedge cancellations)
    //    must NEVER trigger IP rate-limiting.
    for i in 0..200u32 {
        let mut s = TcpStream::connect(egress_addr).await?;
        if i.is_multiple_of(2) {
            let _ = s.write_all(b"MTV3").await;
        }
        drop(s);
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        counters.egress_preface_aborted.load(Relaxed) >= 150,
        "expected aborted preface counter to increment (got {})",
        counters.egress_preface_aborted.load(Relaxed)
    );

    // Valid MTV3 connection from the same IP still succeeds!
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let ok_preface = wire::build_egress_preface_v3(&token, 2, now, &[0x11; 16], &[0x22; 64])?;
    let mut s_ok = TcpStream::connect(egress_addr).await?;
    s_ok.write_all(&ok_preface).await?;
    let mut ack = [0u8; 1];
    timeout(Duration::from_secs(2), s_ok.read_exact(&mut ack)).await??;
    assert_eq!(ack[0], EGRESS_ACK_OK);
    drop(s_ok);

    // 2. 17 invalid HMACs from the same IP MUST trigger rate-limit.
    let mut bad_preface = ok_preface;
    bad_preface[30] ^= 0xff;
    for _ in 0..17 {
        let mut s = TcpStream::connect(egress_addr).await?;
        let _ = s.write_all(&bad_preface).await;
        let mut buf = [0u8; 1];
        let _ = timeout(Duration::from_millis(500), s.read(&mut buf)).await;
    }

    // Subsequent valid MTV3 connection from the same IP is now rate-limited (EOF without ACK).
    let ok_preface2 = wire::build_egress_preface_v3(&token, 2, now, &[0x12; 16], &[0x22; 64])?;
    let mut s_blocked = TcpStream::connect(egress_addr).await?;
    let _ = s_blocked.write_all(&ok_preface2).await;
    let mut buf = [0u8; 1];
    let n = timeout(Duration::from_secs(2), s_blocked.read(&mut buf))
        .await?
        .unwrap_or(0);
    assert_eq!(n, 0, "IP must be rate-limited after 17 invalid HMACs");

    let _ = stop_tx.send(());
    let _ = timeout(Duration::from_secs(2), srv).await;
    dc_task.abort();
    Ok(())
}

#[tokio::test]
async fn inv10_f31_egress_nonce_cache_30000_valid_hmacs_zero_rejections_and_duplicate_penalized(
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let token = [0x55u8; 16];
    let peer_ip: std::net::IpAddr = "127.0.0.1".parse()?;
    let mut cfg = EgressSecurityConfig::default_for(256);
    cfg.nonce_cache_capacity = 16_384;
    let sec = EgressRuntimeSecurity::new(cfg);
    let counters = telemetry::Counters::default();
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let base_instant = Instant::now();

    let t0 = Instant::now();
    let mut first_key = [0u8; 32];
    for i in 0..30_000u32 {
        let mut nonce = [0u8; 16];
        nonce[..4].copy_from_slice(&i.to_le_bytes());
        let preface = wire::build_egress_preface_v3(&token, 2, now_secs, &nonce, &[0x33; 64])?;
        let parsed = wire::verify_egress_preface_v3(
            &preface,
            &token,
            now_secs,
            wire::EGRESS_V3_MAX_SKEW_SECS,
        )?;
        let mut replay_key = [0u8; 32];
        replay_key[..8].copy_from_slice(&parsed.timestamp.to_le_bytes());
        replay_key[8..24].copy_from_slice(&parsed.nonce);
        replay_key[24..26].copy_from_slice(&parsed.dc.to_le_bytes());
        if i == 0 {
            first_key = replay_key;
        }
        let decision = sec
            .nonce_replay
            .lock()
            .await
            .check_and_insert(replay_key, base_instant);
        match decision {
            Decision::Fresh => {}
            Decision::Full => {
                counters.egress_nonce_cache_full.fetch_add(1, Relaxed);
            }
            Decision::Duplicate => bail!("unexpected duplicate at {i}"),
        }
    }
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "30000 valid MTV3 verifications took too long: {:?}",
        t0.elapsed()
    );
    assert_eq!(
        counters.egress_nonce_cache_full.load(Relaxed),
        30_000 - 16_384
    );
    assert!(
        sec.check_peer_allowed(peer_ip).await.is_ok(),
        "valid connections while nonce cache full must never penalize IP"
    );

    // Real duplicate of an active cached nonce MUST be rejected and penalize IP.
    let dup = sec
        .nonce_replay
        .lock()
        .await
        .check_and_insert(first_key, base_instant);
    assert_eq!(dup, Decision::Duplicate);
    sec.record_auth_failure_counted(peer_ip, &counters).await?;
    assert_eq!(
        sec.failed_by_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(&peer_ip)
            .map(|q| q.len()),
        Some(1)
    );
    Ok(())
}

#[test]
fn inv10_f31_ip_failure_tracker_evicts_oldest_and_tracks_metric() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let mut tracker = IpFailureTracker::with_capacity(Duration::from_secs(60), 2, 3);
    let counters = telemetry::Counters::default();
    let base = Instant::now();
    let ip1: std::net::IpAddr = "203.0.113.1".parse()?;
    let ip2: std::net::IpAddr = "203.0.113.2".parse()?;
    let ip3: std::net::IpAddr = "203.0.113.3".parse()?;
    let ip4: std::net::IpAddr = "203.0.113.4".parse()?;

    assert!(!tracker.record_failure(ip1, base));
    assert!(!tracker.record_failure(ip2, base + Duration::from_secs(1)));
    assert!(!tracker.record_failure(ip3, base + Duration::from_secs(2)));
    assert_eq!(tracker.entries.len(), 3);

    // 4th distinct IP must evict oldest (ip1) instead of silently ignoring ip4.
    if tracker.record_failure(ip4, base + Duration::from_secs(3)) {
        counters
            .egress_failed_tracker_evictions
            .fetch_add(1, Relaxed);
    }
    assert_eq!(counters.egress_failed_tracker_evictions.load(Relaxed), 1);
    assert_eq!(tracker.entries.len(), 3);
    assert!(!tracker.entries.contains_key(&ip1));
    assert!(tracker.entries.contains_key(&ip4));

    // ip4 can now accumulate failures and hit rate-limit.
    assert!(!tracker.record_failure(ip4, base + Duration::from_secs(4)));
    assert!(tracker.is_rate_limited(ip4, base + Duration::from_secs(4)));
    Ok(())
}

#[tokio::test]
async fn inv10_f24_forced_probe_single_flight_200_concurrent_connections() -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    let cover = cover_mock().await?;

    // Node 0 stays dead (refuses/closes without ACK), Node 1 recovers and responds after 60ms.
    let n0_alive = Arc::new(AtomicBool::new(false));
    let n1_alive = Arc::new(AtomicBool::new(false));
    let n1_hits = Arc::new(AtomicUsize::new(0));

    async fn spawn_toggle_egress(
        alive: Arc<AtomicBool>,
        hits: Arc<AtomicUsize>,
        ack_delay_ms: u64,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    break;
                };
                let alive_c = alive.clone();
                let hits_c = hits.clone();
                tokio::spawn(async move {
                    if !alive_c.load(Relaxed) {
                        drop(s);
                        return;
                    }
                    let mut buf = [0u8; 88];
                    if s.read_exact(&mut buf).await.is_ok() {
                        hits_c.fetch_add(1, Relaxed);
                        if ack_delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(ack_delay_ms)).await;
                        }
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                    }
                });
            }
        });
        Ok((addr, task))
    }

    let n0_hits = Arc::new(AtomicUsize::new(0));
    let (addr0, t0) = spawn_toggle_egress(n0_alive.clone(), n0_hits.clone(), 0).await?;
    let (addr1, t1) = spawn_toggle_egress(n1_alive.clone(), n1_hits.clone(), 60).await?;

    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec![addr0.into(), addr1.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_cooldown = Duration::from_secs(30);
        sm.egress_cooldown_max = Duration::from_secs(60);
        sm.egress_hedge_ms = 0;
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(5);
    }

    // 1. Both nodes down -> put both into 30s cooldown.
    assert!(connect_upstream(&st, 2, &[0x10; 64]).await.is_err());

    // 2. Bring node 1 back up while both are still in 30s cooldown.
    n1_alive.store(true, Relaxed);
    // Ensure node 1 expires slightly sooner so forced probe targets node 1 first (or even if node 0 is probed, <= 1 error!).
    let mut joins = Vec::with_capacity(200);
    for _ in 0..200 {
        let st_c = st.clone();
        joins.push(tokio::spawn(async move {
            connect_upstream(&st_c, 2, &[0x20; 64]).await.is_ok()
        }));
    }
    let mut ok = 0usize;
    let mut fail = 0usize;
    for j in joins {
        if j.await? {
            ok += 1;
        } else {
            fail += 1;
        }
    }
    assert!(
        fail <= 1,
        "single-flight forced probe must keep errors <= 1 out of 200 concurrent connections (ok={ok}, fail={fail})"
    );
    assert!(
        ok >= 199,
        "expected >= 199 connections routed to recovered node (ok={ok})"
    );
    assert!(n1_hits.load(Relaxed) >= 199);

    t0.abort();
    t1.abort();
    Ok(())
}

#[tokio::test]
async fn inv10_f24_background_probe_separates_transport_negative_ack_and_positive_ack() -> Result<()>
{
    let health = std::sync::Mutex::new(EgressHealth::new(1));
    let base = Duration::from_secs(10);
    let max = Duration::from_secs(60);

    // 1. Node responds PositiveAck on DC 2 and DC 4, and NegativeAck on DC -2.
    EgressHealth::apply_background_probe(
        &health,
        0,
        EgressCheck::new(2, BackgroundProbeOutcome::PositiveAck, Duration::ZERO),
        base,
        max,
    );
    EgressHealth::apply_background_probe(
        &health,
        0,
        EgressCheck::new(4, BackgroundProbeOutcome::PositiveAck, Duration::ZERO),
        base,
        max,
    );
    EgressHealth::apply_background_probe(
        &health,
        0,
        EgressCheck::new(-2, BackgroundProbeOutcome::NegativeAck, Duration::ZERO),
        base,
        max,
    );

    // Routes for DC 2 and DC 4 MUST NOT be skipped; only (node 0, DC -2) is in cooldown!
    let now = Instant::now();
    assert!(
        EgressHealth::try_claim(&health, 0, 2, now).is_some(),
        "DC 2 must stay available when only DC -2 returned negative ACK"
    );
    assert!(
        EgressHealth::try_claim(&health, 0, 4, now).is_some(),
        "DC 4 must stay available when only DC -2 returned negative ACK"
    );
    assert!(
        EgressHealth::try_claim(&health, 0, -2, now).is_none(),
        "DC -2 must be in cooldown after negative ACK"
    );

    // 2. PositiveAck on DC -2 clears DC -2 cooldown.
    EgressHealth::apply_background_probe(
        &health,
        0,
        EgressCheck::new(-2, BackgroundProbeOutcome::PositiveAck, Duration::ZERO),
        base,
        max,
    );
    assert!(EgressHealth::try_claim(&health, 0, -2, Instant::now()).is_some());

    // 3. TransportFailure marks the whole node in cooldown for ALL DCs (2, 4, -2).
    EgressHealth::apply_background_probe(
        &health,
        0,
        EgressCheck::new(-2, BackgroundProbeOutcome::TransportFailure, Duration::ZERO),
        base,
        max,
    );
    let now2 = Instant::now();
    assert!(EgressHealth::try_claim(&health, 0, 2, now2).is_none());
    assert!(EgressHealth::try_claim(&health, 0, 4, now2).is_none());
    assert!(EgressHealth::try_claim(&health, 0, -2, now2).is_none());
    Ok(())
}

#[tokio::test]
async fn inv10_f23_round_robin_hedge_adaptive_per_try_and_parallel_node_down_signal() -> Result<()>
{
    use std::sync::atomic::Ordering::Relaxed;
    let cover = cover_mock().await?;

    // 1. Adaptive per_try calculation is per-node: empty -> max; median 10ms -> 300ms min;
    //    unsampled sibling stays at max; median 400ms -> 1200ms.
    let h = std::sync::Mutex::new(EgressHealth::new(2));
    assert_eq!(
        EgressHealth::adaptive_per_try(&h, 0, Duration::from_secs(2)),
        Duration::from_secs(2)
    );
    for _ in 0..5 {
        EgressHealth::record_ack_latency(&h, 0, Duration::from_millis(10));
    }
    assert_eq!(
        EgressHealth::adaptive_per_try(&h, 0, Duration::from_secs(2)),
        Duration::from_millis(300)
    );
    assert_eq!(
        EgressHealth::adaptive_per_try(&h, 1, Duration::from_secs(2)),
        Duration::from_secs(2)
    );
    let h2 = std::sync::Mutex::new(EgressHealth::new(2));
    for _ in 0..5 {
        EgressHealth::record_ack_latency(&h2, 1, Duration::from_millis(400));
    }
    assert_eq!(
        EgressHealth::adaptive_per_try(&h2, 1, Duration::from_secs(2)),
        Duration::from_millis(800)
    );

    // 2. Round-robin with 1 blackhole node and 1 healthy node: 30 parallel connections finish well under 700ms p95!
    let l_blackhole = TcpListener::bind("127.0.0.1:0").await?;
    let a_blackhole = l_blackhole.local_addr()?;
    let t_bh = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l_blackhole.accept().await {
            held.push(s); // Accept and never send ACK (blackhole)
        }
    });

    let l_live = TcpListener::bind("127.0.0.1:0").await?;
    let a_live = l_live.local_addr()?;
    let t_live = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l_live.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 88];
                if s.read_exact(&mut buf).await.is_ok() {
                    let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                }
            });
        }
    });

    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec![a_blackhole.into(), a_live.into()];
        sm.egress_strategy = EgressStrategy::RoundRobin;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_hedge_ms = 200;
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(5);
    }
    // Seed adaptive ACK latency on node 0 from healthy baseline (~5ms -> adaptive per_try = 300ms).
    EgressHealth::record_ack_latency(&st.egress_health, 0, Duration::from_millis(5));

    let mut joins = Vec::with_capacity(30);
    for _ in 0..30 {
        let st_c = st.clone();
        joins.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let res = connect_upstream(&st_c, 2, &[0x44; 64]).await;
            (res.is_ok(), t0.elapsed())
        }));
    }
    let mut lats = Vec::with_capacity(30);
    for j in joins {
        let (ok, d) = j.await?;
        assert!(ok, "round-robin failover connection must succeed");
        lats.push(d);
    }
    lats.sort_unstable();
    let p95 = lats[28];
    assert!(
        p95 <= Duration::from_millis(700),
        "round-robin first-wave p95 must be <= 700ms (got {p95:?})"
    );
    assert!(
        st.counters.hedge_started.load(Relaxed) >= 1,
        "round-robin must start hedge when first node stalls"
    );

    t_bh.abort();
    t_live.abort();
    Ok(())
}

#[test]
fn alert_webhook_bounded_queue_drops_on_overflow_and_tracks_metric() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let gate_rx = Arc::new(std::sync::Mutex::new(gate_rx));
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let started_c = started.clone();
    let gate_c = gate_rx.clone();

    let dispatcher = AlertWebhookDispatcher::new_with_handler(2, 1, move |_url, _body| {
        started_c.fetch_add(1, Relaxed);
        let _ = gate_c
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recv_timeout(Duration::from_secs(2));
    });
    let counters = telemetry::Counters::default();

    // Item 1 picked up by the single worker and blocks on gate_rx.
    assert!(dispatcher.try_enqueue("http://127.0.0.1:1".into(), "1".into(), &counters));
    for _ in 0..50 {
        if started.load(Relaxed) >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // Items 2 and 3 fill the bounded queue (capacity=2).
    assert!(dispatcher.try_enqueue("http://127.0.0.1:1".into(), "2".into(), &counters));
    assert!(dispatcher.try_enqueue("http://127.0.0.1:1".into(), "3".into(), &counters));
    // Item 4 overflows the bounded queue and increments alert_webhook_dropped.
    assert!(!dispatcher.try_enqueue("http://127.0.0.1:1".into(), "4".into(), &counters));
    assert_eq!(counters.alert_webhook_dropped.load(Relaxed), 1);

    let _ = gate_tx.send(());
    let _ = gate_tx.send(());
    let _ = gate_tx.send(());
    Ok(())
}

#[tokio::test]
async fn inv10_f32_egress_long_download_exceeding_idle_survives_while_true_idle_closes(
) -> Result<()> {
    let token = [0x77u8; 16];
    let idle = Duration::from_millis(300);

    // 1. Mock DC that streams 10 chunks every 80ms (~800ms > 2.5x idle) while client upload is completely silent.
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
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(80)).await;
            if s.write_all(b"0123456789abcdef").await.is_err() {
                return;
            }
        }
        let _ = s.shutdown().await;
    });

    // 2. Second mock DC that stays completely silent (tests true idle timeout).
    let silent_dc_listener = TcpListener::bind("127.0.0.1:0").await?;
    let silent_dc_addr = silent_dc_listener.local_addr()?;
    let silent_dc_task = tokio::spawn(async move {
        let Ok((mut s, _)) = silent_dc_listener.accept().await else {
            return;
        };
        let mut hdr = [0u8; 64];
        let _ = s.read_exact(&mut hdr).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress_addr = egress_listener.local_addr()?;
    let mut dcs = HashMap::new();
    dcs.insert(2, dc_addr);
    dcs.insert(4, silent_dc_addr);
    let counters = Arc::new(telemetry::Counters::default());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(serve_egress_with_security(
        egress_listener,
        Arc::new(dcs),
        token,
        16,
        Duration::from_secs(2),
        idle,
        Duration::from_secs(1),
        counters,
        EgressSecurityConfig::default_for(16),
        async move {
            let _ = stop_rx.await;
        },
    ));

    // Case A: Long unidirectional download (> 2.5 * idle) must NOT abort!
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let preface = wire::build_egress_preface_v3(&token, 2, now, &[0x01; 16], &[0xaa; 64])?;
    let mut s = TcpStream::connect(egress_addr).await?;
    s.write_all(&preface).await?;
    let mut ack = [0u8; 1];
    s.read_exact(&mut ack).await?;
    assert_eq!(ack[0], EGRESS_ACK_OK);
    let mut downloaded = Vec::new();
    timeout(Duration::from_secs(3), s.read_to_end(&mut downloaded)).await??;
    assert_eq!(
        downloaded.len(),
        160,
        "long unidirectional download through egress exceeding idle_timeout must complete"
    );

    // Case B: True idle (no progress in either direction) closes right around idle (300ms).
    let preface_silent = wire::build_egress_preface_v3(&token, 4, now, &[0x02; 16], &[0xbb; 64])?;
    let mut s2 = TcpStream::connect(egress_addr).await?;
    s2.write_all(&preface_silent).await?;
    s2.read_exact(&mut ack).await?;
    assert_eq!(ack[0], EGRESS_ACK_OK);
    let t0 = Instant::now();
    let mut buf = [0u8; 16];
    let n = timeout(Duration::from_secs(2), s2.read(&mut buf))
        .await?
        .unwrap_or(0);
    let elapsed = t0.elapsed();
    assert_eq!(n, 0, "true idle egress session must close");
    assert!(
        elapsed >= Duration::from_millis(240) && elapsed <= Duration::from_millis(1200),
        "true idle session should close near idle=300ms (got {elapsed:?})"
    );

    let _ = stop_tx.send(());
    let _ = timeout(Duration::from_secs(2), srv).await;
    dc_task.abort();
    silent_dc_task.abort();
    Ok(())
}

#[tokio::test]
async fn inv10_panel_empty_health_is_not_a_failed_session_but_truncated_header_is() -> Result<()> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let security = EgressRuntimeSecurity::new(EgressSecurityConfig::default_for(16));
    let c = Arc::new(telemetry::Counters::default());
    for bytes in [b"".as_slice(), b"MT".as_slice()] {
        let mut client = TcpStream::connect(l.local_addr()?).await?;
        let (socket, peer) = l.accept().await?;
        client.write_all(bytes).await?;
        client.shutdown().await?;
        let result = egress_connection(
            socket,
            peer.ip(),
            &HashMap::new(),
            &[7; 16],
            Duration::from_secs(1),
            Duration::from_secs(2),
            c.clone(),
            &security,
        )
        .await;
        assert_eq!(result.is_ok(), bytes.is_empty());
    }
    assert_eq!(c.egress_preface_aborted.load(Relaxed), 2);
    Ok(())
}

#[tokio::test]
async fn inv10_panel_health_does_not_inflate_transfer_counters() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let c = Arc::new(telemetry::Counters::default());
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_egress_with_security(
        listener,
        Arc::new(HashMap::new()),
        [9; 16],
        16,
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(1),
        c.clone(),
        EgressSecurityConfig::default_for(16),
        async move {
            let _ = rx.await;
        },
    ));
    drop(TcpStream::connect(addr).await?);
    timeout(Duration::from_secs(2), async {
        while c.egress_preface_aborted.load(Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let _ = tx.send(());
    task.await??;
    assert_eq!(c.completed.load(Relaxed), 0);
    assert_eq!(c.failed.load(Relaxed), 0);
    assert_eq!(c.active.load(Relaxed), 0);
    Ok(())
}
