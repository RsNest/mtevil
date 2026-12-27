use super::*;

#[tokio::test]
async fn inv10_f23_fast_primary_samples_do_not_timeout_healthy_slower_backup() -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    let cover = cover_mock().await?;

    async fn spawn_controllable_egress(
        ack_delay_ms: u64,
        blackhole: Arc<AtomicBool>,
    ) -> Result<(SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)> {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let h_cl = hits.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    break;
                };
                h_cl.fetch_add(1, Relaxed);
                let bh = blackhole.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 88];
                    if s.read_exact(&mut buf).await.is_ok() {
                        if bh.load(Relaxed) {
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            return;
                        }
                        if ack_delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(ack_delay_ms)).await;
                        }
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                        let mut drain = [0u8; 16];
                        let _ = timeout(Duration::from_secs(2), s.read(&mut drain)).await;
                    }
                });
            }
        });
        Ok((addr, hits, task))
    }

    // 1. Ordered strategy: fast primary trains estimator (< 5ms), then becomes unavailable;
    //    healthy slower backup (450ms ACK > 300ms floor, < 2000ms max_per_try) must succeed
    //    both on direct failover and on hedged failover.
    let p_bh = Arc::new(AtomicBool::new(false));
    let b_bh = Arc::new(AtomicBool::new(false));
    let (p_addr, _p_hits, p_task) = spawn_controllable_egress(0, p_bh.clone()).await?;
    let (b_addr, b_hits, b_task) = spawn_controllable_egress(450, b_bh.clone()).await?;

    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec![p_addr.into(), b_addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_hedge_ms = 80;
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(4);
    }

    // Train fast primary with 8 successful connections.
    for _ in 0..8 {
        let (s, route) = connect_upstream(&st, 2, &[0x11; 64]).await?;
        assert_eq!(route, "egress");
        drop(s);
    }
    assert_eq!(
        b_hits.load(Relaxed),
        0,
        "backup must remain unsampled during training"
    );

    // 1a. Primary blackholed -> hedge fires at 80ms -> backup (450ms ACK) must NOT time out at 300ms.
    p_bh.store(true, Relaxed);
    let t0 = Instant::now();
    let (s, route) = connect_upstream(&st, 2, &[0x22; 64])
        .await
        .context("ordered hedged failover to 450ms healthy backup must succeed")?;
    assert_eq!(route, "egress");
    assert!(t0.elapsed() < Duration::from_secs(4));
    assert_eq!(st.counters.hedge_started.load(Relaxed), 1);
    assert_eq!(st.counters.hedge_won_by_backup.load(Relaxed), 1);
    drop(s);

    // 1b. Next connection while primary is in cooldown goes directly to backup (450ms ACK) and succeeds.
    let (s2, route2) = connect_upstream(&st, 2, &[0x33; 64])
        .await
        .context("ordered direct failover to 450ms healthy backup must succeed")?;
    assert_eq!(route2, "egress");
    drop(s2);

    // 2. Round-robin strategy: fast node 0 trained while node 1 is in cooldown; then node 0
    //    blackholes and node 1 (unsampled, 450ms ACK) must succeed via hedge from node 0.
    let rr_bh0 = Arc::new(AtomicBool::new(false));
    let rr_bh1 = Arc::new(AtomicBool::new(false));
    let (rr0, _rr0_hits, rr0_task) = spawn_controllable_egress(0, rr_bh0.clone()).await?;
    let (rr1, rr1_hits, rr1_task) = spawn_controllable_egress(450, rr_bh1.clone()).await?;

    let mut st_rr = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st_rr).context("unique state")?;
        sm.egress_upstreams = vec![rr0.into(), rr1.into()];
        sm.egress_strategy = EgressStrategy::RoundRobin;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_hedge_ms = 80;
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(4);
    }
    // Temporarily put node 1 in cooldown so only node 0 is sampled during training.
    {
        let mut h = st_rr
            .egress_health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        h.nodes[1].until = Some(Instant::now() + Duration::from_secs(60));
    }
    for _ in 0..6 {
        let (s, _) = connect_upstream(&st_rr, 2, &[0x44; 64]).await?;
        drop(s);
    }
    assert_eq!(rr1_hits.load(Relaxed), 0);

    // Restore node 1, blackhole node 0, and force RR start = 0 so node 0 is attempted first and hedges to node 1.
    {
        let mut h = st_rr
            .egress_health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        h.nodes[1].until = None;
    }
    st_rr.egress_rr.store(0, Relaxed);
    rr_bh0.store(true, Relaxed);
    let (s_rr, route_rr) = connect_upstream(&st_rr, 2, &[0x55; 64])
        .await
        .context("round-robin hedged failover to 450ms healthy backup must succeed")?;
    assert_eq!(route_rr, "egress");
    assert_eq!(st_rr.counters.hedge_started.load(Relaxed), 1);
    assert_eq!(st_rr.counters.hedge_won_by_backup.load(Relaxed), 1);
    drop(s_rr);

    for t in [p_task, b_task, rr0_task, rr1_task] {
        t.abort();
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inv10_f23_signaled_down_does_not_cascade_failures_or_inflate_cooldown() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let cover = cover_mock().await?;

    // Mock egress accepts 30 connections, waits until ALL 30 have written their preface and are
    // waiting for ACK, then closes ONLY the 1st connection (real transport EOF) while holding
    // the other 29 open so they cancel via `node_down` (`EgressAttemptErr::SignaledDown`).
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let all_ready = Arc::new(tokio::sync::Notify::new());
    let release_fail = Arc::new(tokio::sync::Notify::new());
    let hold_rest = Arc::new(tokio::sync::Notify::new());

    let in_flight_srv = in_flight.clone();
    let all_ready_srv = all_ready.clone();
    let release_fail_srv = release_fail.clone();
    let hold_rest_srv = hold_rest.clone();
    let srv = tokio::spawn(async move {
        for idx in 0..30usize {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            let inf = in_flight_srv.clone();
            let ar = all_ready_srv.clone();
            let rf = release_fail_srv.clone();
            let hr = hold_rest_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 88];
                if s.read_exact(&mut buf).await.is_ok() {
                    if inf.fetch_add(1, Relaxed) + 1 == 30 {
                        ar.notify_one();
                    }
                    if idx == 0 {
                        rf.notified().await;
                        // Drop socket -> real EOF transport failure on attempt #0
                        drop(s);
                    } else {
                        // Hold open until test finishes so attempts 1..30 cancel via node_down
                        hr.notified().await;
                        drop(s);
                    }
                }
            });
        }
    });

    let base_cd = Duration::from_secs(3);
    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec![addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(1));
        sm.egress_cooldown = base_cd;
        sm.egress_cooldown_max = Duration::from_secs(60);
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(10);
    }
    assert_eq!(
        st.egress_health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .nodes[0]
            .failures,
        0
    );

    let mut joins = Vec::with_capacity(30);
    for _ in 0..30 {
        let st_c = st.clone();
        joins.push(tokio::spawn(async move {
            let Some(claim) = EgressHealth::try_claim(&st_c.egress_health, 0, 2, Instant::now())
            else {
                return Err(anyhow::anyhow!("node 0 must be claimable"));
            };
            let res = dial_egress_candidate(
                &st_c,
                0,
                2,
                2,
                connect::EgressDialMode::DirectStream(&[0x11; 64]),
                Duration::from_secs(5),
            )
            .await;
            let Err(err) = res else {
                return Err(anyhow::anyhow!("all 30 attempts must fail"));
            };
            let is_signaled = matches!(err, EgressAttemptErr::SignaledDown(_));
            let _ = finalize_egress_error(&st_c, 0, claim, err);
            Ok(is_signaled)
        }));
    }

    // Confirm all 30 attempts are in-flight before injecting the single transport failure.
    all_ready.notified().await;
    assert_eq!(in_flight.load(Relaxed), 30);

    let before_fail = Instant::now();
    release_fail.notify_one();

    let mut signaled_count = 0usize;
    for j in joins {
        if j.await?? {
            signaled_count += 1;
        }
    }
    let after_fail = Instant::now();
    hold_rest.notify_waiters();
    srv.abort();

    assert_eq!(
        signaled_count, 29,
        "exactly 29 peer attempts must cancel via SignaledDown"
    );
    let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        h.nodes[0].failures, 1,
        "SignaledDown cancellations must not increment slot.failures"
    );
    let until = h.nodes[0].until.context("node 0 must be in cooldown")?;
    let min_assigned = until.saturating_duration_since(after_fail);
    let max_assigned = until.saturating_duration_since(before_fail);
    // Base cooldown is 3s with ±20% jitter -> [2400ms, 3600ms], never inflated to 2*base (6s) or max (60s).
    assert!(
        max_assigned >= Duration::from_millis(2350) && min_assigned <= Duration::from_millis(3650),
        "assigned cooldown must equal base ±20% jitter (min={min_assigned:?}, max={max_assigned:?})"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MockWsPreface {
    nonce: Option<[u8; 16]>,
    magic: [u8; 4],
    dc: i16,
    len: usize,
}

#[derive(Clone)]
enum MockWsBehavior {
    Ack(u8),
    DelayClose(Duration),
    HoldNoAck,
    HangUpgrade(Duration),
    CloseUpgrade,
    AckAndCapture(Arc<std::sync::Mutex<Vec<Vec<u8>>>>),
}

struct MockWsServer {
    addr: SocketAddr,
    prefaces: Arc<std::sync::Mutex<Vec<MockWsPreface>>>,
    task: JoinHandle<()>,
}

impl Drop for MockWsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_mock_ws_server(behaviors: Vec<MockWsBehavior>) -> Result<MockWsServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let prefaces = Arc::new(std::sync::Mutex::new(Vec::new()));
    let queue = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(
        behaviors,
    )));
    let p_srv = prefaces.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let behavior = queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
                .unwrap_or(MockWsBehavior::HoldNoAck);
            let p_conn = p_srv.clone();
            tokio::spawn(async move {
                if let MockWsBehavior::HangUpgrade(delay) = &behavior {
                    tokio::time::sleep(*delay).await;
                    return;
                }
                if matches!(behavior, MockWsBehavior::CloseUpgrade) {
                    return;
                }
                let mut raw = Vec::new();
                let mut chunk = [0u8; 1024];
                let parsed = loop {
                    match wire::parse_ws_upgrade_request(&raw, true) {
                        Ok(Some(parsed)) => break parsed,
                        Ok(None) => {}
                        Err(_) => return,
                    }
                    if raw.len() > 16 * 1024 {
                        return;
                    }
                    match tcp.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                };
                let Some(key) = parsed.ws_key else {
                    return;
                };
                let accept = crate::ws_egress::compute_ws_accept(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                if tcp.write_all(resp.as_bytes()).await.is_err() || tcp.flush().await.is_err() {
                    return;
                }
                let trailing = raw[parsed.hdr_end..].to_vec();
                let mut ws = crate::ws_egress::WsStream::new(tcp, false, trailing);
                let mut magic = [0u8; 4];
                if ws.read_exact(&mut magic).await.is_err() {
                    return;
                }
                let total_len = if magic == wire::EGRESS_MAGIC_V2 {
                    wire::EGRESS_PREFACE_V2_LEN
                } else if magic == wire::EGRESS_MAGIC_V3 {
                    wire::EGRESS_PREFACE_V3_LEN
                } else if magic == wire::EGRESS_MAGIC_V4 {
                    wire::EGRESS_PREFACE_V4_LEN
                } else {
                    return;
                };
                let mut rest = vec![0u8; total_len - 4];
                if ws.read_exact(&mut rest).await.is_err() {
                    return;
                }
                let dc = if magic == wire::EGRESS_MAGIC_V4 {
                    i16::from_be_bytes([rest[0], rest[1]])
                } else {
                    i16::from_le_bytes([rest[0], rest[1]])
                };
                p_conn
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(MockWsPreface {
                        nonce: if magic == wire::EGRESS_MAGIC_V2 {
                            None
                        } else {
                            rest[10..26].try_into().ok()
                        },
                        magic,
                        dc,
                        len: total_len,
                    });
                match behavior {
                    MockWsBehavior::Ack(byte) => {
                        if ws.write_all(&[byte]).await.is_err() {
                            return;
                        }
                        let _ = ws.flush().await;
                        let mut tmp = [0u8; 1];
                        let _ = timeout(Duration::from_millis(100), ws.read(&mut tmp)).await;
                    }
                    MockWsBehavior::DelayClose(delay) => {
                        tokio::time::sleep(delay).await;
                    }
                    MockWsBehavior::HoldNoAck => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    MockWsBehavior::AckAndCapture(captured) => {
                        if ws.write_all(&[EGRESS_ACK_OK]).await.is_err() {
                            return;
                        }
                        let _ = ws.flush().await;
                        let mut buf = [0u8; 1024];
                        if let Ok(Ok(n)) =
                            timeout(Duration::from_millis(500), ws.read(&mut buf)).await
                        {
                            if n > 0 {
                                captured
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push(buf[..n].to_vec());
                            }
                        }
                    }
                    MockWsBehavior::HangUpgrade(_) | MockWsBehavior::CloseUpgrade => {}
                }
            });
        }
    });
    Ok(MockWsServer {
        addr,
        prefaces,
        task,
    })
}

async fn mock_ws_state(server: &MockWsServer, warm_count: usize) -> Result<Arc<State>> {
    let endpoint: EgressEndpoint = format!("ws://{}/ws/check", server.addr).parse()?;
    let EgressEndpoint::Ws(ws_endpoint) = &endpoint else {
        bail!("expected WS endpoint");
    };
    let pool = Arc::new(crate::ws_egress::WsWarmPool::new(
        std::slice::from_ref(&endpoint),
        0,
        None,
    )?);
    for _ in 0..warm_count {
        let warm = crate::ws_egress::dial_ws_endpoint(ws_endpoint, None, false).await?;
        if !pool.push_warm_for_test(0, warm) {
            bail!("failed to inject warm WS stream");
        }
    }
    let mut state = state("127.0.0.1:1".parse()?, "127.0.0.1:1".parse()?);
    let sm = Arc::get_mut(&mut state).context("unique state")?;
    sm.egress_upstreams = vec![endpoint];
    sm.ws_pool = Some(pool);
    sm.egress_strategy = EgressStrategy::Ordered;
    sm.egress_health = std::sync::Mutex::new(EgressHealth::new(1));
    sm.egress_cooldown = Duration::from_secs(10);
    sm.egress_cooldown_max = Duration::from_secs(60);
    sm.egress_use_mtv3 = false;
    sm.egress_hedge_ms = 0;
    sm.mtv4_cooldown = std::sync::Mutex::new(vec![None]);
    Ok(state)
}

#[tokio::test]
async fn inv10_f23_ws_ack_timeout_after_preface_is_dc_level_for_empty_and_filled_pool() -> Result<()>
{
    use std::sync::atomic::Ordering::Relaxed;
    for filled in [false, true] {
        let server = spawn_mock_ws_server(vec![
            MockWsBehavior::HoldNoAck,
            MockWsBehavior::Ack(EGRESS_ACK_OK),
        ])
        .await?;
        let warm_count = usize::from(filled) * 2;
        let st = mock_ws_state(&server, warm_count).await?;
        let notifier = EgressHealth::node_down_notifier(&st.egress_health, 0);
        let node_down = notifier.notified();
        tokio::pin!(node_down);
        node_down.as_mut().enable();
        let per_try = Duration::from_millis(150);
        let claim =
            EgressHealth::try_claim(&st.egress_health, 0, 2, Instant::now()).context("claim")?;
        let started = Instant::now();
        let Err(err) = dial_egress_candidate(
            &st,
            0,
            2,
            2,
            connect::EgressDialMode::DirectStream(&[0x11; 64]),
            per_try,
        )
        .await
        else {
            bail!("filled={filled}: DC 2 must time out waiting for ACK");
        };
        assert!(
            matches!(err, EgressAttemptErr::DcAckTimeout(_)),
            "filled={filled}: ACK timeout after preface must be DcAckTimeout, got {}",
            match &err {
                EgressAttemptErr::Node(_) => "Node",
                EgressAttemptErr::Dc(_) => "Dc",
                EgressAttemptErr::DcAckTimeout(_) => "DcAckTimeout",
                EgressAttemptErr::SignaledDown(_) => "SignaledDown",
                EgressAttemptErr::Mtv4Unsupported(_) => "Mtv4Unsupported",
            }
        );
        let elapsed = started.elapsed();
        assert!(elapsed >= per_try, "filled={filled}: elapsed={elapsed:?}");
        assert!(
            elapsed < per_try + Duration::from_millis(400),
            "filled={filled}: elapsed={elapsed:?}"
        );
        assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 88);
        assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 0);
        let _ = finalize_egress_error(&st, 0, claim, err);
        {
            let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                h.nodes[0].until.is_none(),
                "filled={filled}: single ACK timeout must not cool whole node"
            );
            assert!(
                h.dc_slots.get(&(0, 2)).and_then(|s| s.until).is_some(),
                "filled={filled}: (node 0, DC 2) must be in cooldown"
            );
            assert_eq!(h.node_ack_timeouts[0].entries.len(), 1);
        }
        assert!(
            timeout(Duration::from_millis(30), &mut node_down)
                .await
                .is_err(),
            "filled={filled}: node_down must not be signaled on single DC timeout"
        );

        let (stream, route) = connect_upstream(&st, 4, &[0x22; 64])
            .await
            .with_context(|| format!("filled={filled}: DC 4 must answer on same node"))?;
        assert_eq!(route, "egress");
        drop(stream);
        assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 176);
        assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 1);
        let prefaces = server.prefaces.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(prefaces.len(), 2, "filled={filled}");
        assert_eq!(prefaces[0].dc, 2, "filled={filled}");
        assert_eq!(prefaces[1].dc, 4, "filled={filled}");
        for preface in prefaces.iter() {
            assert_eq!(preface.magic, wire::EGRESS_MAGIC_V2, "filled={filled}");
            assert_eq!(preface.len, wire::EGRESS_PREFACE_V2_LEN, "filled={filled}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn inv10_f23_ws_stale_warm_socket_resets_stage_and_keeps_single_budget() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let server = spawn_mock_ws_server(vec![
        MockWsBehavior::DelayClose(Duration::from_millis(250)),
        MockWsBehavior::HangUpgrade(Duration::from_secs(2)),
    ])
    .await?;
    let st = mock_ws_state(&server, 1).await?;
    let notifier = EgressHealth::node_down_notifier(&st.egress_health, 0);
    let node_down = notifier.notified();
    tokio::pin!(node_down);
    node_down.as_mut().enable();
    let per_try = Duration::from_millis(500);
    let claim =
        EgressHealth::try_claim(&st.egress_health, 0, 2, Instant::now()).context("claim")?;
    let started = Instant::now();
    let Err(err) = dial_egress_candidate(
        &st,
        0,
        2,
        2,
        connect::EgressDialMode::DirectStream(&[0x33; 64]),
        per_try,
    )
    .await
    else {
        bail!("stale warm fallback with hung upgrade must time out");
    };
    let elapsed = started.elapsed();
    assert!(
        matches!(err, EgressAttemptErr::Node(_)),
        "fresh connection that hangs before preface write must be Node-level, got {}",
        match &err {
            EgressAttemptErr::Node(_) => "Node",
            EgressAttemptErr::Dc(_) => "Dc",
            EgressAttemptErr::DcAckTimeout(_) => "DcAckTimeout",
            EgressAttemptErr::SignaledDown(_) => "SignaledDown",
            EgressAttemptErr::Mtv4Unsupported(_) => "Mtv4Unsupported",
        }
    );
    assert!(
        elapsed >= per_try - Duration::from_millis(40),
        "elapsed={elapsed:?}"
    );
    assert!(
        elapsed < per_try + Duration::from_millis(180),
        "warm attempt and fresh connection must share one budget, elapsed={elapsed:?}"
    );
    assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 88);
    assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 0);
    assert_eq!(
        server
            .prefaces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
        1,
        "hung fresh upgrade must not write a preface"
    );
    let _ = finalize_egress_error(&st, 0, claim, err);
    {
        let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        assert!(h.nodes[0].until.is_some());
    }
    timeout(Duration::from_millis(50), &mut node_down)
        .await
        .context("node_down must be signaled on pre-write failure")?;
    Ok(())
}

#[tokio::test]
async fn inv10_f23_ws_stale_warm_then_fresh_ack_hang_is_dc_ack_timeout() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let server = spawn_mock_ws_server(vec![
        MockWsBehavior::DelayClose(Duration::from_millis(30)),
        MockWsBehavior::HoldNoAck,
    ])
    .await?;
    let st = mock_ws_state(&server, 1).await?;
    let claim =
        EgressHealth::try_claim(&st.egress_health, 0, 2, Instant::now()).context("claim")?;
    let per_try = Duration::from_millis(500);
    let started = Instant::now();
    let Err(err) = dial_egress_candidate(
        &st,
        0,
        2,
        2,
        connect::EgressDialMode::DirectStream(&[0x99; 64]),
        per_try,
    )
    .await
    else {
        bail!("fresh connection after stale warm socket must time out waiting for ACK");
    };
    let elapsed = started.elapsed();
    assert!(
        matches!(err, EgressAttemptErr::DcAckTimeout(_)),
        "fresh ACK hang after stale warm socket must be DcAckTimeout"
    );
    assert!(
        elapsed >= per_try - Duration::from_millis(40),
        "elapsed={elapsed:?}"
    );
    assert!(
        elapsed < per_try + Duration::from_millis(180),
        "stale warm attempt and fresh ACK wait must share one budget, elapsed={elapsed:?}"
    );
    assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 176);
    assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 0);
    assert_eq!(
        server
            .prefaces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
        2
    );
    let _ = finalize_egress_error(&st, 0, claim, err);
    let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
    assert!(h.nodes[0].until.is_none());
    assert!(h.dc_slots.get(&(0, 2)).and_then(|s| s.until).is_some());
    Ok(())
}

#[tokio::test]
async fn inv10_f23_ws_ack_errors_and_mtv4_rejection_match_warm_and_fresh() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    for warm in [false, true] {
        let warm_count = usize::from(warm);
        // Negative ACK -> DC-level for MTV2, both warm and fresh.
        let server = spawn_mock_ws_server(vec![MockWsBehavior::Ack(EGRESS_ACK_ERR)]).await?;
        let st = mock_ws_state(&server, warm_count).await?;
        let claim =
            EgressHealth::try_claim(&st.egress_health, 0, 2, Instant::now()).context("claim")?;
        let Err(err) = dial_egress_candidate(
            &st,
            0,
            2,
            2,
            connect::EgressDialMode::DirectStream(&[0x44; 64]),
            Duration::from_secs(1),
        )
        .await
        else {
            bail!("warm={warm}: negative ACK must fail");
        };
        assert!(
            matches!(err, EgressAttemptErr::Dc(_)),
            "warm={warm}: negative ACK must be Dc-level"
        );
        assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 88);
        assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 1);
        let _ = finalize_egress_error(&st, 0, claim, err);
        {
            let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
            assert!(h.nodes[0].until.is_none(), "warm={warm}");
            assert!(h.dc_slots.get(&(0, 2)).and_then(|s| s.until).is_some());
        }

        // Invalid ACK byte -> Node-level, both warm and fresh.
        let server = spawn_mock_ws_server(vec![MockWsBehavior::Ack(0x7f)]).await?;
        let st = mock_ws_state(&server, warm_count).await?;
        let claim =
            EgressHealth::try_claim(&st.egress_health, 0, 2, Instant::now()).context("claim")?;
        let Err(err) = dial_egress_candidate(
            &st,
            0,
            2,
            2,
            connect::EgressDialMode::DirectStream(&[0x55; 64]),
            Duration::from_secs(1),
        )
        .await
        else {
            bail!("warm={warm}: invalid ACK must fail");
        };
        assert!(
            matches!(err, EgressAttemptErr::Node(_)),
            "warm={warm}: invalid ACK byte must be Node-level"
        );
        assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 88);
        assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 1);
        let _ = finalize_egress_error(&st, 0, claim, err);
        {
            let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
            assert!(h.nodes[0].until.is_some(), "warm={warm}");
        }

        // MTV4 rejection (negative ACK) -> separate protocol cooldown only.
        let server = spawn_mock_ws_server(vec![MockWsBehavior::Ack(EGRESS_ACK_ERR)]).await?;
        let st = mock_ws_state(&server, warm_count).await?;
        let claim =
            EgressHealth::try_claim(&st.egress_health, 0, 2, Instant::now()).context("claim")?;
        let Err(err) = dial_egress_candidate(
            &st,
            0,
            2,
            2,
            connect::EgressDialMode::FramedMe {
                proto: wire::ClientProtoKind::Intermediate,
                client_addr: None,
            },
            Duration::from_secs(1),
        )
        .await
        else {
            bail!("warm={warm}: MTV4 rejection must fail");
        };
        assert!(
            matches!(err, EgressAttemptErr::Mtv4Unsupported(_)),
            "warm={warm}: MTV4 negative ACK must be Mtv4Unsupported"
        );
        assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 70);
        assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 1);
        let _ = finalize_egress_error(&st, 0, claim, err);
        {
            let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
            assert!(h.nodes[0].until.is_none(), "warm={warm}");
            assert!(h.nodes[0].failures == 0, "warm={warm}");
            assert!(h.dc_slots.is_empty(), "warm={warm}");
            assert!(!h.node_failed[0], "warm={warm}");
        }
        {
            let cooldown = st.mtv4_cooldown.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                cooldown[0].is_some(),
                "warm={warm}: mtv4_cooldown must be set"
            );
        }

        // Failure before preface write (upgrade closed) -> Node-level, no TX/RX counters.
        let server = spawn_mock_ws_server(vec![MockWsBehavior::CloseUpgrade]).await?;
        let st = mock_ws_state(&server, 0).await?;
        let claim =
            EgressHealth::try_claim(&st.egress_health, 0, 2, Instant::now()).context("claim")?;
        let Err(err) = dial_egress_candidate(
            &st,
            0,
            2,
            2,
            connect::EgressDialMode::DirectStream(&[0x66; 64]),
            Duration::from_secs(1),
        )
        .await
        else {
            bail!("warm={warm}: closed upgrade must fail");
        };
        assert!(
            matches!(err, EgressAttemptErr::Node(_)),
            "warm={warm}: failure before preface write must be Node-level"
        );
        assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 0);
        assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 0);
        let _ = finalize_egress_error(&st, 0, claim, err);
        {
            let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
            assert!(h.nodes[0].until.is_some(), "warm={warm}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn inv10_f23_ws_warm_ack_timeouts_escalate_on_two_distinct_dcs() -> Result<()> {
    let server =
        spawn_mock_ws_server(vec![MockWsBehavior::HoldNoAck, MockWsBehavior::HoldNoAck]).await?;
    let st = mock_ws_state(&server, 2).await?;
    let notifier = EgressHealth::node_down_notifier(&st.egress_health, 0);
    let node_down = notifier.notified();
    tokio::pin!(node_down);
    node_down.as_mut().enable();
    for dc in [2i16, 4i16] {
        let claim =
            EgressHealth::try_claim(&st.egress_health, 0, dc, Instant::now()).context("claim")?;
        let Err(err) = dial_egress_candidate(
            &st,
            0,
            dc,
            dc,
            connect::EgressDialMode::DirectStream(&[0x77; 64]),
            Duration::from_millis(100),
        )
        .await
        else {
            bail!("DC {dc} must time out waiting for ACK");
        };
        assert!(
            matches!(err, EgressAttemptErr::DcAckTimeout(_)),
            "DC {dc}: expected DcAckTimeout"
        );
        let _ = finalize_egress_error(&st, 0, claim, err);
    }
    {
        let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            h.nodes[0].failures, 1,
            "two distinct DC ACK timeouts escalate the node once"
        );
        assert!(h.nodes[0].until.is_some());
    }
    timeout(Duration::from_millis(50), &mut node_down)
        .await
        .context("node_down must be signaled on escalation")?;
    Ok(())
}

#[tokio::test]
async fn inv10_f23_ws_stale_warm_retry_does_not_duplicate_client_data() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let captured = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let server = spawn_mock_ws_server(vec![
        MockWsBehavior::DelayClose(Duration::from_millis(20)),
        MockWsBehavior::AckAndCapture(captured.clone()),
    ])
    .await?;
    let st = mock_ws_state(&server, 1).await?;
    let (mut stream, route) = connect_upstream(&st, 2, &[0x88; 64]).await?;
    assert_eq!(route, "egress");
    let payload = b"single-client-request".to_vec();
    stream.write_all(&payload).await?;
    stream.shutdown().await?;
    timeout(Duration::from_secs(1), async {
        loop {
            if !captured
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .context("fresh WS connection did not receive client payload")?;
    let chunks = captured.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(chunks.concat(), payload);
    assert_eq!(
        server
            .prefaces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
        2,
        "only handshake preface is retried after stale warm socket"
    );
    assert_eq!(st.counters.upstream_tx_bytes.load(Relaxed), 176);
    assert_eq!(st.counters.upstream_rx_bytes.load(Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn inv10_f23_ack_timeout_after_preface_is_dc_level_while_connect_timeout_is_node_level(
) -> Result<()> {
    let cover = cover_mock().await?;

    // Mock egress: for DC 2 (DC-A) accepts TCP, reads full 88-byte MTV2 preface, then stalls ACK
    // longer than actual per_try; for DC 4 (DC-B) responds immediately with EGRESS_ACK_OK.
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 88];
                if s.read_exact(&mut buf).await.is_ok() {
                    let dc = i16::from_le_bytes([buf[4], buf[5]]);
                    if dc == 2 {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    } else {
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                        let mut drain = [0u8; 16];
                        let _ = timeout(Duration::from_secs(2), s.read(&mut drain)).await;
                    }
                }
            });
        }
    });

    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec![addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(1));
        sm.egress_cooldown = Duration::from_secs(10);
        sm.egress_cooldown_max = Duration::from_secs(60);
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(4);
    }
    // Seed 4 fast samples on node 0 so adaptive_per_try is active (300ms).
    for _ in 0..4 {
        EgressHealth::record_ack_latency(&st.egress_health, 0, Duration::from_millis(10));
    }
    let max_per_try = Duration::from_secs(2);
    let actual_per_try = EgressHealth::adaptive_per_try(&st.egress_health, 0, max_per_try);

    // Scenario 1: TCP established + full preface written + ACK exceeds actual_per_try (5s > actual_per_try).
    let notifier = EgressHealth::node_down_notifier(&st.egress_health, 0);
    let node_down_fut = notifier.notified();
    tokio::pin!(node_down_fut);
    node_down_fut.as_mut().enable();

    let claim_a =
        EgressHealth::try_claim(&st.egress_health, 0, 2, Instant::now()).context("claim DC-A")?;
    let Err(err_a) = dial_egress_candidate(
        &st,
        0,
        2,
        2,
        connect::EgressDialMode::DirectStream(&[0x11; 64]),
        actual_per_try,
    )
    .await
    else {
        anyhow::bail!("DC-A must time out waiting for ACK");
    };
    assert!(
        matches!(err_a, EgressAttemptErr::DcAckTimeout(_)),
        "ACK timeout after full preface write must be classified as DcAckTimeout"
    );
    let _ = finalize_egress_error(&st, 0, claim_a, err_a);

    // Verify: (node 0, DC 2) is in cooldown, node 0 itself is NOT in cooldown, node_down NOT sent.
    {
        let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            h.nodes[0].until.is_none(),
            "whole node must NOT be cooled down on ACK timeout after preface"
        );
        assert!(
            h.dc_slots.get(&(0, 2)).and_then(|s| s.until).is_some(),
            "(node 0, DC-A) must be in cooldown"
        );
    }
    assert!(
        timeout(Duration::from_millis(20), &mut node_down_fut)
            .await
            .is_err(),
        "node_down must NOT be signaled on DC-level ACK timeout"
    );

    // While DC-A (2) is still in cooldown, DC-B (4) connects cleanly through the SAME node 0!
    let (stream_b, route_b) = connect_upstream(&st, 4, &[0x22; 64])
        .await
        .context("DC-B must succeed through same node while DC-A is in cooldown")?;
    assert_eq!(route_b, "egress");
    drop(stream_b);
    srv.abort();

    // Scenario 2: Real transport failure before preface write (closed port -> connection refused)
    // cools down the whole node AND signals node_down.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead_listener.local_addr()?;
    drop(dead_listener);

    let mut st2 = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st2).context("unique state")?;
        sm.egress_upstreams = vec![dead_addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(1));
        sm.egress_cooldown = Duration::from_secs(10);
        sm.egress_cooldown_max = Duration::from_secs(60);
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(4);
    }
    let notifier2 = EgressHealth::node_down_notifier(&st2.egress_health, 0);
    let node_down_fut2 = notifier2.notified();
    tokio::pin!(node_down_fut2);
    node_down_fut2.as_mut().enable();

    let claim_dead = EgressHealth::try_claim(&st2.egress_health, 0, 2, Instant::now())
        .context("claim dead node")?;
    let Err(err_dead) = dial_egress_candidate(
        &st2,
        0,
        2,
        2,
        connect::EgressDialMode::DirectStream(&[0x33; 64]),
        Duration::from_secs(1),
    )
    .await
    else {
        anyhow::bail!("closed port must fail");
    };
    assert!(
        matches!(err_dead, EgressAttemptErr::Node(_)),
        "pre-preface transport error must be Node-level"
    );
    let _ = finalize_egress_error(&st2, 0, claim_dead, err_dead);

    {
        let h2 = st2.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            h2.nodes[0].until.is_some(),
            "whole node must be in cooldown after pre-preface transport failure"
        );
    }
    timeout(Duration::from_millis(50), &mut node_down_fut2)
        .await
        .context("node_down must be signaled on pre-preface transport failure")?;
    Ok(())
}

#[test]
fn inv10_f23_compare_per_try_floor_policies_slow_route_vs_blackhole() {
    // Compare Policy A: fixed 800ms floor vs Policy B: max(300ms, 2*p95) clamped to max_per_try=2000ms.
    let max_ms = 2000u64;
    let policy_a = |samples: &[u64]| -> u64 {
        let mut s = samples.to_vec();
        s.sort_unstable();
        let med = s[s.len() / 2];
        med.saturating_mul(3).clamp(800, max_ms)
    };
    let policy_b = |samples: &[u64]| -> u64 {
        let h = std::sync::Mutex::new(EgressHealth::new(1));
        for &ms in samples {
            EgressHealth::record_ack_latency(&h, 0, Duration::from_millis(ms));
        }
        EgressHealth::adaptive_per_try(&h, 0, Duration::from_millis(max_ms)).as_millis() as u64
    };

    // (a) Healthy slow/jittery route: 18 samples at 120ms, 2 tail samples at 420ms -> p95=420ms.
    let mut slow_samples = vec![120u64; 18];
    slow_samples.extend_from_slice(&[420, 420]);
    let per_try_a_slow = policy_a(&slow_samples);
    let per_try_b_slow = policy_b(&slow_samples);
    // Both avoid false timeouts on 500ms tail spikes (A=800ms, B=840ms); Policy B even scales above 800ms for slower tails!
    assert_eq!(per_try_a_slow, 800);
    assert_eq!(per_try_b_slow, 840);

    // (b) Fast route hitting blackhole (no hedge / 2nd attempt): 19 samples at 15ms, 1 at 40ms -> p95=40ms.
    let mut fast_samples = vec![15u64; 19];
    fast_samples.push(40);
    let per_try_a_bh = policy_a(&fast_samples);
    let per_try_b_bh = policy_b(&fast_samples);
    // Policy B cuts unhedged blackhole detection from 800ms down to 300ms (2.67x faster).
    assert_eq!(per_try_a_bh, 800);
    assert_eq!(per_try_b_bh, 300);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inv10_f23_hung_egress_ack_timeout_escalation_and_isolated_dc_isolation() -> Result<()> {
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    let cover = cover_mock().await?;

    // Helper: hung egress accepts TCP, reads preface, never sends ACK.
    let l_hung = TcpListener::bind("127.0.0.1:0").await?;
    let a_hung = l_hung.local_addr()?;
    let hung_accepts = Arc::new(AtomicUsize::new(0));
    let hung_accepts_srv = hung_accepts.clone();
    let t_hung = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut s, _)) = l_hung.accept().await {
            hung_accepts_srv.fetch_add(1, Relaxed);
            let mut buf = [0u8; 88];
            let _ = s.read_exact(&mut buf).await;
            held.push(s);
        }
    });

    // Helper: healthy backup runs on dedicated OS threads so backup replies never contend
    // with Tokio runtime worker scheduling under heavy workspace test concurrency.
    let std_ok = std::net::TcpListener::bind("127.0.0.1:0")?;
    let a_ok = std_ok.local_addr()?;
    let stop_ok = Arc::new(AtomicBool::new(false));
    let stop_ok_srv = stop_ok.clone();
    let ok_thread = std::thread::spawn(move || {
        while let Ok((mut s, _)) = std_ok.accept() {
            if stop_ok_srv.load(Relaxed) {
                break;
            }
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 88];
                if s.read_exact(&mut buf).is_ok() {
                    let _ = s.write_all(&[EGRESS_ACK_OK]);
                    let _ = s.flush();
                    let mut drain = [0u8; 16];
                    let _ = s.read(&mut drain);
                }
            });
        }
    });

    // Scenario 1 ("egress hung: TCP accepted, no ACK"): 21 sequential connections across different DCs
    // with hedge disabled (hedge_ms=0) to isolate per_try escalation directly.
    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec![a_hung.into(), a_ok.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_hedge_ms = 0;
        sm.egress_cooldown = Duration::from_secs(10);
        sm.egress_cooldown_max = Duration::from_secs(60);
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(4);
    }
    // Seed 4 fast samples on primary so adaptive per_try = 300ms.
    for _ in 0..4 {
        EgressHealth::record_ack_latency(&st.egress_health, 0, Duration::from_millis(10));
    }

    let dcs: [i16; 7] = [2, 4, -2, -4, 1, 3, 5];
    let mut lats_ms = Vec::with_capacity(21);
    for i in 0..21usize {
        let dc = dcs[i % dcs.len()];
        let t0 = Instant::now();
        let (s, route) = connect_upstream(&st, dc, &[0x11; 64]).await?;
        assert_eq!(route, "egress");
        drop(s);
        lats_ms.push(t0.elapsed().as_millis() as u64);
    }
    lats_ms.sort_unstable();
    let p50 = lats_ms[lats_ms.len() / 2];
    let p95 = lats_ms[((lats_ms.len() * 95).div_ceil(100)).saturating_sub(1)];
    let slow_count = lats_ms.iter().filter(|&&ms| ms >= 250).count();
    let primary_dials = hung_accepts.load(Relaxed);
    eprintln!(
        "F3B_MEASURE_HUNG_EGRESS: p50={p50}ms p95={p95}ms slow_attempts={slow_count}/21 primary_dials={primary_dials}"
    );

    // After escalation on >=2 distinct DCs (2 and 4), primary node 0 MUST be in node-level cooldown!
    {
        let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            h.nodes[0].until.is_some(),
            "hung egress must escalate to node-level cooldown after >=2 distinct DC ACK timeouts"
        );
    }
    // Structurally, primary was dialed only for the first 2 distinct DCs (plus at most 1 probe), not all 21!
    assert!(
        (2..=3).contains(&primary_dials),
        "after escalation primary must only be dialed 2..=3 times out of 21, got {primary_dials}"
    );
    assert!(
        slow_count <= 3,
        "after escalation only <=3 attempts should pay per_try (got {slow_count}/21, p50={p50}ms, p95={p95}ms)"
    );

    // Scenario 2: one slow DC (DC 2) on a healthy node (DC 4 responds OK) -> stays DC-level, node NOT cooled down.
    let l_partial = TcpListener::bind("127.0.0.1:0").await?;
    let a_partial = l_partial.local_addr()?;
    let t_partial = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l_partial.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 88];
                if s.read_exact(&mut buf).await.is_ok() {
                    let dc = i16::from_le_bytes([buf[4], buf[5]]);
                    if dc == 2 {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    } else {
                        let _ = s.write_all(&[EGRESS_ACK_OK]).await;
                        let mut drain = [0u8; 16];
                        let _ = timeout(Duration::from_secs(2), s.read(&mut drain)).await;
                    }
                }
            });
        }
    });

    let mut st2 = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st2).context("unique state")?;
        sm.egress_upstreams = vec![a_partial.into(), a_ok.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_hedge_ms = 0;
        sm.egress_cooldown = Duration::from_secs(10);
        sm.egress_cooldown_max = Duration::from_secs(60);
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(4);
    }
    for _ in 0..4 {
        EgressHealth::record_ack_latency(&st2.egress_health, 0, Duration::from_millis(10));
    }
    // One isolated ACK timeout on DC 2 fails over to backup, cooling down only (node 0, DC 2).
    let (s_dc2, _) = connect_upstream(&st2, 2, &[0x22; 64]).await?;
    drop(s_dc2);
    {
        let h2 = st2.egress_health.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            h2.nodes[0].until.is_none(),
            "single DC timeout must not cool down whole node"
        );
        assert!(h2.dc_slots.get(&(0, 2)).and_then(|s| s.until).is_some());
    }
    // DC 4 on the SAME primary node 0 succeeds immediately without touching backup!
    let (s_dc4, _) = connect_upstream(&st2, 4, &[0x33; 64]).await?;
    drop(s_dc4);

    stop_ok.store(true, Relaxed);
    let _ = std::net::TcpStream::connect(a_ok);
    let _ = ok_thread.join();
    for t in [t_hung, t_partial] {
        t.abort();
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inv10_f23_hung_egress_30_parallel_single_escalation_and_base_cooldown() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let cover = cover_mock().await?;

    // Hung egress accepts all 30 TCP connections, reads full preface, never sends ACK.
    let l_hung = TcpListener::bind("127.0.0.1:0").await?;
    let a_hung = l_hung.local_addr()?;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let all_ready = Arc::new(tokio::sync::Notify::new());
    let hold_open = Arc::new(tokio::sync::Notify::new());

    let inf_srv = in_flight.clone();
    let ar_srv = all_ready.clone();
    let ho_srv = hold_open.clone();
    let t_hung = tokio::spawn(async move {
        for _ in 0..30usize {
            let Ok((mut s, _)) = l_hung.accept().await else {
                break;
            };
            let inf = inf_srv.clone();
            let ar = ar_srv.clone();
            let ho = ho_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 88];
                if s.read_exact(&mut buf).await.is_ok() {
                    if inf.fetch_add(1, Relaxed) + 1 == 30 {
                        ar.notify_one();
                    }
                    ho.notified().await;
                    drop(s);
                }
            });
        }
    });

    let base_cd = Duration::from_secs(3);
    let mut st = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.egress_upstreams = vec![a_hung.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(1));
        sm.egress_cooldown = base_cd;
        sm.egress_cooldown_max = Duration::from_secs(60);
        sm.egress_use_mtv3 = false;
        sm.handshake = Duration::from_secs(10);
    }

    let dcs: [i16; 7] = [2, 4, -2, -4, 1, 3, 5];
    let before_spawn = Instant::now();
    let mut joins = Vec::with_capacity(30);
    for i in 0..30usize {
        let st_c = st.clone();
        let dc = dcs[i % dcs.len()];
        joins.push(tokio::spawn(async move {
            let Some(claim) = EgressHealth::try_claim(&st_c.egress_health, 0, dc, Instant::now())
            else {
                return Err(anyhow::anyhow!(
                    "node 0 must be claimable before first timeout"
                ));
            };
            let res = dial_egress_candidate(
                &st_c,
                0,
                dc,
                dc.abs(),
                connect::EgressDialMode::DirectStream(&[0x11; 64]),
                Duration::from_millis(500),
            )
            .await;
            let Err(err) = res else {
                return Err(anyhow::anyhow!("all 30 attempts to hung egress must fail"));
            };
            let _ = finalize_egress_error(&st_c, 0, claim, err);
            Ok(())
        }));
    }

    // Confirm all 30 attempts started and wrote preface BEFORE the first 500ms timeout fires.
    all_ready.notified().await;
    assert_eq!(in_flight.load(Relaxed), 30);

    for j in joins {
        j.await??;
    }
    let after_joins = Instant::now();
    hold_open.notify_waiters();
    t_hung.abort();

    let h = st.egress_health.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        h.nodes[0].failures, 1,
        "30 concurrent hung-egress attempts must trigger exactly ONE escalation (failures == 1)"
    );
    let until = h.nodes[0].until.context("node 0 must be in cooldown")?;
    // Escalation fired between before_spawn + 500ms and after_joins; cooldown is base_cd (3s ± 20% = [2400ms, 3600ms]).
    let min_assigned = until.saturating_duration_since(after_joins);
    let max_assigned = until.saturating_duration_since(before_spawn + Duration::from_millis(500));
    assert!(
        max_assigned >= Duration::from_millis(2350) && min_assigned <= Duration::from_millis(3650),
        "assigned cooldown must equal base ±20% jitter (min={min_assigned:?}, max={max_assigned:?})"
    );
    Ok(())
}

#[tokio::test]
async fn stale_warm_reconnect_uses_a_fresh_handshake() -> Result<()> {
    for framed in [false, true] {
        let server = spawn_mock_ws_server(vec![
            MockWsBehavior::DelayClose(Duration::ZERO),
            MockWsBehavior::Ack(EGRESS_ACK_OK),
        ])
        .await?;
        let mut st = mock_ws_state(&server, 1).await?;
        Arc::get_mut(&mut st)
            .context("unique state")?
            .egress_use_mtv3 = true;
        if framed {
            connect::connect_upstream_mtv4(&st, 2, wire::ClientProtoKind::PaddedIntermediate, None)
                .await?;
        } else {
            connect_upstream(&st, 2, &[0x88; 64]).await?;
        }
        let seen = server.prefaces.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(seen.len(), 2);
        assert!(seen[0].nonce.is_some() && seen[1].nonce.is_some());
        assert_ne!(seen[0].nonce, seen[1].nonce);
    }
    Ok(())
}

#[tokio::test]
async fn ws_pool_stop_interrupts_stalled_upgrade() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let endpoint: EgressEndpoint = format!("ws://{}/ws/check", listener.local_addr()?).parse()?;
    let mut st = state(listener.local_addr()?, listener.local_addr()?);
    Arc::get_mut(&mut st).context("unique state")?.handshake = Duration::from_secs(5);
    let pool = Arc::new(crate::ws_egress::WsWarmPool::new(&[endpoint], 1, None)?);
    let (stop, rx) = tokio::sync::watch::channel(false);
    let tasks = pool.spawn_replenishers(st, rx);
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept()).await??;
    let mut request = [0; 4];
    timeout(Duration::from_secs(1), socket.read_exact(&mut request)).await??;
    assert_eq!(&request, b"GET ");
    stop.send(true)?;
    for task in tasks {
        timeout(Duration::from_secs(1), task).await??;
    }
    assert!(pool.pop_warm(0).is_none());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn inv10_f24_recovery_relearns_ack_after_latency_jump() -> Result<()> {
    let addr: SocketAddr = "127.0.0.1:1".parse()?;
    let mut st = state(addr, addr);
    let s = Arc::get_mut(&mut st).context("unique state")?;
    s.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
    let h = &s.egress_health;
    let limit = Duration::from_secs(2);
    let slow = Duration::from_millis(450);
    for node in 0..2 {
        for _ in 0..32 {
            EgressHealth::record_ack_latency(h, node, Duration::from_millis(40));
        }
    }
    let before = EgressHealth::adaptive_per_try(h, 0, limit);
    assert_eq!(before, Duration::from_millis(300));
    let first = EgressHealth::try_claim(h, 0, 2, Instant::now()).context("first dial")?;
    assert!(timeout(before, tokio::time::sleep(slow)).await.is_err());
    let _ = finalize_egress_error(
        s,
        0,
        first,
        EgressAttemptErr::DcAckTimeout(anyhow::anyhow!("timeout")),
    );
    // A positive background ACK clears the cooldown but cannot supply a
    // client RTT sample. The next real client must be able to learn 450 ms.
    EgressHealth::apply_background_probe(
        h,
        0,
        EgressCheck::new(2, BackgroundProbeOutcome::PositiveAck, Duration::ZERO),
        s.egress_cooldown,
        s.egress_cooldown_max,
    );
    for _ in 0..3 {
        let budget = EgressHealth::adaptive_per_try(h, 0, limit);
        timeout(budget, tokio::time::sleep(slow))
            .await
            .context("old ACKs still veto the new route")?;
        EgressHealth::record_ack_latency(h, 0, slow);
    }
    assert_eq!(EgressHealth::adaptive_per_try(h, 0, limit), slow * 2);
    assert_eq!(EgressHealth::adaptive_per_try(h, 1, limit), before);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn inv10_f24_recovery_expires_idle_ack_history() {
    let h = std::sync::Mutex::new(EgressHealth::new(1));
    let limit = Duration::from_secs(2);
    for _ in 0..3 {
        EgressHealth::record_ack_latency(&h, 0, Duration::from_millis(40));
    }
    tokio::time::advance(Duration::from_secs(121)).await;
    assert_eq!(EgressHealth::adaptive_per_try(&h, 0, limit), limit);
    EgressHealth::record_ack_latency(&h, 0, Duration::from_millis(40));
    assert_eq!(EgressHealth::adaptive_per_try(&h, 0, limit), limit);
}

#[tokio::test]
async fn inv10_f24_recovery_forced_probe_has_full_budget() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut st = state(addr, addr);
    let s = Arc::get_mut(&mut st).context("unique state")?;
    s.egress_upstreams = vec![addr.into()];
    s.handshake = Duration::from_secs(2);
    let mut health = EgressHealth::new(1);
    health.nodes[0].until = Some(Instant::now() + Duration::from_secs(15));
    s.egress_health = std::sync::Mutex::new(health);
    for _ in 0..3 {
        EgressHealth::record_ack_latency(&s.egress_health, 0, Duration::from_millis(40));
    }
    let serve = async {
        let (mut socket, _) = listener.accept().await?;
        socket.read_exact(&mut [0; 88]).await?;
        tokio::time::sleep(Duration::from_millis(450)).await;
        socket.write_all(&[EGRESS_ACK_OK]).await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(serve, connect_upstream(s, 2, &[0; 64]))?;
    Ok(())
}
