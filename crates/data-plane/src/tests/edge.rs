use super::*;

#[tokio::test]
async fn multi_secret_and_flight_shaping_authenticate_and_relay() -> Result<()> {
    let mut cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc.local_addr()?;
    let mut cfg = state(cover.addr, dc_addr);
    let state_mut = Arc::get_mut(&mut cfg).context("unique state")?;
    state_mut.access = access_lock(
        vec![
            NamedSecret {
                name: "other".into(),
                key: Zeroizing::new([0x11u8; 16]),
            },
            NamedSecret {
                name: "alice".into(),
                key: Zeroizing::new(secret()),
            },
        ],
        "example.com",
    );
    state_mut.flight_shaping = true;
    state_mut.handshake = Duration::from_secs(1);

    let (mut client, task) = proxy(cfg).await?;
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
    timeout(Duration::from_secs(3), task).await???;
    timeout(Duration::from_secs(3), dc_task).await???;
    assert!(cover.received.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn edge_to_egress_with_failover_relays_end_to_end() -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc.local_addr()?;

    let token = [0x5au8; 16];
    let bad_dc = closed_port().await?;
    let bad_egress = TcpListener::bind("127.0.0.1:0").await?;
    let bad_egress_addr = bad_egress.local_addr()?;
    let (bad_tx, bad_rx) = tokio::sync::oneshot::channel::<()>();
    let bad_task = tokio::spawn(serve_egress(
        bad_egress,
        Arc::new(HashMap::from([(2, bad_dc)])),
        token,
        8,
        Duration::from_millis(200),
        Duration::from_secs(2),
        Duration::from_millis(50),
        Arc::new(telemetry::Counters::default()),
        async move {
            let _ = bad_rx.await;
        },
    ));

    let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress_addr = egress_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let egress_dcs = Arc::new(HashMap::from([(2, dc_addr)]));
    let egress_counters = Arc::new(telemetry::Counters::default());
    let egress_task = tokio::spawn(serve_egress(
        egress_listener,
        egress_dcs,
        token,
        8,
        Duration::from_millis(200),
        Duration::from_secs(2),
        Duration::from_millis(50),
        egress_counters,
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    // Verify wrong token is rejected by egress.
    let mut rogue = TcpStream::connect(egress_addr).await?;
    let mut bad_preface = [0u8; 24];
    bad_preface[..4].copy_from_slice(&EGRESS_MAGIC);
    bad_preface[4..6].copy_from_slice(&2i16.to_le_bytes());
    bad_preface[8..24].copy_from_slice(&[0xff; 16]);
    rogue.write_all(&bad_preface).await?;
    assert_eq!(rogue.read(&mut [0u8; 1]).await?, 0);

    let mut cfg = state(cover.addr, "127.0.0.1:1".parse()?);
    let state_mut = Arc::get_mut(&mut cfg).context("unique state")?;
    state_mut.dcs.clear();
    state_mut.egress_upstreams = vec![bad_egress_addr.into(), egress_addr.into()];
    state_mut.egress_strategy = EgressStrategy::Ordered;
    state_mut.egress_token = token;
    state_mut.handshake = Duration::from_secs(2);

    let account = cfg.current_access().users[0].clone();
    let (mut client, task) = proxy(cfg).await?;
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
    timeout(Duration::from_secs(3), task).await???;
    timeout(Duration::from_secs(3), dc_task).await???;
    let (active, from, to, _) = account.totals();
    assert_eq!(
        (active, from, to),
        (0, CLIENT_PAYLOAD.len() as u64, DC_REPLY.len() as u64)
    );
    let _ = bad_tx.send(());
    let _ = shutdown_tx.send(());
    timeout(Duration::from_secs(2), bad_task).await???;
    timeout(Duration::from_secs(2), egress_task).await???;
    Ok(())
}

#[tokio::test]
async fn edge_ordered_fails_over_on_ack_timeout() -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc.local_addr()?;
    let token = [0x33u8; 16];

    // Stalled egress: accepts TCP, reads preface, never sends ACK.
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await?;
    let stalled_addr = stalled_listener.local_addr()?;
    let stalled_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = stalled_listener.accept().await {
            let mut buf = [0u8; 88];
            let _ = s.read_exact(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
    let egress_addr = egress_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let egress_task = tokio::spawn(serve_egress(
        egress_listener,
        Arc::new(HashMap::from([(2, dc_addr)])),
        token,
        8,
        Duration::from_millis(500),
        Duration::from_secs(1),
        Duration::from_millis(50),
        Arc::new(telemetry::Counters::default()),
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let mut cfg = state(cover.addr, "127.0.0.1:1".parse()?);
    let state_mut = Arc::get_mut(&mut cfg).context("unique state")?;
    state_mut.dcs.clear();
    state_mut.egress_upstreams = vec![stalled_addr.into(), egress_addr.into()];
    state_mut.egress_strategy = EgressStrategy::Ordered;
    state_mut.egress_token = token;
    state_mut.handshake = Duration::from_millis(800);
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

    let (mut client, task) = proxy(cfg).await?;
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
    timeout(Duration::from_secs(3), task).await???;
    timeout(Duration::from_secs(3), dc_task).await???;
    stalled_task.abort();
    let _ = shutdown_tx.send(());
    timeout(Duration::from_secs(2), egress_task).await???;
    Ok(())
}

#[tokio::test]
async fn probe_egress_separates_tcp_token_and_dc_failures() -> Result<()> {
    let token = [0x5au8; 16];
    let ok_dc = TcpListener::bind("127.0.0.1:0").await?;
    let ok_dc_addr = ok_dc.local_addr()?;
    let _ok_dc_task = tokio::spawn(async move {
        let _ = ok_dc.accept().await;
    });
    let good_egress = TcpListener::bind("127.0.0.1:0").await?;
    let good_addr = good_egress.local_addr()?;
    let (good_tx, good_rx) = tokio::sync::oneshot::channel::<()>();
    let good_task = tokio::spawn(serve_egress(
        good_egress,
        Arc::new(HashMap::from([(2, ok_dc_addr)])),
        token,
        8,
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(50),
        Arc::new(telemetry::Counters::default()),
        async move {
            let _ = good_rx.await;
        },
    ));

    let bad_dc = closed_port().await?;
    let bad_egress = TcpListener::bind("127.0.0.1:0").await?;
    let bad_addr = bad_egress.local_addr()?;
    let (bad_tx, bad_rx) = tokio::sync::oneshot::channel::<()>();
    let bad_task = tokio::spawn(serve_egress(
        bad_egress,
        Arc::new(HashMap::from([(2, bad_dc)])),
        token,
        8,
        Duration::from_millis(300),
        Duration::from_secs(1),
        Duration::from_millis(50),
        Arc::new(telemetry::Counters::default()),
        async move {
            let _ = bad_rx.await;
        },
    ));

    let closed_addr = closed_port().await?;
    let p_ok = probe_egress_endpoint(good_addr, 2, &token, Duration::from_secs(1)).await;
    assert!(p_ok.tcp_reachable && p_ok.token_status == "accepted" && p_ok.dc_reachable);
    let p_dc = probe_egress_endpoint(bad_addr, 2, &token, Duration::from_secs(2)).await;
    assert!(p_dc.tcp_reachable && p_dc.token_status == "accepted" && !p_dc.dc_reachable);
    let p_tok = probe_egress_endpoint(good_addr, 2, &[0xff; 16], Duration::from_secs(1)).await;
    assert!(
        p_tok.tcp_reachable
            && p_tok.token_status == "unknown"
            && p_tok.detail.contains("closed before ACK")
            && !p_tok.dc_reachable
    );
    let p_tcp = probe_egress_endpoint(closed_addr, 2, &token, Duration::from_secs(1)).await;
    assert!(!p_tcp.tcp_reachable && !p_tcp.dc_reachable);

    use crate::egress_health::BackgroundProbeOutcome::*;
    assert_eq!(p_ok.background_outcome(), PositiveAck);
    assert_eq!(p_dc.background_outcome(), NegativeAck);
    assert_eq!(p_tcp.background_outcome(), TransportFailure);
    assert_eq!(p_tok.background_outcome(), TransportFailure);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let invalid = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        socket.read_exact(&mut [0u8; 88]).await?;
        socket.write_all(&[0x55]).await
    });
    let bad_reply = probe_egress_endpoint(addr, 2, &token, Duration::from_secs(2)).await;
    timeout(Duration::from_secs(3), invalid).await???;
    assert_eq!(bad_reply.background_outcome(), TransportFailure);
    assert_eq!(bad_reply.token_status, "unknown");

    let _ = good_tx.send(());
    let _ = bad_tx.send(());
    timeout(Duration::from_secs(2), good_task).await???;
    timeout(Duration::from_secs(2), bad_task).await???;
    Ok(())
}

#[tokio::test]
async fn ordered_egress_cooldown_8_parallel_skip_primary_and_single_probe_recovers() -> Result<()> {
    let cover = cover_mock().await?;
    let token = [0x5au8; 16];

    // Primary egress: controllable mode (0 = fail by closing before ACK, 1 = healthy relay to DC).
    let primary_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let primary_mode = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let primary_listener = TcpListener::bind("127.0.0.1:0").await?;
    let primary_addr = primary_listener.local_addr()?;
    let primary_hits_clone = primary_hits.clone();
    let primary_mode_clone = primary_mode.clone();
    let primary_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = primary_listener.accept().await {
            primary_hits_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mode = primary_mode_clone.load(std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                if mode == 0 {
                    // Fail immediately before ACK (node failure).
                    let _ = stream.shutdown().await;
                    return;
                }
                let mut preface = [0u8; 88];
                if stream.read_exact(&mut preface).await.is_ok() {
                    let dc_req = i16::from_le_bytes([preface[4], preface[5]]).abs();
                    if mode == 2 && dc_req == 2 {
                        let _ = stream.write_all(&[EGRESS_ACK_ERR]).await;
                    } else {
                        let _ = stream.write_all(&[EGRESS_ACK_OK]).await;
                    }
                }
            });
        }
    });

    // Backup egress: always healthy (accepts MTV2 preface and replies EGRESS_ACK_OK).
    let backup_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let backup_listener = TcpListener::bind("127.0.0.1:0").await?;
    let backup_addr = backup_listener.local_addr()?;
    let backup_hits_clone = backup_hits.clone();
    let backup_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = backup_listener.accept().await {
            backup_hits_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut preface = [0u8; 88];
                if stream.read_exact(&mut preface).await.is_ok() {
                    let _ = stream.write_all(&[EGRESS_ACK_OK]).await;
                }
            });
        }
    });

    let mut cfg = state(cover.addr, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut cfg).context("unique state")?;
        sm.dcs.clear();
        sm.egress_upstreams = vec![primary_addr.into(), backup_addr.into()];
        sm.egress_strategy = EgressStrategy::Ordered;
        sm.egress_token = token;
        sm.egress_health = std::sync::Mutex::new(EgressHealth::new(2));
        sm.egress_cooldown = Duration::from_millis(250);
        sm.egress_cooldown_max = Duration::from_millis(250);
        sm.handshake = Duration::from_secs(2);
    }

    // 1. First connection hits failing primary (primary_hits: 1) and fails over to backup (backup_hits: 1).
    let hdr = [0u8; 64];
    let (_s1, route1) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(route1, "egress");
    assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(backup_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 2. While primary is in cooldown, 8 parallel connections MUST all go through backup
    //    with ZERO connection attempts to primary!
    let mut join_set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let st = cfg.clone();
        join_set.spawn(async move { connect_upstream(&st, 2, &[0u8; 64]).await });
    }
    while let Some(res) = join_set.join_next().await {
        let (_s, route) = res??;
        assert_eq!(route, "egress");
    }
    assert_eq!(
        primary_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "primary must receive 0 attempts during active cooldown"
    );
    assert_eq!(backup_hits.load(std::sync::atomic::Ordering::SeqCst), 9);

    // 3. After cooldown expires, restore primary to healthy and verify single probe recovers primary.
    tokio::time::sleep(Duration::from_millis(400)).await;
    primary_mode.store(1, std::sync::atomic::Ordering::SeqCst);
    let (_s2, _route2) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(backup_hits.load(std::sync::atomic::Ordering::SeqCst), 9);

    // 4. DC-specific negative ACK (mode 2: DC 2 returns EGRESS_ACK_ERR, DC 4 returns EGRESS_ACK_OK):
    //    DC 2 fails over to backup and enters DC-specific cooldown on primary, while DC 4 still uses primary!
    primary_mode.store(2, std::sync::atomic::Ordering::SeqCst);
    let (_s3, _) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(backup_hits.load(std::sync::atomic::Ordering::SeqCst), 10);

    // Next DC 2 request during cooldown skips primary completely:
    let (_s4, _) = connect_upstream(&cfg, 2, &hdr).await?;
    assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(backup_hits.load(std::sync::atomic::Ordering::SeqCst), 11);

    // Meanwhile DC 4 request is NOT in cooldown on primary and succeeds on primary:
    let (_s5, _) = connect_upstream(&cfg, 4, &hdr).await?;
    assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 4);
    assert_eq!(backup_hits.load(std::sync::atomic::Ordering::SeqCst), 11);

    primary_task.abort();
    backup_task.abort();
    Ok(())
}
