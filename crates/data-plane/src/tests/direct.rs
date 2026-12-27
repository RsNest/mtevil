use super::*;

#[tokio::test]
async fn inv05_direct_relay_keeps_crypto_offsets_when_init_and_payload_share_record() -> Result<()>
{
    direct_relay_roundtrip(true).await
}

#[tokio::test]
async fn dd_direct_relay_keeps_crypto_offsets_without_tls_records() -> Result<()> {
    direct_relay_roundtrip(false).await
}

async fn direct_relay_roundtrip(framed: bool) -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let mut state = state(cover.addr, dc.local_addr()?);
    let sm = Arc::get_mut(&mut state).context("unique state")?;
    sm.enable_dd = true;
    // INV-06. An installation can have both a primary secret and a named
    // "default". Only the second key authenticates these DD and EE fixtures.
    sm.access = access_lock(
        vec![
            NamedSecret {
                name: "default".into(),
                key: Zeroizing::new([0x61; 16]),
            },
            NamedSecret {
                name: "default".into(),
                key: Zeroizing::new(secret()),
            },
        ],
        "example.com",
    );
    let users = state.current_access().users.clone();
    let dc_task = tokio::spawn(async move {
        let (mut peer, _) = dc.accept().await?;
        let mut header = [0; 64];
        peer.read_exact(&mut header).await?;
        let mut decode = AesCtr::new_from_slices(&header[8..40], &header[40..56])?;
        let mut plain = header;
        wire::crypt(&mut decode, &mut plain);
        ensure!(plain[56..60] == [0xdd; 4], "DC transport tag");
        let mut payload = vec![0; CLIENT_PAYLOAD.len()];
        peer.read_exact(&mut payload).await?;
        wire::crypt(&mut decode, &mut payload);
        assert_eq!(payload, CLIENT_PAYLOAD);
        let mut trailing = [0; 1];
        assert_eq!(peer.read(&mut trailing).await?, 0);
        let reversed: Vec<_> = header[8..56].iter().rev().copied().collect();
        let mut encode = AesCtr::new_from_slices(&reversed[..32], &reversed[32..])?;
        let mut reply = DC_REPLY.to_vec();
        wire::crypt(&mut encode, &mut reply);
        for part in reply.chunks(3) {
            peer.write_all(part).await?;
        }
        peer.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });
    let (mut client, task) = proxy(state.clone()).await?;
    let mut bytes = fixture("init")?;
    bytes.extend_from_slice(&fixture("payload")?);
    if framed {
        let raw = hello()?;
        client.write_all(&raw).await?;
        flight(&mut client, &raw).await?;
        client.write_all(&wire::record(0x17, &bytes)?).await?;
    } else {
        client.write_all(&bytes).await?;
    }
    client.shutdown().await?;
    let mut reply = Vec::new();
    if framed {
        while reply.len() < DC_REPLY.len() {
            let (kind, bytes) = read_record(&mut client).await?;
            assert_eq!(kind, 0x17);
            reply.extend_from_slice(&bytes);
        }
    } else {
        reply.resize(DC_REPLY.len(), 0);
        timeout(Duration::from_secs(1), client.read_exact(&mut reply)).await??;
    }
    assert_eq!(reply, fixture("reply")?);
    timeout(Duration::from_secs(1), task).await???;
    timeout(Duration::from_secs(1), dc_task).await???;
    assert_eq!(users[0].totals(), (0, 0, 0, 0));
    let (active, from, to, seen) = users[1].totals();
    assert_eq!(
        (active, from, to),
        (0, CLIENT_PAYLOAD.len() as u64, DC_REPLY.len() as u64)
    );
    assert!(seen > 0);
    if !framed {
        // The initial eight bytes are not part of the key or the IV.
        bytes[0] ^= 1;
        assert!(roundtrip(state, &bytes[..64]).await?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn ios_application_record_can_span_two_relay_reads() -> Result<()> {
    let mut stream = vec![0x17, 3, 3];
    stream.extend_from_slice(&16_408u16.to_be_bytes());
    stream.extend(std::iter::repeat_n(0x42, 16_384));
    stream.extend_from_slice(&[0x24; 24]);
    stream.extend_from_slice(&wire::record(0x17, b"next record")?);
    let mut recv = stream.as_slice();
    let mut tls = TlsReader::default();
    let mut buf = [0; wire::MAX_RECORD];
    assert_eq!(tls.read_into(&mut recv, &mut buf).await?, buf.len());
    assert_eq!(buf, [0x42; wire::MAX_RECORD]);
    assert_eq!(tls.read_into(&mut recv, &mut buf).await?, 24);
    assert_eq!(&buf[..24], &[0x24; 24]);
    assert_eq!(tls.read_into(&mut recv, &mut buf).await?, 11);
    assert_eq!(&buf[..11], b"next record");
    assert_eq!(tls.read_into(&mut recv, &mut buf).await?, 0);
    Ok(())
}

#[tokio::test]
async fn tls_reader_counts_partial_bytes_at_the_handshake_deadline() -> Result<()> {
    let (mut send, mut recv) = tokio::io::duplex(64);
    let incomplete = [0x17, 3, 3, 0, 64, 1, 2, 3];
    send.write_all(&incomplete).await?;
    let mut tls = TlsReader::default();
    let mut out = [0; 64];
    assert!(timeout(
        Duration::from_millis(40),
        tls.read_into(&mut recv, &mut out)
    )
    .await
    .is_err());
    assert_eq!(tls.consumed, incomplete.len() as u64);

    let mut header = &[0x17, 3, 3][..];
    let mut tls = TlsReader::default();
    let error = tls
        .read_into(&mut header, &mut out)
        .await
        .err()
        .context("incomplete TLS header unexpectedly succeeded")?;
    assert_eq!(io_kind(&error), "unexpected_eof");
    assert_eq!(tls.consumed, 3);
    Ok(())
}

#[tokio::test]
async fn inv08_reject_oversize_tls_before_allocation() -> Result<()> {
    let (mut send, mut recv) = tokio::io::duplex(100);
    let length = 16_409u16.to_be_bytes();
    send.write_all(&[0x17, 3, 3, length[0], length[1]]).await?;
    let mut tls = TlsReader::default();
    assert!(tls.read_into(&mut recv, &mut [0; 64]).await.is_err());
    assert!(tls.pending.is_empty());
    Ok(())
}

#[tokio::test]
async fn inv03_blackholed_dc_has_finite_idle_deadline_without_cover_fallback() -> Result<()> {
    let mut cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let state = state(cover.addr, dc.local_addr()?);
    let dc_task = tokio::spawn(async move {
        let (mut peer, _) = dc.accept().await?;
        let mut sent = Vec::new();
        // Consume everything, never reply: deterministic local upstream blackhole.
        timeout(Duration::from_secs(5), peer.read_to_end(&mut sent))
            .await
            .context("DC mock did not see the relay close")??;
        ensure!(
            sent.len() == 64 + CLIENT_PAYLOAD.len(),
            "forwarded bytes missing"
        );
        Ok::<_, anyhow::Error>(())
    });
    let (mut client, task) = proxy(state).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    let mut bytes = fixture("init")?;
    bytes.extend_from_slice(&fixture("payload")?);
    client.write_all(&wire::record(0x17, &bytes)?).await?;
    let mut byte = [0];
    assert_eq!(
        timeout(Duration::from_secs(3), client.read(&mut byte))
            .await
            .context("client did not see the idle session close")??,
        0
    );
    let error = timeout(Duration::from_secs(3), task)
        .await??
        .err()
        .context("idle relay returned success")?;
    assert!(format!("{error:#}").contains("session idle timeout"));
    timeout(Duration::from_secs(3), dc_task).await???;
    assert!(cover.received.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn inv03_stalled_writer_releases_upload_at_deadline() -> Result<()> {
    let (mut input, reader) = tokio::io::duplex(100);
    let (writer, _stalled_peer) = tokio::io::duplex(1);
    let decoder = AesCtr::new_from_slices(&[0; 32], &[0; 16])?;
    let encoder = AesCtr::new_from_slices(&[0; 32], &[0; 16])?;
    input
        .write_all(&wire::record(0x17, b"blocked bytes")?)
        .await?;
    let result = timeout(
        Duration::from_secs(1),
        upload(
            reader,
            writer,
            Some(TlsReader::default()),
            decoder,
            encoder,
            Duration::from_millis(30),
            &RelayStats::default(),
        ),
    )
    .await?;
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn listener_health_connect_close_does_not_dial_cover() -> Result<()> {
    let address = closed_port().await?;
    let (client, task) = proxy(state(address, address)).await?;
    drop(client);
    // Cover is deliberately unreachable: an unnecessary outbound dial would fail.
    timeout(Duration::from_secs(1), task).await???;
    Ok(())
}

#[tokio::test]
async fn idle_preconnection_releases_slot_without_cover() -> Result<()> {
    let mut cover = cover_mock().await?;
    let (mut client, task) = proxy(state(cover.addr, closed_port().await?)).await?;
    let mut byte = [0];
    assert_eq!(
        timeout(Duration::from_secs(1), client.read(&mut byte)).await??,
        0
    );
    timeout(Duration::from_secs(1), task).await???;
    assert!(cover.received.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn partial_tls_record_timeout_closes_without_dialing_cover() -> Result<()> {
    let cover = TcpListener::bind("127.0.0.1:0").await?;
    let (mut client, task) = proxy(state(cover.local_addr()?, closed_port().await?)).await?;
    client.write_all(&[0x16, 3, 1, 0x08, 0x00, 1]).await?;
    assert_eq!(
        timeout(Duration::from_secs(1), client.read(&mut [0])).await??,
        0
    );
    client.shutdown().await?;
    timeout(Duration::from_secs(1), task).await???;
    assert!(timeout(Duration::from_millis(30), cover.accept())
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn saturated_cover_leaves_capacity_for_direct_connections() -> Result<()> {
    let cover = TcpListener::bind("127.0.0.1:0").await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let mut config = state(cover.local_addr()?, dc.local_addr()?);
    let settings = Arc::get_mut(&mut config).context("unique state")?;
    settings.cover_permits = Semaphore::new(1);
    settings.handshake = Duration::from_secs(2);
    settings.idle = Duration::from_secs(10);
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve(listener, config, 4, async {
        let _ = shutdown.await;
    }));

    let mut prefix = hello()?;
    prefix[11] ^= 1;
    let mut stalled = TcpStream::connect(address).await?;
    stalled.write_all(&prefix).await?;
    let (mut cover_peer, _) = timeout(Duration::from_secs(4), cover.accept()).await??;
    let mut received = vec![0; prefix.len()];
    timeout(Duration::from_secs(1), cover_peer.read_exact(&mut received)).await??;
    assert_eq!(received, prefix);

    let mut rejected = TcpStream::connect(address).await?;
    rejected.write_all(&prefix).await?;
    rejected.shutdown().await?;
    assert_eq!(
        timeout(Duration::from_secs(1), rejected.read(&mut [0; 1])).await??,
        0
    );

    let mut direct = TcpStream::connect(address).await?;
    let raw = hello()?;
    direct.write_all(&raw).await?;
    flight(&mut direct, &raw).await?;
    direct
        .write_all(&wire::record(0x17, &fixture("init")?)?)
        .await?;
    let (mut dc_peer, _) = timeout(Duration::from_secs(1), dc.accept()).await??;
    let mut header = [0; 64];
    timeout(Duration::from_secs(1), dc_peer.read_exact(&mut header)).await??;
    let mut decode = AesCtr::new_from_slices(&header[8..40], &header[40..56])?;
    wire::crypt(&mut decode, &mut header);
    assert_eq!(&header[56..60], &[0xdd; 4]);

    drop((dc_peer, direct, cover_peer, stalled));
    let _ = stop.send(());
    timeout(Duration::from_secs(1), server).await???;
    Ok(())
}

#[tokio::test]
async fn diagnostics_attribute_dc_close_after_reply() -> Result<()> {
    let (mut dc_peer, dc_reader) = tokio::io::duplex(1024);
    let (client_writer, _client_peer) = tokio::io::duplex(1024);
    let decoder = AesCtr::new_from_slices(&[0; 32], &[0; 16])?;
    let encoder = AesCtr::new_from_slices(&[0; 32], &[0; 16])?;
    dc_peer.write_all(b"reply bytes").await?;
    drop(dc_peer);
    let stats = RelayStats::default();
    download(
        dc_reader,
        client_writer,
        decoder,
        encoder,
        true,
        Duration::from_secs(1),
        &stats,
    )
    .await?;
    let summary = stats.summary();
    assert_eq!(summary["initiator"], "dc_eof");
    assert_eq!(summary["class"], "dc_closed_after_reply");
    assert_eq!(summary["downloaded_bytes"], 11);
    assert_eq!(summary["dc_reads"], 1);
    Ok(())
}

#[tokio::test]
async fn diagnostics_attribute_client_close_before_reply() -> Result<()> {
    let (client_peer, reader) = tokio::io::duplex(1024);
    let (writer, _dc_peer) = tokio::io::duplex(1024);
    let decoder = AesCtr::new_from_slices(&[0; 32], &[0; 16])?;
    let encoder = AesCtr::new_from_slices(&[0; 32], &[0; 16])?;
    drop(client_peer);
    let stats = RelayStats::default();
    upload(
        reader,
        writer,
        Some(TlsReader::default()),
        decoder,
        encoder,
        Duration::from_secs(1),
        &stats,
    )
    .await?;
    let summary = stats.summary();
    assert_eq!(summary["initiator"], "client_eof");
    assert_eq!(summary["class"], "client_closed_before_any_dc_reply");
    Ok(())
}

#[tokio::test]
async fn downstream_activity_keeps_relay_alive_and_dc_eof_ends_it() -> Result<()> {
    let (mut dc_peer, dc_reader) = tokio::io::duplex(1024);
    let (client_writer, mut client_peer) = tokio::io::duplex(1024);
    let (client_input, client_reader) = tokio::io::duplex(1024);
    let (dc_writer, _dc_input) = tokio::io::duplex(1024);
    let stats = RelayStats::default();
    let idle = Duration::from_millis(250);
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    let relay = relay_until_end(
        &stats,
        idle,
        upload(
            client_reader,
            dc_writer,
            Some(TlsReader::default()),
            cipher()?,
            cipher()?,
            idle,
            &stats,
        ),
        download(
            dc_reader,
            client_writer,
            cipher()?,
            cipher()?,
            true,
            idle,
            &stats,
        ),
    );
    let peers = async {
        for byte in 0..8u8 {
            tokio::time::sleep(Duration::from_millis(45)).await;
            dc_peer.write_all(&[byte]).await?;
            assert_eq!(read_record(&mut client_peer).await?, (0x17, vec![byte]));
        }
        dc_peer.shutdown().await?;
        assert_eq!(client_peer.read(&mut [0u8]).await?, 0);
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(relay, peers)
    })
    .await??;
    assert_eq!(stats.summary()["initiator"], "dc_eof");
    assert_eq!(stats.summary()["downloaded_bytes"], 8);
    drop(client_input);
    Ok(())
}

#[tokio::test]
async fn dc_eof_sends_fin_while_client_write_half_is_open() -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = state(cover.addr, dc.local_addr()?);
    Arc::get_mut(&mut config).context("unique state")?.idle = Duration::from_secs(10);
    let dc_task = tokio::spawn(async move {
        let (mut peer, _) = dc.accept().await?;
        peer.read_exact(&mut [0; 64]).await?;
        peer.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });
    let (mut client, task) = proxy(config).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    client
        .write_all(&wire::record(0x17, &fixture("init")?)?)
        .await?;
    assert_eq!(
        timeout(Duration::from_secs(1), client.read(&mut [0u8]))
            .await
            .context("client did not see FIN promptly")??,
        0
    );
    timeout(Duration::from_secs(5), task)
        .await
        .context("relay did not finish its bounded drain")???;
    timeout(Duration::from_secs(1), dc_task).await???;
    Ok(())
}

#[tokio::test]
async fn proxy_v2_forwards_client_hello_and_relays() -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = state(cover.addr, dc.local_addr()?);
    Arc::get_mut(&mut config)
        .context("unique state")?
        .proxy_protocol = true;
    let dc_task = tokio::spawn(async move {
        let (mut peer, _) = dc.accept().await?;
        let mut hdr = [0u8; 64];
        peer.read_exact(&mut hdr).await?;
        peer.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });
    let (mut client, task) = proxy(config).await?;
    let mut pp = vec![
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0x00,
        0x0c,
    ];
    pp.extend_from_slice(&[203, 0, 113, 10, 198, 51, 100, 2, 0x9c, 0x40, 0x01, 0xbb]);
    client.write_all(&pp).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    client
        .write_all(&wire::record(0x17, &fixture("init")?)?)
        .await?;
    assert_eq!(
        timeout(Duration::from_secs(1), client.read(&mut [0u8])).await??,
        0
    );
    timeout(Duration::from_secs(5), task).await???;
    timeout(Duration::from_secs(1), dc_task).await???;
    Ok(())
}

#[tokio::test]
async fn proxy_v2_invalid_header_never_falls_back_to_cover() -> Result<()> {
    let mut cover = cover_mock().await?;
    let mut config = state(cover.addr, "127.0.0.1:1".parse()?);
    Arc::get_mut(&mut config)
        .context("unique state")?
        .proxy_protocol = true;
    let (mut client, task) = proxy(config).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    let read_result = timeout(Duration::from_secs(1), client.read(&mut [0u8])).await?;
    assert!(matches!(read_result, Ok(0) | Err(_)));
    assert!(timeout(Duration::from_secs(1), task).await??.is_err());
    assert!(cover.received.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn proxy_v2_empty_eof_is_clean_for_healthchecks() -> Result<()> {
    let cover = cover_mock().await?;
    let mut config = state(cover.addr, "127.0.0.1:1".parse()?);
    Arc::get_mut(&mut config)
        .context("unique state")?
        .proxy_protocol = true;
    let (client, task) = proxy(config).await?;
    drop(client);
    timeout(Duration::from_secs(1), task).await???;
    Ok(())
}

#[tokio::test]
async fn proxy_v2_untrusted_peer_rejected_before_reading_header_or_cover() -> Result<()> {
    let mut cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = state(cover.addr, dc.local_addr()?);
    Arc::get_mut(&mut config)
        .context("unique state")?
        .proxy_protocol = true;

    // Case A: Non-loopback untrusted peer simulated directly via connection_with_peer_and_drain.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (cl_fut, srv_fut) = (TcpStream::connect(addr), listener.accept());
    let (cl_res, srv_res) = tokio::join!(cl_fut, srv_fut);
    let mut client = cl_res?;
    let (srv_stream, _) = srv_res?;
    let cfg_clone = config.clone();
    let task = tokio::spawn(async move {
        serve::connection_with_peer_and_drain(
            srv_stream,
            Some("203.0.113.50:41234".parse()?),
            cfg_clone,
            serve::inactive_drain_rx(),
        )
        .await
    });
    let mut pp = vec![
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0x00,
        0x0c,
    ];
    pp.extend_from_slice(&[203, 0, 113, 10, 198, 51, 100, 2, 0x9c, 0x40, 0x01, 0xbb]);
    let _ = client.write_all(&pp).await;
    let _ = client.write_all(&hello()?).await;
    assert!(timeout(Duration::from_secs(1), task).await??.is_err());
    assert!(cover.received.try_recv().is_err());

    // Case B: Explicit CIDR allowlist rejects non-loopback peers outside 10.203.0.0/24 (e.g. 10.204.0.99),
    // while keeping container loopback self-probes (127.0.0.1) working.
    let mut config_cidr = state(cover.addr, dc.local_addr()?);
    {
        let st_mut = Arc::get_mut(&mut config_cidr).context("unique state")?;
        st_mut.proxy_protocol = true;
        st_mut.proxy_protocol_allow_from = vec![config::IpCidr::parse("10.203.0.0/24")?];
    }
    let (cl2_res, srv2_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let mut client2 = cl2_res?;
    let (srv2_stream, _) = srv2_res?;
    let cfg_cidr_clone = config_cidr.clone();
    let task2 = tokio::spawn(async move {
        serve::connection_with_peer_and_drain(
            srv2_stream,
            Some("10.204.0.99:41234".parse()?),
            cfg_cidr_clone,
            serve::inactive_drain_rx(),
        )
        .await
    });
    let _ = client2.write_all(&pp).await;
    assert!(timeout(Duration::from_secs(1), task2).await??.is_err());
    assert!(cover.received.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn proxy_v2_explicit_allow_from_cidr_accepts_trusted_proxy_peer() -> Result<()> {
    let cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = state(cover.addr, dc.local_addr()?);
    {
        let st_mut = Arc::get_mut(&mut config).context("unique state")?;
        st_mut.proxy_protocol = true;
        st_mut.proxy_protocol_allow_from = vec![config::IpCidr::parse("127.0.0.0/8")?];
    }
    let dc_task = tokio::spawn(async move {
        let (mut peer, _) = dc.accept().await?;
        let mut hdr = [0u8; 64];
        peer.read_exact(&mut hdr).await?;
        peer.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });
    let (mut client, task) = proxy(config).await?;
    let mut pp = vec![
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0x00,
        0x0c,
    ];
    pp.extend_from_slice(&[203, 0, 113, 10, 198, 51, 100, 2, 0x9c, 0x40, 0x01, 0xbb]);
    client.write_all(&pp).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    client
        .write_all(&wire::record(0x17, &fixture("init")?)?)
        .await?;
    assert_eq!(
        timeout(Duration::from_secs(1), client.read(&mut [0u8])).await??,
        0
    );
    timeout(Duration::from_secs(5), task).await???;
    timeout(Duration::from_secs(1), dc_task).await???;
    Ok(())
}

#[tokio::test]
async fn bind_listener_accepts_optional_mss() -> Result<()> {
    let listener = bind_listener("127.0.0.1:0".parse()?, Some(92))?;
    assert!(listener.local_addr()?.port() > 0);
    Ok(())
}
