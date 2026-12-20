use super::*;

#[tokio::test]
async fn inv01_invalid_auth_garbage_and_truncated_hello_reach_cover_unchanged() -> Result<()> {
    let mut cover = cover_mock().await?;
    let state = state(cover.addr, closed_port().await?);
    let mut bad_mac = hello()?;
    bad_mac[11] ^= 1;
    let mut skew = hello()?;
    let old = 1700000000u32.to_le_bytes();
    let now = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32).to_le_bytes();
    for i in 0..4 {
        skew[39 + i] ^= old[i] ^ now[i];
    }
    let cases = [
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        bad_mac,
        skew,
        vec![0x16, 3],
    ];
    for input in cases {
        assert_eq!(roundtrip(state.clone(), &input).await?, COVER_REPLY);
        assert_eq!(
            timeout(Duration::from_secs(1), cover.received.recv())
                .await?
                .context("cover capture")?,
            input
        );
    }
    Ok(())
}

#[tokio::test]
async fn inv08_split_hello_1_through_16_records_authenticates_and_17_relays_exactly() -> Result<()>
{
    let mut cover = cover_mock().await?;
    for records in 1..=16 {
        let state = state(cover.addr, closed_port().await?);
        let raw = hello()?;
        let (mut client, task) = proxy(state).await?;
        // TCP fragmentation independent of TLS record fragmentation.
        for byte in fragmented(&raw, records) {
            client.write_all(&[byte]).await?;
        }
        flight(&mut client, &raw).await?;
        client.shutdown().await?;
        assert!(timeout(Duration::from_secs(1), task).await??.is_err());
    }
    let raw = fragmented(&hello()?, 17);
    assert_eq!(
        roundtrip(state(cover.addr, closed_port().await?), &raw).await?,
        COVER_REPLY
    );
    assert_eq!(cover.received.recv().await.context("cover capture")?, raw);
    Ok(())
}

#[tokio::test]
async fn single_record_can_authenticate_with_its_original_tls_header() -> Result<()> {
    let cover = cover_mock().await?;
    let (mut client, task) = proxy(state(cover.addr, closed_port().await?)).await?;
    let mut raw = hello()?;
    raw[2] = 3;
    raw[11..43].fill(0);
    let mut hmac = Hmac::<Sha256>::new_from_slice(&secret())?;
    hmac.update(&raw);
    raw[11..43].copy_from_slice(&hmac.finalize().into_bytes());
    let now = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32).to_le_bytes();
    for (byte, time) in raw[39..43].iter_mut().zip(now) {
        *byte ^= time;
    }
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    client.shutdown().await?;
    assert!(timeout(Duration::from_secs(1), task).await??.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inv02_concurrent_identical_hellos_accept_exactly_one() -> Result<()> {
    let cover = cover_mock().await?;
    let mut state = state(cover.addr, closed_port().await?);
    let config = Arc::get_mut(&mut state).context("unique state")?;
    config.handshake = Duration::from_secs(2);
    config.idle = Duration::from_secs(2);
    let raw = hello()?;
    let barrier = Arc::new(Barrier::new(8));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (state, raw, barrier) = (state.clone(), raw.clone(), barrier.clone());
        tasks.spawn(async move {
            barrier.wait().await;
            roundtrip(state, &raw).await
        });
    }
    let (mut accepted, mut covered) = (0, 0);
    while let Some(result) = tasks.join_next().await {
        let result = result??;
        if result.starts_with(&[0x16, 3, 3]) {
            accepted += 1;
        } else {
            assert_eq!(result, COVER_REPLY);
            covered += 1;
        }
    }
    assert_eq!((accepted, covered), (1, 7));
    Ok(())
}

#[tokio::test]
async fn inv01_errors_after_server_hello_never_fall_back_to_cover() -> Result<()> {
    let mut cover = cover_mock().await?;
    let mut unconfigured = fixture("init")?;
    unconfigured[60] ^= 2 ^ 3; // Authenticated obfuscated header targeting unconfigured DC3.
    for inner in [
        wire::record(0x17, &[0; 64])?,
        wire::record(0x17, &unconfigured)?,
        wire::record(0x17, &fixture("init")?)?,
    ] {
        let (mut client, task) = proxy(state(cover.addr, closed_port().await?)).await?;
        let raw = hello()?;
        client.write_all(&raw).await?;
        flight(&mut client, &raw).await?;
        client.write_all(&inner).await?;
        client.shutdown().await?;
        let mut result = Vec::new();
        timeout(Duration::from_secs(1), client.read_to_end(&mut result)).await??;
        assert!(result.is_empty());
        assert!(timeout(Duration::from_secs(1), task).await??.is_err());
    }
    assert!(cover.received.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn inv03_handshake_deadline_bounds_slow_client_and_keeps_prefix_for_cover() -> Result<()> {
    let mut cover = cover_mock().await?;
    let (mut client, task) = proxy(state(cover.addr, closed_port().await?)).await?;
    client.write_all(&[0x16, 3]).await?;
    // Wait until the handshake deadline passes while the peer keeps the socket open.
    tokio::time::sleep(Duration::from_millis(200)).await;
    client.shutdown().await?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(1), client.read_to_end(&mut response)).await??;
    assert_eq!(response, COVER_REPLY);
    assert_eq!(
        cover.received.recv().await.context("cover prefix")?,
        [0x16, 3]
    );
    timeout(Duration::from_secs(1), task).await???;
    Ok(())
}

#[tokio::test]
async fn inv03_admission_permit_is_released_when_authenticated_client_disconnects() -> Result<()> {
    let cover = cover_mock().await?;
    let state = state(cover.addr, closed_port().await?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve(listener, state, 1, async {
        let _ = stopped.await;
    }));
    let raw = hello()?;
    let mut first = TcpStream::connect(address).await?;
    first.write_all(&raw).await?;
    flight(&mut first, &raw).await?;
    let mut second = TcpStream::connect(address).await?;
    // Change CH timestamp bytes without changing its canonical replay key would be a replay.
    // Instead send only a non-TLS byte: cover may run only after admission is released.
    second.write_all(b"G").await?;
    second.shutdown().await?;
    assert!(timeout(Duration::from_millis(20), second.read_u8())
        .await
        .is_err());
    drop(first);
    let mut response = Vec::new();
    timeout(Duration::from_secs(1), second.read_to_end(&mut response)).await??;
    assert_eq!(response, COVER_REPLY);
    let _ = stop.send(());
    timeout(Duration::from_secs(1), server).await???;
    Ok(())
}

#[tokio::test]
async fn inv03_shutdown_closes_listener_even_when_all_admission_permits_are_used() -> Result<()> {
    let cover = cover_mock().await?;
    let mut state = state(cover.addr, closed_port().await?);
    Arc::get_mut(&mut state)
        .context("unique test state")?
        .handshake = Duration::from_secs(5);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve(listener, state, 1, async {
        let _ = stopped.await;
    }));
    let mut client = TcpStream::connect(address).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    let _ = stop.send(());
    // Completion must not wait for the 5-second handshake/admission permit.
    timeout(Duration::from_secs(1), server).await???;
    assert!(TcpStream::connect(address).await.is_err());
    Ok(())
}
