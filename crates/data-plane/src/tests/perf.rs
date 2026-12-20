use super::*;

#[tokio::test]
#[ignore = "manual T12 loopback throughput benchmark"]
async fn bench_t12_relay_loopback_throughput() -> Result<()> {
    const TOTAL_BYTES: usize = 64 * 1024 * 1024;
    const CHUNK: usize = 16 * 1024;
    for diag in [true, false] {
        let dc_listener = TcpListener::bind("127.0.0.1:0").await?;
        let dc_addr = dc_listener.local_addr()?;
        let cl_listener = TcpListener::bind("127.0.0.1:0").await?;
        let cl_addr = cl_listener.local_addr()?;

        let dc_sender = tokio::spawn(async move {
            let (mut s, _) = dc_listener.accept().await?;
            let payload = vec![0x5au8; CHUNK];
            let mut rem = TOTAL_BYTES;
            while rem > 0 {
                let n = rem.min(CHUNK);
                s.write_all(&payload[..n]).await?;
                rem -= n;
            }
            s.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        let cl_sink = tokio::spawn(async move {
            let (mut s, _) = cl_listener.accept().await?;
            let mut buf = vec![0u8; 64 * 1024];
            let mut got = 0usize;
            loop {
                let n = s.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            Ok::<_, anyhow::Error>(got)
        });

        let dc_stream = TcpStream::connect(dc_addr).await?;
        let cl_stream = TcpStream::connect(cl_addr).await?;
        let stats = RelayStats {
            counters: Some(Arc::new(telemetry::Counters::default())),
            client_fd: stream_raw_fd(&cl_stream),
            diagnostics: diag,
            ..RelayStats::default()
        };
        let decoder = AesCtr::new_from_slices(&[0u8; 32], &[0u8; 16])?;
        let encoder = AesCtr::new_from_slices(&[0u8; 32], &[0u8; 16])?;
        let t0 = Instant::now();
        download(
            dc_stream,
            cl_stream,
            decoder,
            encoder,
            true,
            Duration::from_secs(10),
            &stats,
        )
        .await?;
        let elapsed = t0.elapsed();
        dc_sender.await??;
        let got = cl_sink.await??;
        let mib_per_s = (TOTAL_BYTES as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
        eprintln!(
            "T12 bench diagnostics={diag}: {TOTAL_BYTES} bytes (framed rx={got}) in {:.1} ms ({:.1} MiB/s)",
            elapsed.as_secs_f64() * 1000.0,
            mib_per_s
        );
    }
    Ok(())
}

#[tokio::test]
async fn pr6_local_micro_measurements_replay_snapshot_and_adaptive_sort() -> Result<()> {
    let dir = std::env::temp_dir().join(format!(
        "mtevil-pr6-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("replay.bin");
    let (mut cache, _) =
        ReplayCache::load_with_status(path.clone(), 65536, Duration::from_secs(300));
    let now = Instant::now();
    for i in 0..65536u32 {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&i.to_le_bytes());
        ensure!(cache.check_and_insert(key, now) == Decision::Fresh);
    }
    let snap_start = Instant::now();
    let snap = cache.dirty_snapshot().context("dirty snapshot missing")?;
    let snap_elapsed = snap_start.elapsed();
    ensure!(snap.2.len() == 65536);
    let health = std::sync::Mutex::new(EgressHealth::new(1));
    for _ in 0..32 {
        EgressHealth::record_ack_latency(&health, 0, Duration::from_millis(20));
    }
    let sort_start = Instant::now();
    for _ in 0..10_000 {
        let _ = EgressHealth::adaptive_per_try(&health, 0, Duration::from_secs(2));
    }
    let sort_elapsed = sort_start.elapsed();
    eprintln!(
        "PR6_MEASURE replay_dirty_snapshot_65536_us={} adaptive_per_try_10k_ms={:.3} per_call_us={:.2}",
        snap_elapsed.as_micros(),
        sort_elapsed.as_secs_f64() * 1000.0,
        sort_elapsed.as_secs_f64() * 1e6 / 10_000.0
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
