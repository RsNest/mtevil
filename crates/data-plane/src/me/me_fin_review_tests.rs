use super::*;

/// F-09/F-10, INV-04/05. Both ME reply modes keep partial-write progress alive
/// across FIN windows and count payload without the FakeTLS header.
#[tokio::test(start_paused = true)]
async fn me_write_client_encrypted_both_modes_slow_reader() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    use tokio::io::AsyncReadExt;
    let data: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    for framed in [false, true] {
        let counters = Arc::new(telemetry::Counters::default());
        let stats = RelayStats {
            counters: Some(counters.clone()),
            ..RelayStats::default()
        };
        let (writer, mut peer) = tokio::io::duplex(1024);
        let expected_data = data.clone();
        let relay = crate::relay::relay_until_end(
            &stats,
            Duration::from_secs(60),
            async { Ok(()) },
            async {
                let mut writer = writer;
                write_client_encrypted(&mut writer, &data, framed, RELAY_WRITE_TIMEOUT, &stats)
                    .await
            },
        );
        let reader = async {
            let mut received = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let n = peer.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
            }
            Ok::<_, std::io::Error>(received)
        };
        let (result, received) = tokio::join!(relay, reader);
        result?;
        let received = received?;
        let expected_len = expected_data.len() + if framed { 5 } else { 0 };
        assert_eq!(received.len(), expected_len, "framed={framed}");
        if framed {
            assert_eq!(&received[..5], &[0x17, 3, 3, 0x20, 0x00]);
            assert_eq!(&received[5..], expected_data.as_slice());
        } else {
            assert_eq!(received, expected_data);
        }
        assert_eq!(stats.downloaded.load(Relaxed), 8192, "framed={framed}");
        assert_eq!(stats.client_writes.load(Relaxed), 1, "framed={framed}");
        assert_eq!(
            stats.client_write_progress.load(Relaxed),
            expected_len as u64,
            "framed={framed}"
        );
        assert_eq!(
            counters.downstream_tx_bytes.load(Relaxed),
            expected_len as u64,
            "framed={framed}"
        );
        let first_dn = stats.first_dn_us.load(Relaxed);
        let last_dn = stats.last_dn_us.load(Relaxed);
        assert_ne!(first_dn, NONE_US, "framed={framed}");
        assert!(last_dn > first_dn, "framed={framed}");
    }
    Ok(())
}

/// F-09/F-11, INV-05. Partial failure and zero writes on both ME reply modes
/// report only accepted payload bytes and preserve the error context.
#[tokio::test]
async fn me_write_client_encrypted_partial_failure_and_zero_write() -> Result<()> {
    use crate::tests::{ResetAfterWriter, ZeroAfterWriter};
    use std::sync::atomic::Ordering::Relaxed;
    for framed in [false, true] {
        let counters = Arc::new(telemetry::Counters::default());
        let stats = RelayStats {
            counters: Some(counters.clone()),
            ..RelayStats::default()
        };
        let mut writer = ResetAfterWriter {
            out: Vec::new(),
            reset_after: 6,
        };
        let error = write_client_encrypted(
            &mut writer,
            b"abcdefgh",
            framed,
            Duration::from_secs(5),
            &stats,
        )
        .await
        .err()
        .context("expected reset error")?;
        let expected_tag = if framed {
            "me_download_tls_write_failed"
        } else {
            "me_download_write_failed"
        };
        ensure!(
            format!("{error:#}").contains(expected_tag),
            "error={error:#}"
        );
        assert_eq!(io_kind(&error), "reset");
        assert_eq!(writer.out.len(), 6);
        let payload = if framed { 1 } else { 6 };
        assert_eq!(stats.downloaded.load(Relaxed), payload);
        assert_eq!(stats.client_writes.load(Relaxed), 0);
        assert_eq!(stats.client_write_progress.load(Relaxed), 6);
        assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 6);
        assert_ne!(stats.first_dn_us.load(Relaxed), NONE_US);
        assert_ne!(stats.last_dn_us.load(Relaxed), NONE_US);

        let stats = RelayStats::default();
        let mut writer = ZeroAfterWriter {
            out: Vec::new(),
            zero_after: 2,
        };
        let error = write_client_encrypted(
            &mut writer,
            b"abcde",
            framed,
            Duration::from_secs(1),
            &stats,
        )
        .await
        .err()
        .context("expected WriteZero error")?;
        assert_eq!(io_kind(&error), "write_zero");
        let payload = if framed { 0 } else { 2 };
        assert_eq!(stats.downloaded.load(Relaxed), payload);
        assert_eq!(stats.client_writes.load(Relaxed), 0);
        assert_eq!(stats.client_write_progress.load(Relaxed), 2);
        assert_eq!(stats.first_dn_us.load(Relaxed) != NONE_US, !framed);
    }
    Ok(())
}

struct InterruptedOnceWriter {
    out: Vec<u8>,
    interrupted: bool,
}

impl AsyncWrite for InterruptedOnceWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if !self.interrupted {
            self.interrupted = true;
            return std::task::Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()));
        }
        self.out.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

struct InterruptedUntilWriter {
    out: Vec<u8>,
    until: Instant,
}

impl AsyncWrite for InterruptedUntilWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if Instant::now() < self.until {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()));
        }
        self.out.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// F-09, INV-05. An isolated EINTR is retried, while repeated immediate
/// Interrupted results never busy-spin past the shared write deadline.
#[tokio::test(start_paused = true)]
async fn me_write_interrupted_retry_and_deadline_regression() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    for framed in [false, true] {
        let stats = RelayStats::default();
        let mut writer = InterruptedOnceWriter {
            out: Vec::new(),
            interrupted: false,
        };
        write_client_encrypted(
            &mut writer,
            b"hello",
            framed,
            Duration::from_millis(5),
            &stats,
        )
        .await?;
        let mut expected = Vec::new();
        if framed {
            expected.extend_from_slice(&[0x17, 3, 3, 0, 5]);
        }
        expected.extend_from_slice(b"hello");
        assert_eq!(writer.out, expected);
        assert_eq!(stats.downloaded.load(Relaxed), 5);
        assert_eq!(stats.client_writes.load(Relaxed), 1);
    }

    let stats = RelayStats::default();
    let started = Instant::now();
    let mut writer = InterruptedUntilWriter {
        out: Vec::new(),
        until: started + Duration::from_secs(60),
    };
    let result =
        write_client_encrypted(&mut writer, b"ok", false, Duration::from_millis(5), &stats).await;
    let error = result.err().context("expected deadline error")?;
    assert!(error.is::<tokio::time::error::Elapsed>());
    assert_eq!(started.elapsed(), Duration::from_millis(5));
    assert!(writer.out.is_empty());
    assert_eq!(stats.downloaded.load(Relaxed), 0);
    assert_eq!(stats.client_writes.load(Relaxed), 0);
    Ok(())
}

/// F-09, INV-05. Real-time variant of the review case: immediate Interrupted
/// for 50 ms must fail at a 5 ms deadline and accept no bytes.
#[tokio::test]
async fn me_write_immediate_interrupted_stops_at_real_deadline() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let stats = RelayStats::default();
    let mut writer = InterruptedUntilWriter {
        out: Vec::new(),
        until: Instant::now() + Duration::from_millis(50),
    };
    let result =
        write_client_encrypted(&mut writer, b"ok", false, Duration::from_millis(5), &stats).await;
    let error = result.err().context("accepted bytes after deadline")?;
    assert!(error.is::<tokio::time::error::Elapsed>());
    assert!(writer.out.is_empty());
    assert_eq!(stats.downloaded.load(Relaxed), 0);
    Ok(())
}

/// F-09/F-10/F-13, INV-03/05. The ME reply write path stops exactly at the
/// frame deadline when the receiver stops reading, keeps partial accepted
/// payload separate and does not invent media gap/slow-write counters.
#[tokio::test(start_paused = true)]
async fn me_write_client_encrypted_stopped_receiver_partial_payload() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    for framed in [false, true] {
        let counters = Arc::new(telemetry::Counters::default());
        let stats = RelayStats {
            counters: Some(counters.clone()),
            media_dc: true,
            ..RelayStats::default()
        };
        let (mut writer, _peer) = tokio::io::duplex(8);
        let data = vec![0xab; 64];
        let started = Instant::now();
        let result = write_client_encrypted(
            &mut writer,
            &data,
            framed,
            Duration::from_millis(2500),
            &stats,
        )
        .await;
        let error = result
            .err()
            .context("blocked ME write unexpectedly succeeded")?;
        assert!(error.is::<tokio::time::error::Elapsed>());
        assert_eq!(started.elapsed(), Duration::from_millis(2500));
        let expected_tag = if framed {
            "me_download_tls_write_timeout"
        } else {
            "me_download_write_timeout"
        };
        ensure!(
            format!("{error:#}").contains(expected_tag),
            "error={error:#}"
        );
        let payload = if framed { 3 } else { 8 };
        assert_eq!(stats.downloaded.load(Relaxed), payload);
        assert_eq!(stats.client_writes.load(Relaxed), 0);
        assert_eq!(stats.client_write_progress.load(Relaxed), 8);
        assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 8);
        assert_ne!(stats.first_dn_us.load(Relaxed), NONE_US);
        assert_ne!(stats.last_dn_us.load(Relaxed), NONE_US);
        for key in [
            "media_delivered_bytes",
            "media_completed_frames",
            "media_completed_bytes",
            "media_read_gaps",
            "media_slow_writes",
            "media_write_failures",
        ] {
            assert_eq!(
                counters.snapshot_json("direct")[key],
                0,
                "{key} framed={framed}"
            );
        }
    }
    Ok(())
}

/// F-09/F-10, INV-03/05. Slow ME receiver keeps byte progress and stamps
/// first/last payload timestamps; ME/MTV4 paths remain outside media_*.
#[tokio::test(start_paused = true)]
async fn me_write_client_encrypted_slow_receiver_progress_and_media_absence() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    use tokio::io::AsyncReadExt;
    let data = vec![0x5c; 8192];
    for framed in [false, true] {
        let counters = Arc::new(telemetry::Counters::default());
        let stats = RelayStats {
            counters: Some(counters.clone()),
            media_dc: true,
            ..RelayStats::default()
        };
        let (writer, mut peer) = tokio::io::duplex(1024);
        let started = Instant::now();
        let payload = data.clone();
        let stats_ref = &stats;
        let writer_task = async move {
            let mut writer = writer;
            write_client_encrypted(
                &mut writer,
                &payload,
                framed,
                Duration::from_secs(30),
                stats_ref,
            )
            .await
        };
        let reader_task = async {
            let mut total = 0usize;
            let mut buf = [0u8; 1024];
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let n = peer.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                total += n;
            }
            Ok::<_, std::io::Error>(total)
        };
        let (result, total) = tokio::join!(writer_task, reader_task);
        result?;
        let wire_len = data.len() + if framed { 5 } else { 0 };
        assert_eq!(total?, wire_len, "framed={framed}");
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert_eq!(stats.downloaded.load(Relaxed), 8192, "framed={framed}");
        assert_eq!(stats.client_writes.load(Relaxed), 1, "framed={framed}");
        assert_eq!(
            stats.client_write_progress.load(Relaxed),
            wire_len as u64,
            "framed={framed}"
        );
        assert_ne!(stats.first_dn_us.load(Relaxed), NONE_US);
        assert_ne!(stats.last_dn_us.load(Relaxed), NONE_US);
        for key in [
            "media_delivered_bytes",
            "media_completed_frames",
            "media_completed_bytes",
            "media_read_gaps",
            "media_read_gap_ms",
            "media_slow_writes",
            "media_slow_write_ms",
            "media_write_failures",
        ] {
            assert_eq!(
                counters.snapshot_json("direct")[key],
                0,
                "{key} framed={framed}"
            );
        }
    }
    Ok(())
}

/// F-09/F-10, INV-03/05. A pause between ME replies does not reset the
/// first timestamp or double-count bytes; the ME mode has no media gap data.
#[tokio::test(start_paused = true)]
async fn me_write_client_encrypted_resume_after_pause_keeps_first_timestamp() -> Result<()> {
    use crate::tests::ShortWriter;
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let mut writer = ShortWriter {
        out: Vec::new(),
        max_write: 4,
    };
    let started = Instant::now();
    write_client_encrypted(
        &mut writer,
        &[1u8; 128],
        true,
        Duration::from_secs(1),
        &stats,
    )
    .await?;
    let first = stats.first_dn_us.load(Relaxed);
    let first_last = stats.last_dn_us.load(Relaxed);
    assert_ne!(first, NONE_US);
    assert_ne!(first_last, NONE_US);
    tokio::time::sleep(Duration::from_secs(3)).await;
    write_client_encrypted(
        &mut writer,
        &[2u8; 64],
        true,
        Duration::from_secs(1),
        &stats,
    )
    .await?;
    assert_eq!(started.elapsed(), Duration::from_secs(3));
    assert_eq!(stats.first_dn_us.load(Relaxed), first);
    assert_ne!(stats.last_dn_us.load(Relaxed), NONE_US);
    assert_eq!(stats.downloaded.load(Relaxed), 192);
    assert_eq!(stats.client_writes.load(Relaxed), 2);
    assert_eq!(stats.client_write_progress.load(Relaxed), 202);
    assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 202);
    assert_eq!(writer.out.len(), 202);
    for key in [
        "media_delivered_bytes",
        "media_completed_frames",
        "media_completed_bytes",
        "media_read_gaps",
        "media_read_gap_ms",
        "media_slow_writes",
        "media_slow_write_ms",
        "media_write_failures",
    ] {
        assert_eq!(counters.snapshot_json("direct")[key], 0, "{key}");
    }
    Ok(())
}

/// F-09/F-10, INV-04/05. Review reproduction: slow reader on framed ME reply
/// must keep the FIN drain window alive and count only payload bytes.
#[tokio::test(start_paused = true)]
async fn review_me_fin_progress() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    use tokio::io::AsyncReadExt;
    let stats = RelayStats::default();
    let (writer, mut peer) = tokio::io::duplex(1024);
    let data = vec![1u8; 8192];
    let relay =
        crate::relay::relay_until_end(&stats, Duration::from_secs(60), async { Ok(()) }, async {
            let mut writer = writer;
            write_client_encrypted(&mut writer, &data, true, RELAY_WRITE_TIMEOUT, &stats).await
        });
    let reader = async {
        let mut total = 0;
        let mut chunk = [0; 1024];
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let n = peer.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok::<_, std::io::Error>(total)
    };
    let (result, total) = tokio::join!(relay, reader);
    let total = total?;
    anyhow::ensure!(
        result.is_ok() && total == 8197,
        "relay={result:?}, received={total}/8197"
    );
    assert_eq!(stats.downloaded.load(Relaxed), 8192);
    assert_eq!(stats.client_writes.load(Relaxed), 1);
    assert_eq!(stats.client_write_progress.load(Relaxed), 8197);
    let first_dn = stats.first_dn_us.load(Relaxed);
    let last_dn = stats.last_dn_us.load(Relaxed);
    assert_ne!(first_dn, NONE_US);
    assert!(last_dn > first_dn);
    Ok(())
}
