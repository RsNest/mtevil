use super::*;

#[tokio::test]
async fn live_cover_stays_open_past_double_handshake_after_first_reply_and_closes_with_fin(
) -> Result<()> {
    let cover_listener = TcpListener::bind("127.0.0.1:0").await?;
    let cover_addr = cover_listener.local_addr()?;
    let cover_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = cover_listener.accept().await {
            let mut req1 = [0u8; 4];
            if s.read_exact(&mut req1).await.is_ok() {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n1").await;
            }
            let mut req2 = [0u8; 4];
            if s.read_exact(&mut req2).await.is_ok() {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n2").await;
            }
            let _ = s.shutdown().await;
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut st = state(cover_addr, closed_port().await?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.cover_permits = Semaphore::new(1);
        sm.client_hello = Duration::from_millis(40);
        sm.handshake = Duration::from_millis(120);
        sm.idle = Duration::from_secs(2);
    }
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(serve(listener, st.clone(), 8, async move {
        let _ = stop_rx.await;
    }));

    let mut probe = TcpStream::connect(addr).await?;
    probe.write_all(b"GET1").await?;
    let mut reply1 = [0u8; 20];
    timeout(Duration::from_secs(1), probe.read_exact(&mut reply1)).await??;
    assert_eq!(&reply1, b"HTTP/1.1 200 OK\r\n\r\n1");

    // While the first live cover session is kept alive, an excess unauthenticated
    // connection queues briefly (>0 ms) and closes cleanly with FIN (Ok(0)), not RST.
    let mut excess = TcpStream::connect(addr).await?;
    excess.write_all(b"GETX").await?;
    let t_excess = Instant::now();
    let mut eof_buf = [0u8; 1];
    let n_eof = timeout(Duration::from_secs(1), excess.read(&mut eof_buf)).await??;
    assert_eq!(n_eof, 0, "rejected cover connection must close with FIN");
    assert!(
        t_excess.elapsed() >= Duration::from_millis(20),
        "rejected cover connection must wait briefly in queue rather than snapping shut at 0 ms"
    );

    // Hold past 2 * handshake (240 ms) and verify the keep-alive cover connection still works.
    tokio::time::sleep(Duration::from_millis(320)).await;
    probe.write_all(b"GET2").await?;
    let mut reply2 = [0u8; 20];
    timeout(Duration::from_secs(1), probe.read_exact(&mut reply2)).await??;
    assert_eq!(&reply2, b"HTTP/1.1 200 OK\r\n\r\n2");
    probe.shutdown().await?;

    let _ = stop_tx.send(());
    timeout(Duration::from_secs(2), srv).await???;
    let _ = cover_srv.await;
    Ok(())
}

#[tokio::test]
async fn graceful_drain_closes_active_relay_session_with_fin_and_zero_forced_close() -> Result<()> {
    let cover = cover_mock().await?;
    let dc_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc_listener.local_addr()?;
    let dc_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = dc_listener.accept().await {
            let mut hdr = [0u8; 64];
            let _ = s.read_exact(&mut hdr).await;
            let mut buf = [0u8; 64];
            let _ = timeout(Duration::from_secs(5), s.read(&mut buf)).await;
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut st = state(cover.addr, dc_addr);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.idle = Duration::from_secs(30);
        sm.drain = Duration::from_millis(600);
    }
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(serve(listener, st.clone(), 16, async move {
        let _ = stop_rx.await;
    }));

    let mut client = TcpStream::connect(addr).await?;
    let raw = hello()?;
    client.write_all(&raw).await?;
    flight(&mut client, &raw).await?;
    client
        .write_all(&wire::record(0x17, &fixture("init")?)?)
        .await?;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Trigger server drain while the authenticated relay session is idle.
    let _ = stop_tx.send(());
    let mut eof = [0u8; 1];
    let n = timeout(Duration::from_secs(1), client.read(&mut eof)).await??;
    assert_eq!(
        n, 0,
        "draining server must send clean TCP FIN to active client"
    );
    client.shutdown().await?;

    timeout(Duration::from_secs(2), srv).await???;
    assert_eq!(
        st.counters
            .forced_close
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "cooperative FIN drain must complete without forced_close"
    );
    let _ = dc_srv.await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn media_dc_stall_starts_backup_and_cancels_loser() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = telemetry::Counters::default();
    let addrs = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    let start = Instant::now();
    let marker = Arc::new(());
    let winner = dial_dc(&addrs, Duration::from_secs(10), &counters, |addr| {
        let marker = marker.clone();
        async move {
            if addr == addrs[0] {
                std::future::pending::<()>().await;
            }
            drop(marker);
            Ok(addr)
        }
    })
    .await?;
    assert_eq!(winner, addrs[1]);
    assert_eq!(start.elapsed(), Duration::from_millis(150));
    assert_eq!(Arc::strong_count(&marker), 1);
    assert_eq!(counters.dc_backup_started.load(Relaxed), 1);
    assert_eq!(counters.dc_backup_won.load(Relaxed), 1);
    let prom = counters.render_prometheus_with_me(&[], None, None, None);
    assert!(prom.contains("mtevil_dc_backup_started_total 1"));
    assert!(prom.contains("mtevil_dc_backup_won_total 1"));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn media_dc_primary_survives_failed_backups_and_fast_path_is_single() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let addrs = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    for delay in [20, 300] {
        let counters = telemetry::Counters::default();
        let winner = dial_dc(
            &addrs,
            Duration::from_secs(2),
            &counters,
            |addr| async move {
                ensure!(addr == addrs[0], "backup unavailable");
                tokio::time::sleep(Duration::from_millis(delay)).await;
                Ok(addr)
            },
        )
        .await?;
        assert_eq!(winner, addrs[0]);
        assert_eq!(
            counters.dc_backup_started.load(Relaxed),
            u64::from(delay > 150)
        );
        assert_eq!(counters.dc_backup_won.load(Relaxed), 0);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn media_dc_all_stalled_respect_global_deadline() {
    let counters = telemetry::Counters::default();
    let addrs = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    let start = Instant::now();
    let result = dial_dc(&addrs, Duration::from_millis(100), &counters, |_| {
        std::future::pending::<Result<()>>()
    })
    .await;
    assert!(result.is_err());
    assert_eq!(start.elapsed(), Duration::from_millis(100));
}

#[tokio::test(start_paused = true)]
async fn media_download_after_client_fin_preserves_two_mib_across_windows() -> Result<()> {
    let stats = RelayStats::default();
    let (mut dc, input) = tokio::io::duplex(32768);
    let (output, mut client) = tokio::io::duplex(4096);
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    let relay = relay_until_end(
        &stats,
        Duration::from_secs(60),
        async { Ok(()) },
        download(
            input,
            output,
            cipher()?,
            cipher()?,
            true,
            RELAY_WRITE_TIMEOUT,
            &stats,
        ),
    );
    let send = async {
        for i in 0..8u8 {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            dc.write_all(&vec![i; 256 * 1024]).await?;
        }
        dc.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        let mut received = 0;
        while received < 2 * 1024 * 1024 {
            let mut hdr = [0; 5];
            client.read_exact(&mut hdr).await?;
            assert_eq!(hdr[..3], [0x17, 3, 3]);
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            assert!((1..=wire::MAX_RECORD).contains(&len));
            let mut data = vec![0; len];
            client.read_exact(&mut data).await?;
            for byte in data {
                assert_eq!(byte, (received / (256 * 1024)) as u8);
                received += 1;
            }
        }
        assert_eq!(client.read(&mut [0]).await?, 0);
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(relay, send, receive)?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn media_silent_dc_after_client_fin_still_times_out() {
    let stats = RelayStats::default();
    let start = Instant::now();
    let result = relay_until_end(
        &stats,
        Duration::from_secs(60),
        async { Ok(()) },
        std::future::pending(),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(start.elapsed(), CLIENT_EOF_REPLY_TIMEOUT);
}

#[test]
fn media_rotation_is_independent_per_dc() {
    let counters = telemetry::Counters::default();
    for seq in 0..8 {
        assert_eq!(counters.next_media_seq(-2), seq);
        assert_eq!(counters.next_media_seq(2), 0);
        assert_eq!(counters.next_media_seq(-4), seq);
    }
}

#[tokio::test(start_paused = true)]
async fn media_download_counts_resumed_gap_and_blocked_write_separately() -> Result<()> {
    for media_dc in [false, true] {
        let c = Arc::new(telemetry::Counters::default());
        let stats = RelayStats {
            counters: Some(c.clone()),
            media_dc,
            ..Default::default()
        };
        let (mut source, input) = tokio::io::duplex(16 * 1024);
        let (output, mut client) = tokio::io::duplex(1024);
        let sender = async {
            source.write_all(&vec![1; 64 * 1024]).await?;
            tokio::time::sleep(Duration::from_secs(8)).await;
            source.write_all(&[2; 128]).await?;
            source.shutdown().await
        };
        let receiver = async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let mut out = vec![];
            client.read_to_end(&mut out).await?;
            Ok::<_, std::io::Error>(out.len())
        };
        let (sent, received, copied) = tokio::join!(
            sender,
            receiver,
            download(
                input,
                output,
                AesCtr::new_from_slices(&[0; 32], &[0; 16])?,
                AesCtr::new_from_slices(&[0; 32], &[0; 16])?,
                false,
                Duration::from_secs(10),
                &stats
            )
        );
        sent?;
        copied?;
        assert_eq!(received?, 65664);
        let snap = c.snapshot_json("direct");
        assert_eq!(snap["media_read_gaps"], u64::from(media_dc));
        assert_eq!(snap["media_slow_writes"], u64::from(media_dc));
        assert_eq!(
            snap["media_delivered_bytes"],
            if media_dc { 65664 } else { 0 }
        );
    }
    Ok(())
}

pub(crate) struct ShortWriter {
    pub(crate) out: Vec<u8>,
    pub(crate) max_write: usize,
}

impl AsyncWrite for ShortWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        let n = buf.len().min(self.max_write.max(1));
        self.out.extend_from_slice(&buf[..n]);
        std::task::Poll::Ready(Ok(n))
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

pub(crate) struct ZeroAfterWriter {
    pub(crate) out: Vec<u8>,
    pub(crate) zero_after: usize,
}

impl AsyncWrite for ZeroAfterWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.out.len() >= self.zero_after {
            return std::task::Poll::Ready(Ok(0));
        }
        let n = (self.zero_after - self.out.len()).min(buf.len());
        self.out.extend_from_slice(&buf[..n]);
        std::task::Poll::Ready(Ok(n))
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

pub(crate) struct ResetAfterWriter {
    pub(crate) out: Vec<u8>,
    pub(crate) reset_after: usize,
}

impl AsyncWrite for ResetAfterWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.out.len() >= self.reset_after {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "simulated reset",
            )));
        }
        let n = (self.reset_after - self.out.len()).min(buf.len());
        self.out.extend_from_slice(&buf[..n]);
        std::task::Poll::Ready(Ok(n))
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

struct PrefixThenPendingWriter {
    out: Vec<u8>,
    accept: usize,
}

impl AsyncWrite for PrefixThenPendingWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.out.len() >= self.accept {
            return std::task::Poll::Pending;
        }
        let n = (self.accept - self.out.len()).min(buf.len());
        self.out.extend_from_slice(&buf[..n]);
        std::task::Poll::Ready(Ok(n))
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

struct BlockingWriter {
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl AsyncWrite for BlockingWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::sync::atomic::Ordering::Relaxed;
        if self.accepted.load(Relaxed) == 0 {
            self.accepted.store(1, Relaxed);
            self.notify.notify_one();
            return std::task::Poll::Ready(Ok(1));
        }
        std::task::Poll::Pending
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

impl Drop for BlockingWriter {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

struct ChunkedReader {
    chunks: std::collections::VecDeque<Vec<u8>>,
}

impl AsyncRead for ChunkedReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        while let Some(front) = self.chunks.front_mut() {
            if front.is_empty() {
                self.chunks.pop_front();
                continue;
            }
            let n = buf.remaining().min(front.len());
            if n == 0 {
                break;
            }
            buf.put_slice(&front[..n]);
            front.drain(..n);
            if front.is_empty() {
                self.chunks.pop_front();
            }
            break;
        }
        std::task::Poll::Ready(Ok(()))
    }
}

/// F-09/F-10, INV-04/05. A slow reader keeps accepting part of a single record.
#[tokio::test(start_paused = true)]
async fn fin_progress_inside_one_record() -> Result<()> {
    let stats = RelayStats::default();
    let (writer, mut peer) = tokio::io::duplex(1024);
    let data: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    let relay = relay_until_end(
        &stats,
        Duration::from_secs(60),
        async { Ok(()) },
        download(
            &data[..],
            writer,
            cipher()?,
            cipher()?,
            true,
            RELAY_WRITE_TIMEOUT,
            &stats,
        ),
    );
    let reader = async {
        let mut received = Vec::new();
        let mut chunk = [0; 1024];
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
    let (result, wire_bytes) = tokio::join!(relay, reader);
    let wire_bytes = wire_bytes?;
    ensure!(
        result.is_ok(),
        "relay={result:?}, received={}/8197, payload_counter={}",
        wire_bytes.len(),
        stats.summary()["downloaded_bytes"]
    );
    assert_eq!(wire_bytes.len(), 8197);
    assert_eq!(&wire_bytes[..5], &[0x17, 3, 3, 32, 0]);
    assert_eq!(&wire_bytes[5..], data.as_slice());
    assert_eq!(stats.summary()["downloaded_bytes"], 8192);
    assert_eq!(stats.summary()["client_writes"], 1);
    Ok(())
}

/// F-09/F-10, INV-03/04. Progress during the header must not count as payload.
/// A blocked receiver must still be disconnected during the next idle window.
#[tokio::test(start_paused = true)]
async fn fin_progress_partial_header_then_stall() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        ..Default::default()
    };
    let (writer, mut peer) = tokio::io::duplex(1);
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    let relay = relay_until_end(
        &stats,
        Duration::from_secs(60),
        async { Ok(()) },
        download(
            &b"abc"[..],
            writer,
            cipher()?,
            cipher()?,
            true,
            RELAY_WRITE_TIMEOUT,
            &stats,
        ),
    );
    let start = Instant::now();
    let reader = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut byte = [0];
        peer.read_exact(&mut byte).await?;
        assert_eq!(byte[0], 0x17);
        Ok::<_, anyhow::Error>(())
    };
    let (result, read) = tokio::join!(relay, reader);
    read?;
    assert!(result.is_err());
    assert_eq!(start.elapsed(), CLIENT_EOF_REPLY_TIMEOUT * 2);
    assert_eq!(stats.downloaded.load(Relaxed), 0);
    assert_eq!(stats.client_writes.load(Relaxed), 0);
    assert_eq!(stats.client_write_progress.load(Relaxed), 2);
    assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 2);
    Ok(())
}

/// F-09/F-10, INV-05. A path reporting progress only through legacy counters
/// still resets a FIN drain window (for example the MTV4 egress relay).
#[tokio::test(start_paused = true)]
async fn fin_progress_timer_sees_downloaded_only_progress() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let stats = RelayStats::default();
    let start = Instant::now();
    let download = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        stats.downloaded.fetch_add(1, Relaxed);
        std::future::pending::<()>().await;
        Ok(())
    };
    let result = relay_until_end(&stats, Duration::from_secs(60), async { Ok(()) }, download).await;
    assert!(result.is_err());
    assert_eq!(start.elapsed(), CLIENT_EOF_REPLY_TIMEOUT * 2);
    Ok(())
}

/// F-09/F-13, INV-05. Every split point of framed and unframed streams keeps
/// the exact payload and counter semantics: one completed client write per
/// frame, while TLS headers never enter downloaded_bytes.
#[tokio::test]
async fn fin_progress_short_writes_table_is_exact_for_framed_and_unframed() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let payload: Vec<u8> = (0..23u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    for framed in [false, true] {
        let wire_len = payload.len() + if framed { 5 } else { 0 };
        for cut in [1usize, 4, 5, 6, wire_len - 1] {
            let counters = Arc::new(telemetry::Counters::default());
            let stats = RelayStats {
                counters: Some(counters.clone()),
                ..RelayStats::default()
            };
            let mut writer = ShortWriter {
                out: Vec::new(),
                max_write: cut,
            };
            download(
                payload.as_slice(),
                &mut writer,
                cipher()?,
                cipher()?,
                framed,
                Duration::from_secs(1),
                &stats,
            )
            .await?;
            let mut expected = Vec::new();
            if framed {
                expected.extend_from_slice(&[0x17, 3, 3]);
                expected.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            expected.extend_from_slice(&payload);
            assert_eq!(writer.out, expected, "framed={framed} cut={cut}");
            let summary = stats.summary();
            assert_eq!(
                summary["downloaded_bytes"],
                payload.len() as u64,
                "framed={framed} cut={cut}"
            );
            assert_eq!(summary["client_writes"], 1, "framed={framed} cut={cut}");
            assert_eq!(summary["dc_reads"], 1, "framed={framed} cut={cut}");
            assert_eq!(counters.downstream_tx_bytes.load(Relaxed), wire_len as u64);
            assert_eq!(stats.client_write_progress.load(Relaxed), wire_len as u64);
        }
    }
    Ok(())
}

/// F-09/F-10, INV-05. Two different records keep their boundaries, order and
/// cipher offsets across short writes without gaps or duplicated bytes.
#[tokio::test]
async fn fin_progress_two_records_keep_order_without_gaps_or_duplicates() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let first = b"first-different-frame".to_vec();
    let second = b"second-frame-body".to_vec();
    let reader = ChunkedReader {
        chunks: [first.clone(), second.clone()].into(),
    };
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        ..RelayStats::default()
    };
    let mut writer = ShortWriter {
        out: Vec::new(),
        max_write: 4,
    };
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    download(
        reader,
        &mut writer,
        cipher()?,
        cipher()?,
        true,
        Duration::from_secs(1),
        &stats,
    )
    .await?;
    let mut expected = Vec::new();
    for chunk in [&first, &second] {
        expected.extend_from_slice(&[0x17, 3, 3]);
        expected.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        expected.extend_from_slice(chunk);
    }
    assert_eq!(writer.out, expected);
    let summary = stats.summary();
    assert_eq!(
        summary["downloaded_bytes"],
        (first.len() + second.len()) as u64
    );
    assert_eq!(summary["client_writes"], 2);
    assert_eq!(summary["dc_reads"], 2);
    assert_eq!(
        counters.downstream_tx_bytes.load(Relaxed),
        expected.len() as u64
    );
    Ok(())
}

/// F-09, INV-05. A zero-length write on a nonempty remainder is WriteZero,
/// not silent success or an infinite retry.
#[tokio::test]
async fn fin_progress_zero_write_after_partial_prefix_is_write_zero() -> Result<()> {
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    for framed in [false, true] {
        let stats = RelayStats::default();
        let mut writer = ZeroAfterWriter {
            out: Vec::new(),
            zero_after: 2,
        };
        let result = download(
            b"abc".as_slice(),
            &mut writer,
            cipher()?,
            cipher()?,
            framed,
            Duration::from_secs(1),
            &stats,
        )
        .await;
        let error = result.err().context("expected WriteZero error")?;
        let io_error = error
            .downcast_ref::<std::io::Error>()
            .context("WriteZero must be an io::Error")?;
        assert_eq!(io_error.kind(), std::io::ErrorKind::WriteZero);
        assert_eq!(io_kind(&error), "write_zero");
        assert_eq!(writer.out.len(), 2);
        let summary = stats.summary();
        assert_eq!(summary["downloaded_bytes"], if framed { 0 } else { 2 });
        assert_eq!(summary["client_writes"], 0);
        assert_eq!(summary["initiator"], "client_write_error");
        assert_eq!(summary["initiator_detail"], "write_zero");
    }
    Ok(())
}

/// F-09/F-10/F-11, INV-04/05. A reset after a partial record propagates as a
/// reset, preserves accepted payload accounting and does not finish the frame.
#[tokio::test]
async fn fin_progress_reset_after_partial_record_propagates_reset() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    for framed in [false, true] {
        let counters = Arc::new(telemetry::Counters::default());
        let stats = RelayStats {
            counters: Some(counters.clone()),
            media_dc: true,
            ..RelayStats::default()
        };
        let mut writer = ResetAfterWriter {
            out: Vec::new(),
            reset_after: 6,
        };
        let result = relay_until_end(
            &stats,
            Duration::from_secs(60),
            async { Ok(()) },
            download(
                b"abcdefgh".as_slice(),
                &mut writer,
                cipher()?,
                cipher()?,
                framed,
                Duration::from_secs(5),
                &stats,
            ),
        )
        .await;
        let error = result.err().context("expected reset error")?;
        assert_eq!(io_kind(&error), "reset");
        assert_eq!(writer.out.len(), 6);
        let summary = stats.summary();
        let payload = if framed { 1 } else { 6 };
        assert_eq!(summary["downloaded_bytes"], payload);
        assert_eq!(summary["client_writes"], 0);
        assert_eq!(summary["initiator"], "client_write_error");
        assert_eq!(summary["initiator_detail"], "reset");
        assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 6);
        assert_eq!(counters.media_delivered_bytes.load(Relaxed), payload);
        assert_eq!(counters.media_write_failures.load(Relaxed), 1);
        assert_eq!(counters.media_slow_writes.load(Relaxed), 0);
        assert!(!summary["first_dn_us"].is_null());
        assert!(!summary["last_dn_us"].is_null());
    }
    Ok(())
}

/// F-09/F-10, INV-05. Cancelling the relay mid-record drops the write future
/// and writer; no extra bytes are accepted after cancellation.
#[tokio::test]
async fn fin_progress_cancel_mid_record_stops_writes() -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let stats = RelayStats::default();
    let accepted = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(tokio::sync::Notify::new());
    let writer = BlockingWriter {
        accepted: accepted.clone(),
        dropped: dropped.clone(),
        notify: notify.clone(),
    };
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    {
        let relay = relay_until_end(
            &stats,
            Duration::from_secs(60),
            async { Ok(()) },
            download(
                b"abc".as_slice(),
                writer,
                cipher()?,
                cipher()?,
                true,
                Duration::from_secs(5),
                &stats,
            ),
        );
        tokio::pin!(relay);
        tokio::select! {
            result = &mut relay => bail!("relay completed unexpectedly: {result:?}"),
            () = notify.notified() => {}
        }
    }
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
    assert!(dropped.load(Ordering::Relaxed));
    assert_eq!(stats.client_write_progress.load(Ordering::Relaxed), 1);
    assert_eq!(stats.downloaded.load(Ordering::Relaxed), 0);
    assert_eq!(stats.client_writes.load(Ordering::Relaxed), 0);
    Ok(())
}

/// F-09/F-13, INV-03/05. Slow but steady bytes do not extend the per-record
/// deadline indefinitely.
#[tokio::test(start_paused = true)]
async fn fin_progress_trickle_beyond_frame_deadline_times_out() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        ..RelayStats::default()
    };
    let (writer, mut peer) = tokio::io::duplex(1);
    let cipher = || AesCtr::new_from_slices(&[0; 32], &[0; 16]);
    let write_deadline = Duration::from_millis(2500);
    let started = Instant::now();
    let download_future = async {
        let result = download(
            b"abc".as_slice(),
            writer,
            cipher()?,
            cipher()?,
            true,
            write_deadline,
            &stats,
        )
        .await;
        Ok::<_, anyhow::Error>((result, Instant::now()))
    };
    let reader = async {
        let mut received = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let n = peer.read(&mut byte).await?;
            if n == 0 {
                break;
            }
            received.extend_from_slice(&byte[..n]);
        }
        Ok::<_, anyhow::Error>(received)
    };
    let ((result, finished), received) = tokio::try_join!(download_future, reader)?;
    let error = result
        .err()
        .context("trickled record unexpectedly succeeded")?;
    assert!(
        error.is::<tokio::time::error::Elapsed>(),
        "unexpected error: {error:#}"
    );
    assert_eq!(finished.duration_since(started), write_deadline);
    assert_eq!(received, vec![0x17, 3, 3]);
    assert_eq!(stats.downloaded.load(Relaxed), 0);
    assert_eq!(stats.client_writes.load(Relaxed), 0);
    assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 3);
    Ok(())
}

/// F-09/F-10, INV-05. Different input (DC decrypt) and output (client encrypt)
/// cipher parameters must be applied once and match a single-pass reference at
/// every short-write boundary, with headers excluded from payload counters.
#[tokio::test]
async fn fin_progress_distinct_decrypt_and_encrypt_ciphers_with_short_writes() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let payload: Vec<u8> = (0..61u8)
        .map(|i| i.wrapping_mul(13).wrapping_add(0x5a))
        .collect();
    let decrypt_key = [0x11u8; 32];
    let decrypt_iv = [0x22u8; 16];
    let encrypt_key = [0x33u8; 32];
    let encrypt_iv = [0x44u8; 16];
    let make = |key: &[u8; 32], iv: &[u8; 16]| AesCtr::new_from_slices(key, iv);
    for framed in [false, true] {
        let wire_len = payload.len() + if framed { 5 } else { 0 };
        for cut in [1usize, 4, 5, 6, wire_len - 1] {
            let counters = Arc::new(telemetry::Counters::default());
            let stats = RelayStats {
                counters: Some(counters.clone()),
                media_dc: true,
                ..RelayStats::default()
            };
            let mut writer = ShortWriter {
                out: Vec::new(),
                max_write: cut,
            };
            download(
                payload.as_slice(),
                &mut writer,
                make(&decrypt_key, &decrypt_iv)?,
                make(&encrypt_key, &encrypt_iv)?,
                framed,
                Duration::from_secs(1),
                &stats,
            )
            .await?;
            let mut expected_payload = payload.clone();
            let mut dec = make(&decrypt_key, &decrypt_iv)?;
            let mut enc = make(&encrypt_key, &encrypt_iv)?;
            wire::crypt(&mut dec, &mut expected_payload);
            wire::crypt(&mut enc, &mut expected_payload);
            let mut expected = Vec::new();
            if framed {
                expected.extend_from_slice(&[0x17, 3, 3]);
                expected.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            expected.extend_from_slice(&expected_payload);
            assert_eq!(writer.out, expected, "framed={framed} cut={cut}");
            let summary = stats.summary();
            assert_eq!(
                summary["downloaded_bytes"],
                payload.len() as u64,
                "framed={framed} cut={cut}"
            );
            assert_eq!(summary["client_writes"], 1, "framed={framed} cut={cut}");
            assert_eq!(summary["dc_reads"], 1, "framed={framed} cut={cut}");
            assert_eq!(counters.downstream_tx_bytes.load(Relaxed), wire_len as u64);
            assert_eq!(
                counters.media_delivered_bytes.load(Relaxed),
                payload.len() as u64
            );
            assert_eq!(counters.media_write_failures.load(Relaxed), 0);
            assert_eq!(stats.client_write_progress.load(Relaxed), wire_len as u64);
            assert!(!summary["first_dn_us"].is_null());
            assert!(!summary["last_dn_us"].is_null());
        }
    }
    Ok(())
}

/// F-09/F-13, INV-03/05. After partial payload acceptance the timeout error
/// and delivery metrics agree on exactly the payload bytes handed to the
/// socket, and slow-write accounting stays once per frame.
#[tokio::test(start_paused = true)]
async fn fin_progress_partial_payload_timeout_aligns_timestamps_and_media() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let decrypt_key = [0x51u8; 32];
    let decrypt_iv = [0x62u8; 16];
    let encrypt_key = [0x73u8; 32];
    let encrypt_iv = [0x84u8; 16];
    let make = |key: &[u8; 32], iv: &[u8; 16]| AesCtr::new_from_slices(key, iv);
    let payload = b"abcdefgh";
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let mut writer = PrefixThenPendingWriter {
        out: Vec::new(),
        accept: 8,
    };
    let started = Instant::now();
    let write_timeout = Duration::from_millis(2500);
    let result = download(
        &payload[..],
        &mut writer,
        make(&decrypt_key, &decrypt_iv)?,
        make(&encrypt_key, &encrypt_iv)?,
        true,
        write_timeout,
        &stats,
    )
    .await;
    let error = result.err().context("expected timeout error")?;
    assert!(error.is::<tokio::time::error::Elapsed>());
    assert_eq!(started.elapsed(), write_timeout);
    let mut expected_payload = payload.to_vec();
    let mut dec = make(&decrypt_key, &decrypt_iv)?;
    let mut enc = make(&encrypt_key, &encrypt_iv)?;
    wire::crypt(&mut dec, &mut expected_payload);
    wire::crypt(&mut enc, &mut expected_payload);
    let mut expected = vec![0x17, 3, 3, 0, payload.len() as u8];
    expected.extend_from_slice(&expected_payload[..3]);
    assert_eq!(writer.out, expected);
    let summary = stats.summary();
    assert_eq!(summary["downloaded_bytes"], 3);
    assert_eq!(summary["client_writes"], 0);
    assert_eq!(summary["initiator"], "client_write_idle");
    assert_eq!(summary["initiator_detail"], "timed_out");
    assert!(!summary["first_dn_us"].is_null());
    assert!(!summary["last_dn_us"].is_null());
    assert_eq!(stats.client_write_progress.load(Relaxed), 8);
    assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 8);
    assert_eq!(counters.media_delivered_bytes.load(Relaxed), 3);
    assert_eq!(counters.media_write_failures.load(Relaxed), 1);
    assert_eq!(counters.media_slow_writes.load(Relaxed), 1);
    assert_eq!(counters.media_slow_write_ms.load(Relaxed), 2500);
    Ok(())
}

/// F-09/F-13, INV-03/05. The egress counted_copy path uses the same partial
/// write helper, so media delivery and TX counters track accepted bytes.
#[tokio::test(start_paused = true)]
async fn egress_counted_copy_partial_timeout_aligns_media_and_tx_counter() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let counters = telemetry::Counters::default();
    let mut writer = PrefixThenPendingWriter {
        out: Vec::new(),
        accept: 3,
    };
    let last_activity_ms = AtomicU64::new(0);
    let rx_counter = AtomicU64::new(0);
    let tx_counter = AtomicU64::new(0);
    let retrans_counter = AtomicU64::new(0);
    let started = Instant::now();
    let idle = Duration::from_millis(2500);
    let result = counted_copy(
        b"abcde".as_slice(),
        &mut writer,
        idle,
        started,
        &last_activity_ms,
        &rx_counter,
        &tx_counter,
        None,
        &retrans_counter,
        Some(&counters),
    )
    .await;
    let error = result.err().context("expected timeout error")?;
    assert!(error.is::<tokio::time::error::Elapsed>());
    assert_eq!(started.elapsed(), idle);
    assert_eq!(writer.out, b"abc");
    assert_eq!(rx_counter.load(Relaxed), 5);
    assert_eq!(tx_counter.load(Relaxed), 3);
    assert_eq!(counters.media_delivered_bytes.load(Relaxed), 3);
    assert_eq!(counters.media_write_failures.load(Relaxed), 1);
    assert_eq!(counters.media_slow_writes.load(Relaxed), 1);
    assert_eq!(counters.media_slow_write_ms.load(Relaxed), 2500);
    Ok(())
}

struct SilentReader;

impl AsyncRead for SilentReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

#[derive(Default)]
struct RecordingWriter {
    out: Vec<u8>,
    accept_at: Vec<Instant>,
}

impl AsyncWrite for RecordingWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        self.accept_at.push(Instant::now());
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

fn zero_cipher() -> Result<AesCtr> {
    AesCtr::new_from_slices(&[0; 32], &[0; 16]).map_err(Into::into)
}

pub(crate) fn media_zero(counters: &telemetry::Counters) {
    let snap = counters.snapshot_json("direct");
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
        assert_eq!(snap[key], 0, "{key} must stay zero");
    }
}

#[tokio::test(start_paused = true)]
async fn upload_silent_source_waits_until_idle_without_writes() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let mut writer = RecordingWriter::default();
    let started = Instant::now();
    let timed = tokio::time::timeout(
        Duration::from_secs(3),
        upload(
            SilentReader,
            &mut writer,
            None,
            zero_cipher()?,
            zero_cipher()?,
            Duration::from_secs(10),
            &stats,
        ),
    )
    .await;
    assert!(timed.is_err(), "silent upload unexpectedly finished");
    assert_eq!(started.elapsed(), Duration::from_secs(3));
    assert!(writer.out.is_empty());
    assert!(writer.accept_at.is_empty());
    assert_eq!(stats.uploaded.load(Relaxed), 0);
    let summary = stats.summary();
    assert!(summary["first_up_us"].is_null());
    assert!(summary["last_up_us"].is_null());
    assert_eq!(summary["client_reads"], 0);
    assert_eq!(summary["dc_writes"], 0);
    media_zero(&counters);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn upload_stopped_receiver_counts_only_blocked_write_time() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let mut writer = PrefixThenPendingWriter {
        out: Vec::new(),
        accept: 2,
    };
    let started = Instant::now();
    let result = upload(
        b"abcdef".as_slice(),
        &mut writer,
        None,
        zero_cipher()?,
        zero_cipher()?,
        Duration::from_millis(2500),
        &stats,
    )
    .await;
    let error = result
        .err()
        .context("blocked upload unexpectedly succeeded")?;
    assert!(error.is::<tokio::time::error::Elapsed>());
    assert_eq!(started.elapsed(), Duration::from_millis(2500));
    assert_eq!(writer.out.len(), 2);
    assert_eq!(stats.uploaded.load(Relaxed), 2);
    assert_eq!(counters.upstream_tx_bytes.load(Relaxed), 2);
    let summary = stats.summary();
    assert_eq!(summary["uploaded_bytes"], 2);
    assert_eq!(summary["client_reads"], 1);
    assert_eq!(summary["dc_writes"], 0);
    let first_up = summary["first_up_us"]
        .as_u64()
        .context("missing first_up")?;
    let last_up = summary["last_up_us"].as_u64().context("missing last_up")?;
    assert!(last_up >= first_up);
    assert_eq!(summary["initiator"], "dc_write_idle");
    assert_eq!(summary["initiator_detail"], "timed_out");
    media_zero(&counters);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn upload_slow_receiver_keeps_progress_without_read_gap() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let input = vec![0x55u8; 8192];
    let (writer, mut peer) = tokio::io::duplex(1024);
    let started = Instant::now();
    let upload_fut = upload(
        input.as_slice(),
        writer,
        None,
        zero_cipher()?,
        zero_cipher()?,
        Duration::from_secs(30),
        &stats,
    );
    let reader = async {
        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let n = peer.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        Ok::<_, std::io::Error>(received)
    };
    let (result, received) = tokio::join!(upload_fut, reader);
    result?;
    assert_eq!(received?, input);
    assert_eq!(counters.upstream_tx_bytes.load(Relaxed), 8192);
    assert_eq!(stats.uploaded.load(Relaxed), 8192);
    let summary = stats.summary();
    assert_eq!(summary["uploaded_bytes"], 8192);
    assert_eq!(summary["client_reads"], 1);
    assert_eq!(summary["dc_writes"], 1);
    assert!(started.elapsed() >= Duration::from_secs(2));
    assert!(!summary["first_up_us"].is_null());
    let first_up = summary["first_up_us"]
        .as_u64()
        .context("missing first_up")?;
    let last_up = summary["last_up_us"].as_u64().context("missing last_up")?;
    assert!(last_up >= first_up);
    media_zero(&counters);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn upload_resume_after_pause_waits_for_source_without_write_block() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let mut writer = RecordingWriter::default();
    let (mut input, reader) = tokio::io::duplex(1024);
    let sender = async move {
        input.write_all(b"first").await?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        input.write_all(b"second").await?;
        input.shutdown().await?;
        Ok::<_, std::io::Error>(())
    };
    let upload_fut = upload(
        reader,
        &mut writer,
        None,
        zero_cipher()?,
        zero_cipher()?,
        Duration::from_secs(10),
        &stats,
    );
    let (sent, result) = tokio::join!(sender, upload_fut);
    sent?;
    result?;
    assert_eq!(writer.out, b"firstsecond");
    assert_eq!(writer.accept_at.len(), 2);
    let wait = writer.accept_at[1].duration_since(writer.accept_at[0]);
    assert_eq!(wait, Duration::from_secs(3));
    assert_eq!(counters.upstream_tx_bytes.load(Relaxed), 11);
    assert_eq!(stats.uploaded.load(Relaxed), 11);
    let summary = stats.summary();
    assert_eq!(summary["uploaded_bytes"], 11);
    assert_eq!(summary["client_reads"], 2);
    assert_eq!(summary["dc_writes"], 2);
    assert!(!summary["first_up_us"].is_null());
    assert!(!summary["last_up_us"].is_null());
    media_zero(&counters);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn download_silent_source_hits_idle_without_media_events() -> Result<()> {
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let mut writer = RecordingWriter::default();
    let started = Instant::now();
    let timed = tokio::time::timeout(
        Duration::from_secs(3),
        download(
            SilentReader,
            &mut writer,
            zero_cipher()?,
            zero_cipher()?,
            false,
            Duration::from_secs(10),
            &stats,
        ),
    )
    .await;
    assert!(timed.is_err(), "silent download unexpectedly finished");
    assert_eq!(started.elapsed(), Duration::from_secs(3));
    assert!(writer.out.is_empty());
    let summary = stats.summary();
    assert_eq!(summary["downloaded_bytes"], 0);
    assert_eq!(summary["dc_reads"], 0);
    assert_eq!(summary["client_writes"], 0);
    assert!(summary["first_dn_us"].is_null());
    assert!(summary["last_dn_us"].is_null());
    media_zero(&counters);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn download_stopped_receiver_separates_partial_bytes_and_blocked_write() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let mut writer = PrefixThenPendingWriter {
        out: Vec::new(),
        accept: 8,
    };
    let started = Instant::now();
    let result = download(
        b"abcdefgh".as_slice(),
        &mut writer,
        zero_cipher()?,
        zero_cipher()?,
        true,
        Duration::from_millis(2500),
        &stats,
    )
    .await;
    let error = result
        .err()
        .context("blocked download unexpectedly succeeded")?;
    assert!(error.is::<tokio::time::error::Elapsed>());
    assert_eq!(started.elapsed(), Duration::from_millis(2500));
    assert_eq!(writer.out.len(), 8);
    let summary = stats.summary();
    assert_eq!(summary["downloaded_bytes"], 3);
    assert_eq!(summary["client_writes"], 0);
    assert_eq!(summary["initiator"], "client_write_idle");
    assert_eq!(summary["initiator_detail"], "timed_out");
    assert!(!summary["first_dn_us"].is_null());
    assert!(!summary["last_dn_us"].is_null());
    assert_eq!(counters.media_delivered_bytes.load(Relaxed), 3);
    assert_eq!(counters.media_completed_frames.load(Relaxed), 0);
    assert_eq!(counters.media_completed_bytes.load(Relaxed), 0);
    assert_eq!(counters.media_read_gaps.load(Relaxed), 0);
    assert_eq!(counters.media_read_gap_ms.load(Relaxed), 0);
    assert_eq!(counters.media_slow_writes.load(Relaxed), 1);
    assert_eq!(counters.media_slow_write_ms.load(Relaxed), 2500);
    assert_eq!(counters.media_write_failures.load(Relaxed), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn download_slow_receiver_counts_slow_write_once_not_read_gap() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let payload = vec![0xa5u8; 8192];
    let (writer, mut peer) = tokio::io::duplex(1024);
    let started = Instant::now();
    let download_fut = download(
        payload.as_slice(),
        writer,
        zero_cipher()?,
        zero_cipher()?,
        false,
        Duration::from_secs(30),
        &stats,
    );
    let reader = async {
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
    let (result, total) = tokio::join!(download_fut, reader);
    result?;
    assert_eq!(total?, 8192);
    let summary = stats.summary();
    assert_eq!(summary["downloaded_bytes"], 8192);
    assert_eq!(summary["client_writes"], 1);
    assert!(started.elapsed() >= Duration::from_secs(2));
    let first_dn = summary["first_dn_us"]
        .as_u64()
        .context("missing first_dn")?;
    let last_dn = summary["last_dn_us"].as_u64().context("missing last_dn")?;
    assert!(last_dn >= first_dn);
    assert_eq!(counters.media_delivered_bytes.load(Relaxed), 8192);
    assert_eq!(counters.media_completed_frames.load(Relaxed), 1);
    assert_eq!(counters.media_completed_bytes.load(Relaxed), 8192);
    assert_eq!(counters.media_read_gaps.load(Relaxed), 0);
    assert_eq!(counters.media_read_gap_ms.load(Relaxed), 0);
    assert_eq!(counters.media_slow_writes.load(Relaxed), 1);
    assert!(counters.media_slow_write_ms.load(Relaxed) >= 2000);
    assert_eq!(counters.media_write_failures.load(Relaxed), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn download_resume_after_pause_counts_read_gap_once_without_slow_write() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = Arc::new(telemetry::Counters::default());
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..RelayStats::default()
    };
    let (mut source, input) = tokio::io::duplex(256 * 1024);
    let sender = async move {
        source.write_all(&vec![1u8; 64 * 1024]).await?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        source.write_all(&[2u8; 128]).await?;
        source.shutdown().await?;
        Ok::<_, std::io::Error>(())
    };
    let mut sink = RecordingWriter::default();
    let started = Instant::now();
    let download_fut = download(
        input,
        &mut sink,
        zero_cipher()?,
        zero_cipher()?,
        false,
        Duration::from_secs(30),
        &stats,
    );
    let (sent, result) = tokio::join!(sender, download_fut);
    sent?;
    result?;
    assert_eq!(started.elapsed(), Duration::from_secs(3));
    assert_eq!(sink.out.len(), 64 * 1024 + 128);
    let last_accept = sink.accept_at.last().context("missing sink write")?;
    assert_eq!(
        last_accept.duration_since(sink.accept_at[0]),
        Duration::from_secs(3)
    );
    let summary = stats.summary();
    assert_eq!(summary["downloaded_bytes"], 64 * 1024 + 128);
    let first_dn = summary["first_dn_us"]
        .as_u64()
        .context("missing first_dn")?;
    let last_dn = summary["last_dn_us"].as_u64().context("missing last_dn")?;
    assert!(last_dn >= first_dn);
    assert_eq!(
        counters.media_delivered_bytes.load(Relaxed),
        64 * 1024 + 128
    );
    assert_eq!(
        counters.media_completed_bytes.load(Relaxed),
        counters.media_delivered_bytes.load(Relaxed)
    );
    assert!(counters.media_completed_frames.load(Relaxed) >= 1);
    assert_eq!(counters.media_read_gaps.load(Relaxed), 1);
    assert_eq!(counters.media_read_gap_ms.load(Relaxed), 3000);
    assert_eq!(counters.media_slow_writes.load(Relaxed), 0);
    assert_eq!(counters.media_slow_write_ms.load(Relaxed), 0);
    assert_eq!(counters.media_write_failures.load(Relaxed), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn counted_copy_silent_source_times_out_without_media_events() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let counters = telemetry::Counters::default();
    let mut writer = RecordingWriter::default();
    let last_activity_ms = AtomicU64::new(0);
    let rx = AtomicU64::new(0);
    let tx = AtomicU64::new(0);
    let retrans = AtomicU64::new(0);
    let started = Instant::now();
    let idle = Duration::from_secs(3);
    let result = counted_copy(
        SilentReader,
        &mut writer,
        idle,
        started,
        &last_activity_ms,
        &rx,
        &tx,
        None,
        &retrans,
        Some(&counters),
    )
    .await;
    let error = result
        .err()
        .context("silent counted_copy unexpectedly finished")?;
    assert!(format!("{error:#}").contains("egress_relay_idle_timeout"));
    assert_eq!(started.elapsed(), idle);
    assert!(writer.out.is_empty());
    assert_eq!(rx.load(Relaxed), 0);
    assert_eq!(tx.load(Relaxed), 0);
    assert_eq!(last_activity_ms.load(Relaxed), 0);
    media_zero(&counters);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn counted_copy_stopped_receiver_aligns_partial_bytes_and_timeout() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let counters = telemetry::Counters::default();
    let mut writer = PrefixThenPendingWriter {
        out: Vec::new(),
        accept: 3,
    };
    let last_activity_ms = AtomicU64::new(0);
    let rx = AtomicU64::new(0);
    let tx = AtomicU64::new(0);
    let retrans = AtomicU64::new(0);
    let started = Instant::now();
    let idle = Duration::from_millis(2500);
    let result = counted_copy(
        b"abcdef".as_slice(),
        &mut writer,
        idle,
        started,
        &last_activity_ms,
        &rx,
        &tx,
        None,
        &retrans,
        Some(&counters),
    )
    .await;
    let error = result
        .err()
        .context("blocked counted_copy unexpectedly succeeded")?;
    assert!(error.is::<tokio::time::error::Elapsed>());
    assert_eq!(started.elapsed(), idle);
    assert_eq!(writer.out, b"abc");
    assert_eq!(rx.load(Relaxed), 6);
    assert_eq!(tx.load(Relaxed), 3);
    assert_eq!(counters.media_delivered_bytes.load(Relaxed), 3);
    assert_eq!(counters.media_completed_frames.load(Relaxed), 0);
    assert_eq!(counters.media_completed_bytes.load(Relaxed), 0);
    assert_eq!(counters.media_read_gaps.load(Relaxed), 0);
    assert_eq!(counters.media_read_gap_ms.load(Relaxed), 0);
    assert_eq!(counters.media_slow_writes.load(Relaxed), 1);
    assert_eq!(counters.media_slow_write_ms.load(Relaxed), 2500);
    assert_eq!(counters.media_write_failures.load(Relaxed), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn counted_copy_slow_receiver_counts_slow_write_once_not_read_gap() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let counters = telemetry::Counters::default();
    let payload = vec![0x33u8; 8192];
    let (writer, mut peer) = tokio::io::duplex(1024);
    let last_activity_ms = AtomicU64::new(0);
    let rx = AtomicU64::new(0);
    let tx = AtomicU64::new(0);
    let retrans = AtomicU64::new(0);
    let started = Instant::now();
    let copy_fut = counted_copy(
        payload.as_slice(),
        writer,
        Duration::from_secs(30),
        started,
        &last_activity_ms,
        &rx,
        &tx,
        None,
        &retrans,
        Some(&counters),
    );
    let reader = async {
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
    let (result, total) = tokio::join!(copy_fut, reader);
    result?;
    assert_eq!(total?, 8192);
    assert_eq!(rx.load(Relaxed), 8192);
    assert_eq!(tx.load(Relaxed), 8192);
    assert_eq!(counters.media_delivered_bytes.load(Relaxed), 8192);
    assert_eq!(counters.media_completed_frames.load(Relaxed), 1);
    assert_eq!(counters.media_completed_bytes.load(Relaxed), 8192);
    assert_eq!(counters.media_read_gaps.load(Relaxed), 0);
    assert_eq!(counters.media_read_gap_ms.load(Relaxed), 0);
    assert_eq!(counters.media_slow_writes.load(Relaxed), 1);
    assert!(counters.media_slow_write_ms.load(Relaxed) >= 2000);
    assert_eq!(counters.media_write_failures.load(Relaxed), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn counted_copy_resume_after_pause_counts_read_gap_once_without_slow_write() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let counters = telemetry::Counters::default();
    let (mut source, input) = tokio::io::duplex(256 * 1024);
    let sender = async move {
        source.write_all(&vec![1u8; 64 * 1024]).await?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        source.write_all(&[2u8; 128]).await?;
        source.shutdown().await?;
        Ok::<_, std::io::Error>(())
    };
    let mut sink = ShortWriter {
        out: Vec::new(),
        max_write: usize::MAX,
    };
    let last_activity_ms = AtomicU64::new(0);
    let rx = AtomicU64::new(0);
    let tx = AtomicU64::new(0);
    let retrans = AtomicU64::new(0);
    let started = Instant::now();
    let copy_fut = counted_copy(
        input,
        &mut sink,
        Duration::from_secs(10),
        started,
        &last_activity_ms,
        &rx,
        &tx,
        None,
        &retrans,
        Some(&counters),
    );
    let (sent, result) = tokio::join!(sender, copy_fut);
    sent?;
    result?;
    assert_eq!(started.elapsed(), Duration::from_secs(3));
    assert_eq!(sink.out.len(), 64 * 1024 + 128);
    assert_eq!(rx.load(Relaxed), 64 * 1024 + 128);
    assert_eq!(tx.load(Relaxed), 64 * 1024 + 128);
    assert_eq!(last_activity_ms.load(Relaxed), 3000);
    assert_eq!(
        counters.media_delivered_bytes.load(Relaxed),
        64 * 1024 + 128
    );
    assert_eq!(
        counters.media_completed_bytes.load(Relaxed),
        counters.media_delivered_bytes.load(Relaxed)
    );
    assert!(counters.media_completed_frames.load(Relaxed) >= 1);
    assert_eq!(counters.media_read_gaps.load(Relaxed), 1);
    assert_eq!(counters.media_read_gap_ms.load(Relaxed), 3000);
    assert_eq!(counters.media_slow_writes.load(Relaxed), 0);
    assert_eq!(counters.media_slow_write_ms.load(Relaxed), 0);
    assert_eq!(counters.media_write_failures.load(Relaxed), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn tcp_retry_is_transient_only_bounded_and_within_original_deadline() -> Result<()> {
    use std::io::ErrorKind;
    for (single, kind, expected) in [
        (true, ErrorKind::ConnectionRefused, 2),
        (true, ErrorKind::ConnectionReset, 2),
        (true, ErrorKind::PermissionDenied, 1),
        (false, ErrorKind::ConnectionRefused, 1),
    ] {
        let start = Instant::now();
        let mut calls = 0;
        let result = connect::dial_tcp(single, || {
            calls += 1;
            std::future::ready(Err::<(), _>(kind.into()))
        })
        .await;
        assert_eq!(result.err().map(|e| e.kind()), Some(kind));
        assert_eq!(calls, expected);
        if expected == 2 {
            assert!((40..=60).contains(&start.elapsed().as_millis()));
        } else {
            assert_eq!(start.elapsed(), Duration::ZERO);
        }
    }

    let mut calls = 0;
    let mut transient = || {
        calls += 1;
        std::future::ready(if calls == 1 {
            Err(ErrorKind::ConnectionRefused.into())
        } else {
            Ok(42)
        })
    };
    assert_eq!(connect::dial_tcp(true, &mut transient).await?, 42);
    calls = 0;
    let attempt = connect::dial_tcp(true, || {
        calls += 1;
        std::future::ready(Err::<(), _>(ErrorKind::ConnectionReset.into()))
    });
    assert!(timeout(Duration::from_millis(10), attempt).await.is_err());
    assert_eq!(calls, 1);
    Ok(())
}

/// INV-03. Separate local pacing from backpressure even if a single media
/// frame takes longer than the slow-write threshold to leave the queue.
#[tokio::test(start_paused = true)]
async fn flow_queue_is_not_a_slow_media_socket() -> Result<()> {
    let counters = Arc::new(telemetry::Counters::with_flow(1));
    let stats = RelayStats {
        counters: Some(counters.clone()),
        media_dc: true,
        ..Default::default()
    };
    let mut jobs = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let c = counters.clone();
        jobs.spawn(async move {
            if let Some(flow) = &c.flow {
                for _ in 0..32 {
                    flow.turn("default".into(), 1024, false).await;
                }
            }
        });
        tokio::task::yield_now().await;
    }
    let mut sink = Vec::new();
    let payload = vec![5; 16384];
    let start = Instant::now();
    download(
        payload.as_slice(),
        &mut sink,
        zero_cipher()?,
        zero_cipher()?,
        false,
        RELAY_WRITE_TIMEOUT,
        &stats,
    )
    .await?;
    let snap = counters.snapshot_json("direct");
    assert_eq!(sink, payload);
    assert!(start.elapsed() >= Duration::from_secs(2));
    assert_eq!(snap["media_slow_writes"], 0);
    assert_eq!(snap["media_slow_write_ms"], 0);
    Ok(())
}
