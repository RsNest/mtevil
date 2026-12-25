//! Per-process client download pacing. No socket I/O while holding a turn.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use tokio::{
    sync::Mutex,
    time::{sleep_until, Duration, Instant},
};

pub(crate) struct Flow {
    mbps: u32,
    next: Mutex<Instant>,
    pub(crate) waits: AtomicU64,
}

impl Flow {
    pub(crate) fn new(mbps: u32) -> Self {
        assert!(mbps > 0);
        Self {
            mbps,
            next: Mutex::new(Instant::now()),
            waits: AtomicU64::default(),
        }
    }

    pub(crate) fn mbps(&self) -> u32 {
        self.mbps
    }

    // One queued turn per writer. A large frame must rejoin behind other writers.
    pub(crate) fn quantum(&self) -> usize {
        (self.mbps as usize * 125).clamp(1024, 16384)
    }

    pub(crate) async fn admit(&self, n: usize) {
        let mut next = self.next.lock().await;
        if *next > Instant::now() {
            self.waits.fetch_add(1, Relaxed);
            sleep_until(*next).await;
        }
        // Carry at most 2 ms of timer overshoot. Never bank idle seconds.
        let now = Instant::now();
        let floor = now.checked_sub(Duration::from_millis(2)).unwrap_or(now);
        let cost = Duration::from_nanos((n as u64 * 8000).div_ceil(u64::from(self.mbps)));
        *next = (*next).max(floor) + cost;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    #[tokio::test(start_paused = true)]
    async fn limits_aggregate_burst_after_idle() {
        let flow = Flow::new(8);
        tokio::time::advance(Duration::from_secs(60)).await;
        let start = Instant::now();
        for _ in 0..100 {
            flow.admit(1000).await;
        }
        assert!((97..=102).contains(&start.elapsed().as_millis()));
    }
    #[tokio::test(start_paused = true)]
    async fn short_writer_overtakes_bulk_and_cancelled_turn_releases_queue() -> anyhow::Result<()> {
        let flow = Arc::new(Flow::new(1));
        flow.admit(1024).await;
        let f = flow.clone();
        let cancelled = tokio::spawn(async move {
            f.admit(1024).await;
        });
        tokio::task::yield_now().await;
        let f = flow.clone();
        let bulk = tokio::spawn(async move {
            for _ in 0..100 {
                f.admit(1024).await;
            }
        });
        tokio::task::yield_now().await;
        cancelled.abort();
        let start = Instant::now();
        flow.admit(50).await;
        assert!(start.elapsed() < Duration::from_millis(20));
        assert!(!bulk.is_finished());
        bulk.await?;
        assert!(start.elapsed() < Duration::from_millis(840));
        Ok(())
    }
}

#[cfg(test)]
mod delivery {
    use crate::{
        relay::{write_client_bytes, RelayStats},
        telemetry::Counters,
    };
    use std::sync::{atomic::Ordering::Relaxed, Arc};
    use tokio::{io::AsyncReadExt, time::Duration};
    #[tokio::test(start_paused = true)]
    async fn limited_download_preserves_wire_and_payload_through_short_writes() -> anyhow::Result<()>
    {
        let counters = Arc::new(Counters::with_flow(1));
        let stats = RelayStats {
            counters: Some(counters.clone()),
            ..Default::default()
        };
        let (mut w, mut r) = tokio::io::duplex(17);
        let frame: Vec<_> = (0..8200).map(|i| i as u8).collect();
        let mut out = vec![0; frame.len()];
        let mut accepted = 0;
        let (sent, read) = tokio::join!(
            write_client_bytes(&mut w, &frame, 5, Duration::from_secs(2), &stats, |n| {
                accepted += n
            }),
            r.read_exact(&mut out)
        );
        sent?;
        read?;
        assert_eq!(frame, out);
        assert_eq!(accepted, 8195);
        assert_eq!(counters.downstream_tx_bytes.load(Relaxed), 8200);
        assert!(counters
            .flow
            .as_ref()
            .is_some_and(|flow| flow.waits.load(Relaxed) > 0));
        Ok(())
    }
}
