//! Weighted byte scheduling. A waiter owns one chunk, never a socket or timer lock.
use crate::config::EgressStrategy;
use serde::Deserialize;
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
};
use tokio::{
    sync::Notify,
    time::{sleep_until, Duration, Instant},
};

#[derive(Default, Deserialize, PartialEq, Clone)]
#[serde(default, deny_unknown_fields)]
struct Policy {
    revision: u64,
    ceiling: u32,
    adaptive: bool,
    weights: HashMap<String, u32>,
    strategy: Option<EgressStrategy>,
    paused: Vec<usize>,
    diagnostics: Option<bool>,
}
#[derive(Default)]
struct Lane {
    served: u64,
    last_turn: u64,
    short: VecDeque<(u64, Arc<Notify>)>,
    bulk: VecDeque<(u64, Arc<Notify>)>,
    burst: u8,
}
impl Lane {
    fn first(&self) -> Option<&(u64, Arc<Notify>)> {
        if self.burst < 3 && !self.short.is_empty() {
            self.short.front()
        } else {
            self.bulk.front().or(self.short.front())
        }
    }
}
struct Queue {
    next: Instant,
    lanes: HashMap<Arc<str>, Lane>,
    active: BTreeSet<(u64, u64, Arc<str>)>,
    clock: u64,
    seq: u64,
    policy: Policy,
    window: Instant,
    writes: u64,
    slow: u64,
    bytes: u64,
    history: VecDeque<[u64; 8]>,
    retrans: u64,
    loss: bool,
    competing: bool,
}
impl Queue {
    fn wake(&self) {
        if let Some((_, _, name)) = self.active.first() {
            if let Some((_, notify)) = self.lanes[name].first() {
                notify.notify_one();
            }
        }
    }
    fn finish(&mut self, name: &Arc<str>, id: u64, n: usize) {
        let Some(lane) = self.lanes.get_mut(name) else {
            return;
        };
        let Some(&(front, _)) = lane.first() else {
            return;
        };
        let old = lane.served;
        if let Some(i) = lane.short.iter().position(|v| v.0 == id) {
            lane.short.remove(i);
            if n > 0 {
                lane.burst = lane.burst.saturating_add(1);
            }
        } else if let Some(i) = lane.bulk.iter().position(|v| v.0 == id) {
            lane.bulk.remove(i);
            if n > 0 {
                lane.burst = 0;
            }
        } else {
            return;
        }
        if front == id {
            self.active.remove(&(old, id, name.clone()));
            // Dropping a ticket spends no bytes and cannot advance virtual time.
            if n > 0 {
                self.clock = self.clock.max(old);
                let weight = self.policy.weights.get(name.as_ref()).copied().unwrap_or(1);
                lane.served += (n as u64 * 256).div_ceil(weight as u64);
                lane.last_turn = self.seq;
            }
            if let Some(&(next, _)) = lane.first() {
                self.active.insert((lane.served, next, name.clone()));
            }
            self.wake();
        }
    }
}

struct Ticket<'a> {
    flow: &'a Flow,
    name: Arc<str>,
    id: u64,
    done: bool,
}
impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.flow.lock().finish(&self.name, self.id, 0);
        }
    }
}

pub(crate) struct Flow {
    rate: AtomicU32,
    queue: Mutex<Queue>,
    pub(crate) waits: AtomicU64,
}
impl Flow {
    pub(crate) fn new(mbps: u32) -> Self {
        let now = Instant::now();
        Self {
            rate: AtomicU32::new(mbps),
            waits: AtomicU64::default(),
            queue: Mutex::new(Queue {
                next: now,
                lanes: HashMap::new(),
                active: BTreeSet::new(),
                clock: 0,
                seq: 0,
                policy: Policy {
                    ceiling: mbps,
                    ..Default::default()
                },
                window: now,
                writes: 0,
                slow: 0,
                bytes: 0,
                history: VecDeque::new(),
                retrans: 0,
                loss: false,
                competing: false,
            }),
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub(crate) fn mbps(&self) -> u32 {
        self.rate.load(Relaxed)
    }
    pub(crate) fn quantum(&self) -> usize {
        (self.mbps() as usize * 125).clamp(1024, 16384)
    }
    pub(crate) fn strategy(&self) -> Option<EgressStrategy> {
        self.lock().policy.strategy
    }
    pub(crate) fn paused(&self, idx: usize) -> bool {
        self.lock().policy.paused.contains(&idx)
    }
    pub(crate) fn diagnostics(&self) -> Option<bool> {
        self.lock().policy.diagnostics
    }
    pub(crate) fn reload(&self, dir: &std::path::Path, nodes: usize) -> anyhow::Result<()> {
        let path = dir.join("traffic-policy.json");
        if !path.try_exists()? {
            return Ok(());
        }
        anyhow::ensure!(path.metadata()?.len() <= 262144, "policy size");
        let p: Policy = serde_json::from_slice(&std::fs::read(path)?)?;
        self.apply(p, nodes)
    }
    fn apply(&self, p: Policy, nodes: usize) -> anyhow::Result<()> {
        anyhow::ensure!(
            p.ceiling <= 10000
                && (!p.adaptive || p.ceiling > 0)
                && p.revision > 0
                && p.weights
                    .iter()
                    .all(|(name, w)| !name.is_empty() && name.len() <= 32 && (1..=16).contains(w))
                && (p.paused.is_empty()
                    || (p.paused.len() < nodes && p.paused.iter().all(|i| *i < nodes))),
            "invalid traffic policy"
        );
        let mut q = self.lock();
        if q.policy != p {
            if q.policy.ceiling != p.ceiling || q.policy.adaptive != p.adaptive {
                self.rate.store(p.ceiling, Relaxed);
                q.window = Instant::now();
                q.slow = 0;
                q.bytes = 0;
                q.writes = 0;
                q.loss = false;
                q.competing = false;
            }
            q.policy = p;
        }
        Ok(())
    }
    pub(crate) fn written(&self, n: usize, elapsed: Duration) {
        let mut q = self.lock();
        if !q.policy.adaptive {
            return;
        }
        q.writes += 1;
        q.bytes += n as u64;
        q.slow += u64::from(elapsed >= Duration::from_millis(25));
        let span = q.window.elapsed();
        if span < Duration::from_secs(2) {
            return;
        }
        let current = self.mbps();
        let ceiling = q.policy.ceiling;
        // Reduce on sustained socket pressure or losses while multiple users queue.
        let rate = if q.writes >= 8 && (q.slow * 10 >= q.writes || (q.loss && q.competing)) {
            (current * 85 / 100).max(ceiling.div_ceil(4))
        } else if q.slow == 0 && q.bytes >= span.as_millis() as u64 * current as u64 * 80 {
            (current + ceiling.div_ceil(20)).min(ceiling)
        } else {
            current
        };
        self.rate.store(rate, Relaxed);
        q.window = Instant::now();
        q.slow = 0;
        q.writes = 0;
        q.loss = false;
        q.competing = false;
        q.bytes = 0;
    }
    pub(crate) fn snapshot(&self, s: &mut serde_json::Value, now: u64, down: u64, up: u64) {
        let mut q = self.lock();
        let waits = self.waits.load(Relaxed);
        let retrans = s["downstream_retrans_segs"].as_u64().unwrap_or_default();
        q.loss |= retrans.saturating_sub(q.retrans) >= 8;
        q.retrans = retrans;
        if q.history
            .back()
            .is_none_or(|v| now.saturating_sub(v[0]) >= 60000)
        {
            if q.history.len() >= 61 {
                q.history.pop_front();
            }
            q.history.push_back([
                now,
                down,
                up,
                self.mbps() as u64,
                waits,
                retrans,
                s["failed_sessions"].as_u64().unwrap_or_default(),
                s["active_sessions"].as_u64().unwrap_or_default(),
            ]);
        }
        s["traffic_history"] = serde_json::json!(q.history);
        s["live_strategy"] = match q.policy.strategy {
            Some(EgressStrategy::Smart) => "smart".into(),
            Some(EgressStrategy::RoundRobin) => "round-robin".into(),
            Some(EgressStrategy::Ordered) => "ordered".into(),
            None => serde_json::Value::Null,
        };
        s["policy_revision"] = q.policy.revision.into();
        s["flow_auto"] = q.policy.adaptive.into();
        s["flow_ceiling"] = q.policy.ceiling.into();
        s["flow_queued_users"] = q.active.len().into();
    }

    #[cfg(test)]
    async fn admit(&self, n: usize) {
        self.turn(Arc::from("test"), n, false).await
    }
    pub(crate) async fn turn(&self, name: Arc<str>, n: usize, short: bool) {
        let notify = Arc::new(Notify::new());
        let id = {
            let mut q = self.lock();
            q.seq += 1;
            let id = q.seq;
            let clock = q.clock;
            const SWEEP: u64 = 4096;
            if id.is_multiple_of(SWEEP) {
                // A stream of one-shot users never advances the virtual clock.
                // Keep recent credit for returning users, but expire idle lanes
                // even in that case. Configured weights live in the policy.
                q.lanes.retain(|_, l| {
                    l.first().is_some() || (l.served > clock && id - l.last_turn < SWEEP)
                });
            }
            let lane = q.lanes.entry(name.clone()).or_default();
            let old = lane.first().map(|t| (lane.served, t.0, name.clone()));
            if old.is_none() {
                lane.served = lane.served.max(clock);
            }
            let list = if short {
                &mut lane.short
            } else {
                &mut lane.bulk
            };
            list.push_back((id, notify.clone()));
            let entry = (lane.served, id, name.clone());
            if lane.first().is_some_and(|v| v.0 == id) {
                let displaced = old
                    .as_ref()
                    .is_some_and(|prev| q.active.first() == Some(prev));
                if let Some(prev) = old {
                    q.active.remove(&prev);
                }
                q.active.insert(entry);
                // Replacing a lane head can hand an equal-credit tie to a
                // sleeping peer. The displaced timer cannot wake that peer.
                if displaced && q.active.first().is_some_and(|x| x.1 != id) {
                    q.wake();
                }
            }
            q.competing |= q.active.len() > 1;
            id
        };
        let mut ticket = Ticket {
            flow: self,
            name,
            id,
            done: false,
        };
        let mut counted = false;
        loop {
            let when = {
                let mut q = self.lock();
                if q.active.first().is_some_and(|x| x.1 == id) {
                    let now = Instant::now();
                    let rate = self.mbps();
                    if q.next <= now || rate == 0 {
                        if rate != 0 {
                            let cost =
                                Duration::from_nanos((n as u64 * 8000).div_ceil(rate as u64));
                            q.next = q
                                .next
                                .max(now.checked_sub(Duration::from_millis(2)).unwrap_or(now))
                                + cost;
                        }
                        q.finish(&ticket.name, id, n);
                        ticket.done = true;
                        return;
                    }
                    Some(q.next)
                } else {
                    None
                }
            };
            if !counted {
                self.waits.fetch_add(1, Relaxed);
                counted = true;
            }
            match when {
                Some(at) => sleep_until(at).await,
                None => notify.notified().await,
            }
        }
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

#[cfg(test)]
mod policy_tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn weight_applies_per_user_even_with_twenty_streams() -> anyhow::Result<()> {
        for weight in [1, 2, 4] {
            let flow = Arc::new(Flow::new(8));
            flow.apply(
                Policy {
                    revision: 1,
                    ceiling: 8,
                    weights: HashMap::from([("single".into(), weight)]),
                    ..Default::default()
                },
                0,
            )?;
            let counts = Arc::new([AtomicU64::default(), AtomicU64::default()]);
            let mut tasks = tokio::task::JoinSet::new();
            for i in 0..21 {
                let flow = flow.clone();
                let counts = counts.clone();
                tasks.spawn(async move {
                    let name: Arc<str> = Arc::from(if i == 0 { "single" } else { "many" });
                    loop {
                        flow.turn(name.clone(), 1000, false).await;
                        counts[usize::from(i > 0)].fetch_add(1, Relaxed);
                    }
                });
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            tasks.shutdown().await;
            let single = counts[0].load(Relaxed);
            let many = counts[1].load(Relaxed);
            eprintln!("weight={weight} single={single} many={many}");
            assert!(single.abs_diff(many * weight as u64) < 12);
            assert!((1990..2010).contains(&(single + many)));
            assert!(flow.lock().active.is_empty());
        }
        Ok(())
    }
    #[tokio::test(start_paused = true)]
    async fn adaptive_bounds_recovery_and_rejected_reload() -> anyhow::Result<()> {
        let f = Flow::new(0);
        f.apply(
            Policy {
                revision: 1,
                ceiling: 100,
                adaptive: true,
                ..Default::default()
            },
            2,
        )?;
        for _ in 0..20 {
            for _ in 0..10 {
                f.written(100, Duration::from_millis(32));
            }
            tokio::time::advance(Duration::from_secs(2)).await;
            f.written(100, Duration::ZERO);
        }
        assert_eq!(f.mbps(), 25);
        for _ in 0..18 {
            tokio::time::advance(Duration::from_secs(2)).await;
            f.written(25000000, Duration::ZERO);
        }
        assert_eq!(f.mbps(), 100);
        assert!(f
            .apply(
                Policy {
                    revision: 2,
                    ceiling: 101,
                    paused: vec![0, 1],
                    ..Default::default()
                },
                2
            )
            .is_err());
        assert_eq!(f.mbps(), 100);
        let mut s = serde_json::json!({});
        for i in 0..90 {
            f.snapshot(&mut s, i * 60000, i, i);
        }
        assert_eq!(s["traffic_history"].as_array().map(Vec::len), Some(61));
        Ok(())
    }
    #[tokio::test(start_paused = true)]
    async fn changing_first_ticket_wakes_tied_peer() -> anyhow::Result<()> {
        let f = Arc::new(Flow::new(1));
        f.admit(1024).await;
        let mut jobs = tokio::task::JoinSet::new();
        // Both users have the same credit. Ticket 3 replaces ticket 1 and
        // leaves ticket 2 in charge of the pacing timer.
        for (name, short) in [("a", false), ("b", false), ("a", true)] {
            let flow = f.clone();
            jobs.spawn(async move {
                flow.turn(name.into(), if short { 100 } else { 1024 }, short)
                    .await;
                name
            });
            tokio::task::yield_now().await;
        }
        let order = tokio::time::timeout(Duration::from_millis(100), async {
            let mut out = Vec::new();
            while let Some(Ok(name)) = jobs.join_next().await {
                out.push(name);
            }
            out
        })
        .await?;
        assert_eq!(order, ["b", "a", "a"]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn small_turns_cannot_starve_bulk() {
        let flow = Arc::new(Flow::new(1));
        flow.admit(1024).await;
        let mut jobs = tokio::task::JoinSet::new();
        for i in 0..10 {
            let f = flow.clone();
            jobs.spawn(async move {
                f.turn("same".into(), if i == 0 { 1024 } else { 500 }, i != 0)
                    .await;
                i
            });
            tokio::task::yield_now().await;
        }
        let mut order = Vec::new();
        while let Some(Ok(i)) = jobs.join_next().await {
            order.push(i);
        }
        assert_eq!(order.len(), 10);
        assert_eq!(order[3], 0);
    }
    #[tokio::test(start_paused = true)]
    async fn pacing_does_not_consume_socket_deadline() -> anyhow::Result<()> {
        let stats = crate::relay::RelayStats {
            counters: Some(Arc::new(crate::telemetry::Counters::with_flow(1))),
            ..Default::default()
        };
        let mut out = Vec::new();
        crate::relay::write_client_bytes(
            &mut out,
            &[7; 16384],
            0,
            Duration::from_millis(10),
            &stats,
            |_| {},
        )
        .await?;
        assert_eq!(out.len(), 16384);
        Ok(())
    }

    // INV-03. A large number of connections must not buy a larger share.
    // Abort the waiters in both queues while they are still competing.
    #[tokio::test(start_paused = true)]
    async fn fair_shares_and_cancellation_with_1024_streams() -> anyhow::Result<()> {
        let flow = Arc::new(Flow::new(8));
        flow.apply(
            Policy {
                revision: 1,
                ceiling: 8,
                weights: HashMap::from([("single".into(), 2)]),
                ..Default::default()
            },
            0,
        )?;
        let served = Arc::new([const { AtomicU64::new(0) }; 1024]);
        let mut jobs = tokio::task::JoinSet::new();
        for i in 0..served.len() {
            let flow = flow.clone();
            let served = served.clone();
            jobs.spawn(async move {
                let name: Arc<str> = if i == 0 { "single" } else { "many" }.into();
                loop {
                    flow.turn(name.clone(), 1000, i % 4 != 0).await;
                    served[i].fetch_add(1, Relaxed);
                }
            });
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
        jobs.shutdown().await;
        let single = served[0].load(Relaxed);
        let many: u64 = served[1..].iter().map(|n| n.load(Relaxed)).sum();
        assert!(
            single.abs_diff(2 * many) < 12,
            "single={single} many={many}"
        );
        assert!(served.iter().all(|n| n.load(Relaxed) > 0));
        {
            let q = flow.lock();
            assert!(q.active.is_empty());
            assert!(q
                .lanes
                .values()
                .all(|l| l.short.is_empty() && l.bulk.is_empty()));
        }
        tokio::time::timeout(Duration::from_millis(10), flow.admit(1000)).await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn idle_lane_cleanup_preserves_configured_weight() -> anyhow::Result<()> {
        let f = Flow::new(10000);
        f.apply(
            Policy {
                revision: 1,
                ceiling: 10000,
                weights: HashMap::from([("user0".into(), 2)]),
                ..Default::default()
            },
            0,
        )?;
        // A user leaves after one turn, then a different user arrives. No
        // repeated name supplies the virtual clock with a higher score.
        for i in 0..16384 {
            f.turn(format!("user{i}").into(), 1024, false).await;
        }
        {
            let q = f.lock();
            assert!(q.active.is_empty());
            assert!(q.lanes.len() <= 4096, "{} idle lanes", q.lanes.len());
            assert!(!q.lanes.contains_key("user0"));
        }
        f.turn("user0".into(), 1024, false).await;
        let q = f.lock();
        assert_eq!(q.lanes["user0"].served - q.clock, 1024 * 256 / 2);
        Ok(())
    }

    // INV-03. Cancelling an unserved turn must not advance virtual time.
    #[tokio::test(start_paused = true)]
    async fn cancelled_turn_does_not_spend_credit() -> anyhow::Result<()> {
        let flow = Flow::new(1);
        flow.admit(1024).await;
        let before = flow.lock().clock;
        assert!(
            tokio::time::timeout(Duration::from_millis(1), flow.admit(1024))
                .await
                .is_err()
        );
        let q = flow.lock();
        assert!(q.active.is_empty());
        assert_eq!(q.clock, before);
        Ok(())
    }

    // INV-03/04. Client FIN can arrive while a complete reply is waiting
    // behind a high-weight user. The receiver itself never blocks.
    #[tokio::test(start_paused = true)]
    async fn flow_queued_reply_survives_client_fin() -> anyhow::Result<()> {
        use crate::{
            relay::{relay_until_end, write_client_bytes, RelayStats},
            telemetry,
        };
        use anyhow::Context;
        let counters = Arc::new(telemetry::Counters::with_flow(1));
        let flow = counters.flow.as_ref().context("missing Flow")?;
        flow.apply(
            Policy {
                revision: 1,
                ceiling: 1,
                weights: HashMap::from([("fast".into(), 16)]),
                ..Default::default()
            },
            0,
        )?;
        let stats = RelayStats {
            counters: Some(counters.clone()),
            ..Default::default()
        };
        let mut jobs = tokio::task::JoinSet::new();
        for n in 0..51 {
            let c = counters.clone();
            jobs.spawn(async move {
                let user: Arc<str> = if n == 0 { "fast" } else { "default" }.into();
                if let Some(flow) = &c.flow {
                    for _ in 0..1024 {
                        flow.turn(user.clone(), 1024, false).await;
                    }
                }
            });
            tokio::task::yield_now().await;
        }
        let mut sink = Vec::new();
        let start = Instant::now();
        relay_until_end(
            &stats,
            Duration::from_secs(90),
            async { Ok(()) },
            write_client_bytes(
                &mut sink,
                &[2; 2048],
                0,
                Duration::from_secs(30),
                &stats,
                |_| {},
            ),
        )
        .await?;
        assert!(start.elapsed() > Duration::from_secs(5));
        assert_eq!(sink, [2; 2048]);
        Ok(())
    }

    // INV-03. Queue time and socket time have separate, finite deadlines.
    #[tokio::test(start_paused = true)]
    async fn flow_fin_queue_timeout_and_stalled_socket() -> anyhow::Result<()> {
        use crate::{
            relay::{download, relay_until_end, RelayStats},
            telemetry,
        };
        use aes::cipher::KeyIvInit;
        use anyhow::Context;
        let cipher = || mtevil_proto::AesCtr::new_from_slices(&[0; 32], &[0; 16]);
        for (delay, deadline, reason) in [
            (7, 12, "dc_reply_drain_timeout"),
            (90, 60, "flow_queue_timeout"),
        ] {
            let counters = Arc::new(telemetry::Counters::with_flow(1));
            let flow = counters.flow.as_ref().context("missing Flow")?;
            let start = Instant::now();
            flow.lock().next = start + Duration::from_secs(delay);
            let stats = RelayStats {
                counters: Some(counters.clone()),
                media_dc: true,
                ..Default::default()
            };
            let (mut writer, _reader) = tokio::io::duplex(1);
            tokio::io::AsyncWriteExt::write_all(&mut writer, &[0]).await?;
            let result = relay_until_end(
                &stats,
                Duration::from_secs(120),
                async { Ok(()) },
                download(
                    &[1][..],
                    &mut writer,
                    cipher()?,
                    cipher()?,
                    false,
                    Duration::from_secs(30),
                    &stats,
                ),
            )
            .await;
            assert!(result.is_err());
            assert_eq!(start.elapsed(), Duration::from_secs(deadline));
            assert_eq!(stats.timeline.final_reason(), Some(reason));
            assert_eq!(counters.media_write_failures.load(Relaxed), 0);
            assert!(flow.lock().active.is_empty());
        }
        Ok(())
    }

    // INV-03/05. A failed chunk may include a partially accepted TLS header.
    #[tokio::test(start_paused = true)]
    async fn adaptive_bytes_match_partial_and_failed_writes() -> anyhow::Result<()> {
        use crate::{
            relay::{write_client_bytes, RelayStats},
            telemetry,
        };
        use anyhow::Context;
        for accepted in [0, 8] {
            let counters = Arc::new(telemetry::Counters::with_flow(1));
            let flow = counters.flow.as_ref().context("missing Flow")?;
            flow.apply(
                Policy {
                    revision: 1,
                    ceiling: 1,
                    adaptive: true,
                    ..Default::default()
                },
                0,
            )?;
            let stats = RelayStats {
                counters: Some(counters.clone()),
                ..Default::default()
            };
            let (mut writer, reader) = tokio::io::duplex(8);
            if accepted == 0 {
                drop(reader);
            }
            let result = write_client_bytes(
                &mut writer,
                &[2; 2048],
                5,
                Duration::from_millis(100),
                &stats,
                |_| {},
            )
            .await;
            assert!(result.is_err());
            assert_eq!(counters.downstream_tx_bytes.load(Relaxed), accepted);
            assert_eq!(stats.downloaded.load(Relaxed), accepted.saturating_sub(5));
            let q = flow.lock();
            assert_eq!(q.bytes, accepted);
            assert_eq!(q.writes, u64::from(accepted > 0));
        }
        Ok(())
    }
}
