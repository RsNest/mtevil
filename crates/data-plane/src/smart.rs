//! Rank new edge connections by recent successful handshake time.
//! Signed DC and ME mode are distinct. Cooldown and claims remain authoritative.
use std::collections::HashMap;
use tokio::time::{Duration, Instant};

#[derive(Default)]
pub(crate) struct Routes {
    pools: HashMap<(i16, bool), Pool>,
}

#[derive(Default)]
struct Pool {
    samples: HashMap<usize, (Instant, u64)>,
    turns: usize,
    preferred: Option<usize>,
    quality: HashMap<usize, Quality>,
}

const TTL: Duration = Duration::from_secs(120);
impl Routes {
    fn pool(&mut self, dc: i16, me: bool) -> Option<&mut Pool> {
        if !(1..=5).contains(&dc.unsigned_abs()) {
            return None;
        }
        Some(self.pools.entry((dc, me)).or_default())
    }
    pub(crate) fn observe(&mut self, dc: i16, me: bool, node: usize, elapsed: Duration) {
        let Some(pool) = self.pool(dc, me) else {
            return;
        };
        let now = Instant::now();
        let ms = elapsed.as_millis().clamp(1, 60000) as u64;
        let score = match pool.samples.get(&node) {
            Some(&(at, old)) if now.duration_since(at) < TTL => (3 * old + ms + 2) / 4,
            _ => ms,
        };
        pool.samples.insert(node, (now, score));
    }
    pub(crate) fn order(&mut self, dc: i16, me: bool, n: usize) -> Vec<usize> {
        let mut order: Vec<_> = (0..n).collect();
        if n < 2 {
            return order;
        }
        let Some(pool) = self.pool(dc, me) else {
            return order;
        };
        let now = Instant::now();
        pool.samples
            .retain(|&idx, (at, _)| idx < n && now.duration_since(*at) < TTL);
        let turn = pool.turns;
        pool.turns = turn.wrapping_add(1);
        let score = |i: &usize| {
            pool.samples.get(i).map_or(u64::MAX, |v| {
                v.1 + pool.quality.get(i).map_or(0, Quality::penalty)
            })
        };
        order.rotate_left(turn % n);
        order.sort_by_key(score);
        // Keep a working route through small fluctuations.
        if let Some(old) = pool.preferred.filter(|i| pool.samples.contains_key(i)) {
            let best = score(&order[0]);
            if score(&old) <= best + 5 + best / 10 {
                if let Some(pos) = order.iter().position(|i| *i == old) {
                    order[..=pos].rotate_right(1);
                }
            }
        }
        pool.preferred = pool.samples.contains_key(&order[0]).then_some(order[0]);
        // Sample each node on startup, then a rotating challenger every 32 dials.
        // Never send extra traffic or bypass a cooldown to explore.
        if turn < n || turn % 32 == 31 {
            let probe = if turn < n { turn } else { (turn / 32) % n };
            if let Some(pos) = order.iter().position(|i| *i == probe) {
                order[..=pos].rotate_right(1);
            }
        }
        order
    }
}

pub(crate) type Shared = std::sync::Arc<std::sync::Mutex<Routes>>;
#[derive(Default)]
struct Quality {
    failure: Option<(Instant, u64)>,
    first: Option<(Instant, u64)>,
    bulk: Option<(Instant, u64)>,
    stall: Option<(Instant, u64)>,
}
fn recent(v: Option<(Instant, u64)>) -> Option<u64> {
    v.filter(|(t, _)| t.elapsed() < TTL).map(|(_, x)| x)
}
fn update(v: &mut Option<(Instant, u64)>, sample: u64) {
    *v = Some((
        Instant::now(),
        recent(*v).map_or(sample, |x| (3 * x + sample + 2) / 4),
    ));
}
impl Quality {
    // All terms are bounded milliseconds. Estimate the cost of another 256 KiB.
    fn penalty(&self) -> u64 {
        recent(self.failure).unwrap_or(0) * 3
            + recent(self.first).unwrap_or(0).min(500) / 2
            + recent(self.bulk).unwrap_or(0).min(500)
            + recent(self.stall).unwrap_or(0).min(250)
    }
}
impl Routes {
    pub(crate) fn outcome(&mut self, dc: i16, me: bool, node: usize, ok: bool) {
        if let Some(pool) = self.pool(dc, me) {
            update(
                &mut pool.quality.entry(node).or_default().failure,
                if ok { 0 } else { 100 },
            );
        }
    }
    // A positive TCP/WS probe only rehabilitates the same direct DC.
    // It says nothing about ME support or sustained media throughput.
    pub(crate) fn recovered(&mut self, dc: i16, node: usize) {
        if let Some(q) = self
            .pools
            .get_mut(&(dc, false))
            .and_then(|p| p.quality.get_mut(&node))
        {
            if recent(q.failure).is_some() {
                update(&mut q.failure, 0);
            }
        }
    }
    pub(crate) fn report(&self) -> serde_json::Value {
        let mut rows = Vec::new();
        for (&(dc, me), pool) in &self.pools {
            for (&node, q) in &pool.quality {
                if let Some(ack) = recent(pool.samples.get(&node).copied()) {
                    rows.push(serde_json::json!({"dc":dc,"me":me,"node":node+1,"ack_ms":ack,"first_ms":recent(q.first),"wait_256k_ms":recent(q.bulk),"stall_ms":recent(q.stall),"failure_pct":recent(q.failure),"score":ack+q.penalty()}));
                }
            }
        }
        serde_json::Value::Array(rows)
    }
}

// Measure only pending upstream reads. Time spent pacing or writing to the client is excluded.
pub(crate) struct Transfer {
    routes: Shared,
    dc: i16,
    me: bool,
    node: usize,
    waiting: Option<Instant>,
    request: Option<Instant>,
    started: bool,
    bytes: usize,
    delay: Duration,
    stall: Duration,
}
impl Transfer {
    pub(crate) fn new(routes: Shared, dc: i16, me: bool, node: usize) -> Self {
        Self {
            routes,
            dc,
            me,
            node,
            waiting: None,
            request: None,
            started: false,
            bytes: 0,
            delay: Duration::ZERO,
            stall: Duration::ZERO,
        }
    }
    pub(crate) fn sent(&mut self) {
        if !self.started {
            self.request.get_or_insert_with(Instant::now);
        }
    }
    pub(crate) fn wait(&mut self) {
        self.waiting.get_or_insert_with(Instant::now);
    }
    pub(crate) fn received(&mut self, n: usize) {
        let wait = self.waiting.take().map_or(Duration::ZERO, |t| t.elapsed());
        if n == 0 {
            return;
        }
        let first = !self.started;
        self.started = true;
        if !first {
            if wait >= Duration::from_secs(2) {
                self.bytes = 0;
                self.delay = Duration::ZERO;
                self.stall = Duration::ZERO;
            } else {
                self.delay += wait;
                self.stall = self.stall.max(wait);
            }
        }
        self.bytes += n;
        if !first && self.bytes < 262144 {
            return;
        }
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pool) = routes.pool(self.dc, self.me) else {
            return;
        };
        let q = pool.quality.entry(self.node).or_default();
        if let Some(t) = self.request.take() {
            update(&mut q.first, t.elapsed().as_millis().min(2000) as u64);
        }
        if self.bytes >= 262144 {
            update(
                &mut q.bulk,
                (self.delay.as_millis() * 262144 / self.bytes as u128) as u64,
            );
            update(
                &mut q.stall,
                self.stall.as_millis().saturating_sub(100) as u64,
            );
            self.bytes = 0;
            self.delay = Duration::ZERO;
            self.stall = Duration::ZERO;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn independent_modes_expiry_and_stability() {
        let mut routes = Routes::default();
        for (dc, me, fast) in [(2, false, 1), (-2, false, 0), (2, true, 0)] {
            for idx in 0..2 {
                assert_eq!(routes.order(dc, me, 2)[0], idx);
                routes.observe(
                    dc,
                    me,
                    idx,
                    Duration::from_millis(if idx == fast { 20 } else { 80 }),
                );
            }
            assert_eq!(routes.order(dc, me, 2)[0], fast);
        }
        for _ in 0..20 {
            routes.observe(2, false, 0, Duration::from_millis(17));
        }
        assert_eq!(routes.order(2, false, 2), [1, 0]);
        routes.observe(2, false, 1, Duration::from_millis(500));
        assert_eq!(routes.order(2, false, 2), [0, 1]);
        tokio::time::advance(TTL).await;
        routes.order(2, false, 2);
        assert!(routes.pools[&(2, false)].samples.is_empty());
    }
    #[test]
    fn bounded_and_probes_even_when_all_samples_favor_one_node() {
        let mut r = Routes::default();
        for i in [i16::MIN, 0, 6, 123] {
            r.observe(i, false, 1, Duration::ZERO);
        }
        assert!(r.pools.is_empty());
        r.observe(1, false, 0, Duration::ZERO);
        let mut wins = [0; 3];
        for _ in 0..100 {
            let mut order = r.order(1, false, 3);
            wins[order[0]] += 1;
            order.sort_unstable();
            assert_eq!(order, [0, 1, 2]);
        }
        assert_eq!(wins, [96, 2, 2]);
    }
}

#[cfg(test)]
mod measurements {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn upstream_wait_changes_preference_but_client_pause_does_not() {
        let shared = Shared::default();
        for i in 0..2 {
            shared.lock().unwrap_or_else(|e| e.into_inner()).observe(
                -2,
                false,
                i,
                Duration::from_millis(20 + i as u64 * 25),
            );
            let mut t = Transfer::new(shared.clone(), -2, false, i);
            t.sent();
            t.received(1024);
            tokio::time::advance(Duration::from_secs(4)).await;
            t.wait();
            tokio::time::advance(Duration::from_millis(if i == 0 { 500 } else { 8 })).await;
            t.received(262144);
        }
        let mut r = shared.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..2 {
            r.order(-2, false, 2);
        }
        assert_eq!(r.order(-2, false, 2), [1, 0]);
        for _ in 0..20 {
            r.outcome(-2, false, 1, false);
        }
        let penalty = r.pools[&(-2, false)].quality[&1].penalty();
        r.recovered(2, 1);
        assert_eq!(r.pools[&(-2, false)].quality[&1].penalty(), penalty);
        r.recovered(-2, 1);
        assert!(r.pools[&(-2, false)].quality[&1].penalty() < penalty);
        assert_eq!(r.report().as_array().map(Vec::len), Some(2));
    }
}
