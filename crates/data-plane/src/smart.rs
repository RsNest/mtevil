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
        let score = |i: &usize| pool.samples.get(i).map_or(u64::MAX, |v| v.1);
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
