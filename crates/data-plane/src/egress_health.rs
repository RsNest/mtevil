use crate::{EgressEndpoint, EgressStrategy};
use mtevil_egress::compute_egress_cooldown;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;

#[derive(Default, Clone, Copy)]
pub(crate) struct CooldownSlot {
    pub(crate) until: Option<Instant>,
    pub(crate) probing: bool,
    pub(crate) failures: u32,
}

impl CooldownSlot {
    fn breaker_code(&self, now: Instant) -> u8 {
        if self.probing {
            2
        } else if self.until.is_some_and(|until| now < until) {
            1
        } else {
            0
        }
    }
}

// Monotonic time controls freshness, wall time is only for display.
#[derive(Clone, Copy)]
struct CheckedAt {
    at: Instant,
    unix_ms: u64,
}

impl CheckedAt {
    fn now() -> Self {
        Self {
            at: Instant::now(),
            unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        }
    }

    fn fresh(self, now: Instant, ttl: Duration) -> bool {
        now.saturating_duration_since(self.at) < ttl
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DcCheck {
    pub(crate) dc: i16,
    pub(crate) rtt_ms: Option<u64>,
    checked: CheckedAt,
    ttl: Duration,
}

impl DcCheck {
    pub(crate) fn new(dc: i16, rtt_ms: Option<u64>, period: Duration) -> Self {
        Self {
            dc,
            rtt_ms,
            checked: CheckedAt::now(),
            ttl: period.saturating_mul(2),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct EgressCheck {
    pub(crate) outcome: BackgroundProbeOutcome,
    dc: i16,
    checked: CheckedAt,
    elapsed_ms: u64,
}

impl EgressCheck {
    pub(crate) fn new(dc: i16, outcome: BackgroundProbeOutcome, elapsed: Duration) -> Self {
        Self {
            dc,
            outcome,
            checked: CheckedAt::now(),
            elapsed_ms: elapsed.as_millis() as u64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum EdgeRouteState {
    #[default]
    PrimaryOk,
    FailoverBackup(usize),
    Degraded {
        healthy: usize,
        total: usize,
    },
    AllDown,
}

impl EdgeRouteState {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            EdgeRouteState::PrimaryOk => "primary_ok",
            EdgeRouteState::FailoverBackup(_) => "failover_backup",
            EdgeRouteState::Degraded { .. } => "degraded",
            EdgeRouteState::AllDown => "all_down",
        }
    }
}

pub(crate) const ACK_TIMEOUT_ESCALATION_WINDOW: Duration = Duration::from_secs(10);
pub(crate) const ACK_TIMEOUT_ESCALATION_DISTINCT_DCS: usize = 2;
pub(crate) const ACK_TIMEOUT_ESCALATION_CONSECUTIVE: usize = 3;
const ACK_SAMPLE_TTL: Duration = Duration::from_secs(120);
const ACK_SAMPLE_CAPACITY: usize = 32;

#[derive(Default, Clone)]
pub(crate) struct AckTimeoutWindow {
    pub(crate) entries: std::collections::VecDeque<(Instant, i16)>,
    pub(crate) last_success: Option<Instant>,
    pub(crate) last_escalated_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AckTimeoutEscalation {
    DcOnly,
    EscalateNode,
    AlreadyEscalated,
}

#[derive(Default)]
pub(crate) struct EgressHealth {
    pub(crate) nodes: Vec<CooldownSlot>,
    pub(crate) node_failed: Vec<bool>,
    pub(crate) dc_slots: HashMap<(usize, i16), CooldownSlot>,
    pub(crate) route_state: EdgeRouteState,
    node_ack_samples_ms: Vec<std::collections::VecDeque<(CheckedAt, u64)>>,
    last_checks: Vec<Option<EgressCheck>>,
    pub(crate) node_ack_timeouts: Vec<AckTimeoutWindow>,
    pub(crate) node_down_notifiers: Vec<Arc<tokio::sync::Notify>>,
}

pub(crate) struct EdgeAlertEvent {
    pub(crate) prev: EdgeRouteState,
    pub(crate) next: EdgeRouteState,
    pub(crate) primary: String,
    pub(crate) active: Option<String>,
    pub(crate) reason: String,
    pub(crate) strategy: EgressStrategy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackgroundProbeOutcome {
    PositiveAck,
    NegativeAck,
    TransportFailure,
}

// Called only by the stats writer. Copy bounded observations under the health
// lock, then consult live pause policy and build JSON after releasing it.
pub(crate) fn append_panel_routes(
    val: &mut Value,
    state: Option<&crate::State>,
    counters: &crate::telemetry::Counters,
) {
    let now = Instant::now();
    let mut nodes = Vec::new();
    if let Some(state) = state.filter(|s| !s.egress_upstreams.is_empty()) {
        let count = state.egress_upstreams.len();
        let mut observations = Vec::with_capacity(count);
        {
            let h = state
                .egress_health
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for idx in 0..count {
                let breaker = h.nodes.get(idx).map_or(0, |slot| slot.breaker_code(now));
                let check = h.last_checks.get(idx).copied().flatten();
                let ack = h
                    .node_ack_samples_ms
                    .get(idx)
                    .and_then(|q| q.back())
                    .copied();
                observations.push((breaker, check, ack));
            }
        }
        let ttl = state.egress_probe_interval.saturating_mul(2);
        for (idx, (breaker, check, ack)) in observations.into_iter().enumerate() {
            let fresh = check.filter(|p| p.checked.fresh(now, ttl));
            nodes.push(json!({
                "node": idx + 1,
                "paused": state.paused(idx),
                "breaker": match breaker {
                    1 => "open",
                    2 => "half_open",
                    _ => "closed",
                },
                "probe_dc": check.map(|p| p.dc),
                "probe_result": fresh.map(|p| match p.outcome {
                    BackgroundProbeOutcome::PositiveAck => "positive_ack",
                    BackgroundProbeOutcome::NegativeAck => "negative_ack",
                    BackgroundProbeOutcome::TransportFailure => "transport_failure",
                }),
                "checked_unix_ms": check.map(|p| p.checked.unix_ms),
                "probe_ms": fresh.map(|p| p.elapsed_ms),
                "stale": check.is_some() && fresh.is_none(),
                "ack_ms": ack.filter(|(stamp, _)| stamp.fresh(now, ACK_SAMPLE_TTL)).map(|(_, ms)| ms),
                "ack_unix_ms": ack.map(|(stamp, _)| stamp.unix_ms),
            }));
        }
    }
    val["egress_nodes"] = Value::Array(nodes);
    let checks = counters
        .telegram_dc
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    val["telegram_dc"] = Value::Array(
        checks
            .into_iter()
            .map(|check| {
                let fresh = check.checked.fresh(now, check.ttl);
                json!({
                    "dc": check.dc,
                    "reachable": fresh.then_some(check.rtt_ms.is_some()),
                    "rtt_ms": check.rtt_ms.filter(|_| fresh),
                    "checked_unix_ms": check.checked.unix_ms,
                    "stale": !fresh,
                })
            })
            .collect(),
    );
}

impl EgressHealth {
    pub(crate) fn new(node_count: usize) -> Self {
        Self {
            nodes: vec![CooldownSlot::default(); node_count],

            node_failed: vec![false; node_count],
            dc_slots: HashMap::new(),
            route_state: EdgeRouteState::PrimaryOk,
            last_checks: vec![None; node_count],
            node_ack_samples_ms: (0..node_count)
                .map(|_| std::collections::VecDeque::with_capacity(ACK_SAMPLE_CAPACITY))
                .collect(),
            node_ack_timeouts: vec![AckTimeoutWindow::default(); node_count],
            node_down_notifiers: (0..node_count)
                .map(|_| Arc::new(tokio::sync::Notify::new()))
                .collect(),
        }
    }

    pub(crate) fn record_ack_latency(
        health: &std::sync::Mutex<Self>,
        idx: usize,
        elapsed: Duration,
    ) {
        let ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        let now = CheckedAt::now();
        let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
        while h.node_ack_samples_ms.len() <= idx {
            h.node_ack_samples_ms
                .push(std::collections::VecDeque::with_capacity(
                    ACK_SAMPLE_CAPACITY,
                ));
        }
        let samples = &mut h.node_ack_samples_ms[idx];
        if samples.len() >= ACK_SAMPLE_CAPACITY {
            samples.pop_front();
        }
        samples.push_back((now, ms));
        while h.node_ack_timeouts.len() <= idx {
            h.node_ack_timeouts.push(AckTimeoutWindow::default());
        }
        h.node_ack_timeouts[idx].entries.clear();
        h.node_ack_timeouts[idx].last_success = Some(now.at);
    }

    /// Record a post-preface ACK timeout on `(idx, dc)` for an attempt started at `started_at`.
    /// Attempts that started at or before the node's `last_escalated_at` return `AlreadyEscalated`
    /// (treated as no-op like `SignaledDown`) so concurrent timeouts never cascade `failures`.
    pub(crate) fn record_ack_timeout_and_check_escalation(
        health: &std::sync::Mutex<Self>,
        idx: usize,
        dc: i16,
        started_at: Instant,
        now: Instant,
    ) -> AckTimeoutEscalation {
        let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
        while h.node_ack_timeouts.len() <= idx {
            h.node_ack_timeouts.push(AckTimeoutWindow::default());
        }
        if h.node_ack_timeouts[idx]
            .last_escalated_at
            .is_some_and(|esc| started_at <= esc)
        {
            return AckTimeoutEscalation::AlreadyEscalated;
        }
        // A timeout censors slower ACKs. Relearn the budget, but keep samples
        // from successful concurrent attempts that finished after this dial began.
        if let Some(samples) = h.node_ack_samples_ms.get_mut(idx) {
            samples.retain(|(stamp, _)| stamp.at > started_at);
        }
        let win = &mut h.node_ack_timeouts[idx];
        while let Some(&(ts, _)) = win.entries.front() {
            if now.saturating_duration_since(ts) > ACK_TIMEOUT_ESCALATION_WINDOW {
                win.entries.pop_front();
            } else {
                break;
            }
        }
        win.entries.push_back((now, dc));
        let first_ts = win.entries.front().map(|(t, _)| *t).unwrap_or(now);
        let no_ok_in_window = win.last_success.is_none_or(|t| t < first_ts);
        let mut distinct_dcs: Vec<i16> = Vec::with_capacity(win.entries.len());
        for &(_, d) in &win.entries {
            if !distinct_dcs.contains(&d) {
                distinct_dcs.push(d);
            }
        }
        if no_ok_in_window
            && (distinct_dcs.len() >= ACK_TIMEOUT_ESCALATION_DISTINCT_DCS
                || win.entries.len() >= ACK_TIMEOUT_ESCALATION_CONSECUTIVE)
        {
            win.entries.clear();
            win.last_escalated_at = Some(now);
            AckTimeoutEscalation::EscalateNode
        } else {
            AckTimeoutEscalation::DcOnly
        }
    }

    /// Adaptive per-try connect/ACK timeout for node `idx`: `max(300 ms, 2 × p95(node_ack_samples_ms[idx]))`
    /// clamped to `max_per_try`, or `max_per_try` until the node has at least 3 recent samples.
    pub(crate) fn adaptive_per_try(
        health: &std::sync::Mutex<Self>,
        idx: usize,
        max_per_try: Duration,
    ) -> Duration {
        const MIN_SAMPLES: usize = 3;
        let h = health.lock().unwrap_or_else(|e| e.into_inner());
        let Some(samples) = h
            .node_ack_samples_ms
            .get(idx)
            .filter(|s| s.len() >= MIN_SAMPLES)
        else {
            return max_per_try;
        };
        let now = Instant::now();
        let mut sorted = [0; ACK_SAMPLE_CAPACITY];
        let mut count = 0;
        for &(checked, ms) in samples {
            if checked.fresh(now, ACK_SAMPLE_TTL) {
                sorted[count] = ms.max(1);
                count += 1;
            }
        }
        drop(h);
        if count < MIN_SAMPLES {
            return max_per_try;
        }
        let sorted = &mut sorted[..count];
        sorted.sort_unstable();
        let p95_idx = ((sorted.len() * 95).div_ceil(100))
            .saturating_sub(1)
            .min(sorted.len() - 1);
        let p95_ms = sorted[p95_idx];
        let max_ms = max_per_try.as_millis().min(u128::from(u64::MAX)) as u64;
        let min_ms = 300u64.min(max_ms);
        Duration::from_millis(p95_ms.saturating_mul(2).clamp(min_ms, max_ms))
    }

    pub(crate) fn node_down_notifier(
        health: &std::sync::Mutex<Self>,
        idx: usize,
    ) -> Arc<tokio::sync::Notify> {
        let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
        while h.node_down_notifiers.len() <= idx {
            h.node_down_notifiers
                .push(Arc::new(tokio::sync::Notify::new()));
        }
        h.node_down_notifiers[idx].clone()
    }

    pub(crate) fn notify_node_down(health: &std::sync::Mutex<Self>, idx: usize) {
        let notifier = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            h.node_down_notifiers.get(idx).cloned()
        };
        if let Some(n) = notifier {
            n.notify_waiters();
        }
    }

    pub(crate) fn set_node_availability(
        health: &std::sync::Mutex<EgressHealth>,
        idx: usize,
        available: bool,
    ) -> (usize, usize) {
        let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
        while h.node_failed.len() <= idx {
            h.node_failed.push(false);
        }
        h.node_failed[idx] = !available;
        let total = h.node_failed.len();
        let healthy = h.node_failed.iter().filter(|failed| !**failed).count();
        (healthy, total)
    }

    pub(crate) fn snapshot_breaker_states(
        health: &std::sync::Mutex<EgressHealth>,
        upstreams: &[EgressEndpoint],
    ) -> Vec<(String, u8)> {
        let now = Instant::now();
        let h = health.lock().unwrap_or_else(|e| e.into_inner());
        upstreams
            .iter()
            .enumerate()
            .map(|(idx, addr)| {
                let code = h.nodes.get(idx).map_or(0, |slot| slot.breaker_code(now));
                (addr.redacted_label(), code)
            })
            .collect()
    }

    pub(crate) fn apply_background_probe(
        health: &std::sync::Mutex<EgressHealth>,
        idx: usize,
        check: EgressCheck,
        base: Duration,
        max: Duration,
    ) {
        let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
        while h.nodes.len() <= idx {
            h.nodes.push(CooldownSlot::default());
        }
        while h.node_failed.len() <= idx {
            h.node_failed.push(false);
        }
        if h.last_checks.len() <= idx {
            h.last_checks.resize(idx + 1, None);
        }
        h.last_checks[idx] = Some(check);
        let dc_id = check.dc;
        match check.outcome {
            BackgroundProbeOutcome::PositiveAck => {
                let slot = &mut h.nodes[idx];
                slot.until = None;
                slot.probing = false;
                slot.failures = 0;
                if let Some(dc_slot) = h.dc_slots.get_mut(&(idx, dc_id)) {
                    dc_slot.until = None;
                    dc_slot.probing = false;
                    dc_slot.failures = 0;
                }
                h.node_failed[idx] = false;
            }
            BackgroundProbeOutcome::NegativeAck => {
                // Node transport is healthy; mark only the (node, dc_id) pair in cooldown.
                let slot = &mut h.nodes[idx];
                slot.until = None;
                slot.probing = false;
                slot.failures = 0;
                h.node_failed[idx] = false;
                let dc_slot = h.dc_slots.entry((idx, dc_id)).or_default();
                dc_slot.failures = dc_slot.failures.saturating_add(1);
                let cooldown = compute_egress_cooldown(base, max, dc_slot.failures);
                dc_slot.until = Some(Instant::now() + cooldown);
                dc_slot.probing = false;
            }
            BackgroundProbeOutcome::TransportFailure => {
                let slot = &mut h.nodes[idx];
                slot.failures = slot.failures.saturating_add(1);
                let cooldown = compute_egress_cooldown(base, max, slot.failures);
                slot.until = Some(Instant::now() + cooldown);
                slot.probing = false;
                h.node_failed[idx] = true;
            }
        }
    }

    pub(crate) fn transition_route_state(
        health: &std::sync::Mutex<EgressHealth>,
        next: EdgeRouteState,
        upstreams: &[EgressEndpoint],
        reason: String,
        strategy: EgressStrategy,
        active_override: Option<String>,
    ) -> Option<EdgeAlertEvent> {
        let primary = upstreams.first()?.redacted_label();
        let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
        if h.route_state == next {
            return None;
        }
        let prev = h.route_state;
        h.route_state = next;
        let active = active_override.or_else(|| match next {
            EdgeRouteState::PrimaryOk => Some(primary.clone()),
            EdgeRouteState::FailoverBackup(idx) => {
                upstreams.get(idx).map(EgressEndpoint::redacted_label)
            }
            EdgeRouteState::Degraded { .. } => None,
            EdgeRouteState::AllDown => None,
        });
        Some(EdgeAlertEvent {
            prev,
            next,
            primary,
            active,
            reason,
            strategy,
        })
    }
}

pub(crate) struct EgressAttemptClaim<'a> {
    pub(crate) health: &'a std::sync::Mutex<EgressHealth>,
    pub(crate) idx: usize,
    pub(crate) dc: i16,
    pub(crate) started_at: Instant,
    pub(crate) node_probe: bool,
    pub(crate) dc_probe: bool,
    pub(crate) completed: bool,
    probe_notify: Option<&'a tokio::sync::Notify>,
}

impl<'a> Drop for EgressAttemptClaim<'a> {
    fn drop(&mut self) {
        if !self.completed && (self.node_probe || self.dc_probe) {
            if let Ok(mut h) = self.health.lock() {
                if self.node_probe {
                    if let Some(slot) = h.nodes.get_mut(self.idx) {
                        slot.probing = false;
                    }
                }
                if self.dc_probe {
                    if let Some(slot) = h.dc_slots.get_mut(&(self.idx, self.dc)) {
                        slot.probing = false;
                    }
                }
            }
        }
        // Release the probe slot before waking clients, even on cancellation.
        if let Some(notify) = self.probe_notify {
            notify.notify_waiters();
        }
    }
}

impl EgressHealth {
    pub(crate) fn try_claim<'a>(
        health: &'a std::sync::Mutex<EgressHealth>,
        idx: usize,
        dc: i16,
        now: Instant,
    ) -> Option<EgressAttemptClaim<'a>> {
        let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
        while h.nodes.len() <= idx {
            h.nodes.push(CooldownSlot::default());
        }
        let mut node_probe = false;
        let node_slot = &mut h.nodes[idx];
        if let Some(until) = node_slot.until {
            if now < until || node_slot.probing {
                return None;
            }
            node_slot.probing = true;
            node_probe = true;
        }
        let mut dc_probe = false;
        if let Some(dc_slot) = h.dc_slots.get_mut(&(idx, dc)) {
            if let Some(until) = dc_slot.until {
                if now < until || dc_slot.probing {
                    if node_probe {
                        h.nodes[idx].probing = false;
                    }
                    return None;
                }
                dc_slot.probing = true;
                dc_probe = true;
            }
        }
        Some(EgressAttemptClaim {
            health,
            idx,
            dc,
            started_at: now,
            node_probe,
            dc_probe,
            completed: false,
            probe_notify: None,
        })
    }

    pub(crate) fn any_probing(health: &std::sync::Mutex<Self>) -> bool {
        let guard = health.lock().unwrap_or_else(|e| e.into_inner());
        guard.nodes.iter().any(|s| s.probing) || guard.dc_slots.values().any(|s| s.probing)
    }

    #[cfg(test)]
    pub(crate) fn try_claim_forced_soonest<'a>(
        health: &'a std::sync::Mutex<EgressHealth>,
        node_count: usize,
        dc: i16,
    ) -> Option<(usize, EgressAttemptClaim<'a>)> {
        Self::claim_available(health, node_count, dc, |_| true)
    }
    pub(crate) fn claim_available(
        health: &std::sync::Mutex<EgressHealth>,
        node_count: usize,
        dc: i16,
        available: impl Fn(usize) -> bool,
    ) -> Option<(usize, EgressAttemptClaim<'_>)> {
        let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
        while h.nodes.len() < node_count {
            h.nodes.push(CooldownSlot::default());
        }
        let mut best: Option<(usize, Option<Instant>)> = None;
        for idx in 0..node_count {
            if !available(idx) {
                continue;
            }
            let node_slot = &h.nodes[idx];
            if node_slot.probing {
                continue;
            }
            let dc_slot = h.dc_slots.get(&(idx, dc));
            if dc_slot.is_some_and(|s| s.probing) {
                continue;
            }
            let eff_until = match (node_slot.until, dc_slot.and_then(|s| s.until)) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let is_better = match (&best, eff_until) {
                (None, _) => true,
                (Some((_, Some(_))), None) => true,
                (Some((_, Some(cur_min))), Some(cand)) => cand < *cur_min,
                (Some((_, None)), _) => false,
            };
            if is_better {
                best = Some((idx, eff_until));
            }
        }
        let (idx, _) = best?;
        let mut node_probe = false;
        if h.nodes[idx].until.is_some() {
            h.nodes[idx].probing = true;
            node_probe = true;
        }
        let mut dc_probe = false;
        if let Some(dc_slot) = h.dc_slots.get_mut(&(idx, dc)) {
            if dc_slot.until.is_some() {
                dc_slot.probing = true;
                dc_probe = true;
            }
        }
        if !node_probe && !dc_probe {
            h.nodes[idx].probing = true;
            node_probe = true;
        }
        Some((
            idx,
            EgressAttemptClaim {
                health,
                idx,
                dc,
                started_at: Instant::now(),
                node_probe,
                dc_probe,
                completed: false,
                probe_notify: None,
            },
        ))
    }
}

impl<'a> EgressAttemptClaim<'a> {
    /// Ordinary half-open and forced probes both own a single-flight slot.
    /// Give that dial its full share of the original handshake deadline.
    pub(crate) fn prepare_dial(
        mut self,
        notify: &'a tokio::sync::Notify,
        max_per_try: Duration,
    ) -> (Self, Duration) {
        let budget = if self.node_probe || self.dc_probe {
            self.probe_notify = Some(notify);
            max_per_try
        } else {
            EgressHealth::adaptive_per_try(self.health, self.idx, max_per_try)
        };
        (self, budget)
    }

    pub(crate) fn record_success(mut self) {
        self.completed = true;
        let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = h.nodes.get_mut(self.idx) {
            slot.until = None;
            slot.probing = false;
            slot.failures = 0;
        }
        if let Some(slot) = h.dc_slots.get_mut(&(self.idx, self.dc)) {
            slot.until = None;
            slot.probing = false;
            slot.failures = 0;
        }
    }

    pub(crate) fn record_node_failure(mut self, base: Duration, max: Duration) {
        self.completed = true;
        let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = h.nodes.get_mut(self.idx) {
            slot.failures = slot.failures.saturating_add(1);
            let cooldown = compute_egress_cooldown(base, max, slot.failures);
            slot.until = Some(Instant::now() + cooldown);
            slot.probing = false;
        }
        if self.dc_probe {
            if let Some(slot) = h.dc_slots.get_mut(&(self.idx, self.dc)) {
                slot.probing = false;
            }
        }
    }

    pub(crate) fn record_dc_failure(mut self, base: Duration, max: Duration) {
        self.completed = true;
        let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if self.node_probe {
            if let Some(slot) = h.nodes.get_mut(self.idx) {
                slot.until = None;
                slot.probing = false;
                slot.failures = 0;
            }
        }
        let dc_slot = h.dc_slots.entry((self.idx, self.dc)).or_default();
        dc_slot.failures = dc_slot.failures.saturating_add(1);
        let cooldown = compute_egress_cooldown(base, max, dc_slot.failures);
        dc_slot.until = Some(Instant::now() + cooldown);
        dc_slot.probing = false;
    }
}
