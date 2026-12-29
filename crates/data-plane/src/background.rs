//! Фоновые задачи data-plane: hot-reload доступа и публикация runtime-stats.
//! Явные зависимости без `use super::*`; поведение и контракты сохранены из main.rs.
use crate::{me, telemetry};
use anyhow::{Context, Result};
use serde_json::json;
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{timeout, Instant};

use super::{Config, State};

pub(crate) fn spawn_users_reloader(
    state: Arc<State>,
    cfg: Config,
    period: Duration,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = &mut stop_rx => break,
            }
            let current_secrets = state.current_access().secrets.clone();
            let load_cfg = cfg.clone();
            let live = state.clone();
            let loaded = tokio::task::spawn_blocking(move || {
                if live.load_traffic(&load_cfg).is_err() {
                    live.record_reload_failure("traffic_policy");
                } else {
                    live.counters
                        .policy_reload_failed
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                }
                let checked = unix_ms_now();
                let candidate = State::load_access_candidate(&load_cfg, current_secrets)?;
                let current = live.current_access();
                live.publish_access_candidate(candidate, &current);
                live.counters
                    .access_checked_unix_ms
                    .store(checked, std::sync::atomic::Ordering::Release);
                live.counters
                    .access_reload_failed
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                Ok::<(), anyhow::Error>(())
            })
            .await;
            match loaded {
                Ok(Ok(())) => {}
                Ok(Err(err)) => state.record_reload_failure(State::access_error_code(&err)),
                Err(_) => state.record_reload_failure("reload_task_failed"),
            }
        }
    })
}

pub(crate) const RUNTIME_STATS_DEFAULT_PATH: &str = "/var/lib/mtevil-replay/runtime-stats.json";
pub(crate) const RUNTIME_STATS_LEGACY_PATH: &str = "/var/lib/mtevil/runtime-stats.json";

pub(crate) fn default_runtime_stats_path() -> PathBuf {
    let preferred = PathBuf::from(RUNTIME_STATS_DEFAULT_PATH);
    if preferred.parent().is_some_and(|p| p.is_dir()) {
        preferred
    } else {
        PathBuf::from(RUNTIME_STATS_LEGACY_PATH)
    }
}

pub(crate) const RUNTIME_STATS_WRITE_PERIOD: Duration = Duration::from_millis(500);
const RUNTIME_STATS_ERROR_LOG_INTERVAL: Duration = Duration::from_secs(60);
const RUNTIME_STATS_SHUTDOWN_WAIT: Duration = Duration::from_millis(500);
pub(crate) const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeStatsOutcome {
    Published,
    MissingDirectory,
}

pub(crate) trait RuntimeStatsIo: Send + Sync {
    fn persist_history(&self) -> bool {
        false
    }
    fn publish(
        &self,
        path: &std::path::Path,
        tmp: &std::path::Path,
        encoded: &[u8],
    ) -> std::io::Result<()>;
}

pub(crate) struct RealRuntimeStatsIo;

impl RuntimeStatsIo for RealRuntimeStatsIo {
    fn persist_history(&self) -> bool {
        true
    }
    fn publish(
        &self,
        path: &std::path::Path,
        tmp: &std::path::Path,
        encoded: &[u8],
    ) -> std::io::Result<()> {
        crate::private_file::publish(path, tmp, encoded, false)
    }
}

pub(crate) fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn write_runtime_stats_atomic_with_io(
    path: &std::path::Path,
    counters: &telemetry::Counters,
    role: &str,
    me: Option<&me::MeRuntime>,
    io: &dyn RuntimeStatsIo,
) -> Result<RuntimeStatsOutcome> {
    write_stats(path, counters, role, me, io, None)
}

pub(crate) struct StatsSource {
    // During handoff a successor must not race a detached blocking write.
    pub(crate) coordinated: bool,
    counters: Arc<telemetry::Counters>,
    state: std::sync::Weak<State>,
    primary: bool,
}

impl From<Arc<telemetry::Counters>> for StatsSource {
    fn from(counters: Arc<telemetry::Counters>) -> Self {
        Self {
            counters,
            coordinated: false,
            state: std::sync::Weak::new(),
            primary: false,
        }
    }
}

impl StatsSource {
    pub(crate) fn client(state: &Arc<State>, primary: bool) -> Self {
        Self {
            counters: state.counters.clone(),
            coordinated: false,
            state: Arc::downgrade(state),
            primary,
        }
    }
}

struct Panel {
    source: StatsSource,
    history: Option<crate::history::History>,
}

fn write_stats(
    path: &std::path::Path,
    counters: &telemetry::Counters,
    role: &str,
    me: Option<&me::MeRuntime>,
    io: &dyn RuntimeStatsIo,
    panel: Option<(&mut Panel, bool)>,
) -> Result<RuntimeStatsOutcome> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Ok(RuntimeStatsOutcome::MissingDirectory);
        }
    }
    let me_snap = me.map(me::MeRuntime::telemetry_snapshot);
    let mut val = counters.snapshot_json_with_me(role, me_snap.as_ref());
    if role == "egress" {
        let (draining, active) = counters.admission.refresh(path, counters.ensure_started());
        val["draining"] = serde_json::Value::from(draining);
        // The retiring process can still own relays. A controller must never
        // mistake the new generation's zero for permission to stop the node.
        val["active_relays"] = if val["retiring"] == true {
            serde_json::Value::Null
        } else {
            serde_json::Value::from(active)
        };
    }
    if let Some((panel, shutdown)) = panel {
        let state = panel.source.state.upgrade();
        // An older timestamp only delays a change. Never pair an old access
        // snapshot with a newer successful read timestamp.
        let checked = counters
            .access_checked_unix_ms
            .load(std::sync::atomic::Ordering::Acquire);
        let access = state.as_ref().map(|st| st.current_access());
        if let Some(active) = &access {
            val["access_generation"] = serde_json::Value::from(active.generation);
            val["access_checked_unix_ms"] = serde_json::Value::from(checked);
        }
        crate::egress_health::append_panel_routes(&mut val, state.as_deref(), counters);
        drop(state);
        panel
            .history
            .get_or_insert_with(|| crate::history::History::load(path))
            .append(&mut val, access.as_ref(), panel.source.primary, shutdown);
    }
    let encoded = serde_json::to_string(&val)?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    io.publish(path, &tmp, encoded.as_bytes())
        .with_context(|| format!("publishing runtime stats to {}", path.display()))?;
    Ok(RuntimeStatsOutcome::Published)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn write_runtime_stats_atomic(
    path: &std::path::Path,
    counters: &telemetry::Counters,
    role: &str,
    me: Option<&me::MeRuntime>,
) -> Result<RuntimeStatsOutcome> {
    write_runtime_stats_atomic_with_io(path, counters, role, me, &RealRuntimeStatsIo)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuntimeStatsLogEvent {
    Error {
        kind: &'static str,
        detail: Option<String>,
        suppressed: u64,
    },
    Recovered {
        previous_kind: &'static str,
        suppressed: u64,
    },
    ShutdownTimeout {
        wait_ms: u128,
    },
}

pub(crate) struct RuntimeStatsReporter {
    counters: Arc<telemetry::Counters>,
    error_interval: Duration,
    last_log: Option<Instant>,
    last_recovery_log: Option<Instant>,
    suppressed: u64,
    failing_kind: Option<&'static str>,
}

impl RuntimeStatsReporter {
    pub(crate) fn new(counters: Arc<telemetry::Counters>, error_interval: Duration) -> Self {
        Self {
            counters,
            error_interval,
            last_log: None,
            last_recovery_log: None,
            suppressed: 0,
            failing_kind: None,
        }
    }

    pub(crate) fn record_published(
        &mut self,
        now: Instant,
        now_unix_ms: u64,
    ) -> Option<RuntimeStatsLogEvent> {
        use std::sync::atomic::Ordering::Relaxed;
        self.counters.runtime_stats_published.fetch_add(1, Relaxed);
        self.counters
            .runtime_stats_last_success_unix_ms
            .store(now_unix_ms, Relaxed);
        let previous_kind = self.failing_kind.take()?;
        let suppressed = std::mem::take(&mut self.suppressed);
        if self
            .last_recovery_log
            .is_some_and(|last| now.saturating_duration_since(last) < self.error_interval)
        {
            return None;
        }
        self.last_recovery_log = Some(now);
        self.last_log = Some(now);
        Some(RuntimeStatsLogEvent::Recovered {
            previous_kind,
            suppressed,
        })
    }

    pub(crate) fn record_missing_directory(
        &mut self,
        now: Instant,
    ) -> Option<RuntimeStatsLogEvent> {
        use std::sync::atomic::Ordering::Relaxed;
        self.counters
            .runtime_stats_missing_dir
            .fetch_add(1, Relaxed);
        self.record_error("missing_dir", None, now)
    }

    pub(crate) fn record_write_failed(
        &mut self,
        now: Instant,
        detail: String,
    ) -> Option<RuntimeStatsLogEvent> {
        use std::sync::atomic::Ordering::Relaxed;
        self.counters
            .runtime_stats_write_failed
            .fetch_add(1, Relaxed);
        self.record_error("write_failed", Some(detail), now)
    }

    fn record_error(
        &mut self,
        kind: &'static str,
        detail: Option<String>,
        now: Instant,
    ) -> Option<RuntimeStatsLogEvent> {
        self.failing_kind = Some(kind);
        if self
            .last_log
            .is_some_and(|last| now.saturating_duration_since(last) < self.error_interval)
        {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        let suppressed = std::mem::take(&mut self.suppressed);
        self.last_log = Some(now);
        Some(RuntimeStatsLogEvent::Error {
            kind,
            detail,
            suppressed,
        })
    }
}

fn emit_runtime_stats_log(event: RuntimeStatsLogEvent) {
    match event {
        RuntimeStatsLogEvent::Error {
            kind,
            detail,
            suppressed,
        } => telemetry::event(
            "runtime_stats_write_error",
            0,
            json!({"kind": kind, "detail": detail, "suppressed": suppressed}),
        ),
        RuntimeStatsLogEvent::Recovered {
            previous_kind,
            suppressed,
        } => telemetry::event(
            "runtime_stats_write_recovered",
            0,
            json!({"previous_kind": previous_kind, "suppressed": suppressed}),
        ),
        RuntimeStatsLogEvent::ShutdownTimeout { wait_ms } => telemetry::event(
            "runtime_stats_shutdown_timeout",
            0,
            json!({"wait_ms": wait_ms}),
        ),
    }
}

pub(crate) fn next_stats_deadline(deadline: Instant, now: Instant, period: Duration) -> Instant {
    let period = period.max(Duration::from_millis(1));
    if deadline > now {
        return deadline;
    }
    let behind = now.duration_since(deadline);
    let periods = behind
        .as_nanos()
        .checked_div(period.as_nanos())
        .unwrap_or(0)
        .saturating_add(1);
    let periods = periods.min(u128::from(u32::MAX)) as u32;
    let advance = period.checked_mul(periods).unwrap_or(period);
    match deadline.checked_add(advance) {
        Some(next) if next > now => next,
        _ => now + period,
    }
}

pub(crate) fn spawn_stats_writer(
    counters: impl Into<StatsSource>,
    role: &'static str,
    path: PathBuf,
    period: Duration,
    me: Option<Arc<me::MeRuntime>>,
    stop_rx: tokio::sync::oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    spawn_stats_writer_with_io(
        counters,
        role,
        path,
        period,
        me,
        stop_rx,
        Arc::new(RealRuntimeStatsIo),
    )
}

pub(crate) fn spawn_stats_writer_with_io(
    counters: impl Into<StatsSource>,
    role: &'static str,
    path: PathBuf,
    period: Duration,
    me: Option<Arc<me::MeRuntime>>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
    io: Arc<dyn RuntimeStatsIo>,
) -> tokio::task::JoinHandle<()> {
    let source = counters.into();
    let coordinated = source.coordinated;
    let counters = source.counters.clone();
    counters.ensure_started();
    tokio::spawn(async move {
        let mut reporter =
            RuntimeStatsReporter::new(counters.clone(), RUNTIME_STATS_ERROR_LOG_INTERVAL);
        let period = period.max(Duration::from_millis(1));
        let mut next_deadline = Instant::now();
        let mut stop_pending = false;
        // Move the entire history to the sole outstanding blocking writer.
        // No connection or async worker waits on a history lock.
        let mut panel = io.persist_history().then_some(Panel {
            source,
            history: None,
        });
        loop {
            if !stop_pending {
                if next_deadline > Instant::now() {
                    tokio::select! {
                        _ = tokio::time::sleep_until(next_deadline) => {}
                        _ = &mut stop_rx => { stop_pending = true; }
                    }
                } else {
                    match stop_rx.try_recv() {
                        Ok(()) | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                            stop_pending = true;
                        }
                        Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                    }
                }
            }
            let counters_for_write = counters.clone();
            let path_for_write = path.clone();
            let me_for_write = me.clone();
            let io_for_write = io.clone();
            let mut active_panel = panel.take();
            let handle = tokio::task::spawn_blocking(move || {
                let result = write_stats(
                    &path_for_write,
                    &counters_for_write,
                    role,
                    me_for_write.as_deref(),
                    io_for_write.as_ref(),
                    active_panel.as_mut().map(|p| (p, stop_pending)),
                );
                (result, active_panel)
            });
            let mut handle = handle;
            let bounded = stop_pending;
            let joined = if coordinated {
                Some(handle.await)
            } else if bounded {
                match timeout(RUNTIME_STATS_SHUTDOWN_WAIT, &mut handle).await {
                    Ok(res) => Some(res),
                    Err(_) => {
                        emit_runtime_stats_log(RuntimeStatsLogEvent::ShutdownTimeout {
                            wait_ms: RUNTIME_STATS_SHUTDOWN_WAIT.as_millis(),
                        });
                        None
                    }
                }
            } else {
                tokio::select! {
                    res = &mut handle => Some(res),
                    _ = &mut stop_rx => {
                        stop_pending = true;
                        match timeout(RUNTIME_STATS_SHUTDOWN_WAIT, &mut handle).await {
                            Ok(res) => Some(res),
                            Err(_) => {
                                emit_runtime_stats_log(RuntimeStatsLogEvent::ShutdownTimeout {
                                    wait_ms: RUNTIME_STATS_SHUTDOWN_WAIT.as_millis(),
                                });
                                None
                            }
                        }
                    }
                }
            };
            let now = Instant::now();
            if let Some(joined) = joined {
                let joined = joined.map(|(outcome, returned)| {
                    panel = returned;
                    outcome
                });
                let log = match joined {
                    Ok(Ok(RuntimeStatsOutcome::Published)) => {
                        reporter.record_published(now, unix_ms_now())
                    }
                    Ok(Ok(RuntimeStatsOutcome::MissingDirectory)) => {
                        reporter.record_missing_directory(now)
                    }
                    Ok(Err(err)) => reporter.record_write_failed(now, format!("{err:#}")),
                    Err(join_err) => reporter.record_write_failed(
                        now,
                        format!("runtime stats blocking task failed: {join_err}"),
                    ),
                };
                if let Some(event) = log {
                    emit_runtime_stats_log(event);
                }
            }
            if stop_pending {
                // A stop received during publication needs one last checkpoint.
                if !bounded && panel.as_ref().is_some_and(|p| p.history.is_some()) {
                    continue;
                }
                break;
            }
            next_deadline = next_stats_deadline(next_deadline, Instant::now(), period);
        }
    })
}
