//! Cooperatively quiesce an egress while established relays finish. The lease
//! is tied to one process and expires even when the controller disappears.
use std::{
    path::Path,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

const MAX_LEASE: Duration = Duration::from_secs(900);

#[derive(Default)]
struct State {
    until: Option<Instant>,
    active: usize,
}

#[derive(Default)]
pub(crate) struct Admission(Mutex<State>);
pub(crate) struct Permit<'a>(&'a Admission);

impl Admission {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn enter(&self) -> Option<Permit<'_>> {
        let mut state = self.state();
        if state.until.is_some_and(|t| t > Instant::now()) {
            return None;
        }
        state.active += 1;
        Some(Permit(self))
    }

    // Only called by the blocking stats writer. The lock makes the reported
    // active count and admission cutoff a single observation.
    pub(crate) fn refresh(&self, path: &Path, started: u64) -> (bool, usize) {
        let remaining = lease_remaining(path, started);
        let mut state = self.state();
        state.until = remaining.map(|d| Instant::now() + d);
        (state.until.is_some(), state.active)
    }
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.state().active -= 1;
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn lease_remaining(path: &Path, started: u64) -> Option<Duration> {
    let dir = path.with_file_name(format!("drain-{started}"));
    std::fs::symlink_metadata(dir)
        .ok()
        .filter(|m| m.is_dir())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .and_then(|age| MAX_LEASE.checked_sub(age))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lease_only_blocks_new_sessions_on_target_generation() -> anyhow::Result<()> {
        let gate = Admission::default();
        let path = std::env::temp_dir().join(format!(
            "mtevil-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path)?;
        let marker = path.join("drain-42");
        let stats = path.join("runtime-stats.json");
        let old = gate.enter();
        assert!(old.is_some());
        std::fs::create_dir(&marker)?;
        assert_eq!(gate.refresh(&stats, 42), (true, 1));
        assert!(gate.enter().is_none());
        drop(old);
        assert_eq!(gate.refresh(&stats, 42), (true, 0));
        assert_eq!(gate.refresh(&stats, 43), (false, 0));
        assert!(gate.enter().is_some());
        std::fs::remove_dir(marker)?;
        assert_eq!(gate.refresh(&stats, 42), (false, 0));
        std::fs::remove_dir(path)?;
        Ok(())
    }
}
