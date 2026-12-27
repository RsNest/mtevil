//! Owner telemetry. Only the single blocking statistics writer touches this state.
//! The wire totals and authenticated payload totals deliberately use different units.
use crate::{access::AccessSnapshot, private_file};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

mod checkpoint;
use checkpoint::{Bytes, Checkpoint, Series, Window, DAY, MAX_CHECKPOINT, MINUTE};

// A 256 MiB proxy must not allocate a 1440-slot ring for every credential.
// Only the rolling per-user totals trade precision for space at large counts.
// Keep <= 230400 account points plus 30 daily points per account.
fn account_step(users: usize) -> u64 {
    MINUTE
        * match users {
            ..=160 => 1,
            161..=800 => 5,
            801..=2400 => 15,
            2401..=4800 => 30,
            _ => 60,
        }
}

impl Window {
    fn record(&mut self, now: u64, step: u64, count: u64, delta: Bytes, dense: bool) {
        let time = now - now % step;
        let start = time.saturating_sub((count - 1) * step);
        while self.points.front().is_some_and(|p| p[0] < start) {
            if let Some([_, rx, tx]) = self.points.pop_front() {
                self.sum[0] = self.sum[0].saturating_sub(rx);
                self.sum[1] = self.sum[1].saturating_sub(tx);
            }
        }
        // Hold the newest bucket while wall time is catching up. Never append
        // duplicate or out-of-order points after an NTP correction.
        if !dense && delta == [0, 0] {
            return;
        }
        if self.points.back().is_none_or(|p| p[0] < time) {
            self.points.push_back([time, 0, 0]);
        }
        if let Some(point) = self.points.back_mut() {
            for i in 0..2 {
                point[i + 1] = point[i + 1].saturating_add(delta[i]);
                self.sum[i] = self.sum[i].saturating_add(delta[i]);
            }
        }
    }
}

impl Series {
    fn coarsen(&mut self, step: u64) {
        if self.step >= step {
            return;
        }
        let old = std::mem::take(&mut self.minutes);
        for [time, rx, tx] in old.points {
            self.minutes.record(time, step, DAY / step, [rx, tx], false);
        }
        self.step = step;
    }
    fn observe(&mut self, now: u64, current: Bytes, dense: bool) {
        let delta = [
            current[0].saturating_sub(self.previous[0]),
            current[1].saturating_sub(self.previous[1]),
        ];
        self.previous = current;
        let step = self.step.max(MINUTE);
        self.minutes.record(now, step, DAY / step, delta, dense);
        self.days.record(now, DAY, 30, delta, dense);
    }
}

impl Checkpoint {
    fn empty() -> Self {
        Self {
            salt: rand::random(),
            network: Series::default(),
            accounts: BTreeMap::new(),
        }
    }

    fn read(path: &Path) -> io::Result<Self> {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if meta.len() > MAX_CHECKPOINT + 1 {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let file = std::fs::File::open(path)?;
        let mut data = Vec::with_capacity(meta.len() as usize + 1);
        file.take(MAX_CHECKPOINT + 1).read_to_end(&mut data)?;
        // The atomic publisher terminates the file with a single newline.
        if data.pop() != Some(b'\n') {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if data.len() as u64 > MAX_CHECKPOINT
            || data.len() < 32
            || Sha256::digest(&data[32..])[..] != data[..32]
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Self::decode(&data[32..])
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        let mut bytes = vec![0; 32];
        serde_json::to_writer(&mut bytes, self)?;
        if bytes.len() as u64 > MAX_CHECKPOINT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let sum = Sha256::digest(&bytes[32..]);
        bytes[..32].copy_from_slice(&sum);
        private_file::publish(
            path,
            &path.with_extension(format!("tmp.{}", std::process::id())),
            &bytes,
            true,
        )
    }
}

pub(crate) struct History {
    path: PathBuf,
    data: Checkpoint,
    ids: Vec<String>,
    previous: Weak<AccessSnapshot>,
    previous_users: Vec<Weak<crate::access::UserCounters>>,
    last_save: Option<u64>,
    load_failed: bool,
    retry: bool,
    next_retry: u64,
    save_failed: bool,
}

impl History {
    pub(crate) fn load(stats: &Path) -> Self {
        let mut path = stats.as_os_str().to_os_string();
        path.push(".history-v1");
        let path = PathBuf::from(path);
        let (data, load_failed, retry) = match Checkpoint::read(&path) {
            Ok(data) => (data, false, false),
            Err(err) => (
                Checkpoint::empty(),
                err.kind() != io::ErrorKind::NotFound,
                !matches!(
                    err.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::NotFound
                ),
            ),
        };
        Self {
            path,
            data,
            ids: Vec::new(),
            previous: Weak::new(),
            previous_users: Vec::new(),
            last_save: None,
            load_failed,
            retry,
            next_retry: 0,
            save_failed: false,
        }
    }

    // Only on access publications. IDs are local to the private checkpoint.
    fn remap(&mut self, access: &Arc<AccessSnapshot>) {
        let mut old = std::mem::take(&mut self.data.accounts);
        let previous: BTreeMap<_, _> = self.ids.iter().zip(self.previous_users.iter()).collect();
        let mut ids = Vec::with_capacity(access.secrets.len());
        for (i, key) in access.secrets.iter().enumerate() {
            let id = hex::encode(
                Sha256::new()
                    .chain_update(self.data.salt)
                    .chain_update(key.name.as_bytes())
                    .chain_update(&key.key[..])
                    .finalize(),
            );
            let mut series = old.remove(&id).unwrap_or_default();
            if previous
                .get(&id)
                .is_some_and(|w| !w.ptr_eq(&Arc::downgrade(&access.users[i])))
            {
                series = Series::default();
            }
            series.coarsen(account_step(access.secrets.len()));
            self.data.accounts.insert(id.clone(), series);
            ids.push(id);
        }
        self.previous_users = access.users.iter().map(Arc::downgrade).collect();
        self.ids = ids;
        self.previous = Arc::downgrade(access);
    }

    pub(crate) fn append(
        &mut self,
        val: &mut Value,
        access: Option<&Arc<AccessSnapshot>>,
        primary: bool,
        shutdown: bool,
    ) {
        let now = val["ts_unix_ms"].as_u64().unwrap_or_default();
        // An unavailable checkpoint is not an empty one. Do not overwrite
        // a possibly valid file on EMFILE, EIO or temporary access failure.
        if self.retry && (shutdown || now >= self.next_retry) {
            self.next_retry = now.saturating_add(5_000);
            match Checkpoint::read(&self.path) {
                Ok(data) => {
                    self.data = data;
                    self.ids.clear();
                    self.previous_users.clear();
                    self.previous = Weak::new();
                    self.load_failed = false;
                    self.retry = false;
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                    ) =>
                {
                    // There is nothing recoverable on disk. Keep the samples
                    // collected since startup, including their delta baselines.
                    self.load_failed = err.kind() == io::ErrorKind::InvalidData;
                    self.retry = false;
                    self.last_save = None;
                }
                Err(_) => {}
            }
        }
        let current = [
            val["downstream_rx_bytes"].as_u64().unwrap_or_default(),
            val["downstream_tx_bytes"].as_u64().unwrap_or_default(),
        ];
        self.data.network.observe(now, current, true);
        let mut rows = Vec::new();
        let mut changed = false;
        if let Some(access) = access {
            changed = !self.previous.ptr_eq(&Arc::downgrade(access));
            if changed {
                self.remap(access);
            }
            for (i, ((secret, counters), id)) in access
                .secrets
                .iter()
                .zip(access.users.iter())
                .zip(self.ids.iter())
                .enumerate()
            {
                let (active, rx, tx, last) = counters.totals();
                if let Some(series) = self.data.accounts.get_mut(id) {
                    series.observe(now, [rx, tx], false);
                    series.last_seen = series.last_seen.max(last);
                    rows.push(json!({"name":secret.name,"primary":primary && i==0,
                        "active":active,"from_client_bytes":rx,"to_client_bytes":tx,
                        "last_seen_unix_ms":(series.last_seen>0).then_some(series.last_seen),
                        "bucket_minutes":series.step/MINUTE,"bytes_24h":series.minutes.sum,"bytes_30d":series.days.sum}));
                }
            }
        }
        val["users"] = Value::Array(rows);
        let network = &self.data.network;
        val["history"] = json!({"minutes":network.minutes.points,"days":network.days.points});
        if !self.retry && (shutdown || changed || self.last_save != Some(now / MINUTE)) {
            self.last_save = Some(now / MINUTE);
            self.save_failed = self.data.save(&self.path).is_err();
        }
        val["history_load_failed"] = Value::Bool(self.load_failed);
        val["history_save_failed"] = Value::Bool(self.save_failed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        access::{access_lock, AccessCandidate, AccessStore},
        config::NamedSecret,
    };
    use anyhow::{Context, Result};

    fn tmp() -> Result<PathBuf> {
        let path =
            std::env::temp_dir().join(format!("mtevil-history-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&path)?;
        Ok(path)
    }

    fn secrets(n: u8) -> Vec<NamedSecret> {
        vec![NamedSecret {
            name: "alice".into(),
            key: zeroize::Zeroizing::new([n; 16]),
        }]
    }

    fn sample(
        history: &mut History,
        store: &AccessStore,
        now: u64,
        bytes: u64,
        stop: bool,
    ) -> Value {
        let mut val =
            json!({"ts_unix_ms":now, "downstream_rx_bytes":bytes, "downstream_tx_bytes":bytes*2});
        history.append(&mut val, Some(&store.current()), false, stop);
        val
    }

    #[test]
    fn history_rejects_malformed_payloads_and_transient_fields() -> Result<()> {
        let checkpoint = Checkpoint::empty();
        let valid = serde_json::to_value(&checkpoint)?;
        for data in [b"".as_slice(), b"{", b"[]", b"{} extra", b"\xff"] {
            assert!(Checkpoint::decode(data).is_err());
        }
        for (path, replacement) in [
            ("/salt", json!([0])),
            ("/network/step", json!(MINUTE)),
            (
                "/network/minutes/points",
                json!([[MINUTE, 0, 0], [0, 0, 0]]),
            ),
            ("/network/minutes/points", json!([[0, 0, 0], [0, 1, 0]])),
            ("/network/days/points", json!([[MINUTE, 0, 0]])),
            ("/accounts", json!({"short": Series::default()})),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path).context("missing checkpoint field")? = replacement;
            assert!(Checkpoint::decode(&serde_json::to_vec(&bad)?).is_err());
        }
        let mut bad = valid;
        bad["network"]["previous"] = json!([1, 2]);
        assert!(Checkpoint::decode(&serde_json::to_vec(&bad)?).is_err());
        Ok(())
    }

    #[test]
    fn history_enforces_checkpoint_window_and_account_budgets() -> Result<()> {
        let mut snapshot = Checkpoint::empty();
        snapshot.network.days.points = (0..31).map(|d| [d * DAY, 0, 0]).collect();
        assert!(Checkpoint::decode(&serde_json::to_vec(&snapshot)?).is_err());
        snapshot.network.days.points.clear();
        for n in 0..7001 {
            snapshot
                .accounts
                .insert(format!("{n:064x}"), Series::default());
        }
        assert!(Checkpoint::decode(&serde_json::to_vec(&snapshot)?).is_err());
        snapshot.accounts.clear();
        for n in 0..161 {
            let mut account = Series::default();
            account.minutes.points = (0..1440).map(|m| [m * MINUTE, 1, 2]).collect();
            snapshot.accounts.insert(format!("{n:064x}"), account);
        }
        assert!(Checkpoint::decode(&serde_json::to_vec(&snapshot)?).is_err());
        snapshot.accounts.pop_last();
        let restored = Checkpoint::decode(&serde_json::to_vec(&snapshot)?)?;
        assert_eq!(restored.accounts.len(), 160);
        assert!(restored
            .accounts
            .values()
            .all(|s| s.minutes.sum == [1440, 2880]));
        Ok(())
    }

    #[test]
    fn history_disk_reader_rejects_changed_but_well_formed_payload() -> Result<()> {
        let dir = tmp()?;
        let path = dir.join("history");
        let mut snapshot = Checkpoint::empty();
        snapshot.network.last_seen = 1234;
        snapshot.save(&path)?;
        let mut bytes = std::fs::read(&path)?;
        let payload = &mut bytes[32..];
        let pos = payload
            .windows(4)
            .position(|w| w == b"1234")
            .context("missing sample timestamp")?;
        payload[pos] = b'2';
        assert_eq!(Checkpoint::decode(payload)?.network.last_seen, 2234);
        std::fs::write(&path, bytes)?;
        assert_eq!(
            Checkpoint::read(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn history_windows_sum_deltas_expire_and_remain_bounded() {
        let mut series = Series::default();
        for n in 1..=1442 {
            series.observe(n * MINUTE, [n, n * 2], true);
        }
        assert_eq!(series.minutes.points.len(), 1440);
        assert_eq!(series.minutes.sum, [1440, 2880]);
        assert_eq!(series.days.sum, [1442, 2884]);
        series.observe(DAY, [1443, 2886], true);
        assert_eq!(series.minutes.sum, [1441, 2882]);
        assert_eq!(series.days.points.len(), 2);
        for n in 2..=32 {
            series.observe(n * DAY, [1442 + n, 2884 + n * 2], true);
        }
        assert_eq!(series.minutes.sum, [1, 2]);
        assert_eq!(series.days.points.len(), 30);
        assert_eq!(series.days.sum, [30, 60]);
        assert!(series.days.validate(DAY, 30));
    }

    #[test]
    fn history_restart_preserves_totals_without_carrying_over_process_bytes() -> Result<()> {
        let dir = tmp()?;
        let stats = dir.join("runtime-stats.json");
        let store = access_lock(secrets(7), "example.com");
        let user = store.current().session(0)?;
        user.received(11);
        user.sent(17);
        let mut history = History::load(&stats);
        let val = sample(&mut history, &store, DAY, 7, false);
        assert_eq!(val["users"][0]["active"], 1);
        assert_eq!(val["users"][0]["bytes_24h"], json!([11, 17]));
        let seen = val["users"][0]["last_seen_unix_ms"].clone();
        assert!(seen.is_number());
        drop(user);
        sample(&mut history, &store, DAY + 1000, 9, true);
        let bytes = std::fs::read(&history.path)?;
        assert!(!String::from_utf8_lossy(&bytes).contains("alice"));
        assert!(!String::from_utf8_lossy(&bytes).contains(&hex::encode([7; 16])));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(history.path.metadata()?.permissions().mode() & 0o777, 0o600);
        }
        let mut reopened = History::load(&stats);
        let store = access_lock(secrets(7), "example.com");
        let val = sample(&mut reopened, &store, DAY + 2000, 3, false);
        assert_eq!(val["users"][0]["active"], 0);
        assert_eq!(val["users"][0]["last_seen_unix_ms"], seen);
        assert_eq!(val["history"]["minutes"], json!([[DAY, 12, 24]]));
        assert_eq!(val["users"][0]["bytes_30d"], json!([11, 17]));
        store.current().session(0)?.sent(10);
        let next = sample(&mut reopened, &store, DAY + MINUTE, 4, true);
        assert_eq!(next["users"][0]["bytes_24h"], json!([11, 27]));
        assert_eq!(next["history"]["days"], json!([[DAY, 13, 26]]));
        let fresh = sample(
            &mut History::load(&stats),
            &access_lock(secrets(8), "example.com"),
            DAY + MINUTE,
            0,
            true,
        );
        assert_eq!(fresh["users"][0]["bytes_30d"], json!([0, 0]));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn history_reissued_user_never_inherits_a_retired_session() -> Result<()> {
        let dir = tmp()?;
        let store = access_lock(secrets(3), "example.com");
        let old = store.current().session(0)?;
        let mut history = History::load(&dir.join("runtime-stats.json"));
        old.sent(11);
        sample(&mut history, &store, DAY, 0, false);
        for keys in [Vec::new(), secrets(3)] {
            store.publish(
                AccessCandidate {
                    secrets: Arc::new(keys),
                    allowed_snis: "example.com".into(),
                },
                &store.current(),
            );
        }
        old.sent(100);
        store.current().session(0)?.received(8);
        let val = sample(&mut history, &store, DAY, 0, false);
        assert_eq!(val["users"][0]["bytes_24h"], json!([8, 0]));
        assert_eq!(val["users"][0]["active"], 0);
        assert_eq!(history.data.accounts.len(), 1);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn history_corruption_and_failed_publication_are_visible_and_recoverable() -> Result<()> {
        let dir = tmp()?;
        let stats = dir.join("runtime-stats.json");
        let store = access_lock(secrets(1), "example.com");
        let mut first = History::load(&stats);
        sample(&mut first, &store, DAY, 9, true);
        let mut broken = std::fs::read(&first.path)?;
        broken[34] ^= 1;
        std::fs::write(&first.path, broken)?;
        let mut next = History::load(&stats);
        let val = sample(&mut next, &store, DAY, 3, false);
        assert_eq!(val["history_load_failed"], true);
        assert_eq!(val["history"]["days"], json!([[DAY, 3, 6]]));
        assert!(!History::load(&stats).load_failed);
        std::fs::remove_file(&next.path)?;
        std::fs::create_dir(&next.path)?;
        let failed = sample(&mut next, &store, DAY, 6, true);
        assert_eq!(failed["history_save_failed"], true);
        std::fs::remove_dir(&next.path)?;
        let ok = sample(&mut next, &store, DAY, 9, true);
        assert_eq!(ok["history_save_failed"], false);
        assert_eq!(ok["history"]["days"], json!([[DAY, 9, 18]]));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn history_retries_unreadable_checkpoint_and_applies_running_counts_once() -> Result<()> {
        let dir = tmp()?;
        let stats = dir.join("stats.json");
        let store = access_lock(secrets(4), "example.com");
        let mut first = History::load(&stats);
        sample(&mut first, &store, DAY, 9, true);
        let saved = dir.join("saved");
        std::fs::rename(&first.path, &saved)?;
        std::fs::create_dir(&first.path)?;
        let mut recovering = History::load(&stats);
        let bad = sample(&mut recovering, &store, DAY + 100, 2, false);
        assert_eq!(bad["history_load_failed"], true);
        std::fs::remove_dir(&first.path)?;
        std::fs::rename(saved, &first.path)?;
        let restored = sample(&mut recovering, &store, DAY + MINUTE, 5, true);
        assert_eq!(restored["history"]["days"], json!([[DAY, 14, 28]]));
        assert_eq!(restored["history_load_failed"], false);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn history_never_loads_oversized_checkpoint_on_small_servers() -> Result<()> {
        let dir = tmp()?;
        let path = dir.join("large");
        std::fs::File::create(&path)?.set_len(34 << 20)?;
        let error = Checkpoint::read(&path).err().map(|e| e.kind());
        assert_eq!(error, Some(io::ErrorKind::FileTooLarge));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn history_limits_account_storage_without_coarsening_the_network() {
        let mut account = Series::default();
        let mut network = Series::default();
        for n in 1..=1440 {
            account.observe(n * MINUTE, [n, n * 2], false);
            network.observe(n * MINUTE, [n, n * 2], true);
        }
        for users in [1, 160, 161, 800, 801, 2400, 2401, 4800, 4801, 7000] {
            let step = account_step(users);
            account.coarsen(step);
            assert!(account.minutes.points.len() as u64 * users as u64 <= 230400);
            let expired = (step / MINUTE) - 1;
            assert_eq!(account.minutes.sum[0], 1440 - expired);
            assert_eq!(account.days.sum, [1440, 2880]);
        }
        assert_eq!(network.minutes.points.len(), 1440);
    }

    #[test]
    fn history_recovers_when_an_unreadable_checkpoint_is_removed() -> Result<()> {
        let dir = tmp()?;
        let stats = dir.join("stats.json");
        let store = access_lock(secrets(4), "example.com");
        let file = History::load(&stats).path;
        std::fs::create_dir(&file)?;
        let mut h = History::load(&stats);
        sample(&mut h, &store, DAY, 7, false);
        std::fs::remove_dir(&file)?;
        sample(&mut h, &store, DAY + MINUTE, 12, false);
        sample(&mut h, &store, DAY + 2 * MINUTE, 15, false);
        assert!(file.is_file());
        let next = sample(
            &mut History::load(&stats),
            &store,
            DAY + 3 * MINUTE,
            2,
            true,
        );
        assert_eq!(next["history"]["days"], json!([[DAY, 17, 34]]));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
