//! Снимок доступа и привязка счётчиков к поколению учётной записи.
//! См. ADR-006/ADR-008.
use crate::{
    config::{Config, NamedSecret},
    telemetry,
};
use anyhow::{Context, Result};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, RwLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// Independent counters for a single credential. No keys, peers or payloads.
#[derive(Default)]
pub(crate) struct UserCounters {
    active: AtomicU64,
    from_client: AtomicU64,
    to_client: AtomicU64,
    activity: AtomicBool,
    last_seen_unix_ms: AtomicU64,
}

impl UserCounters {
    /// Timestamp activity at sample time. Idle connections do not keep
    /// refreshing last_seen and relays never need the wall clock.
    pub(crate) fn totals(&self) -> (u64, u64, u64, u64) {
        if self.activity.swap(false, Relaxed) {
            if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) {
                self.last_seen_unix_ms
                    .fetch_max(now.as_millis() as u64, Relaxed);
            }
        }
        (
            self.active.load(Relaxed),
            self.from_client.load(Relaxed),
            self.to_client.load(Relaxed),
            self.last_seen_unix_ms.load(Relaxed),
        )
    }
}

/// One guard per authenticated connection, moved through route selection
/// and fallback. An aborted session also releases its active count.
pub(crate) struct UserSession {
    pub(crate) name: Arc<str>,
    counters: Arc<UserCounters>,
}

impl UserSession {
    pub(crate) fn received(&self, bytes: usize) {
        self.counters.from_client.fetch_add(bytes as u64, Relaxed);
        self.counters.activity.store(true, Relaxed);
    }

    pub(crate) fn sent(&self, bytes: usize) {
        self.counters.to_client.fetch_add(bytes as u64, Relaxed);
        self.counters.activity.store(true, Relaxed);
    }
}

impl Drop for UserSession {
    fn drop(&mut self) {
        self.counters.active.fetch_sub(1, Relaxed);
    }
}

#[derive(Clone)]
pub(crate) struct AccessSnapshot {
    pub(crate) generation: u64,
    pub(crate) secrets: Arc<Vec<NamedSecret>>,
    pub(crate) users: Arc<Vec<Arc<UserCounters>>>,
    pub(crate) allowed_snis: Arc<String>,
}

impl AccessSnapshot {
    /// The caller passes the index from this exact authentication snapshot.
    pub(crate) fn session(&self, index: usize) -> Result<UserSession> {
        let secret = self
            .secrets
            .get(index)
            .context("missing authenticated user")?;
        let counters = self.users.get(index).context("missing user counters")?;
        let name = Arc::from(secret.name.as_str());
        counters.active.fetch_add(1, Relaxed);
        counters.activity.store(true, Relaxed);
        Ok(UserSession {
            name,
            counters: counters.clone(),
        })
    }

    fn remap_users(&self, next: &[NamedSecret]) -> Arc<Vec<Arc<UserCounters>>> {
        // Names need not be unique (the primary key and a named "default").
        // Borrow keys only for this reload, never copy them to telemetry.
        let previous: HashMap<_, _> = self
            .secrets
            .iter()
            .zip(self.users.iter())
            .map(|(s, counters)| ((s.name.as_str(), &*s.key), counters))
            .collect();
        Arc::new(
            next.iter()
                .map(|s| {
                    previous
                        .get(&(s.name.as_str(), &*s.key))
                        .map(|&counters| counters.clone())
                        .unwrap_or_default()
                })
                .collect(),
        )
    }
}

pub(crate) struct AccessCandidate {
    pub(crate) secrets: Arc<Vec<NamedSecret>>,
    pub(crate) allowed_snis: String,
}

pub(crate) struct AccessStore {
    inner: RwLock<Arc<AccessSnapshot>>,
}

pub(crate) fn access_lock(
    secrets: Vec<NamedSecret>,
    allowed_snis: impl Into<String>,
) -> AccessStore {
    AccessStore::new(secrets, allowed_snis)
}

fn secrets_equal(left: &[NamedSecret], right: &[NamedSecret]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(a, b)| a.name == b.name && a.key == b.key)
}

impl AccessStore {
    pub(crate) fn new(secrets: Vec<NamedSecret>, allowed_snis: impl Into<String>) -> Self {
        Self::from_snapshot(AccessSnapshot {
            generation: 1,
            users: Arc::new(secrets.iter().map(|_| Arc::default()).collect()),
            secrets: Arc::new(secrets),
            allowed_snis: Arc::new(allowed_snis.into()),
        })
    }

    pub(crate) fn from_snapshot(snapshot: AccessSnapshot) -> Self {
        Self {
            inner: RwLock::new(Arc::new(snapshot)),
        }
    }

    pub(crate) fn current(&self) -> Arc<AccessSnapshot> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn record_failure(&self, code: &'static str) {
        let generation = self.current().generation;
        telemetry::event(
            "users_reload_failed",
            0,
            json!({"error": code, "generation": generation}),
        );
    }

    pub(crate) fn publish(&self, candidate: AccessCandidate, current: &AccessSnapshot) -> bool {
        let users_changed = !secrets_equal(&current.secrets, &candidate.secrets);
        let snis_changed = *current.allowed_snis != candidate.allowed_snis;
        if !users_changed && !snis_changed {
            return false;
        }
        let generation = current.generation.wrapping_add(1);
        let next = Arc::new(AccessSnapshot {
            generation,
            users: if users_changed {
                current.remap_users(&candidate.secrets)
            } else {
                current.users.clone()
            },
            secrets: candidate.secrets,
            allowed_snis: Arc::new(candidate.allowed_snis),
        });
        let user_count = next.secrets.len();
        let sni_count = next
            .allowed_snis
            .split(',')
            .filter(|s| !s.is_empty())
            .count();
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = next;
        if users_changed {
            telemetry::event(
                "users_reloaded",
                0,
                json!({"users": user_count, "generation": generation}),
            );
        }
        if snis_changed {
            telemetry::event(
                "allowed_sni_reloaded",
                0,
                json!({"sni_count": sni_count, "generation": generation}),
            );
        }
        true
    }

    pub(crate) fn reload(&self, config: &Config) {
        let current = self.current();
        match load_access_candidate(config, current.secrets.clone()) {
            Ok(candidate) => {
                self.publish(candidate, &current);
            }
            Err(err) => self.record_failure(access_error_code(&err)),
        }
    }
}

pub(crate) fn load_access_candidate(
    config: &Config,
    current_secrets: Arc<Vec<NamedSecret>>,
) -> Result<AccessCandidate> {
    let secrets = if config.users_file.is_some() {
        Arc::new(config.load_secrets_allow_empty()?)
    } else {
        current_secrets
    };
    let allowed_snis = config.allowed_snis()?;
    Ok(AccessCandidate {
        secrets,
        allowed_snis,
    })
}

pub(crate) fn access_error_code(err: &anyhow::Error) -> &'static str {
    let msg = format!("{err:#}");
    if msg.contains("users file exceeds") {
        "users_file_too_large"
    } else if msg.contains("invalid users file JSON") {
        "users_file_invalid_json"
    } else if msg.contains("invalid user name") {
        "users_file_invalid_name"
    } else if msg.contains("invalid 32-hex secret") {
        "users_file_invalid_secret"
    } else if msg.contains("duplicate secret") {
        "users_file_duplicate_secret"
    } else if msg.contains("users file") {
        "users_file_unreadable"
    } else if msg.contains("allowed-SNI file exceeds") {
        "allowed_sni_too_large"
    } else if msg.contains("invalid SNI hostname in allowed-SNI file") {
        "allowed_sni_invalid"
    } else if msg.contains("allowed-SNI file") {
        "allowed_sni_unreadable"
    } else {
        "reload_failed"
    }
}
