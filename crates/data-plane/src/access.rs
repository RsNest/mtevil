//! Снимок доступа (секреты + разрешённые SNI) и его атомарная публикация.
//! Вынесено из main.rs без изменения формата/поведения; см. ADR-006/ADR-007.
use crate::{
    config::{Config, NamedSecret},
    telemetry,
};
use anyhow::Result;
use serde_json::json;
use std::sync::{Arc, RwLock};

#[derive(Clone)]
pub(crate) struct AccessSnapshot {
    pub(crate) generation: u64,
    pub(crate) secrets: Arc<Vec<NamedSecret>>,
    pub(crate) allowed_snis: Arc<String>,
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
