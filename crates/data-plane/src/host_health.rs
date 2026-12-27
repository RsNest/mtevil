//! Periodic checks outside the relay. Only transitions have a webhook side effect.
use crate::{alerts, background, telemetry, State};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime};

const DISK: usize = 0;
const CLOCK: usize = 1;
const EXPIRY: usize = 2;
const CERT: usize = 3;
const CHECKS: [(&str, &str, &str); 4] = [
    (
        "disk_low",
        "Мало места на диске. Освободите место для статистики и данных прокси.",
        "Места на диске достаточно.",
    ),
    (
        "clock_jump",
        "Часы изменились более чем на 30 с. Проверьте синхронизацию времени.",
        "За последние 10 минут скачков времени не было.",
    ),
    (
        "certificate_expiring",
        "До истечения сертификата HTTPS меньше 14 дней. Проверьте продление.",
        "Срок сертификата HTTPS проверен, до истечения не меньше 14 дней.",
    ),
    (
        "certificate_unavailable",
        "Не удалось проверить сертификат HTTPS дважды. Проверьте домен и доступность сайта.",
        "Сертификат HTTPS снова доступен.",
    ),
];

#[derive(Default)]
pub(crate) struct Health([AtomicU8; CHECKS.len()]);

impl Health {
    pub(crate) fn include(&self, snapshot: &mut Value) {
        for ((key, _, _), flag) in CHECKS.iter().zip(&self.0) {
            snapshot[*key] = match flag.load(Ordering::Relaxed) {
                1 => Value::Bool(false),
                2 => Value::Bool(true),
                _ => Value::Null,
            };
        }
    }

    fn transition(&self, index: usize, active: bool) -> Option<Value> {
        let next = if active { 2 } else { 1 };
        let previous = self.0[index].swap(next, Ordering::Relaxed);
        if next == previous || (previous == 0 && !active) {
            return None;
        }
        let (key, problem, recovery) = CHECKS[index];
        Some(json!({
            "event": "host_alert", "ts_unix_ms": background::unix_ms_now(),
            "check": key, "active": active, "message": if active { problem } else { recovery }
        }))
    }
}

struct Reporter {
    counters: Arc<telemetry::Counters>,
    url: Option<String>,
}

fn report(state: &Reporter, index: usize, active: bool) {
    if let Some(payload) = state.counters.host.transition(index, active) {
        telemetry::event("host_alert", 0, payload.clone());
        alerts::dispatch_alert(&state.counters, state.url.as_deref(), payload);
    }
}

fn clock_jump(before: SystemTime, now: SystemTime, elapsed: Duration) -> bool {
    let Some(expected) = before.checked_add(elapsed) else {
        return true;
    };
    now.duration_since(expected)
        .unwrap_or_else(|e| e.duration())
        > Duration::from_secs(30)
}

#[cfg(unix)]
fn disk_low(available: u64, total: u64, was_low: bool) -> bool {
    // Hysteresis prevents repeated alerts on the threshold.
    let percent = if was_low { 8 } else { 5 };
    available < if was_low { 96 << 20 } else { 64 << 20 }
        || u128::from(available) * 100 < u128::from(total) * percent
}

#[cfg(unix)]
async fn check_disk(state: &Reporter, directory: &Path) {
    let path = directory.to_owned();
    let Ok(Ok(stat)) = tokio::task::spawn_blocking(move || rustix::fs::statvfs(path)).await else {
        return;
    };
    let was_low = state.counters.host.0[DISK].load(Ordering::Relaxed) == 2;
    let low = disk_low(
        stat.f_bavail.saturating_mul(stat.f_frsize),
        stat.f_blocks.saturating_mul(stat.f_frsize),
        was_low,
    );
    report(state, DISK, low);
}

#[cfg(unix)]
fn public_check(sni: &str, target: &str, web: bool) -> Option<bool> {
    if web {
        return Some(true);
    }
    let (host, _) = target.rsplit_once(':')?;
    // An older WEB installation can pair the public domain with a different
    // cover site. Do not assign that site's certificate to the public domain.
    let literal = host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok();
    (literal || host.eq_ignore_ascii_case(sni)).then_some(false)
}

#[cfg(unix)]
async fn certificate(state: &State, public: bool) -> anyhow::Result<bool> {
    use openssl::{asn1::Asn1Time, x509::X509};
    let budget = Duration::from_secs(5);
    let stream = if public {
        tokio::net::TcpStream::connect((state.sni.as_str(), 443)).await?
    } else {
        crate::cover::connect_cover_stream(&state.cover_resolver, budget).await?
    };
    let connector = tokio::task::spawn_blocking(native_tls::TlsConnector::new).await??;
    let tls = tokio_native_tls::TlsConnector::from(connector)
        .connect(&state.sni, stream)
        .await?;
    let leaf = tls
        .get_ref()
        .peer_certificate()?
        .ok_or_else(|| anyhow::anyhow!("no certificate"))?;
    let certificate = X509::from_der(&leaf.to_der()?)?;
    let deadline = Asn1Time::days_from_now(14)?;
    Ok(certificate.not_after().compare(&deadline)?.is_lt())
}

#[cfg(unix)]
async fn check_certificate(state: &Reporter, proxy: &State) {
    let web = std::env::var_os("MTEVIL_PUBLIC_HTTPS_CHECK").is_some_and(|v| v == "1");
    let Some(public) = public_check(&proxy.sni, &proxy.cover_resolver.target, web) else {
        return;
    };
    let mut failures = 0u8;
    let mut wait = 30;
    loop {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        if let Ok(Ok(expiring)) =
            tokio::time::timeout(Duration::from_secs(6), certificate(proxy, public)).await
        {
            failures = 0;
            report(state, CERT, false);
            report(state, EXPIRY, expiring);
            wait = 6 * 3600;
        } else {
            failures = failures.saturating_add(1);
            if failures >= 2 {
                report(state, CERT, true);
            }
            wait = if failures == 1 { 60 } else { 900 };
        }
    }
}

async fn check_host(state: &Reporter, directory: &Path) {
    let mut previous = (Instant::now(), SystemTime::now());
    let mut last_jump = None;
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let now = (Instant::now(), SystemTime::now());
        if clock_jump(previous.1, now.1, now.0.duration_since(previous.0)) {
            last_jump = Some(now.0);
        }
        report(
            state,
            CLOCK,
            last_jump.is_some_and(|last| now.0.duration_since(last) < Duration::from_secs(600)),
        );
        previous = now;
        #[cfg(unix)]
        check_disk(state, directory).await;
    }
}

pub(crate) fn start_egress(
    counters: Arc<telemetry::Counters>,
    url: Option<String>,
    stats: &Path,
) -> tokio::task::JoinHandle<()> {
    let path = stats.parent().unwrap_or(Path::new(".")).to_owned();
    tokio::spawn(async move {
        check_host(&Reporter { counters, url }, &path).await;
    })
}

pub(crate) fn start(state: Arc<State>, stats: &Path) -> tokio::task::JoinHandle<()> {
    let path = stats.parent().unwrap_or(Path::new(".")).to_owned();
    tokio::spawn(async move {
        let reporter = Reporter {
            counters: state.counters.clone(),
            url: state.alert_webhook_url.clone(),
        };
        #[cfg(unix)]
        tokio::join!(
            check_host(&reporter, &path),
            check_certificate(&reporter, &state)
        );
        #[cfg(not(unix))]
        check_host(&reporter, &path).await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn public_web_certificate_never_uses_an_unrelated_origin() {
        let domain = "entry.example";
        assert_eq!(public_check(domain, "other.example:443", true), Some(true));
        assert_eq!(public_check(domain, "other.example:443", false), None);
        assert_eq!(
            public_check(domain, "entry.example:443", false),
            Some(false)
        );
        assert_eq!(public_check(domain, "127.0.0.1:8433", false), Some(false));
    }

    #[test]
    fn clock_window_compares_elapsed_time_in_both_directions() {
        let before = SystemTime::UNIX_EPOCH + Duration::from_secs(500);
        for (elapsed, shifted) in [(0, false), (60, false), (61, true), (3600, true)] {
            assert_eq!(
                clock_jump(
                    before,
                    before + Duration::from_secs(elapsed),
                    Duration::from_secs(30)
                ),
                shifted
            );
        }
        assert!(clock_jump(
            before,
            before - Duration::from_secs(1),
            Duration::from_secs(30)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn free_space_includes_absolute_floor_and_hysteresis() {
        let gib = 1 << 30;
        assert!(disk_low(1, gib, false));
        assert!(disk_low(gib, 21 * gib, false));
        assert!(!disk_low(gib, 20 * gib, false));
        assert!(disk_low(gib, 20 * gib, true));
        assert!(!disk_low(gib, 10 * gib, true));
    }

    #[test]
    fn report_once_per_change_without_secret_data() -> anyhow::Result<()> {
        let checks = Health::default();
        for (index, (key, _, _)) in CHECKS.iter().enumerate() {
            assert!(checks.transition(index, false).is_none());
            let alert = checks
                .transition(index, true)
                .ok_or_else(|| anyhow::anyhow!("missing alert"))?;
            assert_eq!(alert["check"], *key);
            assert_eq!(alert["active"], true);
            assert_eq!(alert.as_object().map(|o| o.len()), Some(5));
            assert!(checks.transition(index, true).is_none());
            assert!(checks.transition(index, false).is_some());
        }
        Ok(())
    }
}
