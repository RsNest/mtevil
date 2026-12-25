use super::*;
use crate::background::{
    next_stats_deadline, spawn_stats_writer, spawn_stats_writer_with_io, spawn_users_reloader,
    write_runtime_stats_atomic, RealRuntimeStatsIo, RuntimeStatsIo, RuntimeStatsLogEvent,
    RuntimeStatsOutcome, RuntimeStatsReporter,
};
use aes::cipher::KeyIvInit;
use hmac::{Hmac, Mac};
use mtevil_egress::compute_egress_cooldown;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::{
    sync::{mpsc, Barrier},
    task::JoinHandle,
};

const COVER_REPLY: &[u8] = b"COVER RESPONSE";
const CLIENT_PAYLOAD: &[u8] = b"client marker through Direct";
const DC_REPLY: &[u8] = b"dc reply through Direct";

fn fixture(name: &str) -> Result<Vec<u8>> {
    let text = match name {
        "hello" => include_str!("../../../tests/vectors/prototype/synthetic-ch.hex"),
        "init" => include_str!("../../../tests/vectors/prototype/client-init.hex"),
        "payload" => include_str!("../../../tests/vectors/prototype/client-payload.hex"),
        "reply" => include_str!("../../../tests/vectors/prototype/client-reply.hex"),
        _ => bail!("unknown fixture"),
    };
    Ok(hex::decode(text.trim())?)
}

fn secret() -> [u8; 16] {
    let mut key = [0; 16];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    key
}

fn hello() -> Result<Vec<u8>> {
    let mut bytes = fixture("hello")?;
    let old = 1700000000u32.to_le_bytes();
    let now = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32).to_le_bytes();
    for i in 0..4 {
        bytes[39 + i] ^= old[i] ^ now[i];
    }
    Ok(bytes)
}

fn fragmented(raw: &[u8], records: usize) -> Vec<u8> {
    let body = &raw[5..];
    let mut out = Vec::new();
    for i in 0..records {
        let part = &body[body.len() * i / records..body.len() * (i + 1) / records];
        out.extend_from_slice(&[0x16, 3, 1]);
        out.extend_from_slice(&(part.len() as u16).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

pub(crate) fn state(cover: SocketAddr, dc: SocketAddr) -> Arc<State> {
    Arc::new(State {
        access: access_lock(
            vec![NamedSecret {
                name: "default".into(),
                key: Zeroizing::new(secret()),
            }],
            "example.com",
        ),
        sni: "example.com".into(),
        cover_resolver: Arc::new(CoverResolver::new(
            cover.to_string(),
            Duration::from_secs(config::default_cover_dns_ttl_secs()),
        )),
        enable_dd: false,
        proxy_protocol: false,
        proxy_protocol_allow_from: Vec::new(),
        cover_permits: Semaphore::new(8),
        dcs: HashMap::from([(2, dc)]),
        dc_media_overrides: default_media_override_map(),
        egress_upstreams: Vec::new(),
        ws_pool: None,
        egress_strategy: EgressStrategy::RoundRobin,
        egress_token: [0u8; 16],
        egress_rr: std::sync::atomic::AtomicUsize::new(0),
        egress_health: std::sync::Mutex::new(EgressHealth::new(0)),
        mtv4_cooldown: std::sync::Mutex::new(Vec::new()),
        egress_probe_notify: Arc::new(tokio::sync::Notify::new()),
        egress_cooldown: Duration::from_millis(config::default_egress_cooldown_base_ms()),
        egress_cooldown_max: Duration::from_millis(config::default_egress_cooldown_max_ms()),
        egress_probe_interval: Duration::from_secs(config::default_egress_probe_interval_secs()),
        egress_probe_degraded_interval: Duration::from_secs(
            config::default_egress_probe_degraded_interval_secs(),
        ),
        egress_hedge_ms: config::default_egress_hedge_ms(),
        egress_mptcp: false,
        egress_use_mtv3: false,
        client_hello: Duration::from_millis(150),
        handshake: Duration::from_millis(150),
        idle: Duration::from_millis(300),
        drain: Duration::from_millis(20),
        flight: wire::ServerFlightProfile::default(),
        flight_cert_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(
            wire::DEFAULT_CERT_BYTES,
        )),
        flight_shaping: false,
        client_mss_bulk: None,
        replay: Mutex::new(ReplayCache::new(65536, Duration::from_secs(300))),
        counters: Arc::new(telemetry::Counters::default()),
        alert_webhook_url: None,
        alerts_file: None,
        diagnostics: false,
        me: None,
        edge_me: None,
    })
}

async fn proxy(state: Arc<State>) -> Result<(TcpStream, JoinHandle<Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        connection(socket, state).await
    });
    let client = TcpStream::connect(address).await?;
    client.set_nodelay(true)?;
    Ok((client, handle))
}

struct Cover {
    addr: SocketAddr,
    received: mpsc::Receiver<Vec<u8>>,
    task: JoinHandle<()>,
}
impl Drop for Cover {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn cover_mock() -> Result<Cover> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, received) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                if timeout(Duration::from_secs(2), socket.read_to_end(&mut bytes))
                    .await
                    .is_ok()
                {
                    let _ = socket.write_all(COVER_REPLY).await;
                    let _ = socket.shutdown().await;
                    let _ = tx.send(bytes).await;
                }
            });
        }
    });
    Ok(Cover {
        addr,
        received,
        task,
    })
}

async fn closed_port() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    Ok(listener.local_addr()?)
}

async fn read_record(client: &mut (impl AsyncRead + Unpin)) -> Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 5];
    timeout(Duration::from_secs(2), client.read_exact(&mut h)).await??;
    let n = usize::from(u16::from_be_bytes([h[3], h[4]]));
    ensure!(n <= wire::MAX_RECORD, "test record bound");
    let mut body = vec![0; n];
    timeout(Duration::from_secs(2), client.read_exact(&mut body)).await??;
    Ok((h[0], body))
}

async fn flight(client: &mut TcpStream, sent_hello: &[u8]) -> Result<()> {
    let mut all = Vec::new();
    for expected in [0x16, 0x14, 0x17] {
        let (kind, body) = read_record(client).await?;
        assert_eq!(kind, expected);
        all.extend_from_slice(&wire::record(kind, &body)?);
    }
    let received = all[11..43].to_vec();
    all[11..43].fill(0);
    let mut hmac = Hmac::<Sha256>::new_from_slice(&secret())?;
    hmac.update(&sent_hello[11..43]);
    hmac.update(&all);
    ensure!(hmac.verify_slice(&received).is_ok(), "SH HMAC mismatch");
    assert_eq!(&all[44..76], &sent_hello[44..76]);
    Ok(())
}

async fn roundtrip(state: Arc<State>, bytes: &[u8]) -> Result<Vec<u8>> {
    let (mut client, task) = proxy(state).await?;
    client.write_all(bytes).await?;
    client.shutdown().await?;
    let mut result = Vec::new();
    timeout(Duration::from_secs(2), client.read_to_end(&mut result)).await??;
    // Authenticated probes ending before their inner header legitimately return EOF errors.
    let _ = timeout(Duration::from_secs(2), task).await??;
    Ok(result)
}

mod direct;
mod edge;
mod egress_health;
mod fin_media;
pub(crate) use fin_media::{media_zero, ResetAfterWriter, ShortWriter, ZeroAfterWriter};
pub(crate) use runtime_stats::prometheus_metric_value;

mod handshake;
mod hedge_egress;
mod perf;
mod platform;
mod reload;
mod routing;
mod runtime_stats;
mod telemetry_alerts;
mod ws_ack;

#[cfg(test)]
#[path = "bench.rs"]
mod bench;
#[cfg(test)]
#[path = "media_bench.rs"]
mod media_bench;
