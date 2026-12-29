//! One replay cache per supervisor, even for handshakes still being read by a
//! retired worker. Only the supervisor checkpoints it. No client payloads or
//! credentials cross this IPC. After a version handshake each 32-byte replay
//! key has exactly one one-byte response.
use anyhow::{ensure, Result};
use mtevil_guard::replay::{self, Decision, ReplayCache, ReplayLoadStatus};
use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, oneshot, watch, Mutex},
    time::{timeout, Instant},
};

const LIMIT: Duration = Duration::from_secs(2);
const PERIOD: Duration = Duration::from_secs(5);
const HELLO: &[u8; 4] = b"RPL1";
const READY: u8 = b'R';
const FRESH: u8 = b'F';
const DUPLICATE: u8 = b'D';
const FULL: u8 = b'X';

pub(super) struct Shared {
    cache: Arc<Mutex<ReplayCache>>,
    stop: watch::Sender<bool>,
}

impl Shared {
    pub(super) fn new(path: Option<PathBuf>) -> Self {
        let ttl = Duration::from_secs(300);
        let persistent = path.is_some();
        let cache = match path {
            None => ReplayCache::new(65536, ttl),
            Some(path) => {
                let (cache, status) = ReplayCache::load_with_status(path, 65536, ttl);
                if status == ReplayLoadStatus::CorruptedReinitialized {
                    crate::telemetry::event(
                        "replay_table_reinitialized",
                        0,
                        serde_json::json!({"reason":"corrupted_or_unreadable_replay_file"}),
                    );
                }
                cache
            }
        };
        let cache = Arc::new(Mutex::new(cache));
        let (stop, mut shutdown) = watch::channel(false);
        if persistent {
            let cache = cache.clone();
            tokio::spawn(async move {
                while timeout(PERIOD, shutdown.changed()).await.is_err() {
                    flush(&cache).await;
                }
            });
        }
        Self { cache, stop }
    }

    pub(super) fn serve(&self, channel: UnixStream) {
        let cache = self.cache.clone();
        let mut stop = self.stop.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = stop.wait_for(|done| *done) => {}
                _ = serve_channel(channel, &cache) => {}
            }
        });
    }

    pub(super) async fn shutdown(&self) {
        self.stop.send_replace(true);
        // Wait for all request loops and any outstanding blocking write. An
        // earlier rename must never overwrite the final snapshot.
        self.stop.closed().await;
        flush(&self.cache).await;
    }
}

async fn serve_channel(mut channel: UnixStream, cache: &Mutex<ReplayCache>) -> Result<()> {
    let mut hello = [0; 4];
    channel.read_exact(&mut hello).await?;
    ensure!(&hello == HELLO, "unsupported replay protocol");
    channel.write_u8(READY).await?;
    let mut key = [0; 32];
    loop {
        channel.read_exact(&mut key).await?;
        let result = cache.lock().await.check_and_insert(key, Instant::now());
        let reply = match result {
            Decision::Fresh => FRESH,
            Decision::Duplicate => DUPLICATE,
            Decision::Full => FULL,
        };
        channel.write_u8(reply).await?;
    }
}

async fn flush(cache: &Mutex<ReplayCache>) {
    let Some((path, generation, items)) = cache.lock().await.dirty_snapshot() else {
        return;
    };
    let written = tokio::task::spawn_blocking(move || replay::write_snapshot_items(&path, &items));
    if matches!(written.await, Ok(Ok(()))) {
        cache.lock().await.mark_flushed(generation);
    } else {
        crate::telemetry::event("replay_flush_failed", 0, serde_json::json!({}));
    }
}

struct Request {
    key: [u8; 32],
    reply: oneshot::Sender<Decision>,
}

struct Client(mpsc::Sender<Request>);

impl Client {
    async fn connect(mut socket: UnixStream) -> Result<Self> {
        ensure!(
            socket.local_addr()?.is_unnamed() && socket.peer_addr()?.is_unnamed(),
            "expected private replay socket"
        );
        let answer = timeout(LIMIT, async {
            socket.write_all(HELLO).await?;
            socket.read_u8().await
        })
        .await??;
        ensure!(answer == READY, "replay supervisor not ready");
        Ok(Self::start(socket))
    }

    fn start(mut socket: UnixStream) -> Self {
        let (tx, mut rx) = mpsc::channel::<Request>(256);
        // A caller can time out or disconnect. The sole socket owner must
        // still finish that exchange and discard its late answer. Only a
        // broken stream or framing violation invalidates the whole channel.
        tokio::spawn(async move {
            loop {
                let request = tokio::select! {
                    biased;
                    // While idle even a single byte is a protocol violation.
                    // Detect EOF here too, before another handshake arrives.
                    _ = socket.read_u8() => return,
                    request = rx.recv() => request,
                };
                let Some(Request { key, reply }) = request else {
                    return;
                };
                if reply.is_closed() {
                    continue;
                }
                if socket.write_all(&key).await.is_err() {
                    return;
                }
                let result = match socket.read_u8().await {
                    Ok(FRESH) => Decision::Fresh,
                    Ok(DUPLICATE) => Decision::Duplicate,
                    Ok(FULL) => Decision::Full,
                    _ => return,
                };
                let _ = reply.send(result);
            }
        });
        Self(tx)
    }

    async fn check(&self, key: [u8; 32]) -> Decision {
        let (reply, result) = oneshot::channel();
        if self.0.try_send(Request { key, reply }).is_err() {
            return Decision::Full;
        }
        match timeout(LIMIT, result).await {
            Ok(Ok(decision)) => decision,
            _ => Decision::Full,
        }
    }
}

static CLIENT: OnceLock<Client> = OnceLock::new();

pub(super) async fn init_client(channel: UnixStream) -> Result<()> {
    ensure!(
        CLIENT.set(Client::connect(channel).await?).is_ok(),
        "duplicate replay client"
    );
    Ok(())
}

/// Monitor only while accepting. During normal shutdown the supervisor
/// closes the control stream first and waits for workers before stopping IPC.
pub(super) async fn failed() {
    match CLIENT.get() {
        Some(client) => client.0.closed().await,
        None => std::future::pending().await,
    }
}

pub(crate) async fn check(cache: &Mutex<ReplayCache>, key: [u8; 32]) -> Decision {
    match CLIENT.get() {
        Some(client) => client.check(key).await,
        None => cache.lock().await.check_and_insert(key, Instant::now()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn worker(shared: &Shared) -> Result<Client> {
        let (parent, child) = UnixStream::pair()?;
        shared.serve(parent);
        Client::connect(child).await
    }

    #[tokio::test]
    async fn generations_share_even_unsaved_keys_and_racing_inserts() -> Result<()> {
        let shared = Shared::new(None);
        let old = worker(&shared).await?;
        assert_eq!(old.check([0; 32]).await, Decision::Fresh);
        let new = worker(&shared).await?;
        assert_eq!(new.check([0; 32]).await, Decision::Duplicate);
        let (a, b) = tokio::join!(old.check([1; 32]), new.check([1; 32]));
        assert!(matches!(
            (a, b),
            (Decision::Fresh, Decision::Duplicate) | (Decision::Duplicate, Decision::Fresh)
        ));
        assert_eq!(new.check([2; 32]).await, Decision::Fresh);
        assert_eq!(old.check([2; 32]).await, Decision::Duplicate);
        timeout(LIMIT, shared.shutdown()).await?;
        assert_eq!(old.check([3; 32]).await, Decision::Full);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_request_never_leaks_its_reply_to_the_next_key() -> Result<()> {
        let (mut parent, socket) = UnixStream::pair()?;
        let client = Arc::new(Client::start(socket));
        let first = client.clone();
        let call = tokio::spawn(async move { first.check([1; 32]).await });
        let mut buf = [0; 32];
        timeout(LIMIT, parent.read_exact(&mut buf)).await??;
        assert_eq!(buf, [1; 32]);
        call.abort();
        let _ = call.await;
        parent.write_u8(FRESH).await?;
        let second = tokio::spawn(async move { client.check([2; 32]).await });
        timeout(LIMIT, parent.read_exact(&mut buf)).await??;
        assert_eq!(buf, [2; 32]);
        parent.write_u8(DUPLICATE).await?;
        assert_eq!(second.await?, Decision::Duplicate);
        Ok(())
    }

    #[tokio::test]
    async fn broken_channel_rejects_all_later_requests() -> Result<()> {
        let (mut parent, socket) = UnixStream::pair()?;
        let worker = Client::start(socket);
        let invalid = async {
            parent.read_exact(&mut [0; 32]).await?;
            parent.write_all(&[0, FRESH]).await
        };
        let (sent, result) = timeout(LIMIT, async {
            tokio::join!(invalid, worker.check([1; 32]))
        })
        .await?;
        sent?;
        assert_eq!(result, Decision::Full);
        timeout(LIMIT, worker.0.closed()).await?;
        assert_eq!(worker.check([2; 32]).await, Decision::Full);
        Ok(())
    }

    #[tokio::test]
    async fn idle_eof_notifies_worker_before_the_next_handshake() -> Result<()> {
        let (parent, socket) = UnixStream::pair()?;
        let worker = Client::start(socket);
        drop(parent);
        timeout(LIMIT, worker.0.closed()).await?;
        assert_eq!(worker.check([2; 32]).await, Decision::Full);
        Ok(())
    }

    #[tokio::test]
    async fn timed_out_handshake_rejects_late_reply_but_keeps_channel() -> Result<()> {
        let (mut parent, socket) = UnixStream::pair()?;
        let worker = Client::start(socket);
        assert_eq!(
            timeout(LIMIT * 2, worker.check([1; 32])).await?,
            Decision::Full
        );
        let mut buf = [0; 32];
        timeout(LIMIT, parent.read_exact(&mut buf)).await??;
        assert_eq!(buf, [1; 32]);
        // A separate deadline starting at the socket write would have
        // expired by now as well. The channel must still be usable.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!worker.0.is_closed());
        let delayed = async {
            parent.write_u8(FRESH).await?;
            parent.read_exact(&mut buf).await?;
            assert_eq!(buf, [2; 32]);
            parent.write_u8(DUPLICATE).await
        };
        let (sent, result) = timeout(LIMIT, async {
            tokio::join!(delayed, worker.check([2; 32]))
        })
        .await?;
        sent?;
        assert_eq!(result, Decision::Duplicate);
        Ok(())
    }

    #[tokio::test]
    async fn incompatible_supervisor_cannot_pass_readiness() -> Result<()> {
        let (mut parent, socket) = UnixStream::pair()?;
        parent.write_u8(FRESH).await?;
        assert!(Client::connect(socket).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_persists_last_keys_before_the_next_start() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("mtevil-replay-{:016x}", rand::random::<u64>()));
        let shared = Shared::new(Some(path.clone()));
        let client = worker(&shared).await?;
        assert_eq!(client.check([1; 32]).await, Decision::Fresh);
        timeout(LIMIT, shared.shutdown()).await?;
        let next = Shared::new(Some(path.clone()));
        let worker = worker(&next).await?;
        assert_eq!(worker.check([1; 32]).await, Decision::Duplicate);
        timeout(LIMIT, next.shutdown()).await?;
        std::fs::remove_file(path)?;
        Ok(())
    }
}
