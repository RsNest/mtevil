//! Linux hot upgrades. The supervisor owns the backlog and replay
//! table. The two private socket pairs are the only inherited IPC. Neither
//! worker depends on a control port, a pidfile, or a writable socket path.
mod fd;
pub(crate) mod replay;

use crate::{
    config::Role,
    telemetry::{event, Counters},
    Config, Stop,
};
use anyhow::{ensure, Context, Result};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    future::Future,
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixStream as Socket,
    },
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
    process::{Child, Command},
    signal::unix::{signal, SignalKind},
    sync::oneshot,
    time::timeout,
};

const REPAIR: u8 = b'X';
const PULSE: u8 = b'H';
const RECONNECT: u8 = b'C';
const INTERVAL: Duration = Duration::from_secs(2);
const STALL: Duration = Duration::from_secs(20);
const READY: u8 = b'R';
const ACTIVATE: u8 = b'A';
const SERVING: u8 = b'S';
const PUBLISH: u8 = b'P';
const OVERLAP: u8 = b'O';
const DRAINED: u8 = b'Z';
const RETIRE: u8 = b'D';
const RELEASED: u8 = b'F';
const STARTUP: Duration = Duration::from_secs(180);
const ACK: Duration = Duration::from_secs(5);

// The supervisor cannot retroactively change listener options or the location
// of its replay table. Validate the worker's *parsed* config, not just its path.
fn contract(cfg: &Config) -> [u8; 32] {
    let edge = cfg.role == Role::Edge || !cfg.egress_upstreams.is_empty();
    let mut hash = Sha256::new();
    if cfg.role == Role::Egress {
        hash.update(format!(
            "egress-v2|{}|{:?}|{}|{:?}|{}|{}",
            cfg.listen,
            cfg.metrics_listen,
            cfg.egress_mptcp,
            cfg.egress_nonce_cache_capacity,
            cfg.egress_max_failed_per_ip,
            cfg.max_connections
        ));
        return hash.finalize().into();
    }
    // Preserve the v1 listener contract for already running native supervisors.
    hash.update(format!(
        "v1|{edge}|{}|{:?}|{:?}|",
        cfg.listen, cfg.metrics_listen, cfg.client_mss
    ));
    if let Some(path) = &cfg.replay_file {
        hash.update(b"file:");
        hash.update(path.as_os_str().as_encoded_bytes());
    }
    hash.finalize().into()
}

fn private_stream(socket: Socket) -> Result<UnixStream> {
    ensure!(
        socket.local_addr()?.is_unnamed() && socket.peer_addr()?.is_unnamed(),
        "expected a private socket pair"
    );
    socket.set_nonblocking(true)?;
    Ok(UnixStream::from_std(socket)?)
}

pub(crate) async fn inherit(
    cfg: &Config,
) -> Result<(TcpListener, Option<TcpListener>, UnixStream)> {
    let mut control = private_stream(Socket::from(io::stdin().as_fd().try_clone_to_owned()?))?;
    let guard = private_stream(Socket::from(io::stdout().as_fd().try_clone_to_owned()?))?;
    timeout(ACK, async {
        let (proxy, metrics) = fd::receive(&control, cfg.listen, cfg.metrics_listen).await?;
        let mut expected = [0; 32];
        control.read_exact(&mut expected).await?;
        ensure!(
            contract(cfg) == expected,
            "hot upgrade requires compatible listener and replay settings"
        );
        replay::init_client(guard, cfg.role == Role::Egress).await?;
        Ok::<_, anyhow::Error>((proxy, metrics, control))
    })
    .await
    .context("receiving inherited sockets")?
}

// Docker stages a worker on a separate read-only bind mount. The directory
// can change between updates, so pin the opened inode, reject symlinks in
// every component, and use the bundled worker only for an absent leaf.
fn staged_image(path: &Path) -> Result<File> {
    use rustix::fs::{openat, Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    ensure!(path.is_absolute(), "worker path must be absolute");
    let mut parts = path.components().skip(1).peekable();
    let mut dir = File::open("/")?;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            anyhow::bail!("invalid worker path")
        };
        if parts.peek().is_some() {
            dir = File::from(openat(
                &dir,
                name,
                flags | OFlags::DIRECTORY,
                Mode::empty(),
            )?);
            continue;
        }
        let file = match openat(&dir, name, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(File::open("/proc/self/exe")?),
            Err(err) => return Err(err.into()),
        };
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.mode() & 0o6022 == 0 && meta.mode() & 0o111 != 0,
            "unsafe worker image"
        );
        return Ok(file);
    }
    anyhow::bail!("missing worker filename")
}

struct Supervisor {
    path: PathBuf,
    staged: Option<PathBuf>,
    egress_stats: Option<PathBuf>,
    proxy: TcpListener,
    metrics: Option<TcpListener>,
    guard: replay::Shared,
    contract: [u8; 32],
}

struct Worker {
    child: Child,
    control: UnixStream,
    // Pin the executable which actually passed the handshake for crash recovery.
    image: Arc<File>,
    version: String,
    started: u64,
}

impl Worker {
    async fn stop(&mut self, grace: Duration) {
        let _ = self.control.shutdown().await;
        if timeout(grace, self.child.wait()).await.is_err() {
            let _ = self.child.kill().await;
        }
    }

    async fn publish(&mut self, name: &str, overlap: bool) {
        // A crash between SERVING and the old worker's final checkpoint
        // belongs to the child.wait() recovery path, never to supervisor exit.
        if self
            .control
            .write_u8(if overlap { OVERLAP } else { PUBLISH })
            .await
            .is_ok()
        {
            event(
                name,
                0,
                json!({"pid": self.child.id(), "version": self.version}),
            );
        }
    }
}

enum Progress {
    Released,
    Exited(bool),
}

async fn retirement(old: &mut Option<Worker>, waiting: bool) -> io::Result<Progress> {
    let Some(old) = old else {
        return std::future::pending().await;
    };
    if waiting {
        // EOF alone does not prove a detached disk writer has stopped.
        loop {
            match old.control.read_u8().await {
                Ok(RELEASED) => return Ok(Progress::Released),
                // A manual upgrade can cross a request to repair the old IPC.
                Ok(REPAIR | PULSE) => continue,
                _ => break,
            }
        }
    }
    Ok(Progress::Exited(old.child.wait().await?.success()))
}

impl Supervisor {
    async fn start(&self, image: Arc<File>, replacing: Option<u64>) -> Result<Worker> {
        let (parent, child_control) = Socket::pair()?;
        let (guard, child_guard) = Socket::pair()?;
        let mut control = private_stream(parent)?;
        self.guard.serve(private_stream(guard)?);
        let mut child = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()))
            .arg0("mtevil")
            .arg("--hot-worker-v2")
            .args(env::args_os().skip(1).filter(|s| s != "--hot-upgrade"))
            .stdin(Stdio::from(OwnedFd::from(child_control)))
            .stdout(Stdio::from(OwnedFd::from(child_guard)))
            .kill_on_drop(true)
            .spawn()
            .context("starting hot worker")?;

        let result = timeout(STARTUP, async {
            fd::send(&control, &self.proxy, self.metrics.as_ref()).await?;
            control.write_all(&self.contract).await?;
            ensure!(control.read_u8().await? == READY, "worker not ready");
            let (version, started) = timeout(ACK, async {
                let len = control.read_u8().await? as usize;
                ensure!((1..=128).contains(&len), "invalid version length");
                let mut version = vec![0; len];
                control.read_exact(&mut version).await?;
                Ok::<_, anyhow::Error>((String::from_utf8(version)?, control.read_u64().await?))
            })
            .await??;
            if let (Some(path), Some(previous)) = (&self.egress_stats, replacing) {
                ensure!(
                    crate::admission::lease_remaining(path, previous).is_none(),
                    "egress is draining"
                );
            }
            control.write_u8(ACTIVATE).await?;
            ensure!(
                timeout(ACK, control.read_u8()).await?? == SERVING,
                "worker not accepting"
            );
            ensure!(child.try_wait()?.is_none(), "worker exited during startup");
            Ok::<_, anyhow::Error>((version, started))
        })
        .await
        .context("worker startup timeout")
        .and_then(|r| r);
        let (version, started) = match result {
            Ok(details) => details,
            Err(err) => {
                let _ = child.kill().await;
                return Err(err);
            }
        };
        Ok(Worker {
            version,
            started,
            child,
            control,
            image,
        })
    }

    async fn candidate(&self, replacing: Option<u64>) -> Result<Worker> {
        let image = match &self.staged {
            Some(path) => staged_image(path)?,
            None if replacing.is_none() => File::open("/proc/self/exe")?,
            None => File::open(&self.path)?,
        };
        self.start(Arc::new(image), replacing).await
    }

    // A broken guard channel must not force another process generation
    // while old sessions are still alive. Keep the supervisor's tables.
    async fn repair(&self, worker: &mut Worker) -> Result<()> {
        let (parent, child) = UnixStream::pair()?;
        self.guard.serve(parent);
        worker.control.write_u8(RECONNECT).await?;
        fd::send_guard(&worker.control, &child).await
    }

    async fn run(&self, grace: Duration) -> Result<()> {
        let mut upgrade = signal(SignalKind::user_defined2())?;
        let stop = crate::shutdown_signal()?;
        tokio::pin!(stop);
        let mut current = tokio::select! {
            _ = &mut stop => return Ok(()),
            initial = async {
                match self.candidate(None).await {
                    Err(_) if self.staged.is_some() => {
                        // An interrupted install can leave an incompatible staged image.
                        // A live USR2 never falls back behind the operator's back.
                        event("upgrade_fallback", 0, json!({"stage":"startup"}));
                        self.start(Arc::new(File::open("/proc/self/exe")?), None).await
                    }
                    result => result,
                }
            } => initial?,
        };
        let mut previous = None;
        let mut checkpoint = false;
        let mut heartbeat = tokio::time::Instant::now() + STALL;
        current.publish("upgrade_ready", false).await;
        'running: loop {
            tokio::select! {
                biased;
                _ = &mut stop => break,
                status = current.child.wait() => {
                    event("upgrade_worker_exited", 0, json!({"code":status?.code()}));
                    // Retry the pinned image with backoff. An invalid replacement
                    // on disk must not also kill sessions in a retiring worker.
                    let mut delay = 1;
                    loop {
                        let attempt = tokio::select! {
                            _ = &mut stop => break 'running,
                            result = async {
                                tokio::time::sleep(Duration::from_secs(delay)).await;
                                self.start(current.image.clone(), None).await
                            } => result,
                        };
                        if let Ok(worker) = attempt {
                            current = worker;
                            break;
                        }
                        event("upgrade_failed",0,json!({"stage":"recover"}));
                        delay = (delay * 2).min(30);
                    }
                    heartbeat = tokio::time::Instant::now() + STALL;
                    if !checkpoint {
                        current.publish("upgrade_publishing", previous.is_some()).await;
                    }
                    event("upgrade_recovered", 0, json!({"pid": current.child.id(), "version": current.version}));
                    continue;
                }
                progress = retirement(&mut previous, checkpoint) => {
                    let progress = progress?;
                    if checkpoint {
                        checkpoint = false;
                        heartbeat = tokio::time::Instant::now() + STALL;
                        current.publish("upgrade_complete", matches!(progress, Progress::Released)).await;
                    } else if matches!(progress, Progress::Exited(_)) {
                        let _ = current.control.write_u8(DRAINED).await;
                    }
                    if let Progress::Exited(clean) = progress {
                        previous = None;
                        event("upgrade_drained", 0, json!({"clean":clean}));
                    }
                    continue;
                }
                message = current.control.read_u8(), if !checkpoint => {
                    match message {
                        Ok(PULSE) => heartbeat = tokio::time::Instant::now() + STALL,
                        Ok(REPAIR) => {
                            if !matches!(timeout(ACK, self.repair(&mut current)).await, Ok(Ok(()))) {
                                event("replay_repair_failed", 0, json!({}));
                            }
                        }
                        _ => {
                            // Closure accompanies normal process exit.
                            tokio::select! {
                                _ = &mut stop => break,
                                status = current.child.wait() => { status?; }
                                _ = tokio::time::sleep(grace) => { let _ = current.child.start_kill(); }
                            }
                        }
                    }
                    continue;
                }
                _ = tokio::time::sleep_until(heartbeat), if !checkpoint => {
                    event("watchdog_restart", 0, json!({"reason":"stalled"}));
                    let _ = current.child.start_kill();
                    heartbeat = tokio::time::Instant::now() + STALL;
                    continue;
                }
                _ = upgrade.recv() => {
                    if previous.is_some() {
                        event("upgrade_busy", 0, json!({}));
                        continue;
                    }
                }
            };
            let next = tokio::select! {
                _ = &mut stop => break,
                // Cancel a stalled candidate if the current worker fails.
                _ = current.child.wait() => continue,
                result = self.candidate(Some(current.started)) => result,
            };
            let Ok(next) = next else {
                event("upgrade_failed", 0, json!({"stage":"prepare"}));
                continue;
            };
            let mut old = std::mem::replace(&mut current, next);
            event(
                "upgrade_switching",
                0,
                json!({"pid": current.child.id(), "version": current.version}),
            );
            let _ = old.control.write_u8(RETIRE).await;
            // Keep reaping and recovering the new worker even if the previous
            // process stalls halfway through its last blocking write.
            previous = Some(old);
            checkpoint = true;
        }
        tokio::join!(current.stop(grace), async {
            if let Some(old) = &mut previous {
                old.stop(grace).await;
            }
        });
        Ok(())
    }
}

pub(crate) async fn supervise(
    cfg: Config,
    effective_max: usize,
    stats_path: PathBuf,
) -> Result<()> {
    let (proxy, metrics) = crate::bind_sockets(&cfg).await?;
    let supervisor = Supervisor {
        path: env::current_exe()?,
        staged: env::var_os("MTEVIL_WORKER_PATH").map(PathBuf::from),
        proxy,
        metrics,
        contract: contract(&cfg),
        egress_stats: (cfg.role == Role::Egress).then_some(stats_path),
        guard: if cfg.role == Role::Egress {
            replay::Shared::egress(
                cfg.egress_nonce_cache_capacity.unwrap_or_else(|| {
                    crate::config::default_egress_nonce_cache_capacity(effective_max)
                }),
                cfg.egress_max_failed_per_ip,
            )
        } else {
            replay::Shared::new(cfg.replay_file)
        },
    };
    let result = supervisor
        .run(Duration::from_secs(cfg.drain_timeout_secs + 10))
        .await;
    if timeout(ACK, supervisor.guard.shutdown()).await.is_err() {
        event(
            "replay_flush_failed",
            0,
            json!({"reason":"shutdown_timeout"}),
        );
    }
    result
}

pub(crate) async fn activate(control: &mut UnixStream, v2: bool, started: u64) -> Result<()> {
    control.write_u8(READY).await?;
    if v2 {
        let version = crate::BUILD_VERSION.as_bytes();
        ensure!((1..=128).contains(&version.len()), "invalid version length");
        control.write_u8(version.len() as u8).await?;
        control.write_all(version).await?;
        control.write_u64(started).await?;
    }
    ensure!(control.read_u8().await? == ACTIVATE, "activation cancelled");
    Ok(())
}

pub(crate) async fn run_worker<S: Future<Output = Result<()>>, F: Future<Output = ()>>(
    mut control: UnixStream,
    v2: bool,
    counters: Arc<Counters>,
    start: impl FnOnce(Stop, Stop) -> S,
    shutdown: impl Future<Output = ()> + Send + 'static,
    publish: impl FnOnce(oneshot::Receiver<()>) -> F,
    metrics_stop: oneshot::Sender<()>,
) -> Result<()> {
    let (retire, retired) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let serving = start(
        Box::pin(async move {
            tokio::select! { _ = shutdown => {}, _ = stopped => {} }
        }),
        Box::pin(async move {
            let _ = retired.await;
        }),
    );
    tokio::pin!(serving);
    // Poll admission before confirming it. The old process continues serving
    // until the supervisor receives this acknowledgement.
    let first = tokio::select! {
        biased;
        result = &mut serving => return result,
        result = async {
            control.write_u8(SERVING).await?;
            control.read_u8().await
        } => result,
    };
    counters
        .retiring
        .store(matches!(first, Ok(OVERLAP)), Ordering::Release);
    if !matches!(first, Ok(PUBLISH | OVERLAP)) {
        let _ = stop.send(());
        return serving.await;
    }
    let (stats_stop, stats_stopped) = oneshot::channel();
    let stats = publish(stats_stopped);
    let command = tokio::select! {
        result = &mut serving => {
            let _ = stats_stop.send(());
            stats.await;
            return result;
        }
        command = async {
            // Polled alongside admission, even when all permits are taken.
            // A v1 supervisor only understands REPAIR and RELEASED.
            let mut pulse = tokio::time::interval(INTERVAL);
            pulse.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut retry = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    msg = control.read_u8() => match msg {
                        Ok(DRAINED) => counters.retiring.store(false, Ordering::Release),
                        Ok(RECONNECT) if v2 => {
                            let reconnect = async {
                                let replacement = fd::receive_guard(&control).await?;
                                replay::reconnect(replacement).await
                            };
                            if matches!(timeout(ACK, reconnect).await, Ok(Ok(()))) {
                                event("replay_repaired", 0, json!({}));
                            }
                        }
                        other => break other,
                    },
                    _ = pulse.tick(), if v2 => control.write_u8(PULSE).await?,
                    _ = async { replay::failed().await; tokio::time::sleep_until(retry).await; } => {
                        event("replay_channel_failed",0,json!({}));
                        control.write_u8(REPAIR).await?;
                        retry = tokio::time::Instant::now() + ACK;
                    }
                }
            }
        } => command,
    };
    let _ = metrics_stop.send(());
    let _ = stats_stop.send(());
    if !matches!(command, Ok(RETIRE)) {
        let _ = stop.send(());
        return tokio::join!(serving, stats).0;
    }
    let _ = retire.send(());
    {
        let release = async {
            stats.await;
            let _ = control.write_u8(RELEASED).await;
        };
        tokio::pin!(release);
        tokio::select! {
            biased;
            result = &mut serving => { release.await; return result; }
            _ = &mut release => {}
        }
    }
    tokio::select! {
        result = &mut serving => result,
        _ = control.read_u8() => { let _ = stop.send(()); serving.await }
    }
}
