//! Linux direct/edge hot upgrades. The supervisor owns the backlog and replay
//! table. The two private socket pairs are the only inherited IPC. Neither
//! worker depends on a control port, a pidfile, or a writable socket path.
mod fd;
pub(crate) mod replay;

use crate::{config::Role, serve, telemetry::event, Config, State};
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
    path::PathBuf,
    process::Stdio,
    sync::Arc,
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
const READY: u8 = b'R';
const ACTIVATE: u8 = b'A';
const SERVING: u8 = b'S';
const PUBLISH: u8 = b'P';
const RETIRE: u8 = b'D';
const RELEASED: u8 = b'F';
const STARTUP: Duration = Duration::from_secs(180);
const ACK: Duration = Duration::from_secs(5);

// The supervisor cannot retroactively change listener options or the location
// of its replay table. Validate the worker's *parsed* config, not just its path.
fn contract(cfg: &Config) -> [u8; 32] {
    let edge = cfg.role == Role::Edge || !cfg.egress_upstreams.is_empty();
    let mut hash = Sha256::new();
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
        replay::init_client(guard).await?;
        Ok::<_, anyhow::Error>((proxy, metrics, control))
    })
    .await
    .context("receiving inherited sockets")?
}

struct Supervisor {
    path: PathBuf,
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
}

impl Worker {
    async fn stop(&mut self, grace: Duration) {
        let _ = self.control.shutdown().await;
        if timeout(grace, self.child.wait()).await.is_err() {
            let _ = self.child.kill().await;
        }
    }

    async fn publish(&mut self, name: &str) {
        // A crash between SERVING and the old worker's final checkpoint
        // belongs to the child.wait() recovery path, never to supervisor exit.
        if self.control.write_u8(PUBLISH).await.is_ok() {
            event(name, 0, json!({"pid": self.child.id()}));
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
                Ok(REPAIR) => continue,
                _ => break,
            }
        }
    }
    Ok(Progress::Exited(old.child.wait().await?.success()))
}

impl Supervisor {
    async fn start(&self, image: Arc<File>) -> Result<Worker> {
        let (parent, child_control) = Socket::pair()?;
        let (guard, child_guard) = Socket::pair()?;
        let mut control = private_stream(parent)?;
        self.guard.serve(private_stream(guard)?);
        let mut child = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()))
            .arg0("mtevil")
            .arg("--hot-worker-v1")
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
            control.write_u8(ACTIVATE).await?;
            ensure!(
                timeout(ACK, control.read_u8()).await?? == SERVING,
                "worker not accepting"
            );
            ensure!(child.try_wait()?.is_none(), "worker exited during startup");
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("worker startup timeout")
        .and_then(|r| r);
        if let Err(err) = result {
            let _ = child.kill().await;
            return Err(err);
        }
        Ok(Worker {
            child,
            control,
            image,
        })
    }

    async fn candidate(&self) -> Result<Worker> {
        self.start(Arc::new(File::open(&self.path)?)).await
    }

    async fn run(&self, grace: Duration) -> Result<()> {
        let mut upgrade = signal(SignalKind::user_defined2())?;
        let stop = crate::shutdown_signal()?;
        tokio::pin!(stop);
        let mut current = tokio::select! {
            _ = &mut stop => return Ok(()),
            initial = self.start(Arc::new(File::open("/proc/self/exe")?)) => initial?,
        };
        let mut previous = None;
        let mut checkpoint = false;
        let mut retry_repair = false;
        current.publish("upgrade_ready").await;
        'running: loop {
            let repair = tokio::select! {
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
                                self.start(current.image.clone()).await
                            } => result,
                        };
                        if let Ok(worker) = attempt {
                            current = worker;
                            break;
                        }
                        event("upgrade_failed",0,json!({"stage":"recover"}));
                        delay = (delay * 2).min(30);
                    }
                    retry_repair = false;
                    if !checkpoint {
                        current.publish("upgrade_publishing").await;
                    }
                    event("upgrade_recovered", 0, json!({"pid": current.child.id()}));
                    continue;
                }
                progress = retirement(&mut previous, checkpoint) => {
                    let progress = progress?;
                    if checkpoint {
                        checkpoint = false;
                        current.publish("upgrade_complete").await;
                    }
                    if let Progress::Exited(clean) = progress {
                        previous = None;
                        event("upgrade_drained", 0, json!({"clean":clean}));
                    }
                    continue;
                }
                _ = tokio::time::sleep(Duration::from_secs(2)), if retry_repair => true,
                _ = upgrade.recv() => {
                    if previous.is_some() {
                        event("upgrade_busy", 0, json!({}));
                        continue;
                    }
                    false
                }
                message = current.control.read_u8(), if previous.is_none() => {
                    if !matches!(message,Ok(REPAIR)) {
                        // Closing the control channel is part of process exit.
                        tokio::select! { _ = &mut stop => break, status = current.child.wait() => { status?; } }
                        continue;
                    }
                    true
                }
            };
            let next = tokio::select! {
                _ = &mut stop => break,
                // Cancel a stalled candidate if the current worker fails.
                _ = current.child.wait() => continue,
                result = async {
                    if repair {
                        self.start(current.image.clone()).await
                    } else {
                        self.candidate().await
                    }
                } => result,
            };
            let Ok(next) = next else {
                retry_repair |= repair;
                event("upgrade_failed", 0, json!({"stage":"prepare"}));
                continue;
            };
            retry_repair = false;
            let mut old = std::mem::replace(&mut current, next);
            event("upgrade_switching", 0, json!({"pid": current.child.id()}));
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

pub(crate) async fn supervise(cfg: Config) -> Result<()> {
    let supervisor = Supervisor {
        path: env::current_exe()?,
        proxy: serve::bind_listener(cfg.listen, cfg.client_mss)?,
        metrics: match cfg.metrics_listen {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        },
        contract: contract(&cfg),
        guard: replay::Shared::new(cfg.replay_file),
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

pub(crate) async fn activate(control: &mut UnixStream) -> Result<()> {
    control.write_u8(READY).await?;
    ensure!(control.read_u8().await? == ACTIVATE, "activation cancelled");
    Ok(())
}

pub(crate) async fn run_worker<F: Future<Output = ()>>(
    mut control: UnixStream,
    listener: TcpListener,
    state: Arc<State>,
    max: usize,
    shutdown: impl Future<Output = ()>,
    publish: impl FnOnce(oneshot::Receiver<()>) -> F,
    metrics_stop: oneshot::Sender<()>,
) -> Result<()> {
    let (retire, retired) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let serving = serve::serve_until(
        listener,
        state,
        max,
        async {
            tokio::select! { _ = shutdown => {}, _ = stopped => {} }
        },
        async {
            let _ = retired.await;
        },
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
    if !matches!(first, Ok(PUBLISH)) {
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
            tokio::select! {
                msg = control.read_u8() => msg,
                _ = replay::failed() => {
                    event("replay_channel_failed",0,json!({}));
                    control.write_u8(REPAIR).await?;
                    control.read_u8().await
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
