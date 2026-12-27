//! Docker service supervision. The proxy uses stdin only as an inherited,
//! unnamed socket to its parent. CLI helpers never enter this code path.
//! Neither a listening TCP socket nor successful disk writes establish liveness.
use anyhow::{ensure, Context, Result};
use std::{
    env,
    future::Future,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream as Socket,
    },
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    process::Command,
    signal::unix::{signal, SignalKind},
    time::{sleep, sleep_until, Instant},
};

const CHANNEL: &str = "MTEVIL_WATCHDOG_STDIN";
const PULSE: u8 = 1;
const DRAIN: u8 = 2;
const INTERVAL: Duration = Duration::from_secs(2);
// Cover DNS can wait up to 120s before the initial ME configuration fetch.
const STARTUP: Duration = Duration::from_secs(180);
const STALL: Duration = Duration::from_secs(20);
// A frozen child cannot acknowledge shutdown. Stay within Compose's 10s grace.
// Once acknowledged, allow the full configured drain (maximum 300s) and cleanup.
const STOP_ACK: Duration = Duration::from_secs(8);
const DRAIN_LIMIT: Duration = Duration::from_secs(310);

fn signals() -> io::Result<impl Future<Output = ()>> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {},
            _ = interrupt.recv() => {},
        }
    })
}

/// The accept loop already polls this future, including while out of permits.
/// No per-connection probes, stats writer, or separate heartbeat thread.
pub(crate) fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    let stop = signals()?;
    let control = if env::var_os(CHANNEL).is_some_and(|s| s == "1") {
        let socket = Socket::from(io::stdin().as_fd().try_clone_to_owned()?);
        socket.set_nonblocking(true)?;
        Some(UnixStream::from_std(socket)?)
    } else {
        None
    };
    Ok(async move {
        match control {
            Some(channel) => worker_stop(channel, stop).await,
            None => stop.await,
        }
    })
}

async fn worker_stop(mut channel: UnixStream, stop: impl Future<Output = ()>) {
    tokio::select! {
        _ = stop => {},
        _ = heartbeat(&mut channel) => {},
    }
    // A stopped supervisor must not block a direct signal to the worker.
    let _ = tokio::time::timeout(INTERVAL, channel.write_u8(DRAIN)).await;
}

async fn heartbeat(channel: &mut UnixStream) -> io::Result<()> {
    loop {
        channel.write_u8(PULSE).await?;
        tokio::select! {
            // EOF on a parent shutdown or death starts normal admission drain.
            _ = channel.read_u8() => return Ok(()),
            _ = sleep(INTERVAL) => {},
        }
    }
}

pub(crate) fn supervise() -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> Result<()> {
    let stop = signals()?;
    tokio::pin!(stop);
    let mut delay = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        let Some(reason) = monitor(&mut stop).await? else {
            return Ok(());
        };
        if started.elapsed() >= Duration::from_secs(60) {
            delay = Duration::from_secs(1);
        }
        crate::telemetry::event(
            "watchdog_restart",
            0,
            serde_json::json!({"reason":reason, "delay_secs":delay.as_secs()}),
        );
        tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            _ = sleep(delay) => {},
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

// One generation at a time. Never start the replacement before reaping the old one.
async fn monitor(stop: &mut (impl Future<Output = ()> + Unpin)) -> Result<Option<&'static str>> {
    let (parent, worker) = Socket::pair()?;
    parent.set_nonblocking(true)?;
    let mut channel = UnixStream::from_std(parent)?;
    // Keep serving the running image even if a concurrent upgrade replaces its
    // pathname. A Linux current_exe() path can end in " (deleted)" after rename.
    #[cfg(target_os = "linux")]
    let executable = "/proc/self/exe";
    #[cfg(not(target_os = "linux"))]
    let executable = env::current_exe()?;
    let mut child = Command::new(executable)
        .arg0("mtevil")
        .args(env::args_os().skip(1).filter(|arg| arg != "--supervise"))
        .env(CHANNEL, "1")
        .stdin(Stdio::from(OwnedFd::from(worker)))
        .kill_on_drop(true)
        .spawn()
        .context("starting proxy worker")?;
    let mut deadline = Instant::now() + STARTUP;
    let mut running = false;
    let mut connected = true;
    let mut stopping = false;
    loop {
        tokio::select! {
            biased;
            _ = &mut *stop, if !stopping => {
                stopping = true;
                deadline = Instant::now() + STOP_ACK;
                let _ = channel.shutdown().await;
            }
            result = child.wait() => {
                let status = result?;
                if status.success() || stopping {
                    return Ok(None);
                }
                // Startup/configuration errors must be visible to the installer.
                ensure!(running || status.code().is_none(), "proxy failed to start: {status}");
                return Ok(Some("worker_exit"));
            }
            msg = channel.read_u8(), if connected => match msg {
                Ok(PULSE) if !stopping => {
                    running = true;
                    deadline = Instant::now() + STALL;
                }
                Ok(DRAIN) => {
                    stopping = true;
                    deadline = Instant::now() + DRAIN_LIMIT;
                }
                Ok(_) => {},
                // An exiting process closes its descriptors before wait() completes.
                Err(_) => connected = false,
            },
            _ = sleep_until(deadline) => {
                child.kill().await?;
                if stopping {
                    crate::telemetry::event("watchdog_forced_stop", 0, serde_json::json!({}));
                    return Ok(None);
                }
                return Ok(Some(if running { "heartbeat_timeout" } else { "startup_timeout" }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test(start_paused = true)]
    async fn live_worker_keeps_pulsing_until_parent_requests_drain() -> Result<()> {
        let (mut parent, child) = UnixStream::pair()?;
        let worker = tokio::spawn(worker_stop(child, std::future::pending()));
        for _ in 0..12 {
            assert_eq!(timeout(STALL, parent.read_u8()).await??, PULSE);
        }
        parent.shutdown().await?;
        assert_eq!(timeout(STOP_ACK, parent.read_u8()).await??, DRAIN);
        timeout(STOP_ACK, worker).await??;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn direct_signal_also_announces_drain_before_closing_channel() -> Result<()> {
        let (mut parent, child) = UnixStream::pair()?;
        let (stop, signal) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(worker_stop(child, async {
            let _ = signal.await;
        }));
        assert_eq!(timeout(STALL, parent.read_u8()).await??, PULSE);
        ensure!(stop.send(()).is_ok());
        assert_eq!(timeout(STOP_ACK, parent.read_u8()).await??, DRAIN);
        timeout(STOP_ACK, worker).await??;
        Ok(())
    }
}
