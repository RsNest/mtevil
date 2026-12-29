#![cfg(target_os = "linux")]

use aes::cipher::KeyIvInit;
use anyhow::{ensure, Context, Result};
use mtevil_proto::{build_client_init, crypt, AesCtr};
use serde_json::{json, Value};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

const IMAGE: &str = env!("CARGO_BIN_EXE_mtevil");
const LIMIT: Duration = Duration::from_secs(10);
const SECRET: [u8; 16] = [0x45; 16];

struct Sandbox(PathBuf);

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Sandbox {
    fn new() -> Result<Self> {
        let dir =
            std::env::temp_dir().join(format!("mtevil-upgrade-{:016x}", rand::random::<u64>()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }

    fn install(&self, image: &str) -> Result<u64> {
        let next = self.0.join("next");
        fs::copy(image, &next)?;
        let inode = next.metadata()?.ino();
        fs::rename(next, self.0.join("mtevil"))?;
        Ok(inode)
    }

    async fn event(&self, name: &str, index: usize) -> Result<Value> {
        let log = self.0.join("events");
        timeout(LIMIT, async {
            loop {
                // A failed candidate can also print ordinary CLI diagnostics.
                let text = fs::read_to_string(&log)?;
                if let Some(record) = text
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .filter(|record| record["event"] == name)
                    .nth(index)
                {
                    return Ok(record["details"].clone());
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .with_context(|| format!("missing {name} #{index}: {:?}", fs::read_to_string(log)))?
    }
}

// Keep the test's processes in their own group. If an assertion fails while
// a worker is stopped it cannot observe EOF from the supervisor by itself.
struct Supervisor(Child);

impl Drop for Supervisor {
    fn drop(&mut self) {
        if let Some(pid) = self.0.id() {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", "--", &format!("-{pid}")])
                .status();
        }
    }
}

impl Supervisor {
    async fn signal(&self, name: &str, target: Option<u32>) -> Result<()> {
        let pid = self.0.id().context("supervisor exited")?;
        if let Some(worker) = target {
            let status = fs::read_to_string(format!("/proc/{worker}/status"))?;
            ensure!(
                status.lines().any(|line| line == format!("PPid:\t{pid}")),
                "expected our supervisor's worker"
            );
        }
        ensure!(Command::new("kill")
            .arg(name)
            .arg(target.unwrap_or(pid).to_string())
            .status()
            .await?
            .success());
        Ok(())
    }
}

// Check the actual kernel socket, not just its TCP port. For established
// connections check the server side so the accepting process is unambiguous.
fn socket_inode(port: u16, peer: Option<u16>) -> Result<String> {
    let ip = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let local = format!("{ip:08X}:{port:04X}");
    let remote = peer.map_or_else(
        || "00000000:0000".to_string(),
        |p| format!("{ip:08X}:{p:04X}"),
    );
    let state = if peer.is_some() { "01" } else { "0A" };
    fs::read_to_string("/proc/net/tcp")?
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let inode = fields.get(9)?;
            (fields.get(1..4)? == [local.as_str(), remote.as_str(), state])
                .then(|| format!("socket:[{inode}]"))
        })
        .context("missing TCP socket")
}

fn worker(event: &Value, executable: u64, sockets: &[&str]) -> Result<u32> {
    let pid = u32::try_from(event["pid"].as_u64().context("missing worker pid")?)?;
    assert_eq!(fs::metadata(format!("/proc/{pid}/exe"))?.ino(), executable);
    let links: Vec<_> = fs::read_dir(format!("/proc/{pid}/fd"))?
        .filter_map(|f| fs::read_link(f.ok()?.path()).ok())
        .collect();
    for socket in sockets {
        ensure!(
            links
                .iter()
                .any(|link| link == std::path::Path::new(socket)),
            "worker {pid} lacks {socket}"
        );
    }
    Ok(pid)
}

// A real authenticated Direct session with both TCP endpoints in this test.
// Keep the streams and all four cipher offsets alive across the upgrade.
struct Session {
    client: TcpStream,
    upstream: TcpStream,
    init: [u8; 64],
    send: AesCtr,
    receive: AesCtr,
    decode: AesCtr,
    encode: AesCtr,
}

impl Session {
    async fn open(proxy: SocketAddr, dc: &TcpListener) -> Result<Self> {
        let mut client = TcpStream::connect(proxy).await?;
        let (mut init, send, receive) = build_client_init(&SECRET, 2)?;
        init[0] = 0x11; // Never look like the start of a TLS record.
        client.write_all(&init).await?;
        let (mut upstream, _) = dc.accept().await?;
        let mut header = [0; 64];
        upstream.read_exact(&mut header).await?;
        let mut decode = AesCtr::new_from_slices(&header[8..40], &header[40..56])?;
        header[8..56].reverse();
        let encode = AesCtr::new_from_slices(&header[8..40], &header[40..56])?;
        crypt(&mut decode, &mut header);
        Ok(Self {
            client,
            upstream,
            init,
            send,
            receive,
            decode,
            encode,
        })
    }

    async fn exchange(&mut self, marker: u8) -> Result<()> {
        let mut request = [marker; 32];
        crypt(&mut self.send, &mut request);
        self.client.write_all(&request).await?;
        let mut data = [0; 32];
        self.upstream.read_exact(&mut data).await?;
        crypt(&mut self.decode, &mut data);
        assert_eq!(data, [marker; 32]);
        data[0] ^= 0xff;
        crypt(&mut self.encode, &mut data);
        self.upstream.write_all(&data).await?;
        self.client.read_exact(&mut data).await?;
        crypt(&mut self.receive, &mut data);
        assert_eq!(data[0], !marker);
        assert_eq!(data[1..], [marker; 31]);
        Ok(())
    }
}

#[tokio::test]
async fn hot_upgrade_preserves_listeners_and_relays_through_failures_and_success() -> Result<()> {
    let root = Sandbox::new()?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let metrics_port = TcpListener::bind("127.0.0.1:0").await?;
    let metrics = metrics_port.local_addr()?;
    let config = root.0.join("config.json");
    let settings = json!({
        "role": "direct", "listen": "127.0.0.1:0", "metrics_listen": metrics,
        "dc": [format!("2={}", dc.local_addr()?)], "dc_probe_interval_secs": 0,
        "sni": "example.org", "cover": "127.0.0.1:1", "fake_tls_cert_bytes": 4096,
        "enable_dd": true, "secret_file": "key", "replay_file": "replay",
        "drain_timeout_secs": 1,
    });
    let original = settings.to_string();
    fs::write(&config, &original)?;
    fs::write(root.0.join("key"), hex::encode(SECRET))?;
    let initial = root.install(IMAGE)?;
    drop(metrics_port);
    let mut parent = Supervisor(
        Command::new(root.0.join("mtevil"))
            .args(["--hot-upgrade", "--config"])
            .arg(&config)
            .env("TOKIO_WORKER_THREADS", "2")
            .env("MTEVIL_STATS_FILE", root.0.join("stats.json"))
            .stderr(fs::File::create(root.0.join("events"))?)
            .process_group(0)
            .kill_on_drop(true)
            .spawn()?,
    );
    let ready = root.event("upgrade_ready", 0).await?;
    let proxy: SocketAddr = root.event("startup", 0).await?["listen"]
        .as_str()
        .context("missing listen address")?
        .parse()?;
    let tcp = socket_inode(proxy.port(), None)?;
    let http = socket_inode(metrics.port(), None)?;
    let first = worker(&ready, initial, &[&tcp, &http])?;
    let mut old = timeout(LIMIT, Session::open(proxy, &dc)).await??;
    timeout(LIMIT, old.exchange(1)).await??;

    // An incompatible executable exits before the handshake. A malformed
    // config or changed listener must also fail without retiring this worker.
    let mut changed = settings;
    changed["listen"] = json!("127.0.0.2:0");
    let cases = [
        ("/bin/false", original.clone()),
        (IMAGE, "{}".to_string()),
        (IMAGE, changed.to_string()),
    ];
    for (index, (image, candidate)) in cases.into_iter().enumerate() {
        root.install(image)?;
        fs::write(&config, candidate)?;
        parent.signal("-USR2", None).await?;
        root.event("upgrade_failed", index).await?;
        timeout(LIMIT, old.exchange(2)).await??;
        let mut probe = timeout(LIMIT, Session::open(proxy, &dc)).await??;
        timeout(LIMIT, probe.exchange(3)).await??;
        let accepted = socket_inode(proxy.port(), Some(probe.client.local_addr()?.port()))?;
        worker(&ready, initial, &[&tcp, &http, &accepted])?;
    }

    fs::write(&config, original)?;
    let replacement = root.0.join("mtevil").metadata()?.ino();
    assert_ne!(replacement, initial);
    parent.signal("-USR2", None).await?;
    let switched = root.event("upgrade_complete", 0).await?;
    let mut new = timeout(LIMIT, Session::open(proxy, &dc)).await??;
    timeout(LIMIT, new.exchange(4)).await??;
    let accepted = socket_inode(proxy.port(), Some(new.client.local_addr()?.port()))?;
    let second = worker(&switched, replacement, &[&tcp, &http, &accepted])?;
    assert_ne!(first, second);

    timeout(LIMIT, async {
        let mut stream = TcpStream::connect(metrics).await?;
        stream.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        ensure!(response.starts_with("HTTP/1.1 200 OK"));
        Ok::<_, anyhow::Error>(())
    })
    .await??;

    let mut replay = TcpStream::connect(proxy).await?;
    replay.write_all(&old.init).await?;
    assert_eq!(timeout(LIMIT, replay.read(&mut [0])).await??, 0);
    parent.signal("-USR2", None).await?;
    root.event("upgrade_busy", 0).await?;
    // Even after the normal stop deadline the old session must still pass traffic.
    sleep(Duration::from_millis(1100)).await;
    timeout(LIMIT, old.exchange(5)).await??;
    drop(old);
    root.event("upgrade_drained", 0).await?;
    ensure!(!std::path::Path::new(&format!("/proc/{first}")).exists());

    // Stall the statistics writer handoff, then crash its replacement. New
    // sessions must work again even before the old writer can acknowledge.
    parent.signal("-STOP", Some(second)).await?;
    timeout(LIMIT, async {
        while !fs::read_to_string(format!("/proc/{second}/status"))?
            .lines()
            .any(|line| line.starts_with("State:\tT"))
        {
            sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    parent.signal("-USR2", None).await?;
    let pending = root.event("upgrade_switching", 1).await?;
    let failed = worker(&pending, replacement, &[&tcp, &http])?;
    assert_ne!(failed, second);
    parent.signal("-KILL", Some(failed)).await?;
    let recovered = root.event("upgrade_recovered", 0).await?;
    let mut probe = timeout(LIMIT, Session::open(proxy, &dc)).await??;
    timeout(LIMIT, probe.exchange(7)).await??;
    let accepted = socket_inode(proxy.port(), Some(probe.client.local_addr()?.port()))?;
    let third = worker(&recovered, replacement, &[&tcp, &http, &accepted])?;
    assert_ne!(third, failed);
    ensure!(!std::path::Path::new(&format!("/proc/{failed}")).exists());
    parent.signal("-CONT", Some(second)).await?;
    let switched = root.event("upgrade_complete", 1).await?;
    assert_eq!(worker(&switched, replacement, &[&tcp, &http])?, third);
    timeout(LIMIT, probe.exchange(8)).await??;
    drop(probe);
    timeout(LIMIT, new.exchange(6)).await??;
    drop(new);
    root.event("upgrade_drained", 1).await?;
    ensure!(!std::path::Path::new(&format!("/proc/{second}")).exists());
    parent.signal("-TERM", None).await?;
    ensure!(timeout(LIMIT, parent.0.wait()).await??.success());
    ensure!(!std::path::Path::new(&format!("/proc/{third}")).exists());
    Ok(())
}
