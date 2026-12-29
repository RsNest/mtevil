#![cfg(target_os = "linux")]

use aes::cipher::KeyIvInit;
use anyhow::{ensure, Context, Result};
use mtevil_proto::{build_client_init, crypt, AesCtr};
use serde_json::{json, Value};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout},
};

// Do not fork another sandbox while one test is writing an executable or
// reserving a fixed metrics port. Sessions inside each test run concurrently.
static SANDBOX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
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
        self.install_as(image, "mtevil")
    }

    fn install_as(&self, image: &str, name: &str) -> Result<u64> {
        let next = self.0.join("next");
        fs::copy(image, &next)?;
        fs::set_permissions(&next, fs::Permissions::from_mode(0o755))?;
        let inode = next.metadata()?.ino();
        fs::rename(next, self.0.join(name))?;
        Ok(inode)
    }

    fn spawn(&self, staged: Option<&str>) -> Result<Supervisor> {
        let mut command = Command::new(self.0.join("mtevil"));
        command.env_remove("MTEVIL_WORKER_PATH");
        if let Some(name) = staged {
            command.env("MTEVIL_WORKER_PATH", self.0.join(name));
        }
        Ok(Supervisor(
            command
                .args(["--hot-upgrade", "--config"])
                .arg(self.0.join("config.json"))
                .env("TOKIO_WORKER_THREADS", "2")
                .env("MTEVIL_STATS_FILE", self.0.join("stats.json"))
                .stderr(fs::File::create(self.0.join("events"))?)
                .process_group(0)
                .kill_on_drop(true)
                .spawn()?,
        ))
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
        .with_context(|| {
            let events = fs::read_to_string(log).map(|text| {
                text.lines()
                    .filter(|line| !line.contains("\"event\":\"session_"))
                    .take(32)
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            format!("missing {name} #{index}: {events:?}")
        })?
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

// A real authenticated DD session with both TCP endpoints in this test.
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
        Self::open_dc(proxy, dc, 2).await
    }

    async fn open_dc(proxy: SocketAddr, dc: &TcpListener, id: i16) -> Result<Self> {
        let mut client = TcpStream::connect(proxy).await?;
        client.set_nodelay(true)?;
        let (mut init, send, receive) = build_client_init(&SECRET, id)?;
        init[0] = 0x11; // Never look like the start of a TLS record.
        client.write_all(&init).await?;
        let (mut upstream, _) = dc.accept().await?;
        upstream.set_nodelay(true)?;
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
        self.transfer([marker; 32]).await
    }

    async fn transfer<const N: usize>(&mut self, mut expected: [u8; N]) -> Result<()> {
        let mut request = expected;
        crypt(&mut self.send, &mut request);
        self.client.write_all(&request).await?;
        let mut data = [0; N];
        self.upstream.read_exact(&mut data).await?;
        crypt(&mut self.decode, &mut data);
        ensure!(data == expected, "request corrupted");
        expected[0] ^= 0xff;
        data[0] ^= 0xff;
        crypt(&mut self.encode, &mut data);
        self.upstream.write_all(&data).await?;
        self.client.read_exact(&mut data).await?;
        crypt(&mut self.receive, &mut data);
        ensure!(data == expected, "response corrupted");
        Ok(())
    }

    async fn relay_under_load(
        mut self,
        slot: usize,
        stop: Arc<AtomicBool>,
        completed: Arc<AtomicU64>,
        warm: mpsc::Sender<()>,
    ) -> Result<(u64, Duration)> {
        let mut warm = Some(warm);
        let mut round = 0u64;
        let mut longest = Duration::ZERO;
        let mut frame = [0; PAYLOAD];
        frame[..8].copy_from_slice(&(slot as u64).to_le_bytes());
        loop {
            // Every task must complete a fresh round trip after the switch.
            let last = stop.load(Ordering::Relaxed);
            frame[8..16].copy_from_slice(&round.to_le_bytes());
            let sent = Instant::now();
            timeout(LIMIT, self.transfer(frame))
                .await
                .with_context(|| format!("session {slot} stalled at round {round}"))?
                .with_context(|| format!("session {slot} failed at round {round}"))?;
            longest = longest.max(sent.elapsed());
            completed.fetch_add(1, Ordering::Relaxed);
            round += 1;
            if let Some(tx) = warm.take() {
                tx.send(()).await?;
            }
            if last {
                return Ok((round, longest));
            }
        }
    }
}

#[tokio::test]
async fn hot_upgrade_preserves_listeners_and_relays_through_failures_and_success() -> Result<()> {
    let _exclusive = SANDBOX.lock().await;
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
    let mut parent = root.spawn(None)?;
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

struct LoadNode {
    parent: Supervisor,
    root: Sandbox,
    listen: SocketAddr,
    listener: String,
    replacement: u64,
    first: u32,
}

impl LoadNode {
    async fn start(settings: Value) -> Result<Self> {
        let root = Sandbox::new()?;
        fs::write(root.0.join("config.json"), settings.to_string())?;
        fs::write(root.0.join("key"), hex::encode(SECRET))?;
        fs::write(root.0.join("token"), hex::encode([0x5a; 16]))?;
        let image = root.install(IMAGE)?;
        // Exercise the Docker worker path on egress, native replacement elsewhere.
        let staged = (settings["role"] == "egress").then_some("worker");
        let parent = root.spawn(staged)?;
        let ready = root.event("upgrade_ready", 0).await?;
        let startup = root.event("startup", 0).await?;
        let listen: SocketAddr = startup["listen"]
            .as_str()
            .context("missing listen")?
            .parse()?;
        ensure!(startup["role"] == settings["role"]);
        ensure!(
            startup["effective_max_connections"] == settings["max_connections"],
            "raise ulimit -n for the requested session count"
        );
        let listener = socket_inode(listen.port(), None)?;
        let first = worker(&ready, image, &[&listener])?;
        // Stage a distinct inode exactly as an atomic binary update would.
        let replacement = root.install_as(IMAGE, staged.unwrap_or("mtevil"))?;
        ensure!(replacement != image);
        Ok(Self {
            parent,
            root,
            listen,
            listener,
            replacement,
            first,
        })
    }

    fn check_replacement(&self, switched: &Value, socket: &str) -> Result<u32> {
        let second = worker(switched, self.replacement, &[&self.listener, socket])?;
        ensure!(self.first != second);
        Ok(second)
    }

    async fn check_stats(&self, retiring: bool) -> Result<()> {
        let path = self.root.0.join("stats.json");
        timeout(LIMIT, async {
            loop {
                if path.try_exists()? {
                    let stats: Value = serde_json::from_slice(&fs::read(&path)?)?;
                    if stats["retiring"] == retiring {
                        ensure!(stats["forced_close"] == 0);
                        if stats["role"] == "egress" {
                            // During overlap the published count must be unknown.
                            // Once the old process exits our new probe stays open.
                            let active = stats
                                .get("active_relays")
                                .context("missing active_relays")?;
                            if retiring {
                                ensure!(active.is_null());
                            } else {
                                ensure!(active.as_u64().is_some_and(|n| n > 0));
                            }
                        }
                        return Ok(());
                    }
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .with_context(|| format!("missing stats retiring={retiring}"))?
    }

    async fn check_retired(&self, count: usize) -> Result<()> {
        let retiring = self.root.event("upgrade_retiring", 0).await?;
        ensure!(
            retiring["sessions"]
                .as_u64()
                .context("missing session count")?
                >= count as u64
        );
        let drained = self.root.event("upgrade_drained", 0).await?;
        ensure!(drained["clean"] == true, "unclean retirement");
        ensure!(!std::path::Path::new(&format!("/proc/{}", self.first)).exists());
        Ok(())
    }

    async fn finish(mut self) -> Result<()> {
        self.parent.signal("-TERM", None).await?;
        ensure!(timeout(LIMIT, self.parent.0.wait()).await??.success());
        Ok(())
    }
}

const PAYLOAD: usize = 1024;

async fn load_path(count: usize, via_egress: bool, hold: Duration) -> Result<()> {
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    // Keep the edge's background DC2 probes separate from the test streams.
    let probes = TcpListener::bind("127.0.0.1:0").await?;
    let mut settings = json!({
        "role": "direct", "listen": "127.0.0.1:0", "max_connections": count + 16,
        "dc": [format!("3={}", dc.local_addr()?), format!("2={}", probes.local_addr()?)],
        "dc_probe_interval_secs": 0, "dc_media_override": [], "drain_timeout_secs": 1,
        "sni": "example.org", "cover": "127.0.0.1:1", "fake_tls_cert_bytes": 4096,
        "enable_dd": true, "secret_file": "key", "replay_file": "replay"
    });
    let egress = if via_egress {
        let node = LoadNode::start(json!({
            "role": "egress", "listen": "127.0.0.1:0", "max_connections": count + 16,
            "dc": settings["dc"], "dc_probe_interval_secs": 0, "dc_media_override": [],
            "drain_timeout_secs": 1, "egress_token_file": "token", "egress_accept_legacy": false
        }))
        .await?;
        settings["role"] = json!("edge");
        settings["dc"] = json!([]);
        settings["egress_upstreams"] = json!([node.listen]);
        settings["egress_token_file"] = json!("token");
        settings["egress_use_mtv3"] = json!(true);
        settings["egress_probe_interval_secs"] = json!(3600);
        Some(node)
    } else {
        None
    };
    // Close the DC side of a successful health check, otherwise its old
    // egress relay would remain half open for the entire idle timeout.
    let mut health_checks = JoinSet::new();
    health_checks.spawn(async move {
        while let Ok((mut stream, _)) = probes.accept().await {
            let _ = stream.read_exact(&mut [0; 64]).await;
        }
    });
    let front = LoadNode::start(settings).await?;
    let mut sessions = Vec::with_capacity(count);
    for slot in 0..count {
        let session = timeout(LIMIT, Session::open_dc(front.listen, &dc, 3))
            .await
            .with_context(|| format!("opening session {slot}"))??;
        sessions.push(session);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let completed = Arc::new(AtomicU64::new(0));
    let (warm, mut ready) = mpsc::channel(count);
    let mut tasks = JoinSet::new();
    let started = Instant::now();
    for (slot, session) in sessions.into_iter().enumerate() {
        tasks.spawn(session.relay_under_load(slot, stop.clone(), completed.clone(), warm.clone()));
    }
    drop(warm);
    for _ in 0..count {
        timeout(LIMIT, ready.recv())
            .await?
            .context("warmup failed")?;
    }
    let before = completed.load(Ordering::Relaxed);
    let switching = Instant::now();
    if let Some(node) = &egress {
        node.parent.signal("-USR2", None).await?;
    }
    front.parent.signal("-USR2", None).await?;
    // Keep dialing throughout the handoff, without retrying a failed connect.
    let done = AtomicBool::new(false);
    let switched = async {
        let front_event = front.root.event("upgrade_complete", 0).await?;
        let egress_event = if let Some(node) = &egress {
            Some(node.root.event("upgrade_complete", 0).await?)
        } else {
            None
        };
        let handoff = switching.elapsed();
        let during = completed.load(Ordering::Relaxed) - before;
        done.store(true, Ordering::Relaxed);
        Ok::<_, anyhow::Error>((front_event, egress_event, handoff, during))
    };
    let dialing = async {
        let mut dials = 0;
        loop {
            let mut probe = timeout(LIMIT, Session::open_dc(front.listen, &dc, 3)).await??;
            timeout(LIMIT, probe.exchange(0)).await??;
            dials += 1;
            if done.load(Ordering::Relaxed) {
                return Ok::<_, anyhow::Error>(dials);
            }
        }
    };
    let ((front_event, egress_event, handoff, during), dials) =
        tokio::try_join!(switched, dialing)?;
    ensure!(during > 0, "no traffic during handoff");

    let mut probe = timeout(LIMIT, Session::open_dc(front.listen, &dc, 3)).await??;
    timeout(LIMIT, probe.exchange(1)).await??;
    let accepted = socket_inode(front.listen.port(), Some(probe.client.local_addr()?.port()))?;
    let new_front = front.check_replacement(&front_event, &accepted)?;
    let egress_pids = if let Some(node) = &egress {
        let outbound = socket_inode(
            probe.upstream.peer_addr()?.port(),
            Some(dc.local_addr()?.port()),
        )?;
        let new_egress =
            node.check_replacement(&egress_event.context("missing egress handoff")?, &outbound)?;
        Some([node.first, new_egress])
    } else {
        None
    };
    // Outlive drain_timeout_secs. Only the test can close these sessions.
    sleep(hold).await;
    for node in std::iter::once(&front).chain(&egress) {
        node.check_stats(true).await?;
    }
    stop.store(true, Ordering::Relaxed);
    let mut rounds = 0;
    let mut max_rtt = Duration::ZERO;
    while let Some(task) = tasks.join_next().await {
        let (n, longest) = task??;
        rounds += n;
        max_rtt = max_rtt.max(longest);
    }
    let elapsed = started.elapsed();
    for node in std::iter::once(&front).chain(&egress) {
        node.check_retired(count).await?;
        node.check_stats(false).await?;
    }
    timeout(LIMIT, probe.exchange(2)).await??;
    drop(probe);
    eprintln!(
        "{}",
        json!({
            "path": if via_egress { "edge-egress" } else { "direct" },
            "front_pids": [front.first, new_front], "egress_pids": egress_pids,
            "sessions": count, "handoff_dials": dials,
            "round_trips": rounds, "during_handoff": during,
            "verified_bytes_each_way": rounds * PAYLOAD as u64,
            "elapsed_ms": elapsed.as_millis(), "max_rtt_us": max_rtt.as_micros(),
            "handoff_ms": handoff.as_millis(),
        })
    );
    for node in std::iter::once(front).chain(egress) {
        node.finish().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_upgrade_under_load() -> Result<()> {
    let _exclusive = SANDBOX.lock().await;
    let count = std::env::var("MTEVIL_HOT_SESSIONS").map_or(Ok(64), |s| s.parse::<usize>())?;
    ensure!(
        (64..=2048).contains(&count),
        "MTEVIL_HOT_SESSIONS must be 64..=2048"
    );
    let hold_ms = std::env::var("MTEVIL_HOT_HOLD_MS").map_or(Ok(1100), |s| s.parse::<u64>())?;
    ensure!(
        (1100..=60_000).contains(&hold_ms),
        "MTEVIL_HOT_HOLD_MS must be 1100..=60000"
    );
    let hold = Duration::from_millis(hold_ms);
    for via_egress in [false, true] {
        timeout(
            Duration::from_secs(90) + hold,
            load_path(count, via_egress, hold),
        )
        .await??;
    }
    Ok(())
}

async fn ping(address: SocketAddr, packet: &[u8]) -> Result<bool> {
    timeout(LIMIT, async {
        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(packet).await?;
        match stream.read_u8().await {
            Ok(0) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                Ok(false)
            }
            other => anyhow::bail!("unexpected health response {other:?}"),
        }
    })
    .await?
}

#[tokio::test]
async fn egress_protects_live_drain_and_auth_across_generations() -> Result<()> {
    let _exclusive = SANDBOX.lock().await;
    let node = LoadNode::start(json!({
        "role": "egress", "listen": "127.0.0.1:0", "max_connections": 80,
        "dc": ["2=127.0.0.1:1"], "dc_probe_interval_secs": 0, "dc_media_override": [],
        "egress_token_file": "token", "egress_accept_legacy": false, "egress_max_failed_per_ip": 2
    }))
    .await?;
    let stats = node.root.0.join("stats.json");
    timeout(LIMIT, async {
        while !stats.exists() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    let snapshot: Value = serde_json::from_slice(&fs::read(stats)?)?;
    let marker = node
        .root
        .0
        .join(format!("drain-{}", snapshot["started_unix_ms"]));
    fs::create_dir(&marker)?;
    node.parent.signal("-USR2", None).await?;
    ensure!(node.root.event("upgrade_failed", 0).await?["stage"] == "prepare");
    fs::remove_dir(marker)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let preface =
        |n| mtevil_proto::build_egress_preface_v3(&[0x5a; 16], 0, now, &[n; 16], &[0; 64]);
    let first = preface(1)?;
    ensure!(ping(node.listen, &first).await?);
    ensure!(!ping(node.listen, &first).await?);
    node.parent.signal("-USR2", None).await?;
    node.root.event("upgrade_complete", 0).await?;
    node.root.event("upgrade_drained", 0).await?;
    ensure!(ping(node.listen, &preface(2)?).await?);
    ensure!(!ping(node.listen, &first).await?, "nonce accepted twice");
    ensure!(
        !ping(node.listen, &preface(3)?).await?,
        "IP failure limit reset"
    );
    node.finish().await
}

#[tokio::test]
async fn interrupted_staging_falls_back_only_at_boot() -> Result<()> {
    let _exclusive = SANDBOX.lock().await;
    let root = Sandbox::new()?;
    let image = root.install(IMAGE)?;
    fs::write(
        root.0.join("config.json"),
        json!({
            "role":"egress","listen":"127.0.0.1:0","egress_token_file":"token",
            "dc":["2=127.0.0.1:1"],"dc_probe_interval_secs":0
        })
        .to_string(),
    )?;
    fs::write(root.0.join("token"), hex::encode([0x5a; 16]))?;
    std::os::unix::fs::symlink(root.0.join("mtevil"), root.0.join("worker"))?;
    let mut parent = root.spawn(Some("worker"))?;
    root.event("upgrade_fallback", 0).await?;
    let running = worker(&root.event("upgrade_ready", 0).await?, image, &[])?;
    parent.signal("-USR2", None).await?;
    root.event("upgrade_failed", 0).await?;
    ensure!(fs::metadata(format!("/proc/{running}/exe"))?.ino() == image);
    parent.signal("-TERM", None).await?;
    ensure!(timeout(LIMIT, parent.0.wait()).await??.success());
    Ok(())
}
