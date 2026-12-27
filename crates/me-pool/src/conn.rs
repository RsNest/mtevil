use crate::crypto::{derive_me_aes_key_iv, KdfPurpose, MeCbcDecryptor, MeCbcEncryptor};
use crate::wire::{
    decode_rpc_frame, encode_close_ext, encode_handshake, encode_nonce, encode_ping, encode_pong,
    encode_proxy_req, pack_rpc_frame, parse_rpc_message, MeClientProto, RpcMessage, CRYPTO_AES,
};
use anyhow::{bail, ensure, Context, Result};
use rand::RngCore;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

/// Bounded per-session inbound frame queue (INV-03 backpressure).
pub const SESSION_INBOUND_QUEUE_CAP: usize = 64;
/// Byte budget for queued inbound payloads per session (INV-03 backpressure).
pub const SESSION_INBOUND_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Bounded shared ME outbound frame queue (INV-03 backpressure).
pub const ME_OUTBOUND_QUEUE_CAP: usize = 256;
/// Default timeout for a single `write_all` on an ME TCP socket.
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct MeConnOptions {
    pub handshake_timeout: Duration,
    pub ping_interval: Duration,
    pub ping_timeout: Duration,
    pub write_timeout: Duration,
    /// Optional public IPv4 override for KDF when running behind 1:1 NAT / Docker bridge.
    pub public_ipv4: Option<Ipv4Addr>,
}

impl Default for MeConnOptions {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(5),
            ping_interval: Duration::from_secs(20),
            ping_timeout: Duration::from_secs(10),
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            public_ipv4: None,
        }
    }
}

/// Shared monotonic counters across one connection or an entire `MePool`.
#[derive(Default)]
pub(crate) struct MeConnCounters {
    pub backpressure_drops: AtomicU64,
    pub dropped_close_ext: AtomicU64,
}

/// Event received for a multiplexed client session from Telegram ME.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeInboundEvent {
    Payload(Vec<u8>),
    QuickAck(u32),
}

struct SessionEntry {
    tx: mpsc::Sender<MeInboundEvent>,
    queued_bytes: Arc<AtomicUsize>,
    budget_bytes: usize,
}

fn inbound_event_bytes(event: &MeInboundEvent) -> usize {
    match event {
        MeInboundEvent::Payload(payload) => payload.len(),
        MeInboundEvent::QuickAck(_) => 0,
    }
}

struct TaskGuard {
    active_tasks: Arc<AtomicUsize>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.active_tasks.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ConnShared {
    sessions: Mutex<HashMap<u64, SessionEntry>>,
    alive: AtomicBool,
    next_conn_id: AtomicU64,
    our_addr: SocketAddrV4,
    out_tx: mpsc::Sender<Vec<u8>>,
    counters: Arc<MeConnCounters>,
    shutdown_tx: watch::Sender<bool>,
    active_tasks: Arc<AtomicUsize>,
}

/// Active multiplexed connection to a single Telegram Middle-End server.
#[derive(Clone)]
pub struct MeConnection {
    shared: Arc<ConnShared>,
}

/// Handle to one multiplexed client session over a shared `MeConnection`.
pub struct MeSession {
    conn_id: u64,
    remote_addr: Option<SocketAddrV4>,
    proto: MeClientProto,
    ad_tag: Option<[u8; 16]>,
    shared: Arc<ConnShared>,
    rx: mpsc::Receiver<MeInboundEvent>,
    queued_bytes: Arc<AtomicUsize>,
    closed: bool,
}

impl MeSession {
    pub fn conn_id(&self) -> u64 {
        self.conn_id
    }

    /// Payload bytes currently queued for this session (observability/test hook).
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Relaxed)
    }

    pub async fn send_frame(&self, mtproto_payload: &[u8]) -> Result<()> {
        self.send_frame_with_flags(mtproto_payload, false).await
    }

    pub async fn send_frame_with_flags(
        &self,
        mtproto_payload: &[u8],
        quick_ack: bool,
    ) -> Result<()> {
        ensure!(
            self.shared.alive.load(Ordering::Relaxed),
            "ME connection is closed"
        );
        let req = encode_proxy_req(
            self.conn_id,
            self.remote_addr,
            self.shared.our_addr,
            self.proto,
            quick_ack,
            self.ad_tag.as_ref(),
            mtproto_payload,
        )?;
        self.shared
            .out_tx
            .send(req)
            .await
            .map_err(|_| anyhow::anyhow!("ME writer closed"))
    }

    pub async fn recv_event(&mut self) -> Option<MeInboundEvent> {
        let event = self.rx.recv().await?;
        let bytes = inbound_event_bytes(&event);
        if bytes > 0 {
            self.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
        Some(event)
    }

    pub async fn recv_frame(&mut self) -> Option<Vec<u8>> {
        while let Some(ev) = self.recv_event().await {
            if let MeInboundEvent::Payload(payload) = ev {
                return Some(payload);
            }
        }
        None
    }

    pub fn close(mut self) {
        self.send_close_once();
    }

    /// Split into independent receiver and sender halves for concurrent upload/download tasks.
    pub fn into_split(mut self) -> (MeSessionReceiver, MeSessionSender) {
        self.closed = true;
        let (_dummy_tx, dummy_rx) = mpsc::channel(1);
        let rx = std::mem::replace(&mut self.rx, dummy_rx);
        let queued_bytes = self.queued_bytes.clone();
        let sender = MeSessionSender {
            conn_id: self.conn_id,
            remote_addr: self.remote_addr,
            proto: self.proto,
            ad_tag: self.ad_tag,
            shared: self.shared.clone(),
            closed: false,
        };
        (
            MeSessionReceiver {
                conn_id: self.conn_id,
                shared: self.shared.clone(),
                rx,
                queued_bytes,
            },
            sender,
        )
    }

    fn send_close_once(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        finish_local_session(&self.shared, self.conn_id);
    }
}

impl Drop for MeSession {
    fn drop(&mut self) {
        self.send_close_once();
    }
}

/// Receive half of a split `MeSession`.
pub struct MeSessionReceiver {
    conn_id: u64,
    shared: Arc<ConnShared>,
    rx: mpsc::Receiver<MeInboundEvent>,
    queued_bytes: Arc<AtomicUsize>,
}

impl Drop for MeSessionReceiver {
    fn drop(&mut self) {
        finish_local_session(&self.shared, self.conn_id);
    }
}

impl MeSessionReceiver {
    /// Payload bytes currently queued for this session (observability/test hook).
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Relaxed)
    }

    pub async fn recv_event(&mut self) -> Option<MeInboundEvent> {
        let event = self.rx.recv().await?;
        let bytes = inbound_event_bytes(&event);
        if bytes > 0 {
            self.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
        Some(event)
    }
}

/// Send half of a split `MeSession`; emits `RPC_CLOSE_EXT` once when closed or dropped.
pub struct MeSessionSender {
    conn_id: u64,
    remote_addr: Option<SocketAddrV4>,
    proto: MeClientProto,
    ad_tag: Option<[u8; 16]>,
    shared: Arc<ConnShared>,
    closed: bool,
}

impl MeSessionSender {
    pub async fn send_frame(&self, mtproto_payload: &[u8]) -> Result<()> {
        self.send_frame_with_flags(mtproto_payload, false).await
    }

    pub async fn send_frame_with_flags(
        &self,
        mtproto_payload: &[u8],
        quick_ack: bool,
    ) -> Result<()> {
        ensure!(
            self.shared.alive.load(Ordering::Relaxed),
            "ME connection is closed"
        );
        let req = encode_proxy_req(
            self.conn_id,
            self.remote_addr,
            self.shared.our_addr,
            self.proto,
            quick_ack,
            self.ad_tag.as_ref(),
            mtproto_payload,
        )?;
        self.shared
            .out_tx
            .send(req)
            .await
            .map_err(|_| anyhow::anyhow!("ME writer closed"))
    }

    pub fn close(mut self) {
        self.send_close_once();
    }

    fn send_close_once(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        finish_local_session(&self.shared, self.conn_id);
    }
}

impl Drop for MeSessionSender {
    fn drop(&mut self) {
        self.send_close_once();
    }
}

impl MeConnection {
    /// Connect to `endpoint`, complete `RPC_NONCE` + AES-256-CBC KDF + `RPC_HANDSHAKE`,
    /// and spawn the background multiplexed reader/writer + ping loop.
    pub async fn connect(
        endpoint: SocketAddrV4,
        proxy_secret: &[u8],
        opts: MeConnOptions,
    ) -> Result<Self> {
        Self::connect_with_counters(
            endpoint,
            proxy_secret,
            opts,
            Arc::new(MeConnCounters::default()),
        )
        .await
    }

    pub(crate) async fn connect_with_counters(
        endpoint: SocketAddrV4,
        proxy_secret: &[u8],
        opts: MeConnOptions,
        counters: Arc<MeConnCounters>,
    ) -> Result<Self> {
        ensure!(
            proxy_secret.len() >= 16,
            "proxy-secret must be at least 16 bytes"
        );
        let mut key_selector = [0u8; 4];
        key_selector.copy_from_slice(&proxy_secret[..4]);

        let mut stream = timeout(
            opts.handshake_timeout,
            TcpStream::connect(SocketAddr::V4(endpoint)),
        )
        .await
        .context("ME TCP connect timeout")?
        .context("ME TCP connect failed")?;
        let _ = stream.set_nodelay(true);

        let local_v4 = match stream.local_addr().context("ME local_addr")? {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => bail!("ME connection requires IPv4 socket"),
        };
        let kdf_clt_ip = opts.public_ipv4.unwrap_or(*local_v4.ip());
        let our_addr = SocketAddrV4::new(kdf_clt_ip, local_v4.port());

        let (mut enc, mut dec, mut read_buf) = timeout(opts.handshake_timeout, async {
            let mut clt_nonce = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut clt_nonce);
            let clt_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(1_700_000_000);

            // 1. Plain RPC_NONCE (seq_no = -2)
            let nonce_msg = encode_nonce(key_selector, clt_ts, &clt_nonce);
            let nonce_frame = pack_rpc_frame(-2, &nonce_msg, false)?;
            stream
                .write_all(&nonce_frame)
                .await
                .context("write RPC_NONCE")?;

            let mut plain_buf = Vec::with_capacity(64);
            let (seq_srv, srv_payload) = read_plain_frame(&mut stream, &mut plain_buf).await?;
            ensure!(seq_srv == -2, "unexpected RPC_NONCE seq_no {seq_srv}");
            let RpcMessage::Nonce {
                key_selector: srv_ksel,
                schema,
                nonce: srv_nonce,
                ..
            } = parse_rpc_message(&srv_payload)?
            else {
                bail!("expected RPC_NONCE response");
            };
            ensure!(
                schema == CRYPTO_AES,
                "unsupported ME crypto schema {schema}"
            );
            ensure!(srv_ksel == key_selector, "ME key_selector mismatch");

            // 2. Derive AES-256-CBC keys
            let (enc_key, enc_iv) = derive_me_aes_key_iv(
                &srv_nonce,
                &clt_nonce,
                clt_ts,
                *endpoint.ip(),
                local_v4.port(),
                KdfPurpose::Client,
                kdf_clt_ip,
                endpoint.port(),
                proxy_secret,
            );
            let (dec_key, dec_iv) = derive_me_aes_key_iv(
                &srv_nonce,
                &clt_nonce,
                clt_ts,
                *endpoint.ip(),
                local_v4.port(),
                KdfPurpose::Server,
                kdf_clt_ip,
                endpoint.port(),
                proxy_secret,
            );
            let mut enc = MeCbcEncryptor::new(&enc_key, &enc_iv);
            let mut dec = MeCbcDecryptor::new(&dec_key, &dec_iv);

            // 3. Encrypted RPC_HANDSHAKE (seq_no = -1)
            let sender_pid = *b"IPIPPRPDTIME";
            let peer_pid = [0u8; 12];
            let hs_msg = encode_handshake(0, &sender_pid, &peer_pid);
            let mut hs_frame = pack_rpc_frame(-1, &hs_msg, true)?;
            enc.encrypt_in_place(&mut hs_frame)?;
            stream
                .write_all(&hs_frame)
                .await
                .context("write RPC_HANDSHAKE")?;

            let mut enc_read_buf = Vec::with_capacity(256);
            let (hs_seq, hs_resp) =
                read_encrypted_frame(&mut stream, &mut dec, &mut enc_read_buf).await?;
            ensure!(hs_seq == -1, "unexpected RPC_HANDSHAKE seq_no {hs_seq}");
            ensure!(
                matches!(parse_rpc_message(&hs_resp)?, RpcMessage::Handshake { .. }),
                "expected RPC_HANDSHAKE response"
            );
            Ok::<_, anyhow::Error>((enc, dec, enc_read_buf))
        })
        .await
        .context("ME handshake timeout")??;

        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(ME_OUTBOUND_QUEUE_CAP);
        let mut init_id = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut init_id);
        let (shutdown_tx, _) = watch::channel(false);
        let active_tasks = Arc::new(AtomicUsize::new(0));
        let shared = Arc::new(ConnShared {
            sessions: Mutex::new(HashMap::new()),
            alive: AtomicBool::new(true),
            next_conn_id: AtomicU64::new(u64::from_le_bytes(init_id) | 1),
            our_addr,
            out_tx: out_tx.clone(),
            counters,
            shutdown_tx,
            active_tasks,
        });

        let (rd, mut wr) = stream.into_split();
        // Keep read-ahead across frames instead of issuing a syscall per 16-byte block.
        let mut rd = tokio::io::BufReader::new(rd);
        let (pong_tx, mut pong_rx) = mpsc::channel::<i64>(8);

        // Writer task: serializes seq_no = 0, 1, 2, ... and encrypts with continuous AES-256-CBC.
        let shared_w = shared.clone();
        let mut shutdown_rx_w = shared.shutdown_tx.subscribe();
        let write_timeout = opts.write_timeout;
        shared.active_tasks.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _guard = TaskGuard {
                active_tasks: shared_w.active_tasks.clone(),
            };
            let mut seq_no: i32 = 0;
            loop {
                let payload = tokio::select! {
                    biased;
                    () = wait_shutdown(&mut shutdown_rx_w) => break,
                    maybe = out_rx.recv() => match maybe {
                        Some(p) => p,
                        None => break,
                    }
                };
                let Ok(mut frame) = pack_rpc_frame(seq_no, &payload, true) else {
                    break;
                };
                seq_no = seq_no.wrapping_add(1);
                if enc.encrypt_in_place(&mut frame).is_err() {
                    break;
                }
                let write_ok = tokio::select! {
                    biased;
                    () = wait_shutdown(&mut shutdown_rx_w) => false,
                    res = timeout(write_timeout, wr.write_all(&frame)) => matches!(res, Ok(Ok(()))),
                };
                if !write_ok {
                    break;
                }
            }
            shutdown_shared(&shared_w);
        });

        // Reader task: decrypts frames and demultiplexes RPC_PROXY_ANS / RPC_SIMPLE_ACK / RPC_CLOSE_EXT / RPC_PING / RPC_PONG.
        let shared_r = shared.clone();
        let mut shutdown_rx_r = shared.shutdown_tx.subscribe();
        let out_tx_r = out_tx.clone();
        shared.active_tasks.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _guard = TaskGuard {
                active_tasks: shared_r.active_tasks.clone(),
            };
            loop {
                let read_res = tokio::select! {
                    biased;
                    () = wait_shutdown(&mut shutdown_rx_r) => break,
                    res = read_encrypted_frame(&mut rd, &mut dec, &mut read_buf) => res,
                };
                let Ok((_seq, payload)) = read_res else {
                    break;
                };
                let Ok(msg) = parse_rpc_message(&payload) else {
                    break;
                };
                match msg {
                    RpcMessage::ProxyAns {
                        conn_id, payload, ..
                    } => {
                        deliver_session_event(
                            &shared_r,
                            &out_tx_r,
                            conn_id,
                            MeInboundEvent::Payload(payload),
                        );
                    }
                    RpcMessage::SimpleAck {
                        conn_id,
                        confirm_key,
                    } => {
                        deliver_session_event(
                            &shared_r,
                            &out_tx_r,
                            conn_id,
                            MeInboundEvent::QuickAck(confirm_key),
                        );
                    }
                    RpcMessage::CloseExt { conn_id } => {
                        finish_remote_session(&shared_r, conn_id);
                    }
                    RpcMessage::Ping { ping_id } => {
                        let _ = out_tx_r.try_send(encode_pong(ping_id).to_vec());
                    }
                    RpcMessage::Pong { ping_id } => {
                        let _ = pong_tx.try_send(ping_id);
                    }
                    RpcMessage::Nonce { .. }
                    | RpcMessage::Handshake { .. }
                    | RpcMessage::Unknown { .. } => {}
                }
            }
            shutdown_shared(&shared_r);
        });

        // Keepalive ping task: closes dead/hung ME sockets when enqueueing RPC_PING or receiving
        // RPC_PONG does not complete within ping_timeout.
        if !opts.ping_interval.is_zero() {
            let shared_p = shared.clone();
            let mut shutdown_rx_p = shared.shutdown_tx.subscribe();
            let out_tx_p = out_tx;
            let ping_interval = opts.ping_interval;
            let ping_timeout = opts.ping_timeout;
            shared.active_tasks.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let _guard = TaskGuard {
                    active_tasks: shared_p.active_tasks.clone(),
                };
                let mut ticker = tokio::time::interval(ping_interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await; // skip immediate first tick
                let mut next_ping_id: i64 = 1;
                loop {
                    tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown_rx_p) => break,
                        _ = ticker.tick() => {}
                    }
                    let pid = next_ping_id;
                    next_ping_id = next_ping_id.wrapping_add(1);
                    let ping_frame = encode_ping(pid).to_vec();
                    let sent = tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown_rx_p) => break,
                        res = timeout(ping_timeout, out_tx_p.send(ping_frame)) => matches!(res, Ok(Ok(()))),
                    };
                    if !sent {
                        shutdown_shared(&shared_p);
                        break;
                    }
                    let got_pong = tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown_rx_p) => break,
                        res = timeout(ping_timeout, async {
                            while let Some(id) = pong_rx.recv().await {
                                if id == pid {
                                    return true;
                                }
                            }
                            false
                        }) => res.unwrap_or(false),
                    };
                    if !got_pong {
                        shutdown_shared(&shared_p);
                        break;
                    }
                }
            });
        }

        Ok(Self { shared })
    }

    pub fn is_alive(&self) -> bool {
        self.shared.alive.load(Ordering::Relaxed)
    }

    pub fn active_tasks(&self) -> usize {
        self.shared.active_tasks.load(Ordering::Relaxed)
    }

    pub async fn wait_closed(&self) {
        let mut rx = self.shared.shutdown_tx.subscribe();
        wait_shutdown(&mut rx).await;
    }

    pub fn backpressure_drops(&self) -> u64 {
        self.shared
            .counters
            .backpressure_drops
            .load(Ordering::Relaxed)
    }

    pub fn dropped_close_ext(&self) -> u64 {
        self.shared
            .counters
            .dropped_close_ext
            .load(Ordering::Relaxed)
    }

    pub fn active_sessions(&self) -> usize {
        self.shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn close(&self) {
        shutdown_shared(&self.shared);
    }

    pub fn open_session(
        &self,
        remote_addr: Option<SocketAddrV4>,
        proto: MeClientProto,
        ad_tag: Option<[u8; 16]>,
    ) -> Result<MeSession> {
        self.open_session_with_budget(remote_addr, proto, ad_tag, SESSION_INBOUND_QUEUE_BYTES)
    }

    /// Test/benchmark hook: open a session with an explicit inbound payload byte
    /// budget instead of `SESSION_INBOUND_QUEUE_BYTES`. Not exposed via config.
    pub fn open_session_with_budget(
        &self,
        remote_addr: Option<SocketAddrV4>,
        proto: MeClientProto,
        ad_tag: Option<[u8; 16]>,
        budget_bytes: usize,
    ) -> Result<MeSession> {
        let conn_id = self.shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(SESSION_INBOUND_QUEUE_CAP);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        {
            let mut map = self
                .shared
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // shutdown_shared clears this same map. Never register a session
            // after shutdown has already removed all receivers.
            ensure!(self.is_alive(), "ME connection is closed");
            map.insert(
                conn_id,
                SessionEntry {
                    tx,
                    queued_bytes: queued_bytes.clone(),
                    budget_bytes,
                },
            );
        }
        Ok(MeSession {
            conn_id,
            remote_addr,
            proto,
            ad_tag,
            shared: self.shared.clone(),
            rx,
            queued_bytes,
            closed: false,
        })
    }
}

fn remove_session(shared: &Arc<ConnShared>, conn_id: u64) -> Option<SessionEntry> {
    shared
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&conn_id)
}

fn send_close_ext(shared: &Arc<ConnShared>, out_tx: &mpsc::Sender<Vec<u8>>, conn_id: u64) {
    if !shared.alive.load(Ordering::Relaxed) {
        return;
    }
    // INV-03: never block the shared ME reader/writer; count queue overflow.
    match out_tx.try_send(encode_close_ext(conn_id).to_vec()) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            shared
                .counters
                .dropped_close_ext
                .fetch_add(1, Ordering::Relaxed);
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

/// Local termination (session/sender close or receiver drop): the handle that
/// removes the session from the table owns the single RPC_CLOSE_EXT attempt.
fn finish_local_session(shared: &Arc<ConnShared>, conn_id: u64) {
    if remove_session(shared, conn_id).is_some() {
        send_close_ext(shared, &shared.out_tx, conn_id);
    }
}

/// Remote RPC_CLOSE_EXT: remove without echoing a CLOSE back (INV-05).
fn finish_remote_session(shared: &Arc<ConnShared>, conn_id: u64) {
    let _ = remove_session(shared, conn_id);
}

fn drop_slow_session(shared: &Arc<ConnShared>, out_tx: &mpsc::Sender<Vec<u8>>, conn_id: u64) {
    // Only the participant that atomically removes the session counts it as a
    // new backpressure victim and sends the single CLOSE_EXT (INV-01/02/04).
    if remove_session(shared, conn_id).is_none() {
        return;
    }
    shared
        .counters
        .backpressure_drops
        .fetch_add(1, Ordering::Relaxed);
    send_close_ext(shared, out_tx, conn_id);
}

fn deliver_session_event(
    shared: &Arc<ConnShared>,
    out_tx: &mpsc::Sender<Vec<u8>>,
    conn_id: u64,
    event: MeInboundEvent,
) {
    let entry = {
        let map = shared.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&conn_id)
            .map(|e| (e.tx.clone(), e.queued_bytes.clone(), e.budget_bytes))
    };
    let Some((tx, queued_bytes, budget_bytes)) = entry else {
        return;
    };
    let bytes = inbound_event_bytes(&event);
    let mut over_budget = false;
    let _ = queued_bytes.try_update(Ordering::Relaxed, Ordering::Relaxed, |queued| match queued
        .checked_add(bytes)
    {
        Some(next) if next <= budget_bytes => Some(next),
        _ => {
            over_budget = true;
            None
        }
    });
    if over_budget {
        drop_slow_session(shared, out_tx, conn_id);
        return;
    }
    match tx.try_send(event) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            if bytes > 0 {
                queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            }
            drop_slow_session(shared, out_tx, conn_id);
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            if bytes > 0 {
                queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            }
            // Receiver disappeared: this is local termination; idempotent if
            // MeSessionReceiver::drop already won the table removal.
            finish_local_session(shared, conn_id);
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    let _ = rx.wait_for(|&closed| closed).await;
}

fn shutdown_shared(shared: &Arc<ConnShared>) {
    {
        let mut map = shared.sessions.lock().unwrap_or_else(|e| e.into_inner());
        // Transition connection state and clear the table atomically so no
        // session can be registered after shutdown (INV-02/05 lifecycle).
        shared.alive.store(false, Ordering::Relaxed);
        map.clear();
    }
    let _ = shared.shutdown_tx.send(true);
}

async fn read_plain_frame<R: AsyncReadExt + Unpin>(
    rd: &mut R,
    buf: &mut Vec<u8>,
) -> Result<(i32, Vec<u8>)> {
    let mut tmp = [0u8; 256];
    loop {
        if let Some(frame) = decode_rpc_frame(buf)? {
            return Ok(frame);
        }
        let n = rd.read(&mut tmp).await.context("reading plain ME frame")?;
        ensure!(n > 0, "EOF reading plain ME frame");
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_encrypted_frame<R: AsyncReadExt + Unpin>(
    rd: &mut R,
    dec: &mut MeCbcDecryptor,
    buf: &mut Vec<u8>,
) -> Result<(i32, Vec<u8>)> {
    let mut block = [0u8; 16];
    loop {
        if let Some(frame) = decode_rpc_frame(buf)? {
            return Ok(frame);
        }
        rd.read_exact(&mut block)
            .await
            .context("reading encrypted ME block")?;
        dec.decrypt_in_place(&mut block)?;
        buf.extend_from_slice(&block);
    }
}

#[cfg(test)]
mod queue_budget_tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::Barrier;
    use tokio::sync::mpsc;

    fn test_shared() -> (Arc<ConnShared>, mpsc::Receiver<Vec<u8>>) {
        test_shared_with_out_cap(32)
    }

    fn test_shared_with_out_cap(out_cap: usize) -> (Arc<ConnShared>, mpsc::Receiver<Vec<u8>>) {
        let (out_tx, out_rx) = mpsc::channel(out_cap);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let shared = Arc::new(ConnShared {
            sessions: Mutex::new(HashMap::new()),
            alive: AtomicBool::new(true),
            next_conn_id: AtomicU64::new(1),
            our_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345),
            out_tx,
            counters: Arc::new(MeConnCounters::default()),
            shutdown_tx,
            active_tasks: Arc::new(AtomicUsize::new(0)),
        });
        (shared, out_rx)
    }

    fn connection(shared: &Arc<ConnShared>) -> MeConnection {
        MeConnection {
            shared: shared.clone(),
        }
    }

    fn queued_bytes(shared: &Arc<ConnShared>, conn_id: u64) -> Arc<AtomicUsize> {
        shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&conn_id)
            .map(|entry| entry.queued_bytes.clone())
            .unwrap_or_else(|| Arc::new(AtomicUsize::new(0)))
    }

    fn deliver(shared: &Arc<ConnShared>, conn_id: u64, event: MeInboundEvent) {
        deliver_session_event(shared, &shared.out_tx, conn_id, event);
    }

    fn take_all(out: &mut mpsc::Receiver<Vec<u8>>) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| out.try_recv().ok()).collect()
    }

    fn close_ext_id(message: &[u8]) -> Option<u64> {
        if message.len() != 12 {
            return None;
        }
        let op = u32::from_le_bytes(message[0..4].try_into().ok()?);
        if op != crate::wire::RPC_CLOSE_EXT {
            return None;
        }
        Some(u64::from_le_bytes(message[4..12].try_into().ok()?))
    }

    fn close_ids(messages: &[Vec<u8>]) -> Vec<u64> {
        messages.iter().filter_map(|m| close_ext_id(m)).collect()
    }

    // Simulates the peer-side RPC_CLOSE_EXT table removal. The production remote
    // handler and the old implementation both only remove the table entry.
    fn remote_table_remove(shared: &Arc<ConnShared>, conn_id: u64) {
        let mut map = shared.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&conn_id);
    }

    impl MeSessionReceiver {
        fn try_recv_for_test(&mut self) -> Option<MeInboundEvent> {
            let event = self.rx.try_recv().ok()?;
            let bytes = inbound_event_bytes(&event);
            if bytes > 0 {
                self.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            }
            Some(event)
        }
    }

    #[test]
    fn quick_ack_is_zero_bytes_but_frame_cap_and_drops_work() -> Result<()> {
        let (shared, mut out_rx) = test_shared();
        let conn = connection(&shared);
        let mut session = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 8)?;
        let conn_id = session.conn_id();
        let queued = queued_bytes(&shared, conn_id);
        for i in 0..16 {
            deliver(&shared, conn_id, MeInboundEvent::QuickAck(i));
        }
        ensure!(queued.load(Ordering::Relaxed) == 0);
        deliver(&shared, conn_id, MeInboundEvent::Payload(vec![1; 4]));
        deliver(&shared, conn_id, MeInboundEvent::Payload(vec![2; 4]));
        ensure!(queued.load(Ordering::Relaxed) == 8);
        ensure!(conn.active_sessions() == 1);
        deliver(&shared, conn_id, MeInboundEvent::Payload(vec![3; 1]));
        ensure!(queued.load(Ordering::Relaxed) == 8);
        ensure!(conn.backpressure_drops() == 1);
        ensure!(conn.active_sessions() == 0);
        // First close_ext is sent by drop_slow_session; later session.close()
        // must not emit a duplicate.
        let first_close = out_rx.try_recv().context("close_ext for overflow")?;
        ensure!(!first_close.is_empty());
        let mut quickacks = 0;
        let mut payloads = 0;
        while let Some(event) = session.try_recv_for_test() {
            match event {
                MeInboundEvent::QuickAck(_) => quickacks += 1,
                MeInboundEvent::Payload(p) => {
                    ensure!(p.len() == 4);
                    payloads += 1;
                }
            }
        }
        ensure!(quickacks == 16 && payloads == 2);
        ensure!(queued.load(Ordering::Relaxed) == 0);
        session.close();
        ensure!(out_rx.try_recv().is_err(), "duplicate RPC_CLOSE_EXT");
        Ok(())
    }

    #[test]
    fn full_queue_returns_reserved_bytes_and_closed_receiver_does_not_underflow() -> Result<()> {
        let (shared, mut out_rx) = test_shared();
        let conn = connection(&shared);
        let mut session =
            conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let conn_id = session.conn_id();
        let queued = queued_bytes(&shared, conn_id);
        for i in 0..SESSION_INBOUND_QUEUE_CAP {
            deliver(&shared, conn_id, MeInboundEvent::QuickAck(i as u32));
        }
        ensure!(queued.load(Ordering::Relaxed) == 0);
        deliver(&shared, conn_id, MeInboundEvent::Payload(vec![9; 10]));
        ensure!(
            queued.load(Ordering::Relaxed) == 0,
            "bytes reserved for a failed try_send must be returned"
        );
        ensure!(conn.backpressure_drops() == 1);
        ensure!(conn.active_sessions() == 0);
        let close = out_rx.try_recv().context("close_ext on full queue")?;
        ensure!(!close.is_empty());
        for _ in 0..SESSION_INBOUND_QUEUE_CAP {
            ensure!(session.recv_event_for_test().is_some());
        }
        ensure!(queued.load(Ordering::Relaxed) == 0);
        session.close();
        ensure!(
            out_rx.try_recv().is_err(),
            "duplicate close_ext on full queue"
        );

        let session2 = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let id2 = session2.conn_id();
        let queued2 = queued_bytes(&shared, id2);
        let (rx2, sender2) = session2.into_split();
        drop(rx2);
        deliver(&shared, id2, MeInboundEvent::Payload(vec![7; 64]));
        ensure!(
            queued2.load(Ordering::Relaxed) == 0,
            "closed receiver must return reserved bytes"
        );
        ensure!(conn.active_sessions() == 0);
        // The session was active locally when its receiver disappeared; the
        // single owner that removed it must emit exactly one RPC_CLOSE_EXT.
        let close2 = out_rx.try_recv().context("close_ext on closed receiver")?;
        ensure!(!close2.is_empty());
        sender2.close();
        ensure!(
            out_rx.try_recv().is_err(),
            "sender close must not emit a duplicate after receiver close"
        );
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_read_and_write_never_overflows_or_underflows_counter() -> Result<()> {
        let (shared, _out_rx) = test_shared();
        let conn = connection(&shared);
        let mut session =
            conn.open_session_with_budget(None, MeClientProto::Abridged, None, 1024)?;
        let conn_id = session.conn_id();
        let queued = queued_bytes(&shared, conn_id);
        let shared_w = shared.clone();
        let producer = tokio::spawn(async move {
            for i in 0..20u8 {
                deliver(&shared_w, conn_id, MeInboundEvent::Payload(vec![i; 128]));
                tokio::task::yield_now().await;
            }
        });
        let mut received_bytes = 0usize;
        while let Ok(Some(event)) = timeout(Duration::from_millis(200), session.recv_event()).await
        {
            if let MeInboundEvent::Payload(payload) = event {
                ensure!(payload.len() == 128);
                received_bytes += payload.len();
            }
        }
        producer.await.context("producer join")?;
        ensure!(received_bytes % 128 == 0);
        ensure!(received_bytes <= 20 * 128);
        ensure!(conn.backpressure_drops() <= 1);
        ensure!(queued.load(Ordering::Relaxed) == 0);
        Ok(())
    }

    impl MeSession {
        fn try_recv_for_test(&mut self) -> Option<MeInboundEvent> {
            let event = self.rx.try_recv().ok()?;
            let bytes = inbound_event_bytes(&event);
            if bytes > 0 {
                self.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            }
            Some(event)
        }

        fn recv_event_for_test(&mut self) -> Option<MeInboundEvent> {
            let event = self.rx.try_recv().ok()?;
            let bytes = inbound_event_bytes(&event);
            if bytes > 0 {
                self.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            }
            Some(event)
        }
    }

    #[test]
    fn review_closed_rx() -> Result<()> {
        let (shared, mut out) = test_shared();
        let conn = connection(&shared);
        let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let id = sess.conn_id();
        let (rx, tx) = sess.into_split();
        drop(rx);
        deliver(&shared, id, MeInboundEvent::Payload(vec![7; 64]));
        tx.close();
        assert_eq!(std::iter::from_fn(|| out.try_recv().ok()).count(), 1);
        Ok(())
    }
    #[test]
    fn review_late_overbudget() -> Result<()> {
        let (shared, mut out) = test_shared();
        let conn = connection(&shared);
        let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let id = sess.conn_id();
        let (_rx, tx) = sess.into_split();
        // model sender closing between lookup and handling the excess
        tx.close();
        drop_slow_session(&shared, &shared.out_tx, id);
        assert_eq!(std::iter::from_fn(|| out.try_recv().ok()).count(), 1);
        Ok(())
    }

    #[test]
    fn closed_rx_before_sender_sends_exactly_one_close() -> Result<()> {
        let (shared, mut out) = test_shared();
        let conn = connection(&shared);
        for with_delivery in [false, true] {
            let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
            let id = sess.conn_id();
            let (rx, tx) = sess.into_split();
            drop(rx);
            if with_delivery {
                deliver(&shared, id, MeInboundEvent::Payload(vec![7; 64]));
            }
            tx.close();
            let messages = take_all(&mut out);
            ensure!(
                messages.len() == 1,
                "expected one close_ext, got {messages:?}"
            );
            ensure!(close_ext_id(&messages[0]) == Some(id));
            ensure!(conn.active_sessions() == 0);
            ensure!(conn.backpressure_drops() == 0);
            ensure!(conn.dropped_close_ext() == 0);
        }
        Ok(())
    }

    #[test]
    fn sender_close_before_receiver_drop_sends_exactly_one_close() -> Result<()> {
        let (shared, mut out) = test_shared();
        let conn = connection(&shared);
        let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let id = sess.conn_id();
        let (rx, tx) = sess.into_split();
        tx.close();
        deliver(&shared, id, MeInboundEvent::Payload(vec![3; 32]));
        drop(rx);
        let messages = take_all(&mut out);
        ensure!(messages.len() == 1);
        ensure!(close_ext_id(&messages[0]) == Some(id));
        ensure!(conn.active_sessions() == 0);
        Ok(())
    }

    #[test]
    fn simultaneous_sender_and_receiver_drop_1000_iterations() -> Result<()> {
        let (shared, mut out) = test_shared_with_out_cap(8);
        let conn = connection(&shared);
        for _ in 0..1000 {
            let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
            let id = sess.conn_id();
            let (rx, tx) = sess.into_split();
            let barrier = Arc::new(Barrier::new(2));
            let b1 = barrier.clone();
            let b2 = barrier;
            std::thread::scope(|scope| -> Result<()> {
                let h1 = scope.spawn(move || {
                    b1.wait();
                    drop(rx);
                });
                let h2 = scope.spawn(move || {
                    b2.wait();
                    drop(tx);
                });
                h1.join().map_err(|_| anyhow::anyhow!("rx drop panicked"))?;
                h2.join().map_err(|_| anyhow::anyhow!("tx drop panicked"))?;
                Ok(())
            })?;
            let messages = take_all(&mut out);
            ensure!(
                messages.len() == 1,
                "iteration close count {}",
                messages.len()
            );
            ensure!(close_ext_id(&messages[0]) == Some(id));
            ensure!(conn.active_sessions() == 0);
        }
        ensure!(conn.backpressure_drops() == 0);
        ensure!(conn.dropped_close_ext() == 0);
        Ok(())
    }

    #[test]
    fn local_close_and_backpressure_race_is_idempotent_1000_iterations() -> Result<()> {
        let (shared, mut out) = test_shared_with_out_cap(8);
        let conn = connection(&shared);
        for _ in 0..1000 {
            let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
            let id = sess.conn_id();
            for i in 0..SESSION_INBOUND_QUEUE_CAP {
                deliver(&shared, id, MeInboundEvent::QuickAck(i as u32));
            }
            let (rx, tx) = sess.into_split();
            let queued = queued_bytes(&shared, id);
            let drops_before = conn.backpressure_drops();
            let barrier = Arc::new(Barrier::new(2));
            let b1 = barrier.clone();
            let b2 = barrier;
            let shared_deliver = shared.clone();
            std::thread::scope(|scope| -> Result<()> {
                let h1 = scope.spawn(move || {
                    b1.wait();
                    deliver(&shared_deliver, id, MeInboundEvent::Payload(vec![1; 4]));
                });
                let h2 = scope.spawn(move || {
                    b2.wait();
                    tx.close();
                });
                h1.join().map_err(|_| anyhow::anyhow!("deliver panicked"))?;
                h2.join().map_err(|_| anyhow::anyhow!("close panicked"))?;
                Ok(())
            })?;
            let messages = take_all(&mut out);
            ensure!(
                messages.len() == 1,
                "iteration close count {}",
                messages.len()
            );
            ensure!(close_ext_id(&messages[0]) == Some(id));
            ensure!(conn.active_sessions() == 0);
            let drops = conn.backpressure_drops() - drops_before;
            ensure!(drops <= 1);
            ensure!(queued.load(Ordering::Relaxed) == 0);
            drop(rx);
            ensure!(out.try_recv().is_err());
        }
        Ok(())
    }

    #[test]
    fn local_close_and_byte_budget_overflow_race_is_idempotent_1000_iterations() -> Result<()> {
        let (shared, mut out) = test_shared_with_out_cap(8);
        let conn = connection(&shared);
        for _ in 0..1000 {
            let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 8)?;
            let id = sess.conn_id();
            let (mut rx, tx) = sess.into_split();
            let queued = queued_bytes(&shared, id);
            deliver(&shared, id, MeInboundEvent::Payload(vec![2; 4]));
            deliver(&shared, id, MeInboundEvent::Payload(vec![3; 4]));
            ensure!(queued.load(Ordering::Relaxed) == 8);
            let drops_before = conn.backpressure_drops();
            let barrier = Arc::new(Barrier::new(2));
            let b1 = barrier.clone();
            let b2 = barrier;
            let shared_deliver = shared.clone();
            std::thread::scope(|scope| -> Result<()> {
                let h1 = scope.spawn(move || {
                    b1.wait();
                    deliver(&shared_deliver, id, MeInboundEvent::Payload(vec![4; 8]));
                });
                let h2 = scope.spawn(move || {
                    b2.wait();
                    tx.close();
                });
                h1.join().map_err(|_| anyhow::anyhow!("deliver panicked"))?;
                h2.join().map_err(|_| anyhow::anyhow!("close panicked"))?;
                Ok(())
            })?;
            let messages = take_all(&mut out);
            ensure!(
                messages.len() == 1,
                "iteration close count {}",
                messages.len()
            );
            ensure!(close_ext_id(&messages[0]) == Some(id));
            ensure!(conn.active_sessions() == 0);
            let drops = conn.backpressure_drops() - drops_before;
            ensure!(drops <= 1);
            ensure!(queued.load(Ordering::Relaxed) == 8);
            let first = rx.try_recv_for_test().context("queued payload 1 missing")?;
            let second = rx.try_recv_for_test().context("queued payload 2 missing")?;
            ensure!(matches!(first, MeInboundEvent::Payload(p) if p.len() == 4));
            ensure!(matches!(second, MeInboundEvent::Payload(p) if p.len() == 4));
            ensure!(queued.load(Ordering::Relaxed) == 0);
            drop(rx);
            ensure!(out.try_recv().is_err());
        }
        Ok(())
    }

    #[test]
    fn remote_close_never_echoes_and_races_with_local_close_1000_iterations() -> Result<()> {
        let (shared, mut out) = test_shared_with_out_cap(8);
        let conn = connection(&shared);
        // Remote wins deterministically: no CLOSE_EXT is echoed back.
        let remote_first =
            conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let remote_id = remote_first.conn_id();
        let (rx, tx) = remote_first.into_split();
        remote_table_remove(&shared, remote_id);
        tx.close();
        drop(rx);
        ensure!(conn.active_sessions() == 0);
        ensure!(take_all(&mut out).is_empty());

        // Local wins deterministically: exactly one CLOSE_EXT, remote removal is a no-op.
        let local_first =
            conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let local_id = local_first.conn_id();
        let (rx, tx) = local_first.into_split();
        tx.close();
        remote_table_remove(&shared, local_id);
        drop(rx);
        let messages = take_all(&mut out);
        ensure!(messages.len() == 1);
        ensure!(close_ext_id(&messages[0]) == Some(local_id));

        for _ in 0..1000 {
            let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
            let id = sess.conn_id();
            let (rx, tx) = sess.into_split();
            let barrier = Arc::new(Barrier::new(2));
            let b1 = barrier.clone();
            let b2 = barrier;
            let shared_remote = shared.clone();
            std::thread::scope(|scope| -> Result<()> {
                let h1 = scope.spawn(move || {
                    b1.wait();
                    remote_table_remove(&shared_remote, id);
                });
                let h2 = scope.spawn(move || {
                    b2.wait();
                    tx.close();
                });
                h1.join()
                    .map_err(|_| anyhow::anyhow!("remote close panicked"))?;
                h2.join()
                    .map_err(|_| anyhow::anyhow!("local close panicked"))?;
                Ok(())
            })?;
            let messages = take_all(&mut out);
            ensure!(messages.len() <= 1);
            if let Some(message) = messages.first() {
                ensure!(close_ext_id(message) == Some(id));
            }
            ensure!(conn.active_sessions() == 0);
            drop(rx);
            ensure!(out.try_recv().is_err());
        }
        Ok(())
    }

    #[test]
    fn shutdown_race_with_delivery_is_silent_and_blocks_new_sessions_1000_iterations() -> Result<()>
    {
        for _ in 0..1000 {
            let (shared, mut out) = test_shared_with_out_cap(8);
            let conn = connection(&shared);
            let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 8)?;
            let id = sess.conn_id();
            let (mut rx, tx) = sess.into_split();
            let barrier = Arc::new(Barrier::new(2));
            let b1 = barrier.clone();
            let b2 = barrier;
            let shared_shutdown = shared.clone();
            let shared_deliver = shared.clone();
            std::thread::scope(|scope| -> Result<()> {
                let h1 = scope.spawn(move || {
                    b1.wait();
                    shutdown_shared(&shared_shutdown);
                });
                let h2 = scope.spawn(move || {
                    b2.wait();
                    deliver(&shared_deliver, id, MeInboundEvent::Payload(vec![5; 4]));
                });
                h1.join()
                    .map_err(|_| anyhow::anyhow!("shutdown panicked"))?;
                h2.join().map_err(|_| anyhow::anyhow!("deliver panicked"))?;
                Ok(())
            })?;
            ensure!(!conn.is_alive());
            ensure!(conn.active_sessions() == 0);
            ensure!(conn
                .open_session(None, MeClientProto::Abridged, None)
                .is_err());
            // Drain any event delivered just before shutdown; no CLOSE_EXT is emitted.
            let _ = rx.try_recv_for_test();
            tx.close();
            drop(rx);
            ensure!(take_all(&mut out).is_empty());
        }
        Ok(())
    }

    #[test]
    fn repeated_termination_paths_are_idempotent() -> Result<()> {
        let (shared, mut out) = test_shared();
        let conn = connection(&shared);
        let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let id = sess.conn_id();
        let (rx, tx) = sess.into_split();
        deliver(&shared, id, MeInboundEvent::Payload(vec![9; 16]));
        tx.close();
        remote_table_remove(&shared, id);
        deliver(&shared, id, MeInboundEvent::Payload(vec![10; 16]));
        drop(rx);
        shutdown_shared(&shared);
        let messages = take_all(&mut out);
        ensure!(messages.len() == 1);
        ensure!(close_ext_id(&messages[0]) == Some(id));
        ensure!(conn.backpressure_drops() == 0);
        ensure!(conn.active_sessions() == 0);
        Ok(())
    }

    #[test]
    fn full_outbound_queue_counts_dropped_close_without_blocking() -> Result<()> {
        let (shared, mut out) = test_shared_with_out_cap(2);
        let conn = connection(&shared);
        for marker in [1u8, 2u8] {
            shared
                .out_tx
                .try_send(vec![marker])
                .map_err(|_| anyhow::anyhow!("fill out queue"))?;
        }
        let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        sess.close();
        ensure!(conn.active_sessions() == 0);
        ensure!(conn.dropped_close_ext() == 1);
        ensure!(conn.backpressure_drops() == 0);
        let messages = take_all(&mut out);
        ensure!(messages.len() == 2);
        ensure!(messages.iter().all(|m| m.len() == 1));

        // Backpressure drop with a full outbound queue increments both counters.
        for marker in [3u8, 4u8] {
            shared
                .out_tx
                .try_send(vec![marker])
                .map_err(|_| anyhow::anyhow!("refill out queue"))?;
        }
        let sess2 = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let id2 = sess2.conn_id();
        drop_slow_session(&shared, &shared.out_tx, id2);
        ensure!(conn.active_sessions() == 0);
        ensure!(conn.backpressure_drops() == 1);
        ensure!(conn.dropped_close_ext() == 2);
        let messages = take_all(&mut out);
        ensure!(messages.len() == 2);
        ensure!(messages.iter().all(|m| m.len() == 1));
        Ok(())
    }

    #[test]
    fn quick_ack_at_frame_cap_and_byte_budget() -> Result<()> {
        let (shared, mut out) = test_shared();
        let conn = connection(&shared);
        let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 8)?;
        let id = sess.conn_id();
        let queued = queued_bytes(&shared, id);
        for i in 0..16 {
            deliver(&shared, id, MeInboundEvent::QuickAck(i));
        }
        deliver(&shared, id, MeInboundEvent::Payload(vec![1; 4]));
        deliver(&shared, id, MeInboundEvent::Payload(vec![2; 4]));
        ensure!(queued.load(Ordering::Relaxed) == 8);
        // QuickAck consumes zero payload bytes even when the byte budget is full.
        deliver(&shared, id, MeInboundEvent::QuickAck(99));
        ensure!(queued.load(Ordering::Relaxed) == 8);
        ensure!(conn.active_sessions() == 1);

        let sess2 = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let id2 = sess2.conn_id();
        for i in 0..SESSION_INBOUND_QUEUE_CAP {
            deliver(&shared, id2, MeInboundEvent::QuickAck(i as u32));
        }
        // A 65th QuickAck hits the frame cap despite zero byte usage.
        deliver(&shared, id2, MeInboundEvent::QuickAck(1000));
        ensure!(conn.active_sessions() == 1);
        ensure!(conn.backpressure_drops() == 1);
        let messages = take_all(&mut out);
        ensure!(messages.len() == 1);
        ensure!(close_ext_id(&messages[0]) == Some(id2));
        sess.close();
        let messages = take_all(&mut out);
        ensure!(messages.len() == 1);
        ensure!(close_ext_id(&messages[0]) == Some(id));
        ensure!(conn.active_sessions() == 0);
        Ok(())
    }

    #[test]
    fn close_with_accumulated_payloads_drains_and_emits_one_close() -> Result<()> {
        let (shared, mut out) = test_shared();
        let conn = connection(&shared);
        let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let id = sess.conn_id();
        let (mut rx, tx) = sess.into_split();
        let queued = queued_bytes(&shared, id);
        for marker in 0..4u8 {
            deliver(&shared, id, MeInboundEvent::Payload(vec![marker; 16]));
        }
        ensure!(queued.load(Ordering::Relaxed) == 64);
        tx.close();
        let messages = take_all(&mut out);
        ensure!(messages.len() == 1);
        ensure!(close_ext_id(&messages[0]) == Some(id));
        ensure!(conn.active_sessions() == 0);
        ensure!(queued.load(Ordering::Relaxed) == 64);
        for marker in 0..4u8 {
            let event = rx
                .try_recv_for_test()
                .context("accumulated payload missing")?;
            ensure!(matches!(event, MeInboundEvent::Payload(p) if p == vec![marker; 16]));
        }
        ensure!(queued.load(Ordering::Relaxed) == 0);
        drop(rx);
        ensure!(out.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn fast_session_unaffected_by_slow_backpressure_drop() -> Result<()> {
        let (shared, mut out) = test_shared_with_out_cap(8);
        let conn = connection(&shared);
        let slow = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 16)?;
        let slow_id = slow.conn_id();
        let mut fast = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
        let fast_id = fast.conn_id();
        let fast_queued = queued_bytes(&shared, fast_id);
        deliver(&shared, slow_id, MeInboundEvent::Payload(vec![1; 16]));
        deliver(&shared, slow_id, MeInboundEvent::Payload(vec![2; 1]));
        ensure!(conn.backpressure_drops() == 1);
        ensure!(conn.active_sessions() == 1);
        deliver(&shared, fast_id, MeInboundEvent::Payload(vec![3; 32]));
        ensure!(fast_queued.load(Ordering::Relaxed) == 32);
        let event = fast
            .try_recv_for_test()
            .context("fast session payload missing")?;
        ensure!(matches!(event, MeInboundEvent::Payload(p) if p == vec![3; 32]));
        ensure!(fast_queued.load(Ordering::Relaxed) == 0);
        fast.close();
        drop(slow);
        let messages = take_all(&mut out);
        let ids = close_ids(&messages);
        ensure!(ids == vec![slow_id, fast_id]);
        ensure!(conn.active_sessions() == 0);
        Ok(())
    }

    #[test]
    fn many_sessions_close_once_with_correct_ids_and_shutdown_is_silent() -> Result<()> {
        let (shared, mut out) = test_shared_with_out_cap(1200);
        let conn = connection(&shared);
        let mut ids = Vec::new();
        let mut sessions = Vec::new();
        for _ in 0..1000 {
            let sess = conn.open_session_with_budget(None, MeClientProto::Abridged, None, 128)?;
            ids.push(sess.conn_id());
            sessions.push(sess);
        }
        ensure!(conn.active_sessions() == 1000);
        for sess in sessions {
            sess.close();
        }
        ensure!(conn.active_sessions() == 0);
        let messages = take_all(&mut out);
        let closed = close_ids(&messages);
        ensure!(closed.len() == 1000);
        ensure!(closed == ids);
        ensure!(conn.backpressure_drops() == 0);
        ensure!(conn.dropped_close_ext() == 0);

        let mut sessions = Vec::new();
        for _ in 0..1000 {
            sessions.push(conn.open_session_with_budget(
                None,
                MeClientProto::Abridged,
                None,
                128,
            )?);
        }
        ensure!(conn.active_sessions() == 1000);
        shutdown_shared(&shared);
        ensure!(!conn.is_alive());
        ensure!(conn.active_sessions() == 0);
        ensure!(conn
            .open_session(None, MeClientProto::Abridged, None)
            .is_err());
        for sess in sessions {
            sess.close();
        }
        ensure!(take_all(&mut out).is_empty());
        Ok(())
    }
}
