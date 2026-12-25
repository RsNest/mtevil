use super::*;

#[tokio::test]
async fn reload_publishes_atomic_generation_and_rejects_bad_allowed_sni() -> Result<()> {
    let dir = std::env::temp_dir().join(format!(
        "mtevil-access-reload-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let users = dir.join("users.json");
    let allowed = dir.join("allowed-sni.txt");
    std::fs::write(
        &users,
        format!("{{\"alice\":\"{}\"}}\n", hex::encode(secret())),
    )?;
    std::fs::write(&allowed, "example.com\nold.example.com\n")?;
    let cfg: Config = serde_json::from_value(json!({
        "role": "direct",
        "listen": "127.0.0.1:0",
        "users_file": users,
        "sni": "example.com",
        "cover": "127.0.0.1:1",
        "dc": ["2=127.0.0.1:1"]
    }))?;
    let mut st = state("127.0.0.1:1".parse()?, "127.0.0.1:1".parse()?);
    {
        let sm = Arc::get_mut(&mut st).context("unique state")?;
        sm.sni = "example.com".into();
        sm.access = access_lock(
            vec![NamedSecret {
                name: "alice".into(),
                key: Zeroizing::new(secret()),
            }],
            "example.com,old.example.com",
        );
    }
    let initial = st.current_access();
    ensure!(initial.generation == 1);
    // Change users AND break allowed-sni: nothing may be published.
    std::fs::write(
        &users,
        format!("{{\"bob\":\"{}\"}}\n", hex::encode([0x55u8; 16])),
    )?;
    std::fs::write(&allowed, "not a valid hostname\n")?;
    st.reload_secrets(&cfg);
    let after_bad = st.current_access();
    ensure!(after_bad.generation == 1);
    ensure!(after_bad.secrets[0].name == "alice");
    ensure!(*after_bad.allowed_snis == "example.com,old.example.com");
    ensure!(
        State::access_error_code(&anyhow::anyhow!("invalid SNI hostname in allowed-SNI file"))
            == "allowed_sni_invalid"
    );
    ensure!(
        State::access_error_code(&anyhow::anyhow!("invalid 32-hex secret in users_file"))
            == "users_file_invalid_secret"
    );
    ensure!(State::access_error_code(&anyhow::anyhow!("users file")) == "users_file_unreadable");
    ensure!(
        State::access_error_code(&anyhow::anyhow!("allowed-SNI file exceeds 256 KiB"))
            == "allowed_sni_too_large"
    );

    // Fix allowed-sni: both users and SNI publish together under generation 2.
    std::fs::write(&allowed, "example.com\nnew.example.com\n")?;
    st.reload_secrets(&cfg);
    let updated = st.current_access();
    ensure!(updated.generation == 2);
    ensure!(updated.secrets.len() == 1 && updated.secrets[0].name == "bob");
    ensure!(*updated.allowed_snis == "example.com,new.example.com");
    // A handshake holding the old snapshot keeps generation 1 values.
    ensure!(initial.generation == 1);
    ensure!(initial.secrets[0].name == "alice");
    ensure!(*initial.allowed_snis == "example.com,old.example.com");

    // Explicit empty valid users list revokes everyone; missing file must not resurrect them.
    std::fs::write(&users, "{}\n")?;
    st.reload_secrets(&cfg);
    let empty = st.current_access();
    ensure!(empty.generation == 3);
    ensure!(empty.secrets.is_empty());
    std::fs::remove_file(&users)?;
    st.reload_secrets(&cfg);
    let still_empty = st.current_access();
    ensure!(still_empty.generation == 3);
    ensure!(still_empty.secrets.is_empty());

    // Read error / parse error on allowed-sni also keeps the whole snapshot unchanged.
    std::fs::write(
        &users,
        format!("{{\"carol\":\"{}\"}}\n", hex::encode(secret())),
    )?;
    std::fs::remove_file(&allowed)?;
    std::fs::create_dir(&allowed)?;
    st.reload_secrets(&cfg);
    let blocked = st.current_access();
    ensure!(blocked.generation == 3);
    ensure!(blocked.secrets.is_empty());
    std::fs::remove_dir(&allowed)?;

    // Missing optional allowed-sni file publishes primary-only list together with users.
    st.reload_secrets(&cfg);
    let primary = st.current_access();
    ensure!(primary.generation == 4);
    ensure!(primary.secrets.len() == 1 && primary.secrets[0].name == "carol");
    ensure!(*primary.allowed_snis == "example.com");
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_snapshot_readers_never_see_mixed_generation() -> Result<()> {
    let st = Arc::new(state("127.0.0.1:1".parse()?, "127.0.0.1:1".parse()?));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4usize {
        let st = st.clone();
        let done = done.clone();
        readers.push(tokio::spawn(async move {
            let mut reads = 0usize;
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let snap = st.current_access();
                let name = snap.secrets.first().map(|s| s.name.as_str());
                let sni = snap.allowed_snis.as_str();
                ensure!(
                    (name == Some("alice") && sni == "example.com,old.example.com")
                        || (name == Some("bob") && sni == "example.com,new.example.com"),
                    "mixed snapshot generation {}: name={name:?} sni={sni}",
                    snap.generation
                );
                reads += 1;
                if reads.is_multiple_of(64) {
                    tokio::task::yield_now().await;
                }
            }
            Ok::<_, anyhow::Error>(reads)
        }));
    }
    for i in 0..200usize {
        let current = st.current_access();
        let to_bob = i % 2 == 0;
        let candidate = AccessCandidate {
            secrets: Arc::new(vec![NamedSecret {
                name: if to_bob { "bob" } else { "alice" }.into(),
                key: Zeroizing::new(if to_bob { [0x55u8; 16] } else { secret() }),
            }]),
            allowed_snis: if to_bob {
                "example.com,new.example.com".into()
            } else {
                "example.com,old.example.com".into()
            },
        };
        st.publish_access_candidate(candidate, &current);
        if i % 32 == 0 {
            tokio::task::yield_now().await;
        }
    }
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut total = 0usize;
    for reader in readers {
        total += reader.await??;
    }
    ensure!(total > 0);
    Ok(())
}

#[tokio::test]
async fn users_hot_reload_add_and_delete_during_active_download() -> Result<()> {
    let mut cover = cover_mock().await?;
    let dc = TcpListener::bind("127.0.0.1:0").await?;
    let dc_addr = dc.local_addr()?;

    let dir = std::env::temp_dir().join(format!(
        "mtevil-users-hot-reload-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let users_path = dir.join("users.json");
    // Start with ONLY `users_file` (no `secret_file`) containing a single initial user `bob`,
    // so we test both background adding of `alice` and background deletion of the LAST user!
    std::fs::write(
        &users_path,
        format!("{{\"bob\":\"{}\"}}\n", hex::encode([0x44u8; 16])),
    )?;

    let file_cfg = Config {
        flow_mbps: 0,
        role: Role::Direct,
        listen: "127.0.0.1:0".parse()?,
        secret_file: None,
        users_file: Some(users_path.clone()),
        replay_file: None,
        sni: "example.com".into(),
        cover: cover.addr.to_string(),
        enable_dd: true,
        proxy_protocol: false,
        proxy_protocol_allow_from: Vec::new(),
        dc: vec![format!("2={dc_addr}")],
        egress_upstreams: Vec::new(),
        egress_strategy: EgressStrategy::RoundRobin,
        egress_token_file: None,
        egress_ws_path: None,
        egress_ws_pool_size: 4,
        egress_tls_ca_file: None,
        max_connections: 16,
        client_hello_timeout_secs: 2,
        handshake_timeout_secs: 2,
        idle_timeout_secs: 5,
        drain_timeout_secs: 1,
        fake_tls_cert_bytes: wire::DEFAULT_CERT_BYTES,
        fake_tls_cert_bytes_explicit: false,
        fake_tls_cert_jitter: 0,
        flight_shaping: false,
        client_mss: None,
        client_mss_bulk: None,
        alert_webhook_url: None,
        egress_cooldown_base_ms: config::default_egress_cooldown_base_ms(),
        egress_cooldown_max_ms: config::default_egress_cooldown_max_ms(),
        egress_probe_interval_secs: config::default_egress_probe_interval_secs(),
        egress_probe_degraded_interval_secs: config::default_egress_probe_degraded_interval_secs(),
        egress_hedge_ms: config::default_egress_hedge_ms(),
        egress_accept_legacy: config::default_egress_accept_legacy(),
        egress_mptcp: false,
        egress_use_mtv3: config::default_egress_use_mtv3(),
        egress_allow_from: Vec::new(),
        egress_max_failed_per_ip: config::default_egress_max_failed_per_ip(),
        egress_nonce_cache_capacity: None,
        dc_media_override: config::default_dc_media_override(),
        dc_probe_interval_secs: config::default_dc_probe_interval_secs(),
        cover_dns_ttl_secs: config::default_cover_dns_ttl_secs(),
        diagnostics: false,
        metrics_listen: None,
        me: config::MeConfig::default(),
    };

    let mut proxy_state = state(cover.addr, dc_addr);
    {
        let sm = Arc::get_mut(&mut proxy_state).context("unique state")?;
        sm.access = access_lock(file_cfg.secrets()?, "example.com");
        sm.enable_dd = true;
        sm.client_hello = Duration::from_secs(1);
        sm.handshake = Duration::from_secs(1);
        sm.idle = Duration::from_secs(3);
    }

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let reload_task = spawn_users_reloader(
        proxy_state.clone(),
        file_cfg.clone(),
        Duration::from_millis(60),
        stop_rx,
    );

    // 1. Malformed JSON must not clobber existing `bob` when background reloader runs.
    std::fs::write(&users_path, "{invalid json")?;
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(proxy_state.current_secrets().len(), 1);
    assert_eq!(proxy_state.current_secrets()[0].name, "bob");

    // 2. Replace with ONLY `alice` (using the fixture secret) and wait for background reloader.
    {
        let _lock = lock_users_file(&users_path)?;
        let mut map = std::collections::BTreeMap::new();
        map.insert("alice".to_string(), hex::encode(secret()));
        write_users_map_atomic(&users_path, &map)?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while proxy_state
        .current_secrets()
        .first()
        .map(|s| s.name.as_str())
        != Some("alice")
    {
        ensure!(
            Instant::now() < deadline,
            "background reloader did not load alice"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // 3. Open an active session for `alice` and keep it open while deleting the LAST user `alice`!
    let (mut alice_open, alice_task) = proxy(proxy_state.clone()).await?;
    let dc_task = tokio::spawn(async move {
        let (mut peer, _) = dc.accept().await?;
        let mut header = [0u8; 64];
        peer.read_exact(&mut header).await?;
        let mut decode = AesCtr::new_from_slices(&header[8..40], &header[40..56])?;
        let mut plain = header;
        wire::crypt(&mut decode, &mut plain);
        let mut payload = vec![0; CLIENT_PAYLOAD.len()];
        peer.read_exact(&mut payload).await?;
        wire::crypt(&mut decode, &mut payload);
        assert_eq!(payload, CLIENT_PAYLOAD);
        let reversed: Vec<_> = header[8..56].iter().rev().copied().collect();
        let mut encode = AesCtr::new_from_slices(&reversed[..32], &reversed[32..])?;
        let mut reply = DC_REPLY.to_vec();
        wire::crypt(&mut encode, &mut reply);
        peer.write_all(&reply).await?;
        peer.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let raw = hello()?;
    alice_open.write_all(&raw).await?;
    flight(&mut alice_open, &raw).await?;

    // Delete the LAST user (`alice`) leaving `{}` in `users.json`, and wait for background reloader!
    {
        let _lock = lock_users_file(&users_path)?;
        let map = std::collections::BTreeMap::new();
        write_users_map_atomic(&users_path, &map)?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while !proxy_state.current_secrets().is_empty() {
        ensure!(
            Instant::now() < deadline,
            "background reloader did not revoke the last deleted user"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // 4. New connection with `alice`'s deleted last secret is rejected to cover.
    let (mut alice_new, new_task) = proxy(proxy_state.clone()).await?;
    alice_new.write_all(&hello()?).await?;
    alice_new.shutdown().await?;
    let relayed_to_cover = timeout(Duration::from_secs(2), cover.received.recv())
        .await?
        .context("deleted last user hello must go to cover")?;
    assert!(!relayed_to_cover.is_empty());
    timeout(Duration::from_secs(2), new_task).await???;

    // 5. Meanwhile, `alice_open` (already authenticated before deletion) completes its download!
    let mut bytes = fixture("init")?;
    bytes.extend_from_slice(&fixture("payload")?);
    alice_open.write_all(&wire::record(0x17, &bytes)?).await?;
    alice_open.shutdown().await?;
    let mut reply = Vec::new();
    while reply.len() < DC_REPLY.len() {
        let (kind, part) = read_record(&mut alice_open).await?;
        assert_eq!(kind, 0x17);
        reply.extend_from_slice(&part);
    }
    assert_eq!(reply, fixture("reply")?);
    timeout(Duration::from_secs(2), alice_task).await???;
    timeout(Duration::from_secs(2), dc_task).await???;

    let _ = stop_tx.send(());
    let _ = reload_task.await;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
