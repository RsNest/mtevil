#![cfg(unix)]

use anyhow::{ensure, Result};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[test]
fn conflicting_link_selectors_stop_before_a_config_read() -> Result<()> {
    let result = Command::new(env!("CARGO_BIN_EXE_mtevil"))
        .args([
            "link",
            "--config",
            "/missing",
            "--server",
            "example.org",
            "--user",
            "guest",
            "--all",
        ])
        .output()?;
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    Ok(())
}

#[test]
fn inv06_inv08_two_processes_preserve_users_permissions_and_private_keys() -> Result<()> {
    let dir = std::env::temp_dir().join(format!(
        "mtevil-users-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let path = dir.join("users.json");
    let start = |name| {
        Command::new(env!("CARGO_BIN_EXE_mtevil"))
            .arg("user-add")
            .arg("--users-file")
            .arg(&path)
            .arg("--name")
            .arg(name)
            .env("TOKIO_WORKER_THREADS", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };
    let a = start("first")?;
    let b = start("second")?;
    let results = [a.wait_with_output()?, b.wait_with_output()?];
    let map: BTreeMap<String, String> = serde_json::from_slice(&fs::read(&path)?)?;
    assert_eq!(map.len(), 2);
    assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
    for output in results {
        ensure!(output.status.success());
        for key in map.values() {
            ensure!(key.len() == 32);
            for bytes in [&output.stdout, &output.stderr] {
                ensure!(
                    !String::from_utf8_lossy(bytes).contains(key),
                    "key in CLI output"
                );
            }
        }
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn inv06_inv08_bad_users_file_is_never_silent_or_echoed() -> Result<()> {
    let dir = std::env::temp_dir().join(format!(
        "mtevil-invalid-users-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let path = dir.join("users.json");
    let list = || {
        Command::new(env!("CARGO_BIN_EXE_mtevil"))
            .arg("user-list")
            .arg("--users-file")
            .arg(&path)
            .env("TOKIO_WORKER_THREADS", "1")
            .output()
    };
    let marker = "file-content-must-be-private";
    fs::write(&path, serde_json::to_string(marker)?)?;
    let bad_json = list()?;
    fs::remove_file(&path)?;
    std::os::unix::fs::symlink(&path, &path)?;
    let bad_stat = list()?;
    fs::remove_dir_all(dir)?;
    ensure!(
        !bad_json.status.success()
            && String::from_utf8_lossy(&bad_json.stderr).contains("invalid users file JSON")
    );
    ensure!(
        !String::from_utf8_lossy(&bad_json.stderr).contains(marker),
        "leaked users file"
    );
    ensure!(
        !bad_stat.status.success(),
        "reported an inaccessible file as missing"
    );
    Ok(())
}

fn user_command(path: &std::path::Path, command: &str, name: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mtevil"));
    cmd.arg(command)
        .arg("--users-file")
        .arg(path)
        .arg("--name")
        .arg(name)
        .env("TOKIO_WORKER_THREADS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn private_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "mtevil-rotate-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

#[test]
fn inv06_inv08_rotate_replaces_only_the_named_credential_without_printing_it() -> Result<()> {
    let dir = private_dir()?;
    let path = dir.join("users.json");
    let primary = dir.join("proxy-secret");
    let old = "ab".repeat(16);
    let unchanged = "CD".repeat(16);
    let main = "ef".repeat(16);
    fs::write(&primary, &main)?;
    fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({"default":old, "bob":unchanged}))?,
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    let result = user_command(&path, "user-rotate", "default").output()?;
    ensure!(result.status.success(), "rotation failed");
    let map: BTreeMap<String, String> = serde_json::from_slice(&fs::read(&path)?)?;
    ensure!(
        map.len() == 2 && map["bob"] == unchanged,
        "unrelated account changed"
    );
    ensure!(fs::read_to_string(primary)? == main, "primary key changed");
    let replacement = &map["default"];
    ensure!(
        replacement != &old && hex::decode(replacement)?.len() == 16,
        "invalid replacement"
    );
    assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
    for value in [&old, &unchanged, &main, replacement] {
        for bytes in [&result.stdout, &result.stderr] {
            ensure!(
                !String::from_utf8_lossy(bytes).contains(value),
                "key in rotation output"
            );
        }
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn inv06_rotate_and_add_share_the_same_exclusive_lock() -> Result<()> {
    let dir = private_dir()?;
    let path = dir.join("users.json");
    let old = "ff".repeat(16);
    fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({"phone":old}))?,
    )?;
    let rotate = user_command(&path, "user-rotate", "phone").spawn()?;
    let add = user_command(&path, "user-add", "tablet").spawn()?;
    let a = rotate.wait_with_output()?;
    let b = add.wait_with_output()?;
    ensure!(
        a.status.success() && b.status.success(),
        "concurrent edit failed"
    );
    let map: BTreeMap<String, String> = serde_json::from_slice(&fs::read(&path)?)?;
    ensure!(
        map.len() == 2 && map.contains_key("tablet") && map["phone"] != old,
        "lost an edit"
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn inv06_inv08_rotate_rejects_missing_or_damaged_input_without_rewriting() -> Result<()> {
    let dir = private_dir()?;
    let path = dir.join("users.json");
    let rotate = || user_command(&path, "user-rotate", "phone").output();
    ensure!(
        !rotate()?.status.success() && !path.exists(),
        "created missing file"
    );
    let key = "ab".repeat(16);
    let other = "cd".repeat(16);
    let good = format!(r#"{{"phone":"{key}"}}"#);
    for invalid in [
        "{}".to_string(),
        format!(r#"{{"other":"{key}"}}"#),
        format!(r#"{{"phone":"{key}""#),
        format!(r#"{{"phone":"{key}","other":"private-marker"}}"#),
        format!(r#"{{"phone":"{key}","bad name":"{other}"}}"#),
        format!(r#"{{"phone":"{key}","ph\u006fne":"{other}"}}"#),
        format!(r#"{{"phone":"{key}","other":"{}"}}"#, key.to_uppercase()),
        format!("{good} {good}"),
        format!("{}{}", good, " ".repeat(262_144)),
    ] {
        fs::write(&path, &invalid)?;
        let result = rotate()?;
        ensure!(!result.status.success(), "accepted invalid file");
        ensure!(
            fs::read_to_string(&path)? == invalid,
            "modified invalid file"
        );
        for bytes in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(bytes);
            ensure!(
                !text.contains(&key) && !text.contains("private-marker"),
                "private data in error"
            );
        }
    }
    let source = dir.join("other.json");
    fs::write(&source, &good)?;
    fs::remove_file(&path)?;
    std::os::unix::fs::symlink(&source, &path)?;
    ensure!(
        !rotate()?.status.success() && path.is_symlink(),
        "replaced a symlink"
    );
    ensure!(
        fs::read_to_string(source)? == good,
        "modified symlink target"
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}
