#![cfg(unix)]

use anyhow::{ensure, Result};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::process::{Command, Stdio};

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
