"""Encrypted recovery tests with synthetic secrets and isolated Docker projects."""
import base64
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import backup
import setup

PASSWORD = b"synthetic password for recovery"
SECRET = "12" * 16
USER_KEY = "34" * 16
TOKEN = "56" * 16
WEB_KEY = bytes(range(32))


def invoke(root, action, archive, password=PASSWORD):
    """Pass the password through a private pipe, never in argv or the environment."""
    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(write_fd, "wb") as stream:
            stream.write(password + b"\n")
        with patch.dict(os.environ, MTEVIL_BACKUP_PASSPHRASE_FD=str(read_fd)):
            return backup.run(root, action, archive)
    finally:
        os.close(read_fd)


def installation(root, project, image, port):
    root.mkdir(mode=0o700)
    cfg = dict(role="direct", listen="0.0.0.0:24443", sni="example.com", cover="127.0.0.1:9",
               secret_file="/var/lib/mtevil/proxy-secret", users_file="/var/lib/mtevil/users.json",
               replay_file="/var/lib/mtevil-replay/replay.bin",
               dc=[f"{n}=127.0.0.1:9" for n in range(1, 6)], dc_probe_interval_secs=0,
               dc_media_override=[], fake_tls_cert_bytes=2878)
    (root / "config.json").write_text(json.dumps(cfg))
    (root / "compose.yaml").write_text(setup.render_compose(
        Path(__file__).parent.parent, root, "direct", include_build=False))
    (root / ".env").write_text(
        f"MTEVIL_PROJECT={project}\nMTEVIL_IMAGE={image}\nMTEVIL_PORT={port}\n"
        "MTEVIL_PUBLIC_HOST=relay.example.com\nMTEVIL_BIND=127.0.0.1\n")
    return cfg


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="recovery test ")))
        self.source = self.tmp / "source"
        self.target = self.tmp / "target"
        self.archive = self.tmp / "private.gpg"
        self.cfg = installation(self.source, "test-source", "ghcr.io/rsnest/mtevil:v0.8.0", 24321)
        self.volume = self.tmp / "state"
        self.volume.mkdir()
        self.restored = self.tmp / "new-volume"
        self.state = {
            "proxy-secret": (SECRET + "\n").encode(),
            "users.json": json.dumps({"phone": USER_KEY}).encode(),
            "allowed-sni.txt": b"example.com\nlegacy.example.com\n",
            "traffic-policy.json": b'{"revision":2,"ceiling":90,"adaptive":true,"weights":{"phone":2}}',
            "ad-tag": b"ab" * 16,
        }
        self.enterContext(patch.dict(os.environ, {"PATH": os.environ["PATH"], "HOME": str(self.tmp)},
                                     clear=True))
        self.output = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.output))
        self.enterContext(contextlib.redirect_stderr(self.output))
        self.enterContext(patch.object(setup, "wait_service_healthy"))
        self.calls = []
        self.failure = None
        self.docker_call = backup._docker
        self.enterContext(patch.object(backup, "_docker", side_effect=self.docker))

    def tearDown(self):
        for marker in (SECRET, USER_KEY, TOKEN, PASSWORD.decode(), "private.example.com"):
            self.assertNotIn(marker, self.output.getvalue())
            self.assertNotIn(marker, str(self.calls))

    def docker(self, args, data=None, **options):
        self.calls.append(args)
        if self.failure and self.failure in args:
            raise OSError("private.example.com " + SECRET)
        if args[:3] == ["docker", "volume", "inspect"]:
            return b"test-source_state\n"
        if "/bin/sh" in args:
            # Exercise the actual volume transfer scripts against private test directories.
            source = args[1] == "run"
            directory = self.volume if source else self.restored
            directory.mkdir(exist_ok=True)
            command = args[args.index("-ec"):]
            command[1] = command[1].replace("cd /var/lib/mtevil", "cd .")
            return subprocess.run(["/bin/sh", *command], input=data, capture_output=True,
                                  cwd=directory, check=True).stdout
        if "down" in args:
            self.assertIn("--volumes", args)
            self.assertNotIn("test-source", args)
            if self.restored.exists():
                shutil.rmtree(self.restored)
        return b""

    def save(self):
        (self.source / "config.json").write_text(json.dumps(self.cfg))
        for name, value in self.state.items():
            (self.volume / name).write_bytes(value)
        self.assertEqual(invoke(self.source, "backup", self.archive), 0, self.output.getvalue())
        self.calls.clear()

    def test_uncreated_users_file_only_allowed_with_primary_secret(self):
        self.state.pop("users.json")
        with self.assertRaises(backup.BackupError):
            backup._credentials({}, {key: value for key, value in self.cfg.items() if key != "secret_file"})
        self.save()
        self.assertEqual(invoke(self.target, "restore", self.archive), 0, self.output.getvalue())
        self.assertEqual((self.restored / "proxy-secret").read_bytes(), self.state["proxy-secret"])
        self.assertFalse((self.restored / "users.json").exists())

    def test_roundtrip_preserves_links_settings_and_private_state(self):
        with (self.source / "compose.yaml").open("a") as stream:
            stream.write("\n# not executable after restore\n")
        (self.source / "cluster.json").write_text('["edge-1","edge-2"]')
        (self.volume / "unknown").write_text("do not copy")
        self.save()
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
        content = self.archive.read_bytes()
        for value in (PASSWORD, SECRET.encode(), USER_KEY.encode(), b"legacy.example.com"):
            self.assertNotIn(value, content)
        self.assertEqual(invoke(self.source, "backup", self.archive), 1)
        self.assertEqual(self.archive.read_bytes(), content)
        self.assertEqual(invoke(self.target, "restore", self.archive), 0, self.output.getvalue())
        saved = setup.load_existing_defaults(self.target)
        self.assertEqual(saved["config"], self.cfg)
        self.assertEqual(setup.resolve_client_server_and_port(saved), ("relay.example.com", 24321))
        self.assertNotEqual(saved["MTEVIL_PROJECT"], "test-source")
        self.assertNotIn("not executable", (self.target / "compose.yaml").read_text())
        self.assertEqual(json.loads((self.target / "cluster.json").read_bytes()), ["edge-1", "edge-2"])
        self.assertEqual({p.name: p.read_bytes() for p in self.restored.iterdir()}, self.state)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.restored.iterdir()))
        self.assertTrue(any("--check-config" in args for args in self.calls))
        self.assertTrue(any("up" in args for args in self.calls))
        self.calls.clear()
        self.assertEqual(invoke(self.target, "restore", self.archive), 1)
        self.assertFalse(self.calls)

    def test_installed_cli_uses_encrypted_backup_module_from_release(self):
        import build_panel

        deploy = Path(__file__).resolve().parent
        bundle = self.tmp / "mtevil-release"
        build_panel.build(deploy, bundle)
        for name in ("mtevilctl", "install.sh"):
            shutil.copyfile(deploy / name, bundle / name)
        files = ["install.sh", "setup.py", "mtevilctl", "panel.pyz"]
        (bundle / "SHA256SUMS").write_bytes(
            subprocess.check_output(["sha256sum", *files], cwd=bundle))
        self.target = self.tmp / "mtevil"
        self.archive = self.tmp / "private-backups" / "proxy.gpg"
        self.archive.parent.mkdir(mode=0o700)
        for name, value in self.state.items():
            (self.volume / name).write_bytes(value)
        self.restored.mkdir()
        docker = self.tmp / "docker"
        docker.write_text("""#!/usr/bin/env python3
import os
import subprocess
import sys
args = sys.argv[1:]
if args[:2] == ["volume", "inspect"]:
    print("test-source_state")
elif "-ec" in args:
    directory = "state" if args[0] == "run" else "new-volume"
    command = args[args.index("-ec"):]
    command[1] = command[1].replace("cd /var/lib/mtevil", "cd .")
    sys.exit(subprocess.call(["/bin/sh", *command], cwd=os.path.join(os.environ["HOME"], directory)))
elif args[0] == "compose" and "ps" in args:
    print("cid")
elif args == ["inspect", "cid"]:
    print('[{"State":{"Health":{"Status":"healthy"}}}]')
""")
        docker.chmod(0o755)
        for action, root in (("backup", self.source), ("restore", self.target)):
            # Install only the release tools, as in docs/backup.md. On the new
            # host no compose file exists yet, so exercise HOME discovery too.
            if action == "restore":
                subprocess.run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=bundle,
                               check=True, stdout=subprocess.DEVNULL)
                root.mkdir(mode=0o700)
            subprocess.run(["install", "-m", "0755", "setup.py", "mtevilctl", root],
                           cwd=bundle, check=True)
            subprocess.run(["install", "-m", "0644", "panel.pyz", root],
                           cwd=bundle, check=True)
            read_fd, write_fd = os.pipe()
            with os.fdopen(write_fd, "wb") as stream:
                stream.write(PASSWORD + b"\n")
            with os.fdopen(read_fd, "rb"):
                env = dict(os.environ, PATH=str(self.tmp) + os.pathsep + os.environ["PATH"],
                           MTEVIL_BACKUP_PASSPHRASE_FD=str(read_fd))
                result = subprocess.run([root / "mtevilctl", action, self.archive],
                                        stdin=subprocess.DEVNULL, env=env, capture_output=True,
                                        text=True, timeout=15, pass_fds=(read_fd,))
            self.output.write(result.stdout + result.stderr)
            self.assertEqual(result.returncode, 0, self.output.getvalue())
        self.assertEqual((self.restored / "users.json").read_bytes(), self.state["users.json"])
        self.assertEqual(setup.load_existing_defaults(self.target)["config"], self.cfg)

    def test_edge_preserves_transport_token_and_secret_ws_path(self):
        self.cfg.update(role="edge", egress_token_file="/var/lib/mtevil/egress-token",
                        egress_upstreams=["wss://private.example.com/ws/hidden"])
        self.state["egress-token"] = TOKEN.encode()
        self.save()
        self.assertEqual(invoke(self.target, "restore", self.archive), 0, self.output.getvalue())
        self.assertEqual((self.restored / "egress-token").read_text(), TOKEN)
        self.assertEqual(json.loads((self.target / "config.json").read_bytes()), self.cfg)

    def test_egress_restores_its_shared_token_and_domain_without_client_keys(self):
        self.cfg = dict(role="egress", listen="0.0.0.0:29443", egress_ws_path="/ws/hidden",
                        egress_token_file="/var/lib/mtevil/egress-token", dc=["2=127.0.0.1:9"])
        self.state = {"egress-token": TOKEN.encode()}
        with (self.source / ".env").open("a") as stream:
            stream.write("MTEVIL_EGRESS_DOMAIN=relay.example.com\n")
        self.save()
        self.assertEqual(invoke(self.target, "restore", self.archive), 0, self.output.getvalue())
        self.assertEqual((self.restored / "egress-token").read_text(), TOKEN)
        self.assertFalse((self.restored / "proxy-secret").exists())
        saved = setup.load_existing_defaults(self.target)
        self.assertEqual(saved["MTEVIL_EGRESS_DOMAIN"], "relay.example.com")
        self.assertEqual(saved["config"], self.cfg)

    def test_webproxy_binary_key_and_named_credentials(self):
        self.cfg.update(enable_dd=True, listen="127.0.0.1:24321")
        (self.source / "compose.yaml").write_text("services:\n  mtevil:\n    network_mode: host\n")
        with (self.source / ".env").open("a") as stream:
            stream.write("MTEVIL_WEBPROXY=1\nMTEVIL_MANAGED_CADDY=1\n"
                         "MTEVIL_WEBPROXY_HOST=relay.example.com\nMTEVIL_WEBPROXY_BASE_PATH=app\n"
                         "MTEVIL_WEBPROXY_CARRIER=websocket\nMTEVIL_TPROXY_LISTEN=127.0.0.1:8080\n"
                         "MTEVIL_TPROXY_ADMIN=127.0.0.1:8081\n")
        tp = setup.render_tproxy_config("relay.example.com", "app", "127.0.0.1:8080",
                                        "127.0.0.1:8081", public_dir="/srv/tproxy-site")
        (self.source / "tproxy.json").write_text(json.dumps(tp))
        self.state["tproxy-token.key"] = WEB_KEY
        profiles = setup.build_tproxy_profiles_data(SECRET, {"phone": USER_KEY}, "127.0.0.1:24321")
        self.state["tproxy-profiles.json"] = json.dumps(profiles).encode()
        self.save()
        self.assertEqual(invoke(self.target, "restore", self.archive), 0, self.output.getvalue())
        self.assertEqual((self.restored / "tproxy-token.key").read_bytes(), WEB_KEY)
        self.assertEqual(json.loads((self.restored / "tproxy-profiles.json").read_bytes()), profiles)
        self.assertEqual(json.loads((self.target / "tproxy.json").read_bytes()), tp)
        self.assertTrue((self.target / "Caddyfile").is_file())

    def test_wrong_password_tampering_and_plaintext_never_reach_docker(self):
        self.save()
        raw = self.archive.read_bytes()
        self.assertEqual(invoke(self.target, "restore", self.archive, b"wrong password"), 1)
        for value in (raw[:-1], raw[:-3] + bytes([raw[-3] ^ 1]) + raw[-2:], b'{"format":"mtevil"}'):
            self.archive.write_bytes(value)
            self.assertEqual(invoke(self.target, "restore", self.archive), 1)
        self.assertFalse(self.calls)
        self.assertFalse((self.target / ".env").exists())

    def test_output_limits_reject_compressed_and_oversized_input(self):
        # A legitimate GPG message with compression must still respect the
        # output cap before any decrypted JSON can be parsed.
        with tempfile.TemporaryDirectory() as home:
            read_fd, write_fd = os.pipe()
            with os.fdopen(write_fd, "wb") as stream:
                stream.write(PASSWORD + b"\n")
            with os.fdopen(read_fd, "rb"):
                result = subprocess.run(
                    ["gpg", "--no-options", "--homedir", home, "--batch", "--no-autostart",
                     "--pinentry-mode", "loopback", "--passphrase-fd", str(read_fd),
                     "--no-symkey-cache", "--s2k-count", "65011712", "--cipher-algo", "AES256",
                     "--compress-algo", "ZLIB", "--symmetric", "--output", "-"],
                    input=b"x" * (backup.MAX_CLEAR + 1024), capture_output=True, timeout=30,
                    pass_fds=(read_fd,), check=True)
        self.assertLess(len(result.stdout), backup.MAX_CLEAR)
        with self.assertRaises(backup.BackupError):
            backup._gpg(result.stdout, PASSWORD, decrypt=True)
        with self.archive.open("wb") as stream:
            stream.truncate(backup.MAX_ARCHIVE + 1)
        with patch.object(backup, "_gpg") as gpg:
            self.assertEqual(invoke(self.target, "restore", self.archive), 1)
            gpg.assert_not_called()
        self.assertFalse(self.calls)

    def test_no_insecure_password_fallback_and_no_password_in_argv(self):
        with patch.object(backup.getpass, "getpass", side_effect=["one password", "different password"]):
            self.assertEqual(backup.run(self.source, "backup", self.archive), 1)
        self.assertFalse(self.calls)
        with patch.object(backup.subprocess, "run", wraps=subprocess.run) as called:
            self.save()
        for call in called.call_args_list:
            self.assertNotIn(PASSWORD.decode(), repr(call.args))
            if call.args[0][0] == "gpg":
                self.assertIn("--passphrase-fd", call.args[0])

    def test_damaged_user_data_never_produces_a_misleading_backup(self):
        (self.volume / "proxy-secret").write_bytes(SECRET.encode())
        for raw in (b"{}", b"{" + SECRET.encode(), b"x" * (backup.MAX_FILE + 1)):
            (self.volume / "users.json").write_bytes(raw)
            if raw == b"{}":
                (self.volume / "traffic-policy.json").write_text('{"revision":7,"weights":{"phone":0}}')
            self.assertEqual(invoke(self.source, "backup", self.archive), 1)
            self.assertFalse(self.archive.exists())
            (self.volume / "traffic-policy.json").unlink(missing_ok=True)

    def test_archive_write_error_is_atomic(self):
        for name, value in self.state.items():
            (self.volume / name).write_bytes(value)
        with patch.object(backup.os, "fsync", side_effect=OSError("disk full")):
            self.assertEqual(invoke(self.source, "backup", self.archive), 1)
        self.assertFalse(self.archive.exists())
        self.assertFalse(list(self.tmp.glob(".backup-*")))

    def test_even_encrypted_untrusted_archive_cannot_inject_commands_or_paths(self):
        self.save()
        saved = json.loads(backup._gpg(self.archive.read_bytes(), PASSWORD, decrypt=True))
        for field, key, value in [
            ("state", "../outside", base64.b64encode(b"unsafe").decode()),
            ("config", "users_file", "/tmp/users.json"),
            ("env", "MTEVIL_PORT", "8080\nMTEVIL_IMAGE=other"),
            ("env", "MTEVIL_IMAGE", "untrusted:latest"),
            ("env", "COMPOSE_FILE", "../compose.yaml"),
        ]:
            with self.subTest(key=key):
                altered = dict(saved, **{field: dict(saved[field], **{key: value})})
                self.archive.write_bytes(backup._gpg(json.dumps(altered).encode(), PASSWORD))
                self.assertEqual(invoke(self.target, "restore", self.archive), 1)
        self.assertFalse(self.calls)
        self.assertFalse((self.tmp / "outside").exists())

    def test_partial_restore_cleans_only_its_new_project_and_can_retry(self):
        self.save()
        for failure in ("--check-config", "up"):
            self.failure = failure
            self.calls.clear()
            self.assertEqual(invoke(self.target, "restore", self.archive), 1)
            self.assertTrue(any("down" in args for args in self.calls))
            self.assertFalse(self.restored.exists())
            self.assertFalse((self.target / "compose.yaml").exists())
            self.assertFalse((self.target / "config.json").exists())
            self.assertTrue((self.source / "config.json").exists())
        self.failure = None
        self.assertEqual(invoke(self.target, "restore", self.archive), 0)

    def test_interrupted_update_and_broken_symlink_are_not_snapshot_sources(self):
        for name, value in self.state.items():
            (self.volume / name).write_bytes(value)
        journal = self.source / ".update-pending"
        journal.mkdir()
        self.assertEqual(invoke(self.source, "backup", self.archive), 1)
        journal.rmdir()
        (self.source / "cluster.json").symlink_to(self.tmp / "gone")
        self.assertEqual(invoke(self.source, "backup", self.archive), 1)
        self.assertFalse(self.archive.exists())

    def test_failed_publication_never_deletes_a_racing_owner_file(self):
        self.save()
        publish = os.link

        def late_file(source, destination):
            if destination == self.target / ".env":
                destination.write_bytes(b"owner")
            return publish(source, destination)

        with patch.object(backup.os, "link", side_effect=late_file):
            self.assertEqual(invoke(self.target, "restore", self.archive), 1)
        self.assertEqual((self.target / ".env").read_bytes(), b"owner")
        self.assertFalse((self.target / "config.json").exists())
        self.assertFalse(self.restored.exists())
        self.assertTrue(any("down" in args for args in self.calls))

    def test_no_inherited_compose_fields_can_override_the_archived_ports(self):
        with patch.dict(os.environ, MTEVIL_PORT="9443", MTEVIL_BIND="0.0.0.0", COMPOSE_FILE="other.yaml"), \
                patch.object(backup.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as docker:
            self.docker_call(["docker", "compose", "config"])
        self.assertNotIn("MTEVIL_PORT", docker.call_args.kwargs["env"])
        self.assertNotIn("MTEVIL_BIND", docker.call_args.kwargs["env"])
        self.assertNotIn("COMPOSE_FILE", docker.call_args.kwargs["env"])

    def test_no_follow_no_overwrite_and_locking(self):
        linked = self.tmp / "linked"
        linked.symlink_to(self.source)
        self.assertEqual(invoke(linked, "backup", self.archive), 1)
        with (self.source / ".traffic.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(invoke(self.source, "backup", self.archive), 1)
        self.assertFalse(self.calls)
        (self.volume / "proxy-secret").symlink_to(self.source / "config.json")
        self.assertEqual(invoke(self.source, "backup", self.archive), 1)
        self.assertFalse(self.archive.exists())
        self.archive.symlink_to(self.source / "config.json")
        self.assertEqual(invoke(self.target, "restore", self.archive), 1)
        self.assertEqual(invoke(self.source, "backup", self.archive), 1)


class BackupDockerTests(unittest.TestCase):
    def test_restore_on_fresh_project_preserves_telegram_link(self):
        image = os.environ.get("MTEVIL_TEST_IMAGE")
        if not image or not shutil.which("docker"):
            self.skipTest("requires Docker and MTEVIL_TEST_IMAGE")
        import socket

        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, MTEVIL_IMAGE=image):
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            tmp = Path(td)
            project = "mtevil-backup-" + os.urandom(8).hex()
            source, target, archive = tmp / "source", tmp / "target", tmp / "offline.gpg"
            installation(source, project, image, port)
            base = setup.compose_cmd(source, project)

            def links(directory):
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(setup.run_link_command(directory, all_users=True), 0)
                    self.assertEqual(setup.run_link_command(directory, user="phone",
                                                            sni_override="legacy.example.com"), 0)
                    return output.getvalue()

            try:
                setup.write_volume_secret_stdin(base, "/var/lib/mtevil/proxy-secret", SECRET)
                setup.write_volume_file(base, "/var/lib/mtevil/users.json", json.dumps({"phone": USER_KEY}))
                setup.write_volume_file(base, "/var/lib/mtevil/allowed-sni.txt", "example.com\nlegacy.example.com\n")
                setup.run(base + ["up", "-d", "--no-build", "mtevil"])
                setup.wait_healthy(base)
                before = links(source)
                self.assertTrue("relay.example.com" in before and "phone" in before)
                self.assertEqual(invoke(source, "backup", archive), 0)
            finally:
                setup.run(base + ["down", "--volumes"])
            self.assertEqual(invoke(target, "restore", archive), 0)
            restored_project = setup.load_existing_defaults(target)["MTEVIL_PROJECT"]
            restored = setup.compose_cmd(target, restored_project)
            try:
                self.assertNotEqual(restored_project, project)
                self.assertTrue(links(target) == before, "restored links differ")
                owners = setup.run(restored + ["exec", "-T", "mtevil", "stat", "-c", "%u:%g %a",
                                               "/var/lib/mtevil/users.json", "/var/lib/mtevil/proxy-secret"])
                self.assertEqual(owners.stdout.splitlines(), ["10001:10001 600"] * 2)
            finally:
                setup.run(restored + ["down", "--volumes"])
