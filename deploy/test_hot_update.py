"""Exercise the hot-update CLI and file transaction using an isolated Docker double."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import setup


class HotUpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.workers = setup._worker_directory(self.root, create=True)
        self.active = self.workers / "mtevil"
        (self.root / ".env").write_text("MTEVIL_PROJECT=hot-test\n")
        (self.root / "config.json").write_text('{"role":"egress"}')
        (self.root / "compose.yaml").write_text(
            setup.render_compose(self.root, self.root, "egress", hot_upgrade=True)
        )
        self.cid = "a" * 64
        self.source = "b" * 64
        self.image = "sha256:" + "c" * 64
        self.target = "v1.2.3"
        self.live = "0.1.0-dev"
        self.generation = 100
        self.info = {
            "Id": self.cid, "Path": setup.HOT_BINARY, "Args": list(setup.HOT_ARGS),
            "State": {"Running": True, "StartedAt": "first"},
            "Config": {"Env": ["MTEVIL_WORKER_PATH=/opt/mtevil-worker/mtevil"],
                       "User": "10001:10001", "Labels": {
                           "com.docker.compose.service": "mtevil", "com.docker.compose.project": "hot-test"}},
            "HostConfig": {"Init": True, "ReadonlyRootfs": True},
            "Mounts": [{"Type": "bind", "Source": str(self.workers),
                        "Destination": "/opt/mtevil-worker", "RW": False}],
        }
        self.calls = []
        self.failure = None
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ, MTEVIL_UPDATE_IMAGE="mtevil:test"))
        self.stack.enter_context(patch.object(setup, "run", side_effect=self.docker))
        self.output = io.StringIO()
        self.stack.enter_context(contextlib.redirect_stdout(self.output))
        self.stack.enter_context(contextlib.redirect_stderr(self.output))

    def docker(self, argv, **kwargs):
        self.calls.append(argv)
        self.assertEqual(argv[0], "docker")
        cmd = argv[1]
        output, error, rc = "", "", 0
        if cmd == "compose":
            self.assertEqual(argv[-3:], ["ps", "-q", "mtevil"])
            output = self.cid
        elif cmd == "inspect":
            self.assertEqual(argv[2], self.cid)
            output = json.dumps([self.info])
        elif cmd == "image":
            self.assertEqual(argv[2:], ["inspect", "mtevil:test"])
            output = json.dumps([{"Id": self.image, "Config": {"Labels": {
                "org.opencontainers.image.version": self.target}}}])
        elif cmd == "create":
            self.assertEqual(argv[-1], self.image)
            output = self.source
        elif cmd == "cp":
            self.assertEqual(argv[2], self.source + ":/usr/local/bin/mtevil")
            path = Path(argv[3])
            self.assertEqual(path.parent.parent, self.workers)
            if self.failure == "link":
                path.symlink_to(self.root / ".env")
            else:
                path.write_bytes(b"candidate")
                path.chmod(0o755)
        elif cmd == "rm":
            self.assertEqual(argv[2:], ["-v", self.source])
        elif cmd == "exec":
            self.assertEqual(argv[2], self.cid)
            if argv[3] == "/bin/cat":
                self.assertTrue(argv[4].endswith("runtime-stats.json"))
                output = json.dumps({
                    "version": self.live, "role": "egress", "started_unix_ms": self.generation,
                    "ts_unix_ms": 1 if self.failure == "stale" else int(time.time() * 1000),
                })
            elif argv[3] == "/bin/sh":
                self.assertIn("PPid", argv[5])
                self.assertIn("SigCgt", argv[5])
                self.assertEqual(argv[-1], setup.HOT_BINARY)
                output = "SigCgt:\t0000000000000800\n" if self.failure != "signal" else "SigCgt:\t0\n"
            elif argv[3] == "stat":
                expected = "/opt/mtevil-worker/mtevil" if self.active.exists() else setup.HOT_BINARY
                self.assertEqual(argv[4:], ["-Lc", "%d:%i", "/proc/42/exe", expected])
                output = "1:123\n1:124\n" if self.failure == "wrong_inode" else "1:123\n1:123\n"
            elif argv[-1] == "--version":
                version = "0.1.0-dev" if argv[3] == setup.HOT_BINARY else self.target
                output = f"mtevil {version if self.failure != 'version' else 'bad'}"
            else:
                self.assertEqual(argv[4:], setup.HOT_ARGS + ["--check-config"])
                if self.failure == "config":
                    rc, error = 1, "sensitive configuration"
                if self.failure == "restart":
                    self.info["State"]["StartedAt"] = "second"
        elif cmd == "kill":
            self.assertEqual(argv[2:], ["--signal=USR2", self.cid])
            if not self.failure:
                self.generation = max(self.generation + 1, time.time_ns() // 1_000_000)
                self.live = self.target if self.active.exists() else "0.1.0-dev"
            elif self.failure == "upgrade_busy":
                # Last update published late, after our preflight sample.
                self.generation += 1
                self.live = self.target if self.active.exists() else "0.1.0-dev"
        elif cmd == "logs":
            event = {"ts_unix_ms": int(time.time() * 1000), "event": self.failure}
            if self.failure in ("stats_stuck", "wrong_inode", "old_event"):
                version = self.target if self.active.exists() else "0.1.0-dev"
                event.update(event="upgrade_complete", details={"pid": 42, "version": version})
                if self.failure == "old_event":
                    event["ts_unix_ms"] = 1
            error = json.dumps(event)
        else:
            self.fail(f"unexpected Docker operation: {cmd}")
        return subprocess.CompletedProcess(argv, rc, output, error)

    def cli(self, *args):
        return setup.main(["update", "--dir", str(self.root), "--hot", *args])

    def signalled(self):
        return any(call[1] == "kill" for call in self.calls)

    def test_opt_in_preserves_one_shot_commands_and_sidecar_environment(self):
        normal = setup.render_compose(self.root, self.root, "egress")
        self.assertNotIn("--hot-upgrade", normal)
        self.assertNotIn("/opt/mtevil-worker", normal)
        hot = setup.render_compose(self.root, self.root, "edge", hot_upgrade=True,
                                   tproxy_sidecar={"include_build": False})
        service = hot.split("\n  tproxy:", 1)[0]
        self.assertIn('entrypoint: ["/usr/local/bin/mtevil"]', service)
        self.assertIn('command: ["--hot-upgrade", "--config", "/etc/mtevil/config.json"]', service)
        self.assertEqual(service.count("environment:"), 1)
        self.assertIn("MTEVIL_PUBLIC_HTTPS_CHECK", service)
        self.assertIn("./workers:/opt/mtevil-worker:ro", service)
        self.assertNotIn("docker.sock", hot)
        self.assertEqual(hot.count("--hot-upgrade"), 1)

    def test_replace_and_restore_without_recreate(self):
        self.assertEqual(self.cli("--version", self.target), 0, self.output.getvalue())
        self.assertTrue(self.signalled())
        self.assertEqual(self.live, self.target)
        self.assertEqual(self.active.read_bytes(), b"candidate")
        self.assertEqual(self.active.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.cli("--bundled"), 0, self.output.getvalue())
        self.assertEqual(self.live, "0.1.0-dev")
        self.assertEqual(list(self.workers.iterdir()), [])
        self.assertEqual(sum(call[1] == "kill" for call in self.calls), 2)

    def test_rejection_restores_prior_choice(self):
        for event in ("upgrade_busy", "upgrade_failed"):
            for bundled in (True, False):
                with self.subTest(event=event, bundled=bundled):
                    self.active.write_bytes(b"old")
                    self.active.chmod(0o755)
                    self.failure = event
                    self.calls.clear()
                    args = ["--bundled"] if bundled else ["--version", self.target]
                    self.assertEqual(self.cli(*args), 1)
                    self.assertTrue(self.signalled())
                    self.assertEqual(self.active.read_bytes(), b"old")
                    self.assertEqual(list(self.workers.iterdir()), [self.active])

    def test_timeout_removes_unconfirmed_first_override(self):
        self.failure = "timeout"
        with patch.object(setup.time, "monotonic", side_effect=[1000, 1300]):
            self.assertEqual(self.cli("--version", self.target), 1)
        self.assertTrue(self.signalled())
        self.assertEqual(list(self.workers.iterdir()), [])

    def test_stats_stuck_requires_fresh_completion_and_running_inode(self):
        for failure in ("wrong_inode", "old_event"):
            self.failure = failure
            with self.subTest(failure=failure), patch.object(setup.time, "sleep"), \
                    patch.object(setup.time, "monotonic", side_effect=[1000, 1001, 1300]):
                self.assertEqual(self.cli("--version", self.target), 1)
                self.assertFalse(self.active.exists())
        self.failure = "stats_stuck"
        self.assertEqual(self.cli("--version", self.target), 0)
        self.assertTrue(self.active.exists())
        self.assertEqual(self.cli("--bundled"), 0)
        self.assertFalse(self.active.exists())

    def test_bad_preflight_never_signals_or_installs(self):
        for failure in ("link", "version", "config", "stale", "signal", "restart"):
            with self.subTest(failure=failure):
                self.failure = failure
                self.assertEqual(self.cli("--version", self.target), 1)
                self.assertFalse(self.signalled())
                self.assertEqual(list(self.workers.iterdir()), [])
                self.assertNotIn("sensitive configuration", self.output.getvalue())

    def test_inspect_rejects_non_opt_in_container(self):
        for obj, key, value in (
            (self.info, "Args", ["--supervise"]),
            (self.info["HostConfig"], "Init", False),
            (self.info["HostConfig"], "PidMode", "host"),
            (self.info["Config"], "Env", []),
            (self.info["Mounts"][0], "RW", True),
            (self.info["Mounts"][0], "Source", "/elsewhere"),
            (self.info["State"], "Running", False),
        ):
            with self.subTest(field=key), patch.dict(obj, {key: value}):
                self.assertEqual(self.cli("--version", self.target), 1)
                self.assertFalse(self.signalled())
                self.assertFalse(self.active.exists())

    def test_lock_unfinished_update_and_links_fail_closed(self):
        with setup._traffic_lock(self.root):
            self.assertEqual(self.cli("--version", self.target), 1)
        pending = self.root / setup._PENDING
        pending.mkdir()
        self.assertEqual(self.cli("--version", self.target), 1)
        pending.rmdir()
        self.active.symlink_to(self.root / "missing")
        self.assertEqual(self.cli("--bundled"), 1)
        self.assertEqual(setup.run_update_command(self.root), 1)
        self.assertEqual(setup.perform_rollback(self.root), 1)
        self.active.unlink()
        self.workers.rmdir()
        self.workers.symlink_to(self.root)
        self.assertEqual(self.cli("--version", self.target), 1)
        self.assertEqual(self.calls, [])

    def test_ambiguous_cli_arguments_do_not_start_regular_update(self):
        for flags in ([], ["--drain", "60", "--version", self.target],
                      ["--version", "latest"], ["--version", self.target, "--bundled"]):
            with self.subTest(flags=flags), self.assertRaises(SystemExit):
                self.cli(*flags)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
