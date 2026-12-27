"""Installation locking and atomic CLI writes, without a Docker daemon."""
import contextlib
import errno
import fcntl
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import setup


class SettingsLockTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "config.json"
        self.cfg = {"role": "edge", "sni": "old.example.org", "egress_upstreams": ["192.0.2.1:443"]}
        self.path.write_text(json.dumps(self.cfg))
        (self.root / ".env").touch()
        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n  init:\n")
        self.enterContext(patch.dict(os.environ, {"MTEVIL_SKIP_E2E_PROBE": "1"}, clear=True))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.enterContext(patch.object(setup, "check_prerequisites"))
        self.enterContext(patch.object(setup, "check_cover_from_container", return_value=(True, "")))
        self.enterContext(patch.object(setup, "run_link_command"))
        self.enterContext(patch.object(setup, "print_failed_container_logs"))
        self.health = self.enterContext(patch.object(setup, "wait_healthy"))
        self.docker = self.enterContext(patch.object(setup, "run"))
        self.docker.return_value = subprocess.CompletedProcess([], 0, "cid", "")

    def changes(self):
        return {
            "sni": lambda: setup.run_sni_command(self.root, "new.example.org"),
            "multipath": lambda: setup.run_transport_command(self.root, "multipath", ["on"]),
            "flow": lambda: setup.run_transport_command(self.root, "flow", ["80"]),
            "handshake": lambda: setup.run_tuning_command(self.root, handshake_mss="280"),
            "bulk": lambda: setup.run_tuning_command(self.root, bulk_mss="1400"),
        }

    def assert_busy(self, change):
        before = self.path.read_bytes()
        opened = []
        original_open = Path.open

        def watch(path, *args, **kwargs):
            if path in (self.path, self.root / ".sni.lock"):
                opened.append(path.name)
            return original_open(path, *args, **kwargs)

        with setup._traffic_lock(self.root), patch.object(Path, "open", watch), \
                patch.object(subprocess, "run") as writer:
            result = change()
        self.assertEqual(opened, [])
        self.assertEqual(result, 1)
        self.assertIn("Уже идёт", self.err.getvalue())
        self.assertEqual(self.path.read_bytes(), before)
        self.docker.assert_not_called()
        writer.assert_not_called()

    def test_busy_before_settings_read_or_restart(self):
        for action, change in self.changes().items():
            with self.subTest(action=action):
                self.assert_busy(change)

    def test_setup_respects_a_running_update_before_asking_questions(self):
        with patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            for name in ("wizard", "setup"):
                with self.subTest(name=name):
                    self.assert_busy(lambda: setup.main([name, "--dir", str(self.root)]))

    def test_ps_error_is_not_an_inactive_service(self):
        before = self.path.read_bytes()
        self.docker.side_effect = lambda args, **kw: subprocess.CompletedProcess(args, int("ps" in args), "", "")
        with patch.object(setup, "replace_config", wraps=setup.replace_config) as write:
            self.assertEqual(self.changes()["multipath"](), 1)
            write.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)

    def test_failed_rollback_is_reported_when_old_health_cannot_be_confirmed(self):
        before = self.path.read_bytes()
        self.health.side_effect = TimeoutError()
        self.assertEqual(self.changes()["multipath"](), 1)
        self.assertEqual(self.health.call_count, 2)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertIn("mtevilctl status", self.err.getvalue())

    def test_busy_before_adtag_volume_changes_including_aliases(self):
        self.path.write_text('{"role":"direct"}')
        for action in (" SET ", "clear", "del", "delete", "rm"):
            with self.subTest(action=action):
                self.assert_busy(lambda: setup.run_adtag_command(self.root, action, "ab" * 16))

    def assert_locked(self, name=".traffic.lock"):
        with (self.root / name).open("a") as other, self.assertRaises(BlockingIOError):
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_settings_block_competing_update_through_health_check(self):
        for action, change in self.changes().items():
            with self.subTest(action=action):
                def check(_):
                    self.assert_locked()
                    if action == "sni":
                        self.assert_locked(".sni.lock")
                self.health.side_effect = check
                self.health.reset_mock()
                self.assertEqual(change(), 0)
                self.health.assert_called_once()

    def test_live_flow_uses_one_inherited_lock_before_config_read(self):
        self.cfg["users_file"] = "/var/lib/mtevil/users.json"
        self.path.write_text(json.dumps(self.cfg))
        change = self.changes()["flow"]
        self.assert_busy(change)
        with setup._traffic_lock(self.root) as fd, patch.object(
                setup.LiveTraffic, "execute", return_value=0) as live:
            os.environ["MTEVIL_PANEL_LOCK_FD"] = str(os.dup(fd))
            self.assertEqual(change(), 0)
            self.assert_locked()
            live.assert_called_once_with("flow", ["80"])
        self.docker.assert_not_called()

    def test_enospc_keeps_original_and_never_restarts(self):
        before = self.path.read_bytes()
        temporary = tempfile.NamedTemporaryFile

        @contextlib.contextmanager
        def partial_write(**options):
            with temporary(**options) as staged:
                def fail(data):
                    staged.file.write(data[:4])
                    staged.file.flush()
                    raise OSError(errno.ENOSPC, "disk full")
                with patch.object(staged, "write", fail):
                    yield staged

        for fault in (patch.object(tempfile, "NamedTemporaryFile", partial_write),
                      patch.object(Path, "replace", side_effect=OSError(errno.ENOSPC, "disk full"))):
            with fault:
                self.docker.reset_mock()
                result = self.changes()["multipath"]()
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(result, 1)
            self.assertIn("disk full", self.err.getvalue())
            self.assertTrue(any("--check-config" in c.args[0] for c in self.docker.call_args_list))
            self.assertFalse(any("up" in c.args[0] for c in self.docker.call_args_list))
            self.assertEqual({p.name for p in self.root.iterdir()},
                             {"config.json", ".env", "compose.yaml", ".traffic.lock"})

    def test_rejected_candidate_never_truncates_an_existing_link(self):
        before = self.path.read_bytes()
        candidate = self.root / "config.cli-candidate.json"
        candidate.hardlink_to(self.path)
        self.docker.return_value = subprocess.CompletedProcess([], 1, "", "invalid config")
        self.assertEqual(self.changes()["multipath"](), 1)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertTrue(candidate.samefile(self.path))
        self.docker.assert_called_once()

    def test_failed_restart_replaces_both_versions_without_truncating_readers(self):
        for fail in ("up", "health"):
            with self.subTest(fail=fail), contextlib.ExitStack() as stack:
                before = self.path.read_bytes()
                old_reader = stack.enter_context(self.path.open("rb"))
                views = []

                def docker(args, **kwargs):
                    if "up" in args:
                        views.append(stack.enter_context(self.path.open("rb")))
                    failed = fail == "up" and len(views) == 1
                    return subprocess.CompletedProcess(args, int(failed), "cid", "")

                self.docker.side_effect = docker
                self.health.side_effect = [TimeoutError(), None] if fail == "health" else None
                self.assertEqual(self.changes()["multipath"](), 1)
                self.assertEqual(len(views), 2)
                self.assertEqual(old_reader.read(), before)
                self.assertEqual(json.loads(views[0].read()), dict(self.cfg, egress_mptcp=True))
                self.assertEqual(views[1].read(), before)
                self.assertEqual(self.path.read_bytes(), before)
