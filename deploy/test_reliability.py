"""Deployment failure cases with local shell fragments and no Docker daemon."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import setup


OLD_IMAGE = "sha256:" + "a" * 64
NEW_IMAGE = "sha256:" + "b" * 64


def downgrade_metadata(ref):
    if ref.startswith("mtevil:rollback-") or ref == OLD_IMAGE:
        return OLD_IMAGE, None, "v0.7.0"
    return NEW_IMAGE, None, "v0.5.2"


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = self.root / "config.json"
        self.cfg.write_text(json.dumps({
            "role": "edge", "users_file": "/var/lib/mtevil/users.json",
            "egress_upstreams": ["192.0.2.1:443"], "egress_strategy": "smart",
            "flow_mbps": 90, "egress_mptcp": True,
        }))
        (self.root / ".env").write_text("MTEVIL_IMAGE=ghcr.io/rsnest/mtevil:v0.7.0\n")
        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n  init:\n")
        self.base = setup.compose_cmd(self.root, "test")
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(setup, "check_prerequisites"))
        self.run = self.enterContext(patch.object(setup, "run"))
        self.run.return_value = subprocess.CompletedProcess([], 0, "cid", "")
        self.err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_update_does_not_mistake_configured_tag_for_running_version(self):
        (self.root / ".env").write_text("MTEVIL_IMAGE=local:v0.8.0\n")
        def result(rc, out=""):
            return subprocess.CompletedProcess([], rc, out, "private-error")
        found = result(0, "cid")
        cases = [
            [result(125)], [found, result(1)], [found, result(0, "")],
            [found, result(0, "[]")], [found, result(0, "[{}]")],
            [found, result(0, '[{"Image":"invalid"}]')],
            [found, result(0, json.dumps([{"Image": OLD_IMAGE}]))],
        ]
        for responses in cases:
            with self.subTest(responses=responses), \
                    patch.object(setup, "_ensure_release_panel") as stage, \
                    patch.object(setup, "inspect_image_metadata",
                                 return_value=(NEW_IMAGE, None, "v0.8.0")):
                self.run.side_effect = responses
                self.assertEqual(setup.run_update_command(self.root, "v0.8.0"), 1)
                stage.assert_not_called()
                self.assertFalse((self.root / "rollback.json").exists())
        self.assertNotIn("private-error", self.err.getvalue())

    def test_stopped_container_can_use_local_image_after_successful_ps(self):
        self.run.return_value = subprocess.CompletedProcess([], 0, "", "")
        expected = (OLD_IMAGE, None, "v0.7.0")
        with patch.object(setup, "inspect_image_metadata", return_value=expected) as inspect:
            self.assertEqual(setup.inspect_current_deployment(self.root, "test", "local"), expected)
            inspect.assert_called_once_with("local")

    def test_status_and_cluster_report_fail_cleanly_without_docker(self):
        self.cfg.write_text('{"role":"egress"}')
        self.run.return_value = subprocess.CompletedProcess([], 125, "", "private-error")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(setup.run_status_command(self.root), 1)
            self.assertEqual(setup.cluster_report(self.root), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private-error", self.err.getvalue())

    def test_compose_failure_is_not_an_absent_volume_file(self):
        for rc in (1, 125):
            with self.subTest(rc=rc):
                self.run.return_value = subprocess.CompletedProcess([], rc, "", "daemon unavailable")
                with self.assertRaises(RuntimeError):
                    setup.volume_file_exists(self.base, "/var/lib/mtevil/users.json")

    def test_volume_writer_preserves_file_on_short_write_and_cleans_up(self):
        # INV-08. Exercise the exact /bin/sh scripts with a partial write and nonzero exit.
        path = self.root / "state"
        traffic = setup.LiveTraffic(self.root)
        traffic.path = str(path)
        fail = False

        def local_shell(args, *, input_text):
            command = args[args.index("-c") + 1:]
            if fail:
                command[0] = 'cat() { printf partial; return 1; }; ' + command[0]
            result = subprocess.run(["/bin/sh", "-c", *command], text=True, input=input_text,
                                    capture_output=True, cwd=self.root)
            if result.returncode:
                raise RuntimeError("write failed")
            return result

        self.run.side_effect = local_shell
        for label, write in [
            ("profiles", lambda: setup.write_volume_secret_stdin(self.base, str(path), "value")),
            ("policy", lambda: traffic.publish({"ceiling": 50})),
        ]:
            with self.subTest(label=label), patch.object(setup.secrets, "randbits", return_value=7), \
                    patch.object(setup.time, "sleep"), patch.object(
                        setup, "read_container_runtime_stats", return_value={"policy_revision": 8}):
                path.write_bytes(b"old")
                path.chmod(0o644)
                before = set(self.root.iterdir())
                fail = True
                with self.assertRaises(RuntimeError):
                    write()
                self.assertEqual(path.read_bytes(), b"old")
                self.assertEqual(set(self.root.iterdir()), before)
                fail = False
                write()
                self.assertNotEqual(path.read_bytes(), b"old")
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(set(self.root.iterdir()), before)

    def test_user_change_honours_traffic_lock(self):
        holder = """
import fcntl, sys
with open(".traffic.lock", "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    print("locked", flush=True)
    sys.stdin.read()
"""
        with subprocess.Popen([sys.executable, "-c", holder], cwd=self.root, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as owner:
            self.assertEqual(owner.stdout.readline().strip(), "locked")
            self.assertEqual(setup.run_user_command(self.root, "del", "bob"), 1)
            self.assertEqual(setup.run_live(self.root, "flow", ["off"]), 1)
            self.assertEqual(setup.run_egress_command(self.root, "del", "1"), 1)
            self.run.assert_not_called()
        self.assertEqual(setup.run_user_command(self.root, "del", "bob"), 0)

    def test_all_route_removal_aliases_preserve_paused_indices(self):
        config = json.loads(self.cfg.read_bytes())
        config["egress_upstreams"] = [f"192.0.2.{i}:443" for i in range(1, 4)]
        self.cfg.write_text(json.dumps(config))
        with patch.object(setup.LiveTraffic, "read", return_value={"paused": [1]}), \
                patch.object(setup, "_apply_updated_config_safely", return_value=(True, "")) as apply:
            for action in ("rm", "delete", "del", "remove", " RM "):
                with self.subTest(action=action):
                    self.assertEqual(setup.run_egress_command(self.root, action, "1"), 1)
            apply.assert_not_called()

    def test_strategy_takes_lock_once_with_and_without_init(self):
        import fcntl
        with patch.object(setup.LiveTraffic, "execute", return_value=0) as live, \
                patch.object(setup, "_apply_updated_config_safely", return_value=(True, "")) as legacy:
            for managed in (True, False):
                with self.subTest(managed=managed):
                    if not managed:
                        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n")
                    with (self.root / ".traffic.lock").open("a") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX)
                        self.assertEqual(setup.run_egress_command(self.root, "strategy", "ordered"), 1)
                    self.assertEqual(setup.run_egress_command(self.root, "strategy", "ordered"), 0)
            live.assert_called_once_with("egress", ["strategy", "ordered"])
            legacy.assert_called_once()

    def test_webproxy_restart_failure_reports_partial_user_change(self):
        saved = setup.load_existing_defaults(self.root)
        saved["webproxy"] = True
        def docker(args, **kwargs):
            return subprocess.CompletedProcess(args, int("restart" in args), "cid", "")
        self.run.side_effect = docker
        with patch.object(setup, "load_existing_defaults", return_value=saved), \
                patch.object(setup, "sync_tproxy_profiles_in_volume"):
            self.assertEqual(setup.run_user_command(self.root, "del", "bob"), 1)
        self.assertIn("tproxy", self.err.getvalue())

    def test_inv08_missing_route_does_not_echo_secret_path(self):
        path = "ab" * 16
        with patch.object(setup.LiveTraffic, "read", return_value={"paused": []}):
            self.assertEqual(setup.run_egress_command(
                self.root, "del", f"wss://example.test/ws/{path}"), 1)
        self.assertNotIn(path, self.err.getvalue())

    def test_failed_downgrade_pull_preserves_config_and_helpers(self):
        original = self.cfg.read_bytes()
        for name in ("setup.py", "mtevilctl"):
            (self.root / name).write_bytes(b"installed")
        def download(url, dest, **kwargs):
            dest.write_bytes(b"downloaded")
        def docker(args, **kwargs):
            return subprocess.CompletedProcess(args, int("pull" in args), "", "offline")
        self.run.side_effect = docker
        for reexec in (True, False):
            with self.subTest(reexec=reexec), \
                    patch.object(setup, "inspect_current_deployment", return_value=(OLD_IMAGE, None, "v0.7.0")), \
                    patch.object(setup, "fetch_release_checksums", return_value={"setup.py": "a", "mtevilctl": "b"}), \
                    patch.object(setup, "download_url_atomic", side_effect=download), \
                    patch.object(setup.os, "execv", side_effect=AssertionError("unexpected handoff")):
                self.assertEqual(setup.run_update_command(self.root, "v0.5.2", reexec=reexec), 1)
                self.assertEqual(self.cfg.read_bytes(), original)
                for name in ("setup.py", "mtevilctl"):
                    self.assertEqual((self.root / name).read_bytes(), b"installed")

    def test_update_rolls_back_after_unreliable_health_check(self):
        with patch.object(setup, "inspect_current_deployment", return_value=(OLD_IMAGE, None, "v0.7.0")), \
                patch.object(setup, "inspect_image_metadata", return_value=(NEW_IMAGE, None, "v0.7.1")), \
                patch.object(setup, "migrate_compose_and_replay_on_update", return_value=False), \
                patch.object(setup, "perform_rollback", return_value=0) as rollback, \
                patch.object(setup, "wait_healthy", side_effect=RuntimeError("docker inspect failed")):
            self.assertEqual(setup.run_update_command(self.root, "v0.7.1", reexec=True), 1)
            rollback.assert_called_once()
            self.assertTrue(rollback.call_args.kwargs["auto_from_failed_update"])

    def test_transient_inspect_errors_do_not_restart_a_healthy_container(self):
        cid = subprocess.CompletedProcess([], 0, "cid", "")
        healthy = '[{"State":{"Health":{"Status":"healthy"}}}]'
        self.run.side_effect = [
            cid, RuntimeError("inspect unavailable"), cid,
            subprocess.CompletedProcess([], 0, "[]", ""), cid,
            subprocess.CompletedProcess([], 0, healthy, ""),
        ]
        with patch.object(setup.time, "sleep"):
            setup.wait_service_healthy(self.base, "mtevil")
        self.assertEqual(self.run.call_count, 6)

    def test_out_of_space_keeps_previous_rollback_snapshot_and_image(self):
        names = ["compose.yaml.rollback", ".env.rollback", "config.json.rollback", "rollback.json"]
        for name in names:
            (self.root / name).write_bytes(b"old")
        copy = shutil.copyfile

        def partial_copy(source, destination):
            if source.name == ".env":
                destination.write_bytes(b"partial")
                raise OSError(28, "no space left")
            return copy(source, destination)

        with patch.object(shutil, "copyfile", side_effect=partial_copy), self.assertRaises(OSError):
            setup.save_rollback_snapshot(self.root, "test", "v0.7.0", "previous", None, None)
        for name in names:
            self.assertEqual((self.root / name).read_bytes(), b"old")
        self.run.assert_not_called()

    def test_inv08_snapshot_is_private_and_restores_original_config(self):
        self.cfg.chmod(0o644)
        expected = self.cfg.read_bytes()
        with patch.object(setup, "inspect_current_deployment", return_value=(OLD_IMAGE, None, "v0.7.0")), \
                patch.object(setup, "inspect_image_metadata", side_effect=downgrade_metadata), \
                patch.object(setup, "migrate_compose_and_replay_on_update", return_value=False), \
                patch.object(setup, "wait_healthy"), patch.object(setup, "verify_telegram_e2e", return_value=(True, "")):
            self.assertEqual(setup.run_update_command(self.root, "v0.5.2", reexec=True), 0)
            saved = self.root / "config.json.rollback"
            self.assertEqual(saved.read_bytes(), expected)
            self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
            self.assertEqual(setup.perform_rollback(self.root), 0)
            self.assertEqual(self.cfg.read_bytes(), expected)
            self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o644)

    def test_failed_publication_restores_previous_rollback_set(self):
        names = ["compose.yaml.rollback", ".env.rollback", "config.json.rollback", "rollback.json"]
        for name in names:
            (self.root / name).write_bytes(b"old")
        replace = Path.replace

        def fail_second(source, destination):
            if source.name == "compose.yaml.rollback":
                raise OSError(28, "no space left")
            return replace(source, destination)

        with patch.object(Path, "replace", fail_second), self.assertRaises(OSError):
            setup.save_rollback_snapshot(self.root, "test", "v0.7.0", "previous", None, None)
        for name in names:
            self.assertEqual((self.root / name).read_bytes(), b"old")
        self.run.assert_not_called()

    def test_bad_preflight_restores_legacy_config(self):
        original = self.cfg.read_bytes()
        with patch.object(setup, "inspect_current_deployment", return_value=(OLD_IMAGE, None, "v0.7.0")), \
                patch.object(setup, "inspect_image_metadata", side_effect=downgrade_metadata):
            self.run.side_effect = lambda args, **kw: subprocess.CompletedProcess(
                args, int("--check-config" in args), "", "check failed")
            self.assertEqual(setup.run_update_command(self.root, "v0.5.2", reexec=True), 1)
            self.assertEqual(self.cfg.read_bytes(), original)

    def test_downloaded_legacy_updater_cannot_lose_original_config(self):
        original = self.cfg.read_bytes()
        # Mimic a legacy release that takes its snapshot only after handoff.
        helper = b"""
from pathlib import Path
import json, sys
root = Path(sys.argv[sys.argv.index("--dir") + 1])
(root / "helper-ran").touch()
config = (root / "config.json").read_bytes()
assert "--reexec" in sys.argv and "flow_mbps" not in json.loads(config)
if (root / "reject").exists():
    sys.exit(1)
(root / "config.json.rollback").write_bytes(config)
"""
        def download(url, dest, **kwargs):
            dest.write_bytes(helper if dest.name == "setup.py" else b"old-cli")

        for name in ("setup.py", "mtevilctl"):
            (self.root / name).write_bytes(b"installed")
        with patch.object(setup, "inspect_current_deployment", return_value=(OLD_IMAGE, None, "v0.7.0")), \
                patch.object(setup, "fetch_release_checksums", return_value={"setup.py": "a", "mtevilctl": "b"}), \
                patch.object(setup, "download_url_atomic", side_effect=download), \
                patch.object(setup, "inspect_image_metadata", side_effect=downgrade_metadata), \
                patch.object(setup, "migrate_compose_and_replay_on_update", return_value=False), \
                patch.object(setup, "wait_healthy"), patch.object(setup, "verify_telegram_e2e", return_value=(True, "")), \
                patch.object(setup.os, "execv", side_effect=AssertionError("lost supervision of legacy update")):
            reject = self.root / "reject"
            self.run.side_effect = lambda args, **kw: subprocess.CompletedProcess(
                args, int("--check-config" in args and reject.exists()), "", "")
            reject.touch()
            self.assertEqual(setup.run_update_command(self.root, "v0.5.2"), 1)
            self.assertEqual(self.cfg.read_bytes(), original)
            self.assertEqual((self.root / "setup.py").read_bytes(), b"installed")
            self.assertEqual((self.root / "mtevilctl").read_bytes(), b"installed")
            reject.unlink()
            self.assertEqual(setup.run_update_command(self.root, "v0.5.2"), 0)
            self.assertNotIn("flow_mbps", json.loads(self.cfg.read_bytes()))
            self.assertEqual((self.root / "setup.py").read_bytes(), helper)
            self.assertEqual((self.root / "mtevilctl").read_bytes(), b"old-cli")
            rollback = self.root / "config.json.rollback"
            self.assertEqual(rollback.read_bytes(), original)
            self.assertEqual(rollback.stat().st_mode & 0o777, 0o600)
            self.assertFalse((self.root / "helper-ran").exists())

    def test_post_up_downgrade_failure_restarts_with_original_settings(self):
        original = self.cfg.read_bytes()
        running = self.root / "running-config"
        # A legacy helper snapshots stripped settings and relaunches the
        # previous image with those same bytes after a failed end-to-end probe.
        helper = b"""
from pathlib import Path
import sys
root = Path(sys.argv[sys.argv.index("--dir") + 1])
config = (root / "config.json").read_bytes()
(root / "config.json.rollback").write_bytes(config)
(root / "running-config").write_bytes(config)
sys.exit(1)
"""
        def download(url, dest, **kwargs):
            dest.write_bytes(helper if dest.name == "setup.py" else b"old-cli")

        starts = []

        def docker(args, **kwargs):
            if "up" in args:
                # The contents the process saw on startup cannot be changed
                # by replacing the host file later.
                starts.append(self.cfg.read_bytes())
                running.write_bytes(starts[-1])
            return subprocess.CompletedProcess(args, 0, "", "")

        for name in ("setup.py", "mtevilctl"):
            (self.root / name).write_bytes(b"installed")
        self.run.side_effect = docker
        with patch.object(setup, "inspect_current_deployment", return_value=(OLD_IMAGE, None, "v0.7.0")), \
                patch.object(setup, "fetch_release_checksums", return_value={"setup.py": "a", "mtevilctl": "b"}), \
                patch.object(setup, "download_url_atomic", side_effect=download), \
                patch.object(setup, "inspect_image_metadata", side_effect=downgrade_metadata), \
                patch.object(setup, "migrate_compose_and_replay_on_update", return_value=False), \
                patch.object(setup, "wait_healthy"), patch.object(setup, "verify_telegram_e2e",
                    side_effect=[(False, "candidate failed"), (True, "restored")]), \
                patch.object(setup.os, "execv", side_effect=AssertionError("unexpected handoff")):
            self.assertEqual(setup.run_update_command(self.root, "v0.5.2"), 1)
        self.assertEqual(self.cfg.read_bytes(), original)
        self.assertEqual((self.root / "config.json.rollback").read_bytes(), original)
        self.assertEqual(running.read_bytes(), original)
        self.assertEqual(len(starts), 2)
        self.assertNotIn("flow_mbps", json.loads(starts[0]))
        for name in ("setup.py", "mtevilctl"):
            self.assertEqual((self.root / name).read_bytes(), b"installed")
