"""Crash consistency of the local installer. Docker is a private shell stub."""
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import setup


OLD_IMAGE = "sha256:" + "a" * 64
NEW_IMAGE = "sha256:" + "b" * 64


WORKER = """
import os
from pathlib import Path
import signal
import sys
import time
import setup

root = Path(sys.argv[1])
os.environ["TEST_INSTALLER_PID"] = str(os.getpid())
def stop(step):
    if step == sys.argv[2]:
        os.kill(os.getpid(), signal.SIGKILL)

def migrate(directory, config, compose, dry_run=False):
    if not dry_run:
        config.write_bytes(b'{}')
        stop("config.json")
        compose.write_text("services:\\n  mtevil:\\n# new")
        stop("compose.yaml")
    return False

def replace(path, dest):
    result = real_replace(path, dest)
    if result.parent == root:
        stop(result.name)
    return result

real_replace = Path.replace
Path.replace = replace
real_config = setup.replace_config
def replace_config(path, data):
    real_config(path, data)
    stop(path.name)
setup.replace_config = replace_config
setup.migrate_compose_and_replay_on_update = migrate
setup.inspect_current_deployment = lambda *a: ("sha256:" + "a" * 64, None, "v0.7.0")
setup.inspect_image_metadata = lambda *a: ("sha256:" + "b" * 64, None, "v0.8.0")
setup.wait_healthy = lambda *a, **kw: stop("health")
if sys.argv[2] == "rollback":
    setup.save_rollback_snapshot(root, "example", "v0.6.0", "local:v0.6.0", "sha256:" + "b" * 64, None)
    (root / "config.json.rollback").write_bytes(b"{}")
    setup.wait_healthy = lambda *a, **kw: stop("rollback")
    sys.exit(setup.perform_rollback(root))
drain = sys.argv[2].startswith("drain")
if drain:
    (root / "config.json").write_text('{"role":"egress"}')
    def stats(*args):
        marked = (root / "drain-42").is_dir()
        if marked:
            if sys.argv[2] == "drain-foreign":
                (root / "drain-42").rename(root / "removed-by-operator")
                (root / "drain-42").mkdir()
                (root / "drain-42" / "foreign").touch()
            stop(sys.argv[2])
        return dict(role="egress", started_unix_ms=42, ts_unix_ms=int(time.time()*1000),
                    draining=marked, active_relays=5)
    setup.read_container_runtime_stats = stats
with setup._traffic_lock(root) as lock:
    sys.exit(setup._update_locked(
        root, "v0.8.0", lock_fd=lock, staged_tools=root / "candidate",
        reexec=True, drain=5 if drain else None, allow_prerelease=False, proxy_protocol_allow_from=None))
"""


class UpdateRecoveryTests(unittest.TestCase):
    def installation(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        docker = root / "docker"
        docker.write_text("""#!/bin/sh
echo "$*" >> "$TEST_ROOT/calls"
case " $* " in
    *" exec -T mtevil "*)
        while [ "$1" != "mtevil" ]; do shift; done
        shift
        if [ "$1" = "/bin/mkdir" ]; then exec /bin/mkdir "$TEST_ROOT/drain-42"; fi
        if [ "$1" = "/bin/sh" ]; then
            PATH=/bin:/usr/bin
            export PATH
            exec /bin/sh -c "$3" test "$TEST_ROOT/drain-42" "$6"
        fi ;;
    *" ps -q "*) echo cid ;;
    *" inspect cid "*) echo '[{"Image":"OLD_IMAGE","State":{"Health":{"Status":"healthy"}}}]' ;;
    *" up -d "*)
        case " $* " in
            *" --pull never "*) ;;
            *) if [ "$PHASE" = "up" ] && [ "$TEST_INSTALLER_PID" = "$PPID" ]; then
                   kill -KILL "$TEST_INSTALLER_PID"
                   /bin/sleep 0.1
                   echo surviving-compose-finished >> "$TEST_ROOT/calls"
               fi ;;
        esac ;;
esac
""".replace("OLD_IMAGE", OLD_IMAGE))
        docker.chmod(0o755)
        (root / ".env").write_text("MTEVIL_IMAGE=local:v0.7.0\nMTEVIL_PROJECT=example\n")
        (root / "config.json").write_text('{"role":"direct","fixture":"private-value"}')
        (root / "config.json").chmod(0o640)
        (root / "compose.yaml").write_text("services:\n  mtevil:\n")
        candidate = root / "candidate"
        candidate.mkdir()
        for folder, version in ((root, b"old"), (candidate, b"new")):
            digest = hashlib.sha256(version).hexdigest()
            (folder / "panel.pyz").write_bytes(version)
            (folder / "mtevilctl").write_bytes(version)
            (folder / "setup.py").write_text(f'PANEL_SHA256 = "{digest}"\n')
            for name in ("setup.py", "mtevilctl"):
                (folder / name).chmod(0o755)
        return root

    @staticmethod
    def files(root):
        return {name: ((root / name).read_bytes(), (root / name).stat().st_mode & 0o777)
                for name in ("config.json", ".env", "compose.yaml", *setup.RELEASE_TOOLS)}

    def test_killing_installer_at_each_switch_step_restores_whole_release(self):
        for phase in ("config.json.rollback", "config.json", "compose.yaml", ".env",
                      "up", "health", *setup.RELEASE_TOOLS, "rollback"):
            with self.subTest(phase=phase):
                root = self.installation()
                before = self.files(root)
                result = subprocess.run(
                    [sys.executable, "-B", "-c", WORKER, str(root), phase],
                    cwd=Path(__file__).parent, capture_output=True, timeout=15,
                    env={"PATH": str(root), "TEST_ROOT": str(root), "PHASE": phase,
                         "MTEVIL_SKIP_E2E_PROBE": "1"},
                )
                self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr)
                until = time.monotonic() + 6
                while (root / ".update-pending").exists() and time.monotonic() < until:
                    time.sleep(0.02)
                self.assertFalse((root / ".update-pending").exists())
                self.assertEqual(self.files(root), before)
                self.assertEqual((root / "config.json.rollback").exists(), phase == "rollback")
                calls = (root / "calls").read_text()
                restarted = phase in ("up", "health", *setup.RELEASE_TOOLS, "rollback")
                self.assertEqual(calls.count("--pull never"), int(restarted))
                if phase == "up":
                    self.assertLess(calls.index("surviving-compose-finished"), calls.index("--pull never"))
                if restarted:
                    self.assertIn("inspect cid", calls)

    def test_no_space_before_publish_never_changes_installation(self):
        root = self.installation()
        before = self.files(root)
        with patch.object(setup.os, "fsync", side_effect=OSError(errno.ENOSPC, "disk full")), \
                self.assertRaises(OSError):
            setup._stage_recovery(root, None)
        self.assertEqual(self.files(root), before)
        self.assertFalse((root / ".update-pending").exists())

    def test_offline_retry_after_power_loss_and_interrupted_recovery(self):
        root = self.installation()
        before = self.files(root)
        setup._stage_recovery(root, None)
        pending = root / ".update-pending"
        self.assertEqual(pending.stat().st_mode & 0o777, 0o700)
        for path in pending.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("private-value", (pending / "manifest.json").read_text())
        for name in before:
            (root / name).write_bytes(b"changed")
        replace = os.replace
        replaced = []
        def partial(source, target):
            if replaced:
                raise OSError(errno.ENOSPC, "disk full")
            replaced.append(target)
            replace(source, target)

        with patch.object(setup.os, "replace", side_effect=partial), contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(setup.recover_interrupted_update(root))
        self.assertTrue(replaced)
        self.assertTrue(pending.exists())
        with patch.object(setup, "run") as docker, contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(setup.recover_interrupted_update(root))
            self.assertTrue(setup.recover_interrupted_update(root))
            docker.assert_not_called()
        self.assertEqual(self.files(root), before)

    def test_damage_is_detected_before_any_restore_and_no_secret_is_printed(self):
        root = self.installation()
        setup._stage_recovery(root, None)
        pending = root / ".update-pending"
        (pending / "panel.pyz").write_bytes(b"private-value")
        (root / ".env").write_bytes(b"changed")
        before = self.files(root)
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            self.assertFalse(setup.recover_interrupted_update(root))
        self.assertTrue(pending.exists())
        self.assertNotIn("private-value", error.getvalue())
        self.assertEqual(self.files(root), before)

    def test_interrupted_rollback_does_not_accept_healthy_but_wrong_image(self):
        for failure in ("ps", "inspect"):
            with self.subTest(failure=failure):
                root = self.installation()
                setup._stage_recovery(root, OLD_IMAGE)
                pending = root / ".update-pending"
                (pending / "prepared").rename(pending / "starting")
                (root / ".env").write_text("MTEVIL_IMAGE=other\n")
                output = io.StringIO()
                inspections = []
                def docker(argv, **kwargs):
                    if inspections and failure in argv and "image" not in argv:
                        return subprocess.CompletedProcess(argv, 1, "", "")
                    if argv[:2] == ["docker", "inspect"]:
                        inspections.append(argv[-1])
                    return self._docker(argv, live=NEW_IMAGE, tagged=OLD_IMAGE)

                with patch.object(setup, "run", side_effect=docker), contextlib.redirect_stderr(output):
                    self.assertEqual(setup.main(["status", "--dir", str(root)]), 1)
                    self.assertTrue(pending.exists())
                    self.assertEqual(inspections, ["cid"])
                with patch.object(setup, "run", side_effect=self._docker), contextlib.redirect_stderr(output):
                    self.assertEqual(setup.main(["status", "--dir", str(root)]), 1)
                    self.assertFalse(pending.exists())
                self.assertIn("Восстановлена версия", output.getvalue())
                self.assertNotIn("private-value", output.getvalue())

    @staticmethod
    def _docker(argv, *, live=OLD_IMAGE, tagged=NEW_IMAGE, **kwargs):
        output = ""
        if argv[:3] == ["docker", "image", "inspect"]:
            image = OLD_IMAGE if argv[3] in ("local:v0.7.0", OLD_IMAGE) else tagged
            output = json.dumps([{"Id": image}])
        elif "ps" in argv:
            output = "cid"
        elif argv[:2] == ["docker", "inspect"]:
            output = json.dumps([{"Image": live, "State": {"Health": {"Status": "healthy"}}}])
        return subprocess.CompletedProcess(argv, 0, output, "")

    def test_recovery_keeps_live_and_snapshot_tags_distinct(self):
        rb = "mtevil:rollback-example"
        for configured, starting in (("mtevil:local", False), (rb, True)):
            with self.subTest(configured=configured):
                root = self.installation()
                (root / ".env").write_text(f"MTEVIL_IMAGE={configured}\nMTEVIL_PROJECT=example\n")
                (root / "rollback.json").write_text(json.dumps({"local_tag": rb, "image_id": NEW_IMAGE}))
                tags = {rb: NEW_IMAGE, configured: OLD_IMAGE}
                def docker(argv, **kwargs):
                    if argv[:3] == ["docker", "image", "tag"]:
                        tags[argv[4]] = tags.get(argv[3], argv[3])
                    if argv[:3] == ["docker", "image", "inspect"]:
                        return subprocess.CompletedProcess(argv, 0, json.dumps([{"Id": tags.get(argv[3], argv[3])}]), "")
                    if "up" in argv:
                        self.assertEqual(tags[configured], OLD_IMAGE)
                    return self._docker(argv)
                with patch.object(setup, "run", side_effect=docker):
                    setup._stage_recovery(root, OLD_IMAGE, build_ref=configured if not starting else "")
                    pending = root / ".update-pending"
                    if starting:
                        (pending / "prepared").rename(pending / "starting")
                    tags[rb] = OLD_IMAGE
                    tags[configured] = "sha256:" + "c" * 64
                    setup._recover_locked(root)
                    self.assertEqual(tags[configured], OLD_IMAGE)
                    if configured != rb:
                        self.assertEqual(tags[rb], NEW_IMAGE)
                    self.assertEqual(json.loads((root / "rollback.json").read_text())["image_id"], NEW_IMAGE)

    def test_rejected_upgrade_keeps_previous_rollback_point(self):
        root = self.installation()
        with patch.object(setup, "run", side_effect=self._docker), \
                patch.dict(os.environ, {"MTEVIL_SKIP_E2E_PROBE": "1"}), \
                contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            setup.save_rollback_snapshot(root, "example", "v0.6.0", "local:v0.6.0", NEW_IMAGE, None)
            def saved():
                return {name: (root / name).read_bytes() for name in setup._SWITCH_FILES
                        if (root / name).exists()}
            before = saved()
            with setup._traffic_lock(root) as lock:
                self.assertEqual(setup._update_locked(
                    root, "v0.8.0", lock_fd=lock, staged_tools=root / "candidate",
                    reexec=True, drain=None, allow_prerelease=False, proxy_protocol_allow_from=None), 1)
            self.assertEqual(saved(), before)
            self.assertFalse((root / ".update-pending").exists())

    def test_update_and_rollback_refuse_a_different_healthy_image(self):
        for action in ("update", "rollback"):
            with self.subTest(action=action), patch.object(setup, "run", side_effect=self._docker), \
                    patch.dict(os.environ, {"MTEVIL_SKIP_E2E_PROBE": "1"}), \
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                root = self.installation()
                before = self.files(root)
                if action == "update":
                    with setup._traffic_lock(root) as lock:
                        rc = setup._update_locked(
                            root, "v0.8.0", lock_fd=lock, staged_tools=root / "candidate",
                            reexec=True, drain=None, allow_prerelease=False, proxy_protocol_allow_from=None)
                else:
                    setup.save_rollback_snapshot(root, "example", "v0.6.0", "local:v0.6.0", NEW_IMAGE, None)
                    rc = setup.perform_rollback(root)
                self.assertEqual(rc, 1)
                # Undo restores the original .env byte-for-byte, including
                # the user's tag, and verifies the exact running image ID.
                self.assertEqual(self.files(root), before)
                self.assertFalse((root / ".update-pending").exists())

    def test_compose_uses_the_installed_env_not_exported_images(self):
        exported = {"MTEVIL_IMAGE": "wrong", "MTVEIL_IMAGE": "old", "DOCKER_HOST": "unix://fixture"}
        with patch.dict(os.environ, exported), patch.object(subprocess, "run") as run:
            setup.run(["docker", "compose", "up"], check=False)
            env = run.call_args.kwargs.get("env") or os.environ
            self.assertIsNone(env.get("MTEVIL_IMAGE"))
            self.assertIsNone(env.get("MTVEIL_IMAGE"))
            self.assertEqual(env["DOCKER_HOST"], exported["DOCKER_HOST"])
            self.assertEqual(os.environ["MTEVIL_IMAGE"], exported["MTEVIL_IMAGE"])

    def test_killing_busy_drain_releases_only_this_generation_and_owner(self):
        for phase in ("drain", "drain-foreign"):
            with self.subTest(phase=phase):
                root = self.installation()
                (root / "drain-99").mkdir()
                result = subprocess.run(
                    [sys.executable, "-B", "-c", WORKER, str(root), phase],
                    cwd=Path(__file__).parent, capture_output=True, timeout=15,
                    env={"PATH": str(root), "TEST_ROOT": str(root), "PHASE": phase},
                )
                self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr)
                until = time.monotonic() + 6
                while (root / ".update-pending").exists() and time.monotonic() < until:
                    time.sleep(0.02)
                self.assertFalse((root / ".update-pending").exists())
                self.assertTrue((root / "drain-99").is_dir())
                self.assertEqual((root / "drain-42").exists(), phase == "drain-foreign")
                self.assertNotIn(" up -d ", (root / "calls").read_text())

    def test_active_update_keeps_lock_and_does_not_recover_on_second_command(self):
        root = self.installation()
        with setup._traffic_lock(root):
            setup._stage_recovery(root, None)
            (root / ".env").write_text("changed")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertFalse(setup.recover_interrupted_update(root))
            self.assertEqual((root / ".env").read_text(), "changed")

    def test_old_invalid_rollback_file_cannot_prevent_restoring_live_config(self):
        root = self.installation()
        (root / "rollback.json").write_text("invalid")
        setup._stage_recovery(root, None)
        (root / "config.json").write_text("partial")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(setup.recover_interrupted_update(root))
        self.assertFalse((root / ".update-pending").exists())
        self.assertEqual((root / "rollback.json").read_text(), "invalid")
        self.assertIn("private-value", (root / "config.json").read_text())

    def test_rollback_never_retags_before_journal_and_rejects_foreign_metadata(self):
        for error in ("space", "local_tag", "project"):
            with self.subTest(error=error), patch.object(setup, "run", side_effect=self._docker) as docker, \
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                root = self.installation()
                setup.save_rollback_snapshot(root, "example", "v0.6.0", "local:v0.6.0", OLD_IMAGE, None)
                path = root / "rollback.json"
                if error != "space":
                    meta = json.loads(path.read_text())
                    meta[error] = "unrelated"
                    path.write_text(json.dumps(meta))
                docker.reset_mock()
                with patch.object(setup, "_stage_recovery", side_effect=OSError(errno.ENOSPC, "full")) as stage:
                    self.assertEqual(setup.perform_rollback(root), 1)
                    if error != "space":
                        stage.assert_not_called()
                self.assertFalse(any("tag" in call.args[0] for call in docker.call_args_list))

    def test_snapshot_does_not_fall_back_to_mutable_tag_when_pinning_fails(self):
        root = self.installation()
        def docker(argv, **kwargs):
            return subprocess.CompletedProcess(argv, int(OLD_IMAGE in argv), "", "")
        with patch.object(setup, "run", side_effect=docker), self.assertRaises(RuntimeError):
            setup.save_rollback_snapshot(root, "example", "v0.7.0", "mtevil:local", OLD_IMAGE, None)
        self.assertFalse((root / "rollback.json").exists())

    def test_rollback_refuses_reused_tag_when_original_image_is_gone(self):
        root = self.installation()
        before = self.files(root)
        with patch.object(setup, "run", return_value=subprocess.CompletedProcess([], 0, "[]", "")) as docker, \
                patch.object(setup, "inspect_current_deployment", return_value=(None, None, "v0.8.0")), \
                patch.object(setup, "inspect_image_metadata", return_value=("other", None, None)), \
                patch.object(setup, "wait_healthy"), contextlib.redirect_stderr(io.StringIO()):
            setup.save_rollback_snapshot(root, "example", "v0.7.0", "local:v0.7.0", OLD_IMAGE, None)
            self.assertEqual(setup.perform_rollback(root, verify_e2e=False), 1)
            self.assertFalse(any("up" in call.args[0] for call in docker.call_args_list))
        self.assertEqual(self.files(root), before)
