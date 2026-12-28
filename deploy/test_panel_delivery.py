"""Offline release lifecycle checks. All payloads and Docker calls are local fixtures."""
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_panel
import panel_auth
import setup


DEPLOY = Path(__file__).resolve().parent
TOOLS = ("setup.py", "mtevilctl", "panel.pyz")
OLD_IMAGE = "sha256:" + "a" * 64
NEW_IMAGE = "sha256:" + "b" * 64
ASSETS = ("index.html", "panel.js", "panel.css", "panel_accounts.js", "panel_accounts.css",
          "qr.js", "font.woff2", "LICENSE.txt")


class PanelDeliveryTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="panel test ")))
        self.source = tmp / "source"
        self.root = tmp / "installed"
        self.source.mkdir()
        self.root.mkdir()
        self.releases = tmp / "releases"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("MTEVIL_", "MTVEIL_"))}
        self.env.update(HOME=str(tmp), MTEVIL_DIR=str(self.root),
                        MTEVIL_RELEASE_BASE_URL=self.releases.as_uri())
        for name in ("setup.py", "mtevilctl", "build_panel.py", "panel_gateway.py", "panel_auth.py"):
            shutil.copyfile(DEPLOY / name, self.source / name)
        (self.source / "vendor").mkdir()
        shutil.copyfile(DEPLOY / "vendor" / panel_auth.WHEEL, self.source / "vendor" / panel_auth.WHEEL)
        (self.source / "panel_assets").mkdir()
        for name in ASSETS:
            (self.source / "panel_assets" / name).write_bytes(name.encode())
        (self.source / "panel.py").write_text("""
import panel_data
import panel_auth
import pkgutil
import setup
def main(deploy_dir):
    assert setup.parse_semver_tag("v0.7.0")
    assert pkgutil.get_data(__name__, "panel_assets/font.woff2") == b"font.woff2"
    assert panel_auth.otp_module().TOTP
    print(panel_data.VERSION, deploy_dir)
    return 0
""")
        (self.source / "panel_data.py").write_text("VERSION = 'source'")
        (self.source / "backup.py").write_text("""
def run(root, action, archive):
    print(action, root, archive)
    return 0
""")
        (tmp / "docker").write_text("#!/bin/sh\nexit 0\n")
        (tmp / "docker").chmod(0o755)
        self.env["PATH"] = str(tmp) + os.pathsep + os.environ["PATH"]
        (self.root / ".env").write_text("MTEVIL_IMAGE=local:v0.8.0\n")
        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n  init:\n")
        (self.root / "config.json").write_text('{"role":"direct"}')

    def build(self, version="v0.8.0"):
        out = self.releases / version
        out.mkdir(parents=True, exist_ok=True)
        (self.source / "panel_data.py").write_text(f"VERSION = {version!r}")
        subprocess.run([sys.executable, self.source / "build_panel.py", out], check=True)
        shutil.copyfile(self.source / "mtevilctl", out / "mtevilctl")
        (out / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n" for name in TOOLS))
        return out

    def panel(self, directory):
        return subprocess.run(["bash", directory / "mtevilctl", "panel"], cwd=self.root,
                              env=self.env, text=True, capture_output=True, timeout=10)

    def install_tools(self, release):
        for name in TOOLS:
            shutil.copyfile(release / name, self.root / name)

    def install(self, version):
        # --help stops before prompting and the isolated PATH handles even
        # a root CI runner without changing /usr/local/bin or running Docker.
        fake_link = self.root.parent / "ln"
        fake_link.write_text("#!/bin/sh\nexit 0\n")
        fake_link.chmod(0o755)
        return subprocess.run(["bash", DEPLOY / "install.sh", "--help"], cwd=self.root,
                              env=dict(self.env, MTEVIL_VERSION=version),
                              text=True, capture_output=True, timeout=10)

    def test_archive_commands_use_verified_tools_even_before_first_install(self):
        release = self.build()
        self.install_tools(release)
        destination = self.root.parent / "new project"
        (self.root / "backup.py").write_text("raise AssertionError('unsafe import')")
        for action in ("restore", "backup"):
            result = subprocess.run(
                ["bash", self.root / "mtevilctl", action, "private file.gpg"],
                env=dict(self.env, MTEVIL_DIR=str(destination)), text=True,
                capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"{action} {destination} private file.gpg", result.stdout)
        self.assertFalse(destination.exists())
        destination.mkdir()
        (destination / "setup.py").write_text("raise AssertionError('untrusted destination')")
        result = subprocess.run(
            ["bash", self.root / "mtevilctl", "restore", "private file.gpg"],
            env=dict(self.env, MTEVIL_DIR=str(destination)), text=True,
            capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"restore {destination} private file.gpg", result.stdout)
        (self.root / "panel.pyz").write_bytes(b"bad")
        fail = subprocess.run(["bash", self.root / "mtevilctl", "backup", "file.gpg"],
                              env=self.env, text=True, capture_output=True, timeout=10)
        self.assertNotEqual(fail.returncode, 0)
        self.assertIn("panel.pyz", fail.stderr)

    def test_installer_publishes_only_complete_verified_payloads(self):
        out = self.build()
        result = self.install(out.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in TOOLS:
            self.assertEqual((self.root / name).read_bytes(), (out / name).read_bytes())
        self.assertEqual((self.root / "panel.pyz").stat().st_mode & 0o777, 0o644)
        newer = self.build("v0.8.1")
        with (self.root / ".traffic.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertNotEqual(self.install(newer.name).returncode, 0)
        (newer / "panel.pyz").write_bytes(b"bad")
        bad = self.install(newer.name)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("panel.pyz", bad.stderr)
        sums = newer / "SHA256SUMS"
        sums.write_text("".join(sums.read_text().splitlines(True)[:2]))
        missing = self.install(newer.name)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("panel.pyz", missing.stderr)
        for name in TOOLS:
            self.assertEqual((self.root / name).read_bytes(), (out / name).read_bytes())
        self.assertFalse(list(self.root.glob(".release-*")))
        self.assertIn("v0.8.0", self.panel(self.root).stdout)

    def test_failed_image_pull_does_not_replace_installed_tools(self):
        release = self.build()
        self.install_tools(release)
        newer = self.build("v0.8.1")
        (self.root.parent / "docker").write_text('#!/bin/sh\n[ "$1" != "pull" ]\n')
        result = self.install(newer.name)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Docker", result.stderr)
        self.assertIn("v0.8.0", self.panel(self.root).stdout)

    def docker_mocks(self):
        self.enterContext(patch.dict(os.environ, self.env, clear=True))
        self.enterContext(patch.object(setup, "check_prerequisites"))
        self.enterContext(patch.object(setup, "inspect_current_deployment",
                                       return_value=(OLD_IMAGE, None, "v0.8.0")))
        def metadata(ref):
            if ref.startswith("mtevil:rollback-") or ref == OLD_IMAGE:
                return OLD_IMAGE, None, "v0.8.0"
            return NEW_IMAGE, None, "v0.8.1"
        self.enterContext(patch.object(setup, "inspect_image_metadata", side_effect=metadata))
        self.enterContext(patch.object(setup, "migrate_compose_and_replay_on_update", return_value=False))
        self.enterContext(patch.object(setup, "wait_healthy"))
        self.enterContext(patch.object(setup, "verify_telegram_e2e", return_value=(True, "")))
        return self.enterContext(patch.object(setup, "run", return_value=subprocess.CompletedProcess([], 0, "", "")))

    def test_build_reproducible_allowlist_and_source_launch(self):
        launched = self.panel(self.source)
        self.assertEqual(launched.returncode, 0, launched.stderr)
        self.assertEqual(launched.stdout.strip(), f"source {self.root}")
        (self.source / "panel_assets" / "secret").write_text("must not be bundled")
        out = self.build()
        first = (out / "panel.pyz").read_bytes()
        with zipfile.ZipFile(self.source / "vendor" / panel_auth.WHEEL) as wheel:
            modules = {n: wheel.read(n) for n in wheel.namelist() if n.startswith("pyotp/") and n.endswith(".py")}
            license_text = wheel.read(next(n for n in wheel.namelist() if n.endswith("/licenses/LICENSE")))
        with zipfile.ZipFile(out / "panel.pyz") as archive:
            self.assertCountEqual(archive.namelist(),
                                  ["panel.py", "panel_data.py", "panel_gateway.py", "panel_auth.py", "backup.py",
                                   *modules, "pyotp/LICENSE",
                                   *("panel_assets/" + n for n in ASSETS)])
            for name, data in modules.items():
                self.assertEqual(archive.read(name), data)
            self.assertEqual(archive.read("pyotp/LICENSE"), license_text)
            self.assertTrue(all(i.compress_type == zipfile.ZIP_STORED for i in archive.infolist()))
        os.utime(self.source / "panel.py", (1000000000, 1000000000))
        self.assertEqual((self.build() / "panel.pyz").read_bytes(), first)
        self.install_tools(out)
        for module in ("pyotp.py", "panel_auth.py"):
            (self.root / module).write_text("raise AssertionError('unsafe import')")
        run = self.panel(self.root)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.strip(), f"v0.8.0 {self.root}")

    def test_build_rejects_modified_or_linked_otp_files(self):
        out = self.releases / "broken"
        path = self.source / "vendor" / panel_auth.WHEEL
        path.write_bytes(path.read_bytes() + b"bad")
        with self.assertRaises(ValueError):
            build_panel.build(self.source, out)
        path.unlink()
        path.symlink_to(DEPLOY / "vendor" / panel_auth.WHEEL)
        with self.assertRaises(ValueError):
            build_panel.build(self.source, out)
        self.assertFalse((out / "panel.pyz").exists())

    def test_release_never_imports_a_substitute_module(self):
        self.install_tools(self.build())
        (self.root / "panel.py").write_text("raise AssertionError('unsafe import')")
        for damage in ("swap", "missing"):
            with self.subTest(damage=damage):
                if damage == "swap":
                    shutil.copyfile(self.build("v0.8.1") / "panel.pyz", self.root / "panel.pyz")
                else:
                    (self.root / "panel.pyz").unlink()
                result = self.panel(self.root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("panel.pyz", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("unsafe import", result.stderr)

    def test_legacy_reexec_downloads_only_the_verified_panel(self):
        out = self.build("v0.8.1")
        for name in ("setup.py", "mtevilctl"):
            shutil.copyfile(out / name, self.root / name)
        good = (out / "panel.pyz").read_bytes()
        (out / "panel.pyz").write_bytes(good + b"bad")
        run = self.docker_mocks()
        with patch.object(setup, "PANEL_SHA256", hashlib.sha256(good).hexdigest()), \
                patch.object(setup, "__file__", str(self.root / "setup.py")):
            self.assertEqual(setup.run_update_command(self.root, "v0.8.1", reexec=True), 1)
            self.assertFalse((self.root / "panel.pyz").exists())
            self.assertFalse(any("up" in call.args[0] for call in run.call_args_list))
            (out / "panel.pyz").write_bytes(good)
            self.assertEqual(setup.run_update_command(self.root, "v0.8.1", reexec=True), 0)
            self.assertEqual((self.root / "panel.pyz").read_bytes(), good)
            self.assertEqual(self.panel(self.root).returncode, 0)

    def test_update_rejects_missing_or_tampered_bundle_before_handoff(self):
        self.install_tools(self.build())
        out = self.build("v0.8.1")
        run = self.docker_mocks()
        with patch.object(setup.os, "execv", side_effect=AssertionError("premature handoff")):
            for damage in ("tamper", "missing"):
                with self.subTest(damage=damage):
                    if damage == "tamper":
                        (out / "panel.pyz").write_bytes(b"bad")
                    else:
                        sums = out / "SHA256SUMS"
                        sums.write_text("".join(sums.read_text().splitlines(True)[:2]))
                    self.assertEqual(setup.run_update_command(self.root, "v0.8.1"), 1)
                    self.assertIn("v0.8.0", self.panel(self.root).stdout)
                    self.assertFalse(any("up" in call.args[0] for call in run.call_args_list))

    def fake_docker(self):
        (self.root / "compose.yaml").write_text(setup.render_compose(
            DEPLOY.parent, self.root, "direct", include_build=False))
        (self.root.parent / "docker").write_text("""#!/bin/sh
case "$*" in
    *" ps -q "*) echo cid ;;
    "inspect cid")
        if grep -q 'v0.8.1' .env; then image=NEW_IMAGE; else image=OLD_IMAGE; fi
        printf '[{"Image":"%s","State":{"Health":{"Status":"healthy"}}}]' "$image" ;;
    "image inspect OLD_IMAGE"|"image inspect mtevil:rollback-"*)
        echo '[{"Id":"OLD_IMAGE","Config":{"Labels":{"org.opencontainers.image.version":"v0.8.0"}}}]' ;;
    "image inspect "*) echo '[{"Id":"NEW_IMAGE"}]' ;;
    *" up -d "*) if [ -f reject ]; then unlink reject; exit 1; fi ;;
esac
""".replace("OLD_IMAGE", OLD_IMAGE).replace("NEW_IMAGE", NEW_IMAGE))

    def cli(self, *args):
        return subprocess.run(["bash", self.root / "mtevilctl", *args], env=self.env,
                              cwd=self.root, capture_output=True, text=True, timeout=12)

    def test_interrupted_legacy_handoff_can_be_retried_with_normal_update(self):
        # A legacy updater has replaced setup.py and mtevilctl and stopped
        # before the new --reexec could download panel.pyz.
        out = self.build("v0.8.1")
        for name in TOOLS[:2]:
            shutil.copyfile(out / name, self.root / name)
        self.fake_docker()
        retry = self.cli("update", "--version", out.name)
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertIn(out.name, self.panel(self.root).stdout)

    def test_real_handoff_activates_and_rolls_back_the_matching_cli(self):
        self.install_tools(self.build())
        self.build("v0.8.1")
        self.fake_docker()
        (self.root / "reject").touch()
        failed = self.cli("update", "--version", "v0.8.1")
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("Автоматический возврат", failed.stderr)
        self.assertIn("v0.8.0", self.panel(self.root).stdout)
        upgraded = self.cli("update", "--version", "v0.8.1")
        self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
        self.assertIn("v0.8.1", self.panel(self.root).stdout)
        self.assertFalse(list(self.root.glob(".release-*")))
        rolled_back = self.cli("rollback")
        self.assertEqual(rolled_back.returncode, 0, rolled_back.stderr)
        self.assertIn("v0.8.0", self.panel(self.root).stdout)

    def legacy_panel(self):
        release = self.build()
        archive = release / "panel.pyz"
        with zipfile.ZipFile(archive) as current:
            parts = [(p, current.read(p)) for p in current.namelist() if p != "panel_auth.py"]
        old = hashlib.sha256(archive.read_bytes()).hexdigest()
        with zipfile.ZipFile(archive, "w") as legacy:
            for name, contents in parts:
                legacy.writestr(name, contents)
        helper = release / "setup.py"
        helper.write_text(helper.read_text().replace(old, hashlib.sha256(archive.read_bytes()).hexdigest()))
        (release / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256((release / n).read_bytes()).hexdigest()}  {n}\n" for n in TOOLS))
        return release

    def test_public_accounts_require_disable_before_legacy_rollback(self):
        old = self.legacy_panel()
        self.install_tools(old)
        self.fake_docker()
        new = self.build("v0.8.1")
        self.assertEqual(self.cli("update", "--version", "v0.8.1").returncode, 0)
        directory = self.root / ".panel-https"
        directory.mkdir(mode=0o700)
        (directory / "access.json").touch()
        for marker in ("accounts.json", "auth.required"):
            (directory / marker).touch()
            result = self.cli("rollback")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("panel disable", result.stderr)
            self.assertIn("v0.8.1", (self.root / ".env").read_text())
            for name in TOOLS:
                self.assertEqual((self.root / name).read_bytes(), (new / name).read_bytes())
            (directory / marker).unlink()
        (directory / "accounts.json").touch()
        (directory / "access.json").unlink()
        self.assertEqual(self.cli("rollback").returncode, 0)
        self.assertTrue((directory / "accounts.json").exists())
        self.assertEqual((old / "panel.pyz").read_bytes(), (self.root / "panel.pyz").read_bytes())

    def test_public_accounts_protected_before_handoff_from_older_image(self):
        self.legacy_panel()
        self.install_tools(self.build("v0.8.1"))
        self.docker_mocks()
        directory = self.root / ".panel-https"
        directory.mkdir(mode=0o700)
        (directory / "access.json").touch()
        (directory / "auth.required").touch()
        with patch.object(setup, "inspect_current_deployment", return_value=(OLD_IMAGE, None, "v0.7.0")), \
                patch.object(subprocess, "call", return_value=0) as child:
            self.assertEqual(setup.run_update_command(self.root, "v0.8.0"), 1)
            child.assert_not_called()
            (directory / "access.json").unlink()
            self.assertEqual(setup.run_update_command(self.root, "v0.8.0"), 0)
            child.assert_called_once()

    def test_public_accounts_require_disable_before_explicit_downgrade(self):
        self.legacy_panel()
        new = self.build("v0.8.1")
        self.install_tools(new)
        self.fake_docker()
        (self.root / ".env").write_text("MTEVIL_IMAGE=local:v0.8.1\n")
        directory = self.root / ".panel-https"
        directory.mkdir(mode=0o700)
        (directory / "access.json").touch()
        (directory / "auth.required").touch()
        result = self.cli("update", "--version", "v0.8.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("panel disable", result.stderr)
        self.assertFalse((self.root / "rollback.json").exists())
        self.assertIn("v0.8.1", (self.root / ".env").read_text())

    def test_offline_rollback_restores_complete_bundle_and_checks_hashes(self):
        old = self.build()
        self.install_tools(old)
        run = self.docker_mocks()
        setup.save_rollback_snapshot(self.root, "test", "v0.8.0", "previous", None, None)
        self.install_tools(self.build("v0.8.1"))
        backup = self.root / "panel.pyz.rollback"
        good = backup.read_bytes()
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        backup.write_bytes(b"bad")
        run.reset_mock()
        self.assertEqual(setup.perform_rollback(self.root), 1)
        self.assertFalse(any("up" in call.args[0] for call in run.call_args_list))
        self.assertIn("v0.8.1", self.panel(self.root).stdout)
        backup.write_bytes(good)
        self.assertEqual(setup.perform_rollback(self.root), 0)
        self.assertIn("v0.8.0", self.panel(self.root).stdout)
        for name in TOOLS:
            self.assertEqual((old / name).read_bytes(), (self.root / name).read_bytes())

    def test_pre_panel_images_keep_an_offline_rollback_capable_cli(self):
        release = self.build()
        self.install_tools(release)
        self.docker_mocks()
        legacy = self.releases / "v0.7.0"
        legacy.mkdir()
        for name in TOOLS[:2]:
            (legacy / name).write_bytes(b"# old helper")
        (legacy / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256((legacy / name).read_bytes()).hexdigest()}  {name}\n" for name in TOOLS[:2]))
        for current in ("v0.8.0", "v0.6.0"):
            with self.subTest(current=current), \
                    patch.object(setup, "inspect_current_deployment", return_value=(OLD_IMAGE, None, current)), \
                    patch.object(setup.os, "execv", side_effect=AssertionError("lost panel-aware rollback")):
                self.assertEqual(setup.run_update_command(self.root, legacy.name), 0)
                self.assertIn("v0.8.0", self.panel(self.root).stdout)
                self.assertEqual(setup.perform_rollback(self.root), 0)
                self.assertIn("v0.8.0", self.panel(self.root).stdout)

    def test_final_rename_failure_undoes_both_earlier_replacements(self):
        self.install_tools(self.build())
        before = {name: (self.root / name).read_bytes() for name in TOOLS}
        newer = self.build("v0.8.1")
        (newer / "mtevilctl").write_text("# new CLI")
        replace = Path.replace

        def fail_panel(path, destination):
            if destination == self.root / "panel.pyz":
                raise OSError(28, "no space left")
            return replace(path, destination)

        with patch.object(Path, "replace", fail_panel), self.assertRaises(OSError):
            setup._publish_tools(self.root, newer)
        self.assertEqual({name: (self.root / name).read_bytes() for name in TOOLS}, before)
        self.assertFalse(list(self.root.glob(".previous-*")))

    def test_update_rollback_and_panel_start_observe_mutation_lock(self):
        self.install_tools(self.build())
        run = self.docker_mocks()
        with (self.root / ".traffic.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(setup.run_update_command(self.root, "v0.8.1"), 1)
            self.assertEqual(setup.perform_rollback(self.root), 1)
            self.assertNotEqual(self.panel(self.root).returncode, 0)
            run.assert_not_called()
