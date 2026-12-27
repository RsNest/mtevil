"""Use small substitute releases. No Docker, downloads, or published artifacts."""
import contextlib
import errno
import hashlib
import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import apply_auth_addon as installer
import build_auth_addon as builder


OLD = {name: b"old-" + name.encode() for name in installer.ORIGINAL}
NEW = {name: b"new-" + name.encode() for name in installer.ORIGINAL}
MODES = {"mtevilctl": 0o755, "setup.py": 0o700, "panel.pyz": 0o644}


def digests(files):
    return {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}


def populate(root, files):
    root.mkdir(mode=0o700)
    for name, data in files.items():
        file = root / name
        file.write_bytes(data)
        file.chmod(MODES[name])


class AddonTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root, self.source = self.tmp / "installed", self.tmp / "unpacked"
        self.panel = self.root / ".panel-https"
        self.backup = self.root / installer.BACKUP
        populate(self.root, OLD)
        populate(self.source, NEW)
        self.enterContext(patch.object(installer, "ORIGINAL", digests(OLD)))
        self.enterContext(patch.object(installer, "ADDON", digests(NEW)))

    def apply(self, remove=False):
        return installer.apply(self.root, self.source, remove)

    def assert_tools(self, files):
        for name, expected in files.items():
            path = self.root / name
            self.assertEqual(path.read_bytes(), expected)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), MODES[name])
            self.assertEqual(path.stat().st_nlink, 1)

    def test_deterministic_zip_and_pins(self):
        first, second = self.tmp / "first.zip", self.tmp / "second.zip"
        with patch.object(builder, "payload", return_value=NEW.copy()) as collect:
            digest = builder.build(first)
            collect.return_value = NEW.copy()
            self.assertEqual(digest, builder.build(second))
            collect.return_value = NEW.copy()
            with self.assertRaises(FileExistsError):
                builder.build(first)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(digest, hashlib.sha256(first.read_bytes()).hexdigest())
        with zipfile.ZipFile(first) as archive:
            self.assertCountEqual(archive.namelist(), [*NEW, "README.md", "apply.py"])
            for name in NEW:
                self.assertEqual(archive.read(name), NEW[name])
            self.assertIn("Установка", archive.read("README.md").decode())
            source = archive.read("apply.py")
            for value in digests(NEW).values():
                self.assertIn(value.encode(), source)
            self.assertNotIn(b"\nADDON = {}\n", source)

    def test_idempotent_install_and_remove_preserve_runtime(self):
        self.panel.mkdir(mode=0o700)
        keep = [self.root / name for name in ("config.json", ".env", "compose.yaml", "runtime-stats.json")]
        keep += [self.panel / "accounts.json"]
        for item in keep:
            item.write_bytes(b"untouched")
        before = {item: item.stat().st_ino for item in keep}
        self.assertTrue(self.apply())
        self.assert_tools(NEW)
        self.assertEqual(stat.S_IMODE(self.backup.stat().st_mode), 0o600)
        with zipfile.ZipFile(self.backup) as backup:
            self.assertEqual({name: backup.read(name) for name in backup.namelist()}, OLD)
        inodes = [(self.root / name).stat().st_ino for name in NEW]
        self.assertFalse(self.apply())
        self.assertEqual([(self.root / name).stat().st_ino for name in NEW], inodes)
        self.assertTrue(self.apply(remove=True))
        self.assert_tools(OLD)
        self.assertFalse(self.apply(remove=True))
        for item in keep:
            self.assertEqual(item.read_bytes(), b"untouched")
            self.assertEqual(item.stat().st_ino, before[item])

    def test_active_https_with_accounts_blocks_downgrade(self):
        self.apply()
        access = self.panel / "access.json"
        access.write_bytes(b"configured")
        (self.panel / "accounts.json").write_bytes(b"accounts")
        with self.assertRaisesRegex(installer.InstallError, "panel disable"):
            self.apply(remove=True)
        self.assert_tools(NEW)
        (self.panel / "accounts.json").replace(self.panel / "auth.required")
        with self.assertRaisesRegex(installer.InstallError, "panel disable"):
            self.apply(remove=True)
        (self.panel / "auth.required").replace(self.panel / "accounts.json")
        access.unlink()
        self.assertTrue(self.apply(remove=True))
        self.assertEqual((self.panel / "accounts.json").read_bytes(), b"accounts")

    def test_busy_install_or_panel(self):
        self.panel.mkdir(mode=0o700)
        for path in (self.root / ".traffic.lock", self.panel / "lock"):
            with installer.locked(path), self.assertRaises(installer.InstallError):
                self.apply()
            self.assert_tools(OLD)
            self.assertFalse(self.backup.exists())

    def test_interrupted_core_update_precedes_installation_checks(self):
        pending = self.root / ".update-pending"
        pending.mkdir()
        (self.root / "setup.py").write_bytes(b"partial handoff")
        for remove in (False, True):
            with self.assertRaisesRegex(installer.InstallError, "mtevilctl status"):
                self.apply(remove=remove)
        self.assertTrue(pending.is_dir())
        self.assertFalse(self.backup.exists())
        self.assertEqual((self.root / "setup.py").read_bytes(), b"partial handoff")

    def test_io_errors_must_not_hide_https_or_the_backup(self):
        self.apply()
        access = self.panel / "access.json"
        access.touch()
        lstat = os.lstat
        for name in ("accounts.json", "auth.required", "access.json", installer.BACKUP, ".update-pending"):
            marker = self.panel / ("auth.required" if name == "auth.required" else "accounts.json")
            marker.touch()
            def unavailable(path, *args, **kwargs):
                if Path(path).name == name:
                    raise OSError(errno.EIO, "read error")
                return lstat(path, *args, **kwargs)

            if name in (installer.BACKUP, ".update-pending"):
                marker.unlink()
            with self.subTest(name=name), patch.object(os, "lstat", unavailable):
                with self.assertRaises(OSError) as caught:
                    self.apply(remove=True)
                self.assertEqual(caught.exception.errno, errno.EIO)
            marker.unlink(missing_ok=True)
            self.assert_tools(NEW)

    def test_unknown_release_rejected_before_writes(self):
        other = self.root / "setup.py"
        other.write_bytes(b"unknown")
        with self.assertRaises(installer.InstallError):
            self.apply()
        self.assertEqual(set(self.root.iterdir()), {self.root / name for name in OLD})
        self.assertEqual(other.read_bytes(), b"unknown")

    def test_invalid_payload_or_missing_original(self):
        addon = self.source / "panel.pyz"
        addon.write_bytes(b"altered")
        with self.assertRaises(installer.InstallError):
            self.apply()
        self.assert_tools(OLD)
        addon.write_bytes(NEW[addon.name])
        (self.root / "setup.py").write_bytes(NEW["setup.py"])
        for remove in (True, False):
            with self.assertRaises(installer.InstallError):
                self.apply(remove=remove)
        self.assertFalse(self.backup.exists())

    def test_corrupt_backup_cannot_restore(self):
        self.apply()
        damaged = installer.tools(self.root)
        self.backup.write_bytes(installer.backup_bytes(damaged))
        with self.assertRaises(installer.InstallError):
            self.apply(remove=True)
        self.assert_tools(NEW)

    def test_links_rejected_even_with_matching_content(self):
        self.panel.mkdir(mode=0o700)
        for path in [self.source / "mtevilctl", self.root / "setup.py", self.root / ".traffic.lock",
                     self.panel / "lock", self.backup]:
            path.touch(exist_ok=True)
            other = self.tmp / "other"
            path.replace(other)
            for link in (path.symlink_to, path.hardlink_to):
                link(other)
                with self.assertRaises((OSError, installer.InstallError)):
                    self.apply()
                path.unlink()
            other.replace(path)
        self.assert_tools(OLD)

    def test_unsafe_permissions_and_symlinked_directory(self):
        other = self.tmp / "linked"
        other.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(installer.InstallError):
            installer.apply(other, self.source)
        self.panel.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(installer.InstallError):
            self.apply()
        self.assertFalse((self.source / "lock").exists())
        self.panel.unlink()
        for path, mode in [(self.root, 0o777), (self.source / "setup.py", 0o666),
                           (self.root / "panel.pyz", 0o664), (self.root / "mtevilctl", 0o644)]:
            previous = stat.S_IMODE(path.stat().st_mode)
            path.chmod(mode)
            with self.assertRaises(installer.InstallError):
                self.apply()
            path.chmod(previous)
        self.assert_tools(OLD)

    def test_full_disk_during_staging(self):
        write = installer.write

        def fail(path, data, mode):
            if path.name.startswith("after-"):
                raise OSError(errno.ENOSPC, "full")
            write(path, data, mode)

        with patch.object(installer, "write", fail), self.assertRaises(OSError):
            self.apply()
        self.assert_tools(OLD)
        self.assertTrue(self.apply())

    def test_interrupted_rename_restores_previous_state(self):
        replace = os.replace

        def fail(src, dst):
            if src.name == "after-setup.py":
                raise KeyboardInterrupt
            replace(src, dst)

        for removing, expected in ((False, OLD), (True, NEW)):
            with patch.object(os, "replace", fail), self.assertRaises(KeyboardInterrupt):
                self.apply(remove=removing)
            self.assert_tools(expected)
            self.assertTrue(self.apply(remove=removing))

    def test_interrupted_recovery_can_be_retried(self):
        replace = os.replace

        def fail(src, dst):
            if src.name in ("after-setup.py", "before-mtevilctl"):
                raise OSError(errno.ENOSPC, "full")
            replace(src, dst)

        with patch.object(os, "replace", fail), self.assertRaises(installer.InstallError):
            self.apply()
        self.assertTrue(self.backup.is_file())
        self.assertTrue(self.apply())
        self.assert_tools(NEW)
        self.assertTrue(self.apply(remove=True))
        self.assert_tools(OLD)

    def test_cli_requires_explicit_installation(self):
        with patch("sys.argv", ["apply.py"]), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                installer.main()
        with patch.object(installer, "__file__", str(self.source / "apply.py")), \
                patch("sys.argv", ["apply.py", "--dir", str(self.root)]), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(installer.main(), 0)
        self.assert_tools(NEW)
