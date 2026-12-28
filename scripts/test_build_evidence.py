"""Offline packaging and publication checks. No GitHub or HTTP client is used."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile

import build_evidence as evidence


TAG = "v0.8.0"
AUTH_TAG = "v0.8.1"
AUTH_FILES = {"docs/panel/auth.md", "docs/panel/login-dark-360.png",
              "docs/panel/create-light-360.png", "docs/panel/accounts-light-1440.png",
              "scripts/panel_browser_accounts.cjs"}
COMMIT = "abcd" * 10
INSTALL = {"install.sh", "setup.py", "mtevilctl", "panel.pyz"}
EXTRA = {"v0.8.0.jpg", "normal-dark-1440.png", "normal-light-360.png",
         "v0.8.0.tests.md", "v0.8.0.tests.zip", "evidence-SHA256SUMS"}


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="release test ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.output = self.root / "dist"
        self.docs = self.root / "docs" / "releases"
        self.docs.mkdir(parents=True)
        self.report = self.docs / f"{TAG}.tests.md"
        self.report.write_text("# Test report\n")
        self.cover = self.docs / f"{TAG}.jpg"
        shutil.copyfile(evidence.ROOT / "docs/releases/v0.7.0.jpg", self.cover)
        for name in (*evidence.GUIDES, *evidence.SCREENS, "scripts/check_panel_gateway.py",
                     "scripts/check_panel_renewal.py", "scripts/check_https_compat.py"):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(evidence.ROOT / name, self.root / name)

    def build(self, tag=TAG):
        return evidence.build(self.root, tag, self.output, COMMIT)

    def account_inputs(self):
        shutil.copyfile(self.report, self.docs / f"{AUTH_TAG}.tests.md")
        shutil.copyfile(self.cover, self.docs / f"{AUTH_TAG}.jpg")
        for name in AUTH_FILES:
            shutil.copyfile(evidence.ROOT / name, self.root / name)

    def test_account_archive_keeps_gateway_and_browser_scenario_together(self):
        self.account_inputs()
        (self.root / "docs/panel/accounts.json").write_text("private fixture")
        (self.root / "scripts/local.cjs").write_text("private fixture")
        self.build()
        with zipfile.ZipFile(self.output / f"{TAG}.tests.zip") as previous:
            self.assertEqual(len(previous.namelist()), 50)
            self.assertNotIn("--accounts", previous.read("README.md").decode())
            expected = {name.replace(TAG, AUTH_TAG) for name in previous.namelist()} | AUTH_FILES
        assets = self.build(AUTH_TAG)
        self.assertEqual(set(assets), {name.replace(TAG, AUTH_TAG) for name in EXTRA})
        path = self.output / f"{AUTH_TAG}.tests.zip"
        with zipfile.ZipFile(path) as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(len(expected), 55)
            self.assertEqual(archive.namelist(), sorted(expected))
            readme = archive.read("README.md").decode()
            self.assertIn("docs/panel/auth.md", readme)
            self.assertIn("--accounts", readme)
            self.assertIn("--repo", readme)
            archive.extractall(self.root / "unpacked")
        script = self.root / "unpacked/scripts/check_panel_gateway.py"
        for name in AUTH_FILES:
            self.assertEqual((self.root / "unpacked" / name).read_bytes(), (self.root / name).read_bytes())
        help_text = subprocess.check_output([sys.executable, "-I", "-B", script, "--help"], text=True, timeout=10)
        self.assertIn("--accounts", help_text)
        self.assertIn("--repo", help_text)
        first = {name: (self.output / name).read_bytes() for name in assets}
        os.utime(self.root / "scripts/panel_browser_accounts.cjs", (1_000_000_000, 1_000_000_000))
        self.output = self.root / "rebuilt"
        self.assertEqual(first, {name: (self.output / name).read_bytes() for name in self.build(AUTH_TAG)})

    def test_account_release_rejects_missing_inputs_and_sensitive_content(self):
        self.account_inputs()
        for name in (*AUTH_FILES, f"docs/releases/{AUTH_TAG}.tests.md"):
            with self.subTest(path=name):
                path = self.root / name
                data = path.read_bytes()
                path.unlink()
                with self.assertRaises(ValueError):
                    self.build(AUTH_TAG)
                path.write_bytes(data)
        (self.root / "scripts/panel_browser_accounts.cjs").write_text("fixture?secret=" + "a" * 32)
        with self.assertRaises(ValueError):
            self.build(AUTH_TAG)
        self.assertFalse(self.output.exists())

    def test_exact_inputs_archive_and_separate_checksums(self):
        self.output.mkdir()
        (self.output / "SHA256SUMS").write_bytes(b"untouched")
        for name in ("docs/panel/test.log", "docs/panel/hidden.png", "docs/releases/.env", "dist/private"):
            (self.root / name).write_bytes(b"private fixture")
        names = self.build()
        self.assertEqual(set(names), EXTRA)
        self.assertEqual((self.output / "SHA256SUMS").read_bytes(), b"untouched")
        lines = (self.output / "evidence-SHA256SUMS").read_text().splitlines()
        self.assertCountEqual(lines, [
            f"{hashlib.sha256((self.output / name).read_bytes()).hexdigest()}  {name}"
            for name in EXTRA - {"evidence-SHA256SUMS"}
        ])
        for name in EXTRA - {"v0.8.0.tests.zip", "evidence-SHA256SUMS"}:
            folder = self.root / "docs/panel" if name.endswith(".png") else self.docs
            self.assertEqual((self.output / name).read_bytes(), (folder / name).read_bytes())

        with zipfile.ZipFile(self.output / "v0.8.0.tests.zip") as archive:
            self.assertIsNone(archive.testzip())
            expected = {"README.md", "docs/releases/v0.8.0.tests.md", "docs/panel/README.md",
                        "docs/threat-model.md", "docs/agent/measurements-p2.md", *evidence.SCREENS}
            expected.update({"scripts/check_panel_gateway.py", "scripts/check_panel_renewal.py",
                             "scripts/check_https_compat.py"})
            self.assertEqual(len(expected), 50)
            self.assertEqual(archive.namelist(), sorted(expected))
            for path in expected - {"README.md"}:
                self.assertEqual(archive.read(path), (self.root / path).read_bytes())
            self.assertIn(f"github.com/RsNest/mtevil/tree/{COMMIT}", archive.read("README.md").decode())
        first = {name: (self.output / name).read_bytes() for name in names}
        os.utime(self.report, (1_000_000_000, 1_000_000_000))
        self.report.chmod(0o600)
        self.output = self.root / "rebuilt"
        self.assertEqual(first, {name: (self.output / name).read_bytes() for name in self.build()})

    def test_required_optional_and_legacy_tags(self):
        self.report.unlink()
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual(self.build("v0.9.0"), ())
        (self.docs / "v0.7.1.tests.md").write_text("legacy fixture")
        self.assertEqual(self.build("v0.7.1"), ())
        self.assertFalse(self.output.exists())
        (self.docs / "v0.9.0.tests.md").write_text("# Future release\n")
        with self.assertRaises(ValueError):
            self.build("v0.9.0")
        shutil.copyfile(self.cover, self.docs / "v0.9.0.jpg")
        self.assertEqual(set(self.build("v0.9.0")), {name.replace(TAG, "v0.9.0") for name in EXTRA})

    def test_refuse_untrusted_or_incomplete_inputs_before_publication(self):
        with self.assertRaises(ValueError):
            self.build("../v0.8.0")
        with self.assertRaises(ValueError):
            evidence.build(self.root, TAG, self.output, "main")
        for path in (self.report, self.cover, self.root / "docs/panel/200-light-768.png"):
            with self.subTest(path=path):
                data = path.read_bytes()
                path.write_bytes(b"")
                with self.assertRaises(ValueError):
                    self.build()
                other = path.with_suffix(".other")
                other.write_bytes(data)
                path.unlink()
                path.symlink_to(other)
                with self.assertRaises(ValueError):
                    self.build()
                path.unlink()
                other.rename(path)
        self.report.write_text("fixture?secret=" + "a" * 32)
        with self.assertRaises(ValueError):
            self.build()
        self.assertFalse(self.output.exists())

    def test_offline_workflow_create_retry_integrity_and_public_downloads(self):
        # Restrict PATH to local utilities and the two fixture programs. The
        # actual publication step can neither call gh nor reach the network.
        tools = self.root / "bin"
        tools.mkdir()
        for name in ("mkdir", "mktemp", "cp", "rm", "cmp", "sed", "grep", "sha256sum"):
            (tools / name).symlink_to(shutil.which(name))
        (tools / "python3").symlink_to(sys.executable)
        (tools / "gh").write_text("""#!/bin/bash
set -eu
case "$1/$2" in
    release/list) echo '[]' ;;
    release/view)
        test -d "$STORE" || exit 1
        case "${5:-}" in
            isDraft) echo true ;;
            assets) for file in "$STORE"/*; do echo "${file##*/}"; done ;;
        esac ;;
    release/create)
        shift 3
        mkdir "$STORE"
        while [[ "$1" == dist/* ]]; do cp "$1" "$STORE"; shift; done ;;
    release/download) cp "$STORE/$5" "$7" ;;
    release/upload) cp "$4" "$STORE" ;;
    release/edit) ;;
    *) exit 9 ;;
esac
""")
        (tools / "curl").write_text("""#!/bin/bash
set -eu
name="${2##*/}"
echo "$name" >> downloaded
cp "$STORE/$name" "$4"
if [[ "$name" == "$BAD_DOWNLOAD" ]]; then echo wrong >> "$4"; fi
""")
        for name in ("gh", "curl"):
            (tools / name).chmod(0o755)
        (self.root / "deploy").symlink_to(evidence.ROOT / "deploy", target_is_directory=True)
        shutil.copyfile(evidence.ROOT / "scripts/build_evidence.py", self.root / "scripts/build_evidence.py")
        workflow = (evidence.ROOT / ".github/workflows/release.yml").read_text()

        def commands(title):
            run = workflow.split(f"      - name: {title}\n", 1)[1].split("        run: |\n", 1)[1]
            return textwrap.dedent(re.split(r"(?m)^ {0,8}\S", run, maxsplit=1)[0])

        build = commands("Build the release tools before publishing")
        self.assertLess(workflow.index("scripts/build_evidence.py"), workflow.index("Create the validated tag"))
        publish = commands("Publish GitHub Release and verify assets anonymously")
        publish = publish.replace("${{ steps.publish_img.outputs.tag }}", "$RELEASE_TAG")
        publish = publish.replace("${{ github.repository }}", "$GITHUB_REPOSITORY")

        def simulate(tag, *, damaged="", success=True):
            store = self.root / tag
            env = dict(PATH=str(tools), STORE=str(store), RELEASE_TAG=tag, RUNNER_TEMP=str(self.root),
                       GITHUB_REPOSITORY="RsNest/mtevil", GITHUB_SHA=COMMIT, PYTHONDONTWRITEBYTECODE="1",
                       TMPDIR=str(self.root), BAD_DOWNLOAD=damaged)
            fetched = self.root / "downloaded"
            fetched.write_text("")
            run = subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", build + "\n" + publish],
                                 cwd=self.root, env=env, text=True, capture_output=True, timeout=30)
            self.assertEqual(run.returncode == 0, success, run.stderr)
            if success:
                extra = {name.replace(TAG, tag) for name in EXTRA} if tag in (TAG, AUTH_TAG) else set()
                expected = INSTALL | {"SHA256SUMS"} | extra
                self.assertEqual({file.name for file in store.iterdir()}, expected)
                self.assertCountEqual(fetched.read_text().splitlines(), expected)
                self.assertEqual({line.split()[1] for line in (store / "SHA256SUMS").read_text().splitlines()},
                                 INSTALL)
            return store

        store = simulate(TAG)
        report = store / "v0.8.0.tests.md"
        report.unlink()
        simulate(TAG)
        self.assertEqual(report.read_bytes(), self.report.read_bytes())
        simulate(TAG, damaged="normal-light-360.png", success=False)
        report.unlink()
        (store / "v0.8.0.tests.zip").write_bytes(b"changed")
        simulate(TAG, success=False)
        self.assertFalse(report.exists(), "must compare all existing assets before uploading missing ones")
        self.account_inputs()
        simulate(AUTH_TAG)
        simulate("v0.7.1")  # Stale evidence in dist must not leak into a legacy release.
