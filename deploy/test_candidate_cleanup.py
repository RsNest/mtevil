"""Exercise the installation wizard with an in-memory Compose state volume."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import setup


SECRET = "/var/lib/mtevil/proxy-secret"
USERS = "/var/lib/mtevil/users.json"
TOKEN = "/var/lib/mtevil/tproxy-token.key"
PROFILES = "/var/lib/mtevil/tproxy-profiles.candidate.json"


class CandidateCleanupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.volume = {}
        self.removed = []
        self.fail_remove = None
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(setup, "check_prerequisites"))
        self.enterContext(patch.object(setup, "detect_local_global_ipv4", return_value="192.0.2.1"))
        self.enterContext(patch.object(setup, "deployment_owns_port", return_value=True))
        self.enterContext(patch.object(setup, "is_port_available", return_value=True))
        self.enterContext(patch.object(setup, "read_unprivileged_port_start", return_value=0))
        self.enterContext(patch.object(subprocess, "run", side_effect=self.compose))

    def compose(self, cmd, **kwargs):
        self.assertEqual(cmd[:2], ["docker", "compose"])
        self.assertNotIn("up", cmd)
        path = cmd[-1]
        code = 0
        out = ""
        if "/bin/rm" in cmd:
            self.removed.append(path)
        # Compose cannot mount the volume without these two host files.
        if not all(Path(cmd[cmd.index(flag) + 1]).is_file() for flag in ("--env-file", "-f")):
            code = 1
        elif "/bin/rm" in cmd:
            self.assertIn("init", cmd)
            if self.fail_remove and path == self.fail_remove[0]:
                code = self.fail_remove[1]
                if isinstance(code, OSError):
                    raise code
            else:
                self.volume.pop(path, None)
        elif "--output" in cmd:
            self.volume[path] = "ab" * 16
        elif "/bin/cat" in cmd:
            out = self.volume[path]
        elif "/bin/sh" in cmd:
            if "head -c 32" in path:
                self.volume[TOKEN] = "new key"
            elif kwargs.get("input") is not None:
                self.volume[path] = kwargs["input"]
            else:
                code = 0 if path in self.volume else 44
        elif "-check" in cmd or ("--check-config" in cmd and not self.web):
            code = 1
        return subprocess.CompletedProcess(cmd, code, out, "private docker output" if "/bin/rm" in cmd else "")

    def install(self, *, web=False, role="direct"):
        self.web = web
        args = ["setup", "--no-build", "--role", role, "--dir", str(self.root)]
        answers = "\n"
        if web:
            args.append("--webproxy")
            answers = "site.example.org\n\nwebsocket\n\n\nstatic\n\n\n"
        with patch.object(sys, "stdin", io.StringIO(answers)), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(setup.main(args), 1)
        text = err.getvalue()
        self.assertIn("tproxy-server не прошла проверку" if web else "Конфигурация не прошла проверку", text)
        self.assertEqual({p.name for p in self.root.iterdir()}, {".traffic.lock"})
        return text

    def test_bad_config_cleans_new_credentials_before_removing_compose(self):
        self.assertNotIn("Неполная очистка", self.install())
        self.assertCountEqual(self.removed, [SECRET, USERS])
        self.assertEqual(self.volume, {})

    def test_bad_web_config_cleans_new_key_and_profiles(self):
        self.assertNotIn("Неполная очистка", self.install(web=True))
        self.assertCountEqual(self.removed, [PROFILES, TOKEN, SECRET, USERS])
        self.assertEqual(self.volume, {})

    def test_bad_web_config_keeps_previous_credentials(self):
        self.volume = {SECRET: "cd" * 16, USERS: "{}\n", TOKEN: "old key"}
        before = self.volume.copy()
        self.install(web=True)
        self.assertEqual(self.removed, [PROFILES])
        self.assertEqual(self.volume, before)

    def test_bad_web_edge_cleans_only_new_user_file_and_temporary_files(self):
        self.volume = {SECRET: "cd" * 16, TOKEN: "old key"}
        before = self.volume.copy()
        with patch.object(setup, "ask_egress_upstreams", return_value=["192.0.2.2:443"]), \
                patch.object(setup, "ask_hidden_token", return_value="ab" * 16):
            self.assertNotIn("Неполная очистка", self.install(web=True, role="edge"))
        self.assertCountEqual(self.removed, ["/var/lib/mtevil/egress-token.candidate", PROFILES, USERS])
        self.assertEqual(self.volume, before)

    def test_nonzero_remove_reports_partial_cleanup_and_attempts_other_files(self):
        self.fail_remove = (TOKEN, 125)
        text = self.install(web=True)
        self.assertIn("Неполная очистка", text)
        self.assertNotIn("private docker output", text)
        self.assertEqual(set(self.volume), {TOKEN})

    def test_failed_spawn_keeps_original_error_and_cleans_remaining_files(self):
        self.fail_remove = (SECRET, OSError("private docker output"))
        text = self.install()
        self.assertIn("Неполная очистка", text)
        self.assertNotIn("private docker output", text)
        self.assertEqual(set(self.volume), {SECRET})
