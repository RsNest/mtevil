"""Account bootstrap, CLI routing and service lifetime without Docker or external I/O."""
import contextlib
import getpass
import io
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import panel_auth as auth
import panel_gateway as gateway
import setup


class Terminal(io.StringIO):
    def isatty(self):
        return True


class AccountCliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = self.root / gateway.DIRECTORY
        gateway.private_folder(self.directory)
        self.db = self.directory / auth.DB
        self.marker = self.directory / auth.MARK
        self.access = self.directory / "access.json"
        self.cfg = dict(kind="domain", host="panel.example.org", port=8443,
                        id="a" * 32, daemon="fixture")
        setup.replace_config(self.access, json.dumps(self.cfg).encode())
        self.enterContext(patch.object(sys, "path", list(sys.path)))
        self.enterContext(patch.object(sys, "stdin", Terminal()))
        self.out = self.enterContext(contextlib.redirect_stdout(Terminal()))
        self.err = self.enterContext(contextlib.redirect_stderr(Terminal()))
        self.enterContext(patch.object(gateway, "docker", side_effect=AssertionError("Unexpected Docker")))
        self.ensure = self.enterContext(patch.object(gateway, "ensure_gateway"))
        self.tls = self.enterContext(patch.object(gateway, "wait_tls"))
        self.verify = self.enterContext(patch.object(gateway, "verify_public"))
        self.panel = MagicMock()
        self.panel.serve_public.side_effect = AssertionError("Unexpected link fallback")
        self.panel.main.side_effect = AssertionError("Unexpected SSH fallback")

    def cli(self, action):
        return setup.main(["panel", action, "--dir", str(self.root)])

    def clear_output(self):
        for output in (self.out, self.err):
            output.seek(0)
            output.truncate()

    def configure(self, recovery=False, invalid_code=False):
        # Exercise the real TOTP prompt and CLI without real credentials.
        # Password hashing and the session manager have their own tests.
        self.clear_output()
        password = "fixture-recovery-data" if recovery else "fixture-admin-data"
        otp = auth.otp_module()
        seed = otp.random_base32()
        code = "invalid" if invalid_code else otp.TOTP(seed).now()
        with patch("builtins.input", return_value="fixture-admin"), \
                patch.object(auth, "_derive", return_value=("b" if recovery else "a") * 64), \
                patch.object(otp, "random_base32", return_value=seed), \
                patch.object(getpass, "getpass", side_effect=[password, password, code]):
            result = self.cli("auth")
        self.assertEqual(result, int(invalid_code))
        shown = self.out.getvalue()
        self.assertTrue(seed in shown.replace(" ", ""))
        self.assertFalse(any(value in shown + self.err.getvalue() for value in (password, code)))
        self.assertFalse(seed in self.err.getvalue().replace(" ", ""))
        self.clear_output()

    def test_first_admin_confirmation_and_recovery(self):
        self.configure(invalid_code=True)
        self.assertFalse(self.db.exists() or self.marker.exists())
        self.configure()
        for path in (self.db, self.marker):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        previous, = auth._read(self.directory).values()
        self.assertEqual(previous["role"], "admin")
        self.assertTrue(previous["enabled"] and previous["secret"] and previous["counter"] >= 0)
        self.configure(recovery=True, invalid_code=True)
        self.assertTrue(auth._read(self.directory)[previous["id"]] == previous)
        self.configure(recovery=True)
        updated, = auth._read(self.directory).values()
        self.assertEqual(updated["id"], previous["id"])
        self.assertEqual(updated["version"], previous["version"] + 1)
        self.assertTrue(all(previous[k] != updated[k] for k in ("secret", "digest", "salt")))
        self.ensure.assert_not_called()

    def test_redirected_streams_never_prompt_or_write_credentials(self):
        for stream in (sys.stdin, sys.stdout, sys.stderr):
            with patch.object(stream, "isatty", return_value=False), \
                    patch("builtins.input", side_effect=AssertionError("Unexpected prompt")), \
                    patch.object(getpass, "getpass", side_effect=AssertionError("Unexpected password read")):
                self.assertEqual(self.cli("auth"), 1)
        self.assertFalse(self.db.exists() or self.marker.exists())
        self.assertEqual(self.out.getvalue(), "")
        self.assertIn("терминал", self.err.getvalue())

    def test_service_requires_accounts_and_https(self):
        self.assertEqual(self.cli("serve"), 1)
        self.assertIn("panel auth", self.err.getvalue())
        self.access.unlink()
        for action in ("auth", "serve"):
            self.assertEqual(self.cli(action), 1)
        self.assertIn("panel setup", self.err.getvalue())
        self.ensure.assert_not_called()
        self.verify.assert_not_called()

    def test_shell_passes_subcommands_to_the_requested_installation(self):
        executable = Path(__file__).parent / "mtevilctl"
        # The child can run only Python and dirname. Do not inherit Docker or
        # shell startup files from the developer's environment.
        tools = self.root / "tools"
        tools.mkdir()
        (tools / "python3").symlink_to(sys.executable)
        (tools / "dirname").symlink_to(shutil.which("dirname"))
        env = dict(PATH=str(tools), MTEVIL_DIR=str(self.root), HOME=str(self.root),
                   PYTHONDONTWRITEBYTECODE="1")
        for action, phrase in (("auth", "терминал"), ("serve", "panel auth")):
            result = subprocess.run([shutil.which("bash"), executable, "panel", action],
                                    cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=8)
            self.assertEqual(result.returncode, 1)
            self.assertIn(phrase, result.stderr)
            self.assertFalse(result.stdout)
        self.assertFalse(self.db.exists() or self.marker.exists())

    def test_deleted_database_never_degrades_to_a_bearer_link(self):
        self.configure()
        self.db.unlink()
        for action in ("serve", "", "auth"):
            self.assertEqual(gateway.run(self.root, action, self.panel), 1)
        self.panel.PublicServer.assert_not_called()
        self.assertFalse(self.db.exists())
        self.assertNotIn("/#", self.out.getvalue())
        self.assertNotIn("одноразов", self.out.getvalue())

    def test_removal_during_tls_validation_does_not_change_sign_in_mode(self):
        self.configure()

        def deleted(cfg):
            self.db.unlink()
            self.marker.unlink()

        self.tls.side_effect = deleted
        self.assertEqual(gateway.run(self.root, "serve", self.panel), 1)
        self.tls.assert_called_once()
        self.panel.PublicServer.assert_not_called()
        self.assertNotIn("/#", self.out.getvalue())

    def test_status_while_serving_is_read_only_and_hides_account_data(self):
        self.configure()
        before = self.db.read_bytes()
        row, = auth._read(self.directory).values()
        server = self.panel.PublicServer.return_value.__enter__.return_value

        def checking(cfg, backend, panel):
            self.assertIs(backend, server)
            self.assertTrue(backend.checking)

        def running():
            self.assertFalse(server.checking)
            with self.assertRaises(gateway.SetupError), gateway.locked(self.directory):
                self.fail("Panel lock was not held")
            self.assertEqual(self.cli("status"), 0)
            raise KeyboardInterrupt

        self.verify.side_effect = checking
        server.serve_forever.side_effect = running
        with patch.object(gateway, "find_owned", return_value=("fixture", "running")), \
                patch.object(gateway, "current_image") as image, \
                patch.object(sys.stdout, "isatty", return_value=False):
            self.assertEqual(gateway.run(self.root, "serve", self.panel), 0)
        image.assert_called_once_with("fixture")
        self.ensure.assert_called_once()
        self.verify.assert_called_once()
        self.tls.assert_called_with(self.cfg, timeout=0)
        server.serve_forever.assert_called_once()
        self.assertIsInstance(self.panel.PublicServer.call_args.kwargs["credentials"], auth.Accounts)
        self.assertTrue(self.db.read_bytes() == before)
        output = self.out.getvalue() + self.err.getvalue()
        self.assertIn("panel serve", output)
        self.assertIn("https://panel.example.org:8443", output)
        self.assertNotIn("/#", output)
        self.assertFalse(any(row[key] in output.replace(" ", "") for key in ("secret", "login", "digest", "salt")))
