"""Local public host changes never contact Docker, DNS or Telegram."""
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import setup


class DomainTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = self.root / ".env"
        self.cfg = self.root / "config.json"
        self.compose = self.root / "compose.yaml"
        self.compose.write_text("services:\n  mtevil:\n")
        self.cfg.write_text('{"role":"direct","sni":"cover.example.org","flow_mbps":70}')
        self.original = (b"# deployment\r\nMTEVIL_PORT=24443\r\nMTEVIL_PUBLIC_PORT=8443\r\n"
                         b"MTEVIL_PUBLIC_HOST=old.example.org\r\nPRIVATE=fixture-secret")
        self.env.write_bytes(self.original)
        self.env.chmod(0o640)
        self.enterContext(patch.object(setup, "run", side_effect=AssertionError("unexpected command")))
        self.enterContext(patch.object(setup.socket, "getaddrinfo", side_effect=AssertionError("DNS")))
        self.enterContext(patch.object(setup, "run_link_command", side_effect=AssertionError("link leaked")))

    def invoke(self, *args, root=None, expect=0):
        output = io.StringIO()
        with contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
            try:
                status = setup.main(["domain", "--dir", str(root or self.root), *args])
            except SystemExit as exc:
                status = exc.code
        self.assertNotIn("fixture-secret", output.getvalue())
        self.assertNotIn("secret=", output.getvalue())
        self.assertEqual(status, expect)
        return output.getvalue()

    def test_view_and_change_only_host_direct_and_edge(self):
        for role in ("direct", "edge"):
            with self.subTest(role=role):
                self.env.write_bytes(self.original)
                self.cfg.write_text(json.dumps({"role": role, "sni": "cover.example.org", "flow_mbps": 70}))
                untouched = {p: p.read_bytes() for p in (self.cfg, self.compose)}
                inode = self.env.stat().st_ino
                self.assertIn("old.example.org:8443", self.invoke())
                self.assertEqual(self.env.stat().st_ino, inode)
                result = self.invoke("Backup-1.Example.org.")
                self.assertIn("backup-1.example.org:8443", result)
                self.assertIn("DNS", result)
                self.assertIn("SNI", result)
                self.assertIn("mtevilctl link", result)
                self.assertNotEqual(self.env.stat().st_ino, inode)
                self.assertEqual(self.env.stat().st_mode & 0o777, 0o640)
                self.assertEqual(self.env.read_bytes(), self.original.replace(b"old.example", b"backup-1.example"))
                for path, content in untouched.items():
                    self.assertEqual(path.read_bytes(), content)
                self.assertEqual(setup.resolve_client_server_and_port(setup.load_existing_defaults(self.root)),
                                 ("backup-1.example.org", 8443))
                changed = self.env.stat().st_ino
                self.invoke("backup-1.example.org")
                self.assertEqual(self.env.stat().st_ino, changed)

    def test_old_ip_installation_can_add_a_host_without_changing_the_port(self):
        before = b"MTEVIL_BIND=192.0.2.22\nMTEVIL_PORT=5443"
        self.env.write_bytes(before)
        self.assertIn("192.0.2.22:5443", self.invoke())
        self.invoke("spare.example.org")
        self.assertEqual(self.env.read_bytes(), before + b"\nMTEVIL_PUBLIC_HOST=spare.example.org\n")
        self.env.write_text("MTVEIL_PORT=443\nMTVEIL_PUBLIC_HOST=192.0.2.33\n")
        self.invoke("spare.example.org")
        self.assertEqual(self.env.read_text(), "MTVEIL_PORT=443\nMTEVIL_PUBLIC_HOST=spare.example.org\n")
        self.assertIn("spare.example.org:443", self.invoke())

    def test_rejects_addresses_and_non_dns_inputs_without_echoing_them(self):
        for value in ("", "localhost", "a.localhost", "bad..example", "host..", "192.0.2.1",
                      "1.2.3.999", "127.1", "::1", "[::1]", "name.test:443", "*.example.org",
                      "bad_name.org", "bad-.test", "bad.123", " bad.example", "bad.example\n",
                      "a" * 64 + ".example.org", "ab." * 85 + "org", "https://fixture-secret.test/path",
                      "name.example\nMTEVIL_IMAGE=fixture-secret", "admin:fixture-secret@name.example"):
            with self.subTest(value=value):
                self.invoke(value, expect=1)
                self.assertEqual(self.env.read_bytes(), self.original)
        for args in [("ok.example.org", "extra"), ("--token=fixture-secret",),
                     ("--help=fixture-secret",), ("ok.example.org", "--sni", "other.example.org"),
                     ("--webproxy",)]:
            with self.subTest(args=args):
                self.invoke(*args, expect=2)
                self.assertEqual(self.env.read_bytes(), self.original)

    def test_setup_dir_before_command_also_rejects_other_options(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
            setup.main(["--dir", str(self.root), "domain", "spare.example.org", "--sni", "other.example.org"])
        self.assertEqual(result.exception.code, 2)
        self.assertEqual(self.env.read_bytes(), self.original)
        for flags in (["--sni", "other.example.org"], ["--webproxy"], ["--force"]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), \
                    patch.object(setup, "run_domain_command") as change:
                with self.assertRaises(SystemExit) as result:
                    setup.main([*flags, "domain", "spare.example.org", "--dir", str(self.root)])
                self.assertEqual(result.exception.code, 2)
                change.assert_not_called()

    def test_invalid_settings_stop_before_replacement(self):
        for before in (self.original + b"\nMTEVIL_PUBLIC_HOST=duplicate.example.org",
                       self.original + b"\nMTVEIL_PUBLIC_HOST=duplicate.example.org",
                       b"MTEVIL_PORT=70000\n", b"MTEVIL_PUBLIC_PORT=fixture-secret\n",
                       b"MTEVIL_PORT=4_43\n", b"OTHER='value\nMTEVIL_PUBLIC_HOST=old.example.org\n#'\n",
                       b"MTEVIL_PUBLIC_HOST=https://fixture-secret.invalid\nMTEVIL_PORT=443\n"):
            self.env.write_bytes(before)
            self.invoke(expect=1)
            self.invoke("safe.example.org", expect=1)
            self.assertEqual(self.env.read_bytes(), before)
        self.env.write_bytes(self.original)
        for cfg in ('{"role":"egress"}', '{"role":"unknown"}', '[]', 'broken'):
            self.cfg.write_text(cfg)
            self.invoke("safe.example.org", expect=1)
            self.assertEqual(self.env.read_bytes(), self.original)

    def test_webproxy_requires_https_reconfiguration(self):
        for line in (b"MTEVIL_WEBPROXY=1", b"MTEVIL_WEBPROXY_HOST=web.example.org", b""):
            self.env.write_bytes(self.original + b"\n" + line + b"\n")
            if not line:
                (self.root / "tproxy.json").write_text("broken")
            before = self.env.read_bytes()
            message = self.invoke("spare.example.org", expect=1)
            self.assertIn("mtevilctl setup --webproxy", message)
            self.assertIn("HTTPS", message)
            self.assertEqual(self.env.read_bytes(), before)

    def test_symlinked_env_and_deployment_are_rejected(self):
        other = self.root / "other"
        self.env.rename(other)
        self.env.symlink_to(other)
        self.invoke(expect=1)
        self.invoke("new.example.org", expect=1)
        self.assertTrue(self.env.is_symlink())
        self.assertEqual(other.read_bytes(), self.original)
        self.env.unlink()
        other.rename(self.env)
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.invoke("new.example.org", root=alias, expect=1)
        self.assertEqual(self.env.read_bytes(), self.original)

    def test_busy_lock_and_replace_failure_keep_the_original_file(self):
        with setup._traffic_lock(self.root):
            self.invoke("new.example.org", expect=1)
        with patch.object(Path, "replace", side_effect=OSError(errno.ENOSPC, "fixture-secret")):
            self.invoke("new.example.org", expect=1)
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertEqual({p.name for p in self.root.iterdir()},
                         {".env", "compose.yaml", "config.json", ".traffic.lock"})
