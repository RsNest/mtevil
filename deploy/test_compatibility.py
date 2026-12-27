"""Interoperability and optional, bounded owner observations on local fixtures."""
from contextlib import redirect_stdout, redirect_stderr
import io
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import panel_data
import setup


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("config.json", ".env", "compose.yaml"):
            (self.root / name).touch()
        self.saved = {"webproxy": True, "MTEVIL_WEBPROXY_HOST": "entry.example",
                      "MTEVIL_PUBLIC_HOST": "entry.example", "MTEVIL_PORT": "2398",
                      "config": {"role": "direct", "users_file": "/var/lib/mtevil/users.json"}}
        self.enterContext(patch.object(setup, "load_existing_defaults", return_value=self.saved))
        self.enterContext(patch.object(setup, "check_prerequisites"))
        self.enterContext(patch.object(setup, "compose_service", return_value="mtevil"))
        self.enterContext(patch.object(setup, "compose_write_service", return_value="init"))
        self.enterContext(patch.object(setup, "read_users_map_from_volume", return_value={"guest": "01" * 16}))

    def test_ambiguous_link_arguments_fail_before_any_secret_is_read(self):
        for flags in (dict(user="guest", all_users=True), dict(user=""), dict(user=" "),
                      dict(webproxy_only=True, dd=True), dict(webproxy_only=True, sni_override="example.org")):
            with self.subTest(flags=flags), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()), \
                    patch.object(setup, "load_existing_defaults", side_effect=AssertionError("too late")):
                self.assertEqual(setup.run_link_command(self.root, **flags), 1)
                self.assertEqual(out.getvalue(), "")

    def test_link_from_stopped_container_uses_its_entrypoint_once(self):
        self.saved["webproxy"] = False
        for status in (0, 1):
            with self.subTest(status=status), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                    patch.object(setup, "run") as docker:
                docker.side_effect = [subprocess.CompletedProcess([], status, "", ""),
                                      subprocess.CompletedProcess([], 0, "link", "")]
                self.assertEqual(setup.run_link_command(self.root, user="guest"), status)
                if status:
                    self.assertEqual(docker.call_count, 1)
                else:
                    args = docker.call_args.args[0]
                    self.assertIn("run", args)
                    self.assertEqual(args[args.index("--no-deps") + 1:][:2], ["mtevil", "link"])

    def test_web_does_not_read_inactive_named_keys_left_on_the_volume(self):
        self.saved["config"] = {"role": "direct", "secret_file": "/var/lib/mtevil/proxy-secret"}
        with patch.object(setup, "read_users_map_from_volume", return_value={"former": "11" * 16}) as read, \
                patch.object(setup, "volume_file_exists", return_value=True), \
                patch.object(setup, "read_volume_secret", return_value="01" * 16):
            result = setup.render_webproxy_links_output([], self.saved, all_users=True)
            self.assertTrue(all(line.startswith("[default] ") for line in result))
            with self.assertRaises(ValueError):
                setup.render_webproxy_links_output([], self.saved, user="former")
            read.assert_not_called()

    def test_user_listing_cannot_activate_a_disabled_user_file(self):
        self.saved["config"] = {"role": "direct", "secret_file": "/var/lib/mtevil/proxy-secret"}
        path = self.root / "config.json"
        path.write_text(json.dumps(self.saved["config"]))
        before = path.read_bytes()
        with patch.object(setup, "run", return_value=subprocess.CompletedProcess([], 0, "former", "")) as run, \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(setup.run_user_command(self.root, "list"), 0)
            self.assertEqual(before, path.read_bytes())
            self.assertNotIn("former", out.getvalue())
            run.assert_not_called()

    def test_links_match_exposed_services(self):
        for bind, dual in (("127.0.0.1", False), ("::1", False), ("127.0.0.2", False), ("", False), ("0.0.0.0", True)):
            with self.subTest(bind=bind):
                self.saved["MTEVIL_BIND"] = bind
                traditional = "guest: https://t.me/proxy?server=entry.example&port=2398&secret=ee" + "01" * 16 + "6162"
                out, err = io.StringIO(), io.StringIO()
                with patch.object(setup, "run", return_value=subprocess.CompletedProcess([], 0, traditional, "")) as run, \
                        redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(setup.run_link_command(self.root, user="guest"), 0)
                lines = out.getvalue().splitlines()
                self.assertTrue(lines[0].startswith("[guest] tg://webproxy?server="))
                self.assertEqual(traditional in lines, dual)
                if not dual:
                    run.assert_not_called()

    def test_app_qr_first_even_for_older_cli_order(self):
        for prefix in ("", "path"):
            formatted = setup.format_webproxy_links("entry.example", prefix, "01" * 16)
            link = "https://t.me/proxy?server=entry.example&port=2398&secret=ee" + "01" * 16 + "6162"
            raw = f"[guest] {formatted['tme']}\nguest: {link}\n[guest] {formatted['tg']}"
            links = panel_data._links(raw, "guest", False)["links"]
            self.assertEqual([x["url"] for x in links], [formatted["tg"], link, formatted["tme"]])

    def test_public_tls_policy_does_not_force_downgrade_for_old_android(self):
        # Regression for Telegram bug 65984. Leave TLS group negotiation to
        # maintained servers. Real Android builds require separate testing.
        for prefix in ("", "path"):
            for snippet in setup.render_webproxy_reverse_proxy_snippets("entry.example", prefix, "127.0.0.1:8080"):
                self.assertNotRegex(snippet.lower(), r"(?m)^\s*(?:curves|ssl_ecdh_curve|ssl_conf_command|ciphers)\b")

    def test_external_result_is_optional_and_strict(self):
        target = self.root / "public-https.json"
        now = int(time.time() * 1000)
        visible = {"checked_unix_ms": now - 1000, "status": "ok"}
        data = dict(visible, domain_sha256=hashlib.sha256(b"entry.example").hexdigest())
        self.assertIsNone(panel_data._public_check(self.root, "entry.example"))
        target.write_text(json.dumps(data))
        self.assertEqual(panel_data._public_check(self.root, "entry.example"), visible)
        for altered in (dict(data, host="private"), dict(data, status="bogus"), dict(data, status=[]),
                        dict(data, checked_unix_ms=True), dict(data, checked_unix_ms=now + 120000),
                        dict(data, checked_unix_ms=0)):
            target.write_text(json.dumps(altered))
            self.assertIsNone(panel_data._public_check(self.root, "entry.example"))
        for bad in (b"{", b"[]", b"\xff", b" " * 2048 + json.dumps(data).encode()):
            target.write_bytes(bad)
            self.assertIsNone(panel_data._public_check(self.root, "entry.example"))
        target.unlink()
        (self.root / "other").write_text(json.dumps(data))
        target.symlink_to(self.root / "other")
        self.assertIsNone(panel_data._public_check(self.root, "entry.example"))
        target.unlink()
        os.mkfifo(target)
        self.assertIsNone(panel_data._public_check(self.root, "entry.example"))
