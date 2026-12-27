"""HTTPS ownership, installer and failure handling without public traffic."""
import contextlib
import io
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

import panel_gateway as gateway
import setup


class PanelGatewayTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.directory = self.root / gateway.DIRECTORY
        self.cfg = dict(kind="domain", host="panel.example.org", port=8443, id="a" * 32)
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        stack.enter_context(patch.object(sys.stdin, "isatty", return_value=True))
        stack.enter_context(patch.object(sys.stdout, "isatty", return_value=True))
        stack.enter_context(patch.dict(os.environ, DOCKER_HOST="", DOCKER_CONTEXT=""))
        stack.enter_context(patch.object(gateway, "check_ports"))
        self.calls = []
        self.daemon = "daemon1"
        self.state = ""
        self.cid = "d" * 64
        self.image = gateway.IMAGE
        self.name = gateway.name_for(self.cfg)
        self.label = self.cfg["id"]
        stack.enter_context(patch.object(gateway, "docker", side_effect=self.docker))
        self.panel = MagicMock()
        self.panel.main.return_value = 0

    def docker(self, *args, **kwargs):
        self.calls.append(args)
        match args[0]:
            case "context":
                return "unix:///var/run/docker.sock"
            case "info":
                return self.daemon if "{{.ID}}" in args else "[]"
            case "ps":
                return f"{self.cid} {self.name} {self.label} {self.state}" if self.state else ""
            case "inspect":
                return self.image
            case "run" | "start":
                self.state = "running"
                return self.cid
            case "rm":
                self.assertEqual(args, ("rm", "--force", self.cid))
                self.state = ""
                return ""
            case _:
                self.fail(args)

    def install(self):
        with patch.object(gateway, "prompt", return_value=self.cfg.copy()), \
                patch.object(gateway, "wait_tls"):
            self.assertEqual(gateway.run(self.root, "install", self.panel), 0, self.err.getvalue())
        self.assertEqual(self.state, "running")
        self.calls.clear()

    def test_wizard_only_on_first_success_after_unlock(self):
        def wizard(*args):
            (self.root / "config.json").write_text("{}")
            return 0

        def failed_panel(root, action):
            self.assertEqual(action, "install")
            with setup._traffic_lock(root):
                return 1

        with patch.object(setup, "_wizard", side_effect=wizard), \
                patch.object(setup, "run_panel_command", side_effect=failed_panel) as call:
            for _ in range(2):
                self.assertEqual(setup.main(["--dir", str(self.root)]), 0)
            call.assert_called_once_with(self.root, "install")
            self.assertIn("panel ssh", self.err.getvalue())

    def test_wizard_not_interactive_or_failed(self):
        for terminal, result in ((False, 0), (True, 1)):
            def wizard(*args):
                (self.root / "config.json").write_text("{}")
                return result
            with patch.object(sys.stdin, "isatty", return_value=terminal), \
                    patch.object(setup, "_wizard", side_effect=wizard), patch.object(setup, "run_panel_command") as call:
                self.assertEqual(setup.main(["--dir", str(self.root)]), result)
                call.assert_not_called()
            (self.root / "config.json").unlink()

    def test_default_and_declined_do_not_publish(self):
        for answers in ([""], ["3", "panel.example.org", "", ""]):
            with patch("builtins.input", side_effect=answers):
                self.assertEqual(gateway.run(self.root, "install", self.panel), 0)
        self.assertIsNone(gateway.load(self.directory))
        self.assertFalse(self.calls)
        self.assertEqual(gateway.run(self.root, "", self.panel), 0)
        self.panel.main.assert_called_once_with(self.root)

    def test_menu_choices_and_ct_disclosure(self):
        (self.root / ".env").write_text("MTEVIL_PUBLIC_HOST=1.1.1.1\nMTEVIL_PORT=443\n")
        for answers, kind, expected in ((["2", "", "", "да"], "ip", "1.1.1.1:8443"),
                                        (["3", "Panel.Example.org", "8444", "y"], "domain", "panel.example.org:8444")):
            with patch("builtins.input", side_effect=answers):
                cfg = gateway.prompt(self.root)
                self.assertEqual(cfg["kind"], kind)
                self.assertEqual(gateway.authority(cfg), expected)
                self.assertIn("Let's Encrypt", self.out.getvalue())
                self.assertIn("profile shortlived", gateway.caddyfile(dict(cfg, kind="ip", host="1.1.1.1")))
                self.assertEqual("default_sni" in gateway.caddyfile(cfg), kind == "ip")

    def test_invalid_targets(self):
        for kind, values in (("domain", ["localhost", "a.internal", "a.local", "x.example.org\n{}", "https://example.org",
                                         "a.example.org:80", "1.1.1.1", "*.example.org", "a.invalid", "a.123", "0x7f.0x1"]),
                             ("ip", ["::1", "::", "127.0.0.1", "10.0.0.1", "224.1.1.1", "100.64.0.1",
                                     "1.1.1.1:80", "[::1]", "1.1.1.1/32", "fec0::1", "::ffff:1.1.1.1", "fe80::1%lo"])):
            for host in values:
                with self.subTest(host=host), self.assertRaises(gateway.SetupError):
                    gateway.target(host, kind)
        for port in (0, 80, 1023, 8787, 65536, True, 443.0, "8443"):
            with self.assertRaises(gateway.SetupError):
                gateway.port_number(port)
        self.assertEqual(gateway.authority(dict(self.cfg, port=443)), "panel.example.org")

    def test_conflicts_before_docker_and_acme(self):
        for setting in ("MTEVIL_MANAGED_CADDY=1", "MTEVIL_PORT=80", "MTEVIL_PUBLIC_PORT=8443"):
            (self.root / ".env").write_text(setting)
            with patch("builtins.input", side_effect=["3", self.cfg["host"], ""]):
                self.assertEqual(gateway.run(self.root, "install", self.panel), 1)
        self.assertFalse(self.calls)

    def test_container_limits_and_mounts(self):
        command = gateway.command(self.directory, self.cfg, "1234:1234")
        self.assertIn("80:8080/tcp", command)
        self.assertIn("8443:8443/tcp", command)
        self.assertIn("unless-stopped", command)
        self.assertIn("--read-only", command)
        self.assertNotIn("docker.sock", " ".join(command))
        self.assertIn(gateway.IMAGE, command)
        self.assertIn("@sha256:", gateway.IMAGE)
        self.assertEqual(command.count("--mount"), 3)
        self.assertIn("output discard", gateway.caddyfile(self.cfg))
        self.assertIn("handle_errors 413", gateway.caddyfile(self.cfg))

    def test_retry_after_tls_failure_never_claims_success(self):
        error = gateway.SetupError("Часы")
        with patch.object(gateway, "prompt", return_value=self.cfg.copy()), \
                patch.object(gateway, "wait_tls", side_effect=error) as wait:
            for action in ("install", "setup"):
                self.assertEqual(gateway.run(self.root, action, self.panel), 1)
            self.assertEqual(wait.call_count, 2)
        self.assertEqual(sum(call[0] == "run" for call in self.calls), 1)
        self.assertEqual(gateway.run(self.root, "disable", self.panel), 0)
        self.assertIsNone(gateway.load(self.directory))
        self.assertTrue((self.directory / "data").is_dir())

    def test_status_read_only_restart_on_demand(self):
        self.install()
        self.state = "exited"
        self.assertEqual(gateway.run(self.root, "status", self.panel), 1)
        self.assertEqual(self.state, "exited")
        with patch.object(gateway, "wait_tls"), patch.object(gateway, "open_session", return_value=0):
            self.assertEqual(gateway.run(self.root, "", self.panel), 0)
        self.assertIn(("start", self.cid), self.calls)
        self.assertEqual(self.state, "running")
        self.assertEqual(gateway.run(self.root, "ssh", self.panel), 0)
        self.panel.main.assert_called_once_with(self.root)

    def test_changed_docker_daemon_preserves_access(self):
        self.install()
        self.state = ""
        self.daemon = "another"
        self.assertEqual(gateway.run(self.root, "disable", self.panel), 1)
        self.assertIsNotNone(gateway.load(self.directory))

    def test_remote_docker_refused(self):
        with patch.dict(os.environ, DOCKER_HOST="ssh://host.example.org"), \
                patch.object(gateway, "prompt", return_value=self.cfg.copy()), patch.object(gateway, "wait_tls"):
            self.assertEqual(gateway.run(self.root, "install", self.panel), 1)
            self.assertFalse(self.state)

    def test_container_identity(self):
        self.install()
        self.image = "different"
        with patch.object(gateway, "wait_tls"), patch.object(gateway, "open_session", return_value=0):
            self.assertEqual(gateway.run(self.root, "", self.panel), 1)
        self.label = "unrelated"
        self.assertEqual(gateway.run(self.root, "disable", self.panel), 1)
        self.assertFalse(any(call[0] == "rm" for call in self.calls))
        self.assertIsNotNone(gateway.load(self.directory))

    def test_concurrent_session_and_damaged_config(self):
        self.install()
        with gateway.locked(self.directory):
            self.assertEqual(gateway.run(self.root, "disable", self.panel), 1)
        file = self.directory / "access.json"
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        cfg = json.loads(file.read_bytes())
        for data in (b"[]", b"!", json.dumps(dict(cfg, id="../../foo")).encode(), b"x" * 2049):
            file.write_bytes(data)
            self.assertEqual(gateway.run(self.root, "status", self.panel), 1)
        file.chmod(0o644)
        with self.assertRaises(gateway.SetupError):
            gateway.load(self.directory)
        self.assertFalse(self.calls)
        self.assertEqual(gateway.run(self.root, "ssh", self.panel), 0)

    def test_symlink_directory_rejected(self):
        self.directory.symlink_to(self.root)
        self.assertEqual(gateway.run(self.root, "setup", self.panel), 1)
        self.assertFalse(self.calls)

    def test_untrusted_or_expiring_certificate_blocks_login(self):
        for bad in (ssl.SSLError(), time.time() + 180):
            with patch.object(gateway, "certificate", side_effect=[bad]), self.assertRaises(gateway.SetupError):
                gateway.wait_tls(self.cfg, timeout=0)

    def test_no_link_in_pipe(self):
        with patch.object(sys.stdout, "isatty", return_value=False), self.assertRaises(gateway.SetupError):
            gateway.open_session(self.directory, self.cfg, self.root, self.panel)
        self.panel.PublicServer.assert_not_called()
        self.install()
        self.state = "exited"
        with patch.object(sys.stdout, "isatty", return_value=False), patch.object(gateway, "wait_tls"):
            self.assertEqual(gateway.run(self.root, "", self.panel), 1)
        self.assertEqual(self.state, "exited")
        self.assertFalse(self.calls)

    def test_dns_all_answers_must_be_public(self):
        for answers in ([], ["1.1.1.1", "127.0.0.1"], ["::1"], ["10.1.2.3"]):
            with patch.object(socket, "getaddrinfo", return_value=[(0, 0, 0, "", (ip, 8443)) for ip in answers]), \
                    self.assertRaises(gateway.SetupError):
                gateway.public_addresses(self.cfg)

    def test_wrong_public_route_never_issues_token(self):
        self.install()
        with patch.object(gateway, "verify_public", side_effect=gateway.SetupError("DNS")), \
                patch.object(gateway, "wait_tls"):
            self.assertEqual(gateway.run(self.root, "", self.panel), 1)
        self.panel.serve_public.assert_not_called()
        self.assertNotIn("/#", self.out.getvalue())

    def test_route_checks_each_address_against_local(self):
        server = Mock()
        self.panel.ASSETS = {"/": ("text/html", b"fixture")}
        with patch.object(gateway, "public_addresses", return_value=["1.1.1.1", "8.8.8.8"]), \
                patch.object(gateway, "checked_get", side_effect=[(900, b"cert"), (900, b"cert"),
                                                                 ssl.SSLError()]) as get:
            with self.assertRaises(gateway.SetupError):
                gateway.verify_public(self.cfg, server, self.panel)
            self.assertEqual([item.args[1] for item in get.call_args_list],
                             ["127.0.0.1", "1.1.1.1", "8.8.8.8"])
            for call in get.call_args_list[1:]:
                self.assertEqual(call.kwargs, {"pinned": b"cert"})
            server.shutdown.assert_called_once()

    def test_docker_failure_does_not_disclose_output(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "PRIVATE")):
            with self.assertRaises(gateway.SetupError) as err:
                real_docker("info")
            self.assertNotIn("PRIVATE", str(err.exception))


real_docker = gateway.docker
