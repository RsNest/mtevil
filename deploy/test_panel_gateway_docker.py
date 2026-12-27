"""Real, loopback-only Caddy lifecycle. Use a disposable local certificate, never ACME."""
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import panel
import panel_gateway as gateway


def local_tls(cfg):
    template = gateway.caddyfile(cfg)
    before, start, rest = template.partition("    tls {\n")
    _, end, after = rest.partition("\n    header -Server")
    if not start or not end:
        raise AssertionError("Unexpected gateway TLS template")
    before = before.replace("auto_https disable_redirects", "auto_https off")
    return before + "    tls /data/test.pem /data/test.key" + end + after


def make_certificate(directory, host):
    cert = directory / "data" / "test.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-keyout", str(cert.with_suffix(".key")), "-out", str(cert),
                    "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}"],
                   capture_output=True, check=True, timeout=10)
    return cert


class PanelGatewayDockerTests(unittest.TestCase):
    def remove_leftover(self, cfg):
        # Also works when the production ownership parser is what failed the test.
        label = f"{gateway.LABEL}={cfg['id']}"
        cid = gateway.docker("ps", "-aq", "--no-trunc", "--filter", f"label={label}")
        if cid:
            self.assertRegex(cid, r"^[a-f0-9]{64}$")
            name = gateway.docker("inspect", "--format", "{{.Name}}", cid)
            self.assertEqual(name, "/" + gateway.name_for(cfg))
            gateway.docker("rm", "--force", cid)

    def check_https(self, directory, cfg, cid, cert):
        published = gateway.docker("port", cid)
        self.assertRegex(published, r"^8443/tcp -> 127\.0\.0\.1:[0-9]+$")
        # Docker can allocate a different ephemeral host port on start.
        cfg["port"] = int(published.rsplit(":", 1)[1])
        gateway.setup.replace_config(directory / "access.json", json.dumps(cfg).encode())
        with patch.dict(os.environ, SSL_CERT_FILE=str(cert)):
            gateway.wait_tls(cfg, timeout=15)
        address = gateway.authority(cfg)
        path = gateway.socket_path(directory)
        with panel.PublicServer(None, path, address) as backend:
            worker = threading.Thread(target=backend.serve_forever, daemon=True)
            worker.start()
            try:
                context = ssl.create_default_context(cafile=str(cert))
                with socket.create_connection(("127.0.0.1", cfg["port"]), timeout=5) as raw:
                    with context.wrap_socket(raw, server_hostname=cfg["host"]) as tls:
                        tls.sendall(f"GET / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n".encode())
                        with http.client.HTTPResponse(tls) as response:
                            response.begin()
                            self.assertEqual(response.status, 200)
                            self.assertEqual(response.read(), panel.ASSETS["/"][1])
            finally:
                backend.shutdown()
                worker.join(timeout=3)
                path.unlink(missing_ok=True)

    def test_loopback_https_restart_and_disable(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        directory = root / gateway.DIRECTORY
        gateway.private_folder(directory)
        gateway.private_folder(directory / "data")
        cfg = dict(kind="domain", host="panel.example.org", port=8443, id=secrets.token_hex(16))
        cert = make_certificate(directory, cfg["host"])
        template = local_tls(cfg)
        self.assertIn("auto_https off", template)
        self.assertNotIn("acme", template)
        self.assertNotIn("letsencrypt.org", template)
        command = gateway.command

        def loopback_only(folder, config, uid):
            argv = command(folder, config, uid)
            self.assertIn(gateway.IMAGE, argv)
            self.assertIn("@sha256:", gateway.IMAGE)
            self.assertEqual(argv.count("-p"), 2)
            offset = argv.index("-p")
            self.assertEqual(argv[offset:offset + 4],
                             ["-p", "80:8080/tcp", "-p", f"{config['port']}:8443/tcp"])
            argv[offset:offset + 4] = ["-p", "127.0.0.1::8443/tcp"]
            return argv

        self.addCleanup(self.remove_leftover, cfg)
        with (patch.object(gateway, "command", loopback_only),
              patch.object(gateway, "caddyfile", return_value=template),
              patch.object(gateway, "check_ports", return_value=None)):
            gateway.ensure_gateway(directory, cfg)
            self.assertEqual(gateway.load(directory), cfg)
            cid, state = gateway.find_owned(cfg)
            self.assertEqual(state, "running")
            self.check_https(directory, cfg, cid, cert)
            gateway.docker("stop", "--time", "3", cid)
            self.assertEqual(gateway.find_owned(cfg), (cid, "exited"))
            gateway.ensure_gateway(directory, cfg)
            self.assertEqual(gateway.find_owned(cfg), (cid, "running"))
            self.check_https(directory, cfg, cid, cert)
        self.assertEqual(gateway.control(root, "disable", panel), 0)
        self.assertIsNone(gateway.find_owned(cfg))
        self.assertIsNone(gateway.load(directory))
        self.assertTrue(cert.is_file())
