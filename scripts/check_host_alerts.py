"""Exercise the real certificate monitor and its webhook on loopback."""
import http.server
import json
import os
from pathlib import Path
import queue
import secrets
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest


class Alerts(unittest.TestCase):
    def test_expiring_https_certificate_reaches_stats_and_webhook(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        key, pem = directory / "key", directory / "certificate"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "4",
                        "-subj", "/CN=entry.example", "-addext", "subjectAltName=DNS:entry.example",
                        "-keyout", key, "-out", pem], check=True, capture_output=True, timeout=10)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pem, key)
        messages = queue.Queue()

        class Sink(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                size = int(self.headers["Content-Length"])
                data = json.loads(self.rfile.read(size))
                if data.get("check") == "certificate_expiring":
                    messages.put(data)
                self.send_response(204)
                self.end_headers()

        class Handshake(socketserver.BaseRequestHandler):
            def handle(self):
                # The certificate check ends at TLS, without an HTTP request.
                self.request.cipher()

        def endpoint(https=False):
            handler = Handshake if https else Sink
            server = self.enterContext(http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler))
            if https:
                server.socket = tls.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.shutdown)
            return f"127.0.0.1:{server.server_port}"

        secret = directory / "proxy-secret"
        secret.write_text(secrets.token_hex(16))
        config = directory / "config"
        stats = directory / "stats"
        config.write_text(json.dumps(dict(role="direct", listen="127.0.0.1:0",
            dc=["2=127.0.0.1:1"], dc_probe_interval_secs=0, secret_file=str(secret),
            sni="entry.example", cover=endpoint(https=True), fake_tls_cert_bytes=4096,
            alert_webhook_url=f"http://{endpoint()}/private-path")))
        with subprocess.Popen([BINARY, "--config", config], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              env={"SSL_CERT_FILE": str(pem), "MTEVIL_STATS_FILE": str(stats),
                                   "TOKIO_WORKER_THREADS": "2"}) as worker:
            try:
                deadline = time.monotonic() + 50
                while time.monotonic() < deadline:
                    self.assertIsNone(worker.poll(), "proxy exited")
                    if not messages.empty() and stats.exists():
                        value = json.loads(stats.read_text())
                        if value.get("certificate_expiring") is True:
                            break
                    time.sleep(0.1)
                else:
                    self.fail("no warning from the running proxy")
                payload = messages.get_nowait()
                self.assertEqual(payload["event"], "host_alert")
                self.assertEqual(payload["check"], "certificate_expiring")
                self.assertIs(payload["active"], True)
                self.assertIs(value["certificate_unavailable"], False)
                self.assertIs(value["clock_jump"], False)
                self.assertIsInstance(value["disk_low"], bool)
                self.assertNotIn("private-path", json.dumps(payload))
                self.assertNotIn("entry.example", json.dumps(payload))
                self.assertTrue(messages.empty())
            finally:
                worker.terminate()
                try:
                    worker.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    raise


if __name__ == "__main__":
    BINARY = Path(sys.argv.pop(1)).resolve()
    unittest.main()
