"""HTTPS backend after local TLS termination, using only private Unix sockets."""
import contextlib
import http.client
import io
import json
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import panel


class Terminal(io.StringIO):
    def __init__(self):
        super().__init__()
        self.ready = threading.Event()

    def isatty(self):
        return True

    def flush(self):
        self.ready.set()


class PublicPanelTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "panel.sock"
        self.installation = Mock()
        self.installation.snapshot.return_value = {"role": "direct", "users": []}
        self.installation.perform.return_value = {"ok": True}
        self.now = 10
        self.enterContext(patch.object(panel, "time", SimpleNamespace(monotonic=lambda: self.now)))

    def start(self, authority="owner.example.org:8443"):
        self.server = panel.PublicServer(self.installation, self.path, authority)
        self.addCleanup(self.server.server_close)
        self.assertEqual(self.server.socket.family, socket.AF_UNIX)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.server.owner.token, "")
        self.assertFalse(self.server.owner.active())
        self.now += 1200  # Simulate the wait for TLS readiness.
        self.terminal = self.enterContext(contextlib.redirect_stdout(Terminal()))
        self.err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.result = []
        self.worker = threading.Thread(target=lambda: self.result.append(panel.serve_public(self.server)),
                                       daemon=True)
        self.worker.start()
        self.addCleanup(self.stop)
        self.assertTrue(self.terminal.ready.wait(3))
        self.token = self.server.owner.token
        self.assertRegex(self.token, r"^[A-Za-z0-9_-]{43}$")
        self.assertEqual(self.terminal.getvalue(), f"https://{authority}/#{self.token}\n")
        self.assertEqual(self.server.owner.token_deadline, self.now + 300)

    def stop(self):
        self.server.owner.logout()
        self.worker.join(3)

    def assert_stopped(self):
        self.worker.join(3)
        self.assertEqual(self.result, [0])
        self.assertEqual(self.server.fileno(), -1)
        self.assertFalse(self.server.owner.active())
        self.assertTrue(self.path.is_socket())  # Caller exclusively owns cleanup.
        self.assertEqual(self.err.getvalue(), "")
        self.assertEqual(self.terminal.getvalue().count("\n"), 1)

    def call(self, path, body=None, *, extra=(), **headers):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        post = body is not None
        fields = {"Host": self.server.authority, "X-Mtevil-Request": "panel"}
        if post:
            fields.update({"Origin": self.server.origin, "Content-Type": "application/json",
                           "Content-Length": str(len(body))})
        fields.update(headers)
        # Invalid headers may be rejected before a second write for the body.
        lines = [f"{'POST' if post else 'GET'} {path} HTTP/1.1"]
        lines.extend(f"{k}: {v}" for k, v in [*fields.items(), *extra] if v is not None)
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(3)
            conn.connect(str(self.path))
            conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + (body or b""))
            with http.client.HTTPResponse(conn) as response:
                response.begin()
                return response.status, response.headers, response.read()

    def login(self):
        status, headers, body = self.call("/api/session", {"token": self.token})
        self.assertEqual(status, 200)
        cookie, *flags = headers["Set-Cookie"].split("; ")
        self.assertTrue(cookie.startswith("__Secure-mtevil_owner="))
        self.assertCountEqual(flags, ["Secure", "HttpOnly", "SameSite=Strict", "Path=/api"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        return {"Cookie": cookie, "X-Mtevil-Csrf": json.loads(body)["csrf"]}

    def test_exact_authority_origin_and_headers_without_forwarded_trust(self):
        self.start()
        token = {"token": self.token}
        # A proxy assertion cannot authorize a different incoming origin.
        for headers in [
            {"Host": None}, {"Origin": None}, {"Host": "owner.example.org"},
            {"Host": "other.example.org", "X-Forwarded-Host": self.server.authority},
            {"Origin": "http://" + self.server.authority, "X-Forwarded-Proto": "https"},
            {"Origin": "null"}, {"extra": [("Origin", self.server.origin)]},
            {"extra": [("Host", self.server.authority)]},
            {"Transfer-Encoding": "chunked"}, {"Expect": "100-continue"},
        ]:
            self.assertEqual(self.call("/api/session", token, **headers)[0], 403)
        status, headers, page = self.call("/")
        self.assertEqual(status, 200)
        self.assertNotIn(self.token.encode(), page)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.installation.snapshot.assert_not_called()
        self.login()

    def test_ip_cookie_scope_single_use_csrf_and_logout_close(self):
        self.start("192.0.2.1:8443")
        self.now += 299
        auth = self.login()
        self.assertEqual(self.call("/api/session", {"token": self.token})[0], 401)
        self.assertEqual(self.call("/api/state", **auth)[0], 200)
        legacy = auth["Cookie"].replace(panel.PUBLIC_COOKIE, panel.COOKIE)
        self.assertEqual(self.call("/api/state", **dict(auth, Cookie=legacy))[0], 401)
        self.assertEqual(self.call("/api/state", Cookie=auth["Cookie"])[0], 401)
        self.assertEqual(self.call("/api/logout", {}, Cookie=auth["Cookie"])[0], 403)
        code, headers, body = self.call("/api/logout", {}, **auth)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body), {"ok": True})
        self.assertCountEqual(headers["Set-Cookie"].split("; "),
                              [panel.PUBLIC_COOKIE + "=", "Secure", "HttpOnly", "SameSite=Strict",
                               "Path=/api", "Max-Age=0"])
        self.assert_stopped()

    def test_no_login_stops_after_five_minutes(self):
        self.start("[2001:db8::1]:8443")
        self.now += 300
        self.assertIsNone(self.server.owner.exchange(self.token))
        self.assert_stopped()

    def test_shutdown_allows_logout_reply_to_finish(self):
        self.start()
        auth = self.login()
        entered, release = threading.Event(), threading.Event()
        reply = panel.Handler.reply

        def delayed(handler, status, data, cookie=None):
            entered.set()
            release.wait(3)
            reply(handler, status, data, cookie)

        answers = []
        with patch.object(panel.Handler, "reply", delayed):
            client = threading.Thread(target=lambda: answers.append(self.call("/api/logout", {}, **auth)[0]))
            client.start()
            try:
                self.assertTrue(entered.wait(2))
                self.assertFalse(self.server.owner.active())
                self.worker.join(self.server.timeout * 2)
                self.assertTrue(self.worker.is_alive())
            finally:
                release.set()
                client.join(3)
        self.assertEqual(answers, [200])
        self.assert_stopped()

    def test_session_runs_for_eight_hours_from_login(self):
        self.start("owner.example.org")
        self.now += 230
        auth = self.login()
        self.now += 8 * 3600 - 1
        self.assertEqual(self.call("/api/state", **auth)[0], 200)
        self.now += 1
        self.assert_stopped()

    def test_body_cap_duplicate_lengths_and_worker_limit(self):
        self.start()
        auth = self.login()
        data = b"{}" + b" " * 4094
        self.assertEqual(self.call("/api/action", data, **auth)[0], 200)
        self.assertEqual(self.call("/api/action", data + b" ", **auth)[0], 413)
        self.assertEqual(self.call("/api/action", {}, extra=[("Content-Length", "2")], **auth)[0], 413)
        self.installation.perform.assert_called_once_with({})
        with contextlib.ExitStack() as held:
            for _ in range(12):
                self.assertTrue(self.server.slots.acquire(timeout=1))
                held.callback(self.server.slots.release)
            with self.assertRaises((BrokenPipeError, ConnectionResetError, http.client.RemoteDisconnected)):
                self.call("/")
        self.assertEqual(self.call("/")[0], 200)

    def test_invalid_authority_and_unsafe_socket_path_never_start(self):
        for authority in ("owner.example.org:443", "user@owner.example.org", "https://owner.example.org",
                          "owner.example.org\n", "owner.example.org/#secret", "owner.example.org:70000"):
            with self.assertRaises(ValueError):
                panel.PublicServer(self.installation, self.path, authority)
        self.assertFalse(self.path.exists())
        with self.assertRaises(ValueError):
            panel.PublicServer(self.installation, self.root / ("a" * 100), "owner.example.org")
        self.path.write_bytes(b"existing")
        with self.assertRaises(OSError):
            panel.PublicServer(self.installation, self.path, "owner.example.org")
        self.assertEqual(self.path.read_bytes(), b"existing")
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            panel.PublicServer(self.installation, self.root / "other", "owner.example.org")

    def test_ctrl_c_and_nonterminal_revoke_unpublished_tokens(self):
        for name, stream, status in (("interrupt", Terminal(), 0), ("redirect", io.StringIO(), 1)):
            server = panel.PublicServer(self.installation, self.root / name, "owner.example.org")
            with contextlib.redirect_stdout(stream), patch.object(server, "handle_request",
                                                                 side_effect=KeyboardInterrupt) as poll:
                self.assertEqual(panel.serve_public(server), status)
            self.assertEqual(server.owner.token, "")
            self.assertEqual(server.fileno(), -1)
            if status == 1:
                self.assertEqual(stream.getvalue(), "")
                poll.assert_not_called()
