"""HTTPS owner login with a synthetic credential verifier and local sockets."""
import concurrent.futures
import contextlib
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import panel
import panel_auth
import test_panel
import test_panel_https


FORM = {"login": "fixture-user", "password": "fixture-password", "code": "001234"}
SETUP = {k: FORM[k] for k in ("login", "password")}
ACCOUNT = {"id": "test", "login": FORM["login"], "role": "admin"}


class LoginTests(unittest.TestCase):
    call = test_panel_https.PublicPanelTests.call

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / "panel.sock"
        self.credentials = Mock()
        self.active = set()
        self.credentials.login.side_effect = self.accept
        self.credentials.enroll.return_value = {"secret": "fixture", "uri": "fixture"}
        self.credentials.verify.side_effect = lambda c, k: k if (c, k) in self.active else ""
        self.credentials.identity.return_value = ACCOUNT
        self.credentials.accounts.return_value = {"accounts": [ACCOUNT]}
        self.credentials.change.return_value = {"ok": True, "reauth": False}
        self.credentials.authorize.return_value = True
        self.credentials.logout.side_effect = lambda c, k: self.active.discard((c, k))
        self.installation = test_panel.Stub()

    def accept(self, *args):
        index = self.credentials.login.call_count
        pair = f"session-{index}", f"csrf-{index}"
        self.active.add(pair)
        return pair

    def start(self, mode="password"):
        self.server = self.enterContext(panel.PublicServer(
            self.installation, self.path, "owner.example.org:8443",
            credentials=self.credentials if mode == "password" else None))
        self.listen()

    def listen(self):
        thread = threading.Thread(target=self.server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.shutdown)

    def login(self):
        status, headers, body = self.call("/api/login", FORM)
        self.assertEqual(status, 200)
        cookie, *flags = headers["Set-Cookie"].split("; ")
        self.assertTrue(cookie.startswith(panel.PUBLIC_COOKIE + "="))
        self.assertCountEqual(flags, ["Secure", "HttpOnly", "SameSite=Strict", "Path=/api"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        payload = json.loads(body)
        self.assertEqual(set(payload), {"csrf"})
        self.assertTrue(payload["csrf"])
        return {"Cookie": cookie, "X-Mtevil-Csrf": payload["csrf"]}

    def test_password_mode_disables_links(self):
        self.start()
        status, headers, body = self.call("/api/auth")
        self.assertEqual((status, json.loads(body)), (200, {"mode": "password"}))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Set-Cookie", headers)
        self.assertIs(self.server.owner, self.credentials)
        self.assertEqual(self.call("/api/session", {"token": ""})[0], 404)
        self.assertFalse(self.credentials.mock_calls)
        self.assertEqual(self.installation.reads, 0)

    def test_gateway_readiness_exposes_static_files_only(self):
        self.start()
        self.server.checking = True
        for path, mime in [("/", "text/html"), ("/panel_accounts.js", "text/javascript"),
                           ("/panel_accounts.css", "text/css")]:
            code, headers, body = self.call(path)
            self.assertEqual(code, 200)
            self.assertTrue(headers["Content-Type"].startswith(mime))
            self.assertTrue(body)
        for path, body in [("/api/auth", None), ("/api/state", None), ("/api/accounts", None),
                           ("/api/login", FORM), ("/api/enroll", SETUP), ("/api/action", {})]:
            self.assertEqual(self.call(path, body)[0], 503)
        self.assertFalse(self.credentials.mock_calls)
        self.server.checking = False
        self.login()

    def test_link_mode_disables_login(self):
        self.start("link")
        status, _, body = self.call("/api/auth")
        self.assertEqual((status, json.loads(body)), (200, {"mode": "link"}))
        self.assertEqual(self.call("/api/login", FORM)[0], 404)
        self.assertEqual(self.call("/api/enroll", SETUP)[0], 404)
        self.assertEqual(self.call("/api/accounts")[0], 404)
        self.assertEqual(self.call("/api/accounts", {})[0], 404)

    def test_ssh_exposes_neither_route(self):
        self.server = self.enterContext(panel.Server(self.installation, 0))
        self.listen()
        for path, data in [("/api/auth", None), ("/api/login", FORM), ("/api/enroll", SETUP),
                           ("/api/accounts", None), ("/api/accounts", {})]:
            self.assertEqual(test_panel.OwnerApi.call(self, path, data)[0], 404)

    def test_link_helper_rejects_password_server(self):
        server = panel.PublicServer(self.installation, self.path, "owner.example.org", credentials=self.credentials)
        tty = test_panel_https.Terminal()
        with contextlib.redirect_stdout(tty), patch.object(server, "handle_request", side_effect=KeyboardInterrupt):
            self.assertEqual(panel.serve_public(server), 1)
        self.assertFalse(tty.getvalue())
        self.assertFalse(self.credentials.mock_calls)

    def test_exact_host_origin_request_and_body(self):
        self.start()
        for headers in [
            {"Host": "owner.example.org"}, {"Origin": "null"},
            {"X-Mtevil-Request": None}, {"X-Mtevil-Request": "other"},
            {"extra": [("X-Mtevil-Request", "panel")]},
            {"extra": [("Host", self.server.authority)]},
            {"Origin": self.server.origin, "extra": [("Origin", self.server.origin)]},
        ]:
            self.assertEqual(self.call("/api/auth", **headers)[0], 403)
            self.assertEqual(self.call("/api/login", FORM, **headers)[0], 403)
            self.assertEqual(self.call("/api/enroll", SETUP, **headers)[0], 403)
        self.assertEqual(self.call("/api/login", FORM, Origin=None)[0], 403)
        for data in [
            {}, {"login": "x", "password": "x"}, dict(FORM, extra=1), dict(FORM, password=None),
            dict(FORM, code=1234), dict(FORM, login=["x"]), b"[]", b"not-json",
            b'{"login":"x","password":"x","code":"123456","login":"y"}',
        ]:
            self.assertEqual(self.call("/api/login", data)[0], 400)
        self.assertEqual(self.call("/api/login", b" " * 4097)[0], 413)
        self.assertEqual(self.call("/api/login", FORM, **{"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.call("/api/enroll", FORM)[0], 400)
        self.assertEqual(self.call("/api/enroll", dict(SETUP, login=False))[0], 400)
        self.assertFalse(self.credentials.mock_calls)

    def test_enrollment_has_no_cookie_or_session(self):
        self.start()
        status, headers, body = self.call("/api/enroll", SETUP)
        self.assertEqual(status, 200)
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(json.loads(body), self.credentials.enroll.return_value)
        self.credentials.enroll.assert_called_once_with(*SETUP.values())
        self.credentials.enroll.return_value = None
        self.assertEqual(self.call("/api/enroll", SETUP)[0], 401)
        self.assertEqual(self.call("/api/state")[0], 401)
        self.credentials.login.assert_not_called()

    def test_errors_are_generic_and_do_not_revoke_current_session(self):
        self.start()
        auth = self.login()
        self.credentials.login.assert_called_once_with(*FORM.values())
        log = io.StringIO()
        with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            for result, expected in [(None, 401), (panel_auth.RateLimited(), 429),
                                     (RuntimeError("private-error"), 503)]:
                self.credentials.login.side_effect = [result]
                code, fields, body = self.call("/api/login", FORM)
                self.assertEqual(code, expected)
                self.assertNotIn("Set-Cookie", fields)
                self.assertEqual(set(json.loads(body)), {"error"})
                for value in [*FORM.values(), "private-error", *auth.values()]:
                    self.assertNotIn(value.encode(), body)
                self.assertEqual(self.call("/api/state", **auth)[0], 200)
        self.assertEqual(log.getvalue(), "")
        self.credentials.login.side_effect = self.accept
        self.login()

    def test_separate_sessions_csrf_logout_expiry_and_relogin(self):
        self.start()
        old = self.login()
        current = self.login()
        for key in old:
            self.assertNotEqual(old[key], current[key])
            self.assertEqual(self.call("/api/state", **{**current, key: old[key]})[0], 401)
        self.assertEqual(self.call("/api/state", **old)[0], 200)
        self.assertEqual(self.call("/api/state", Cookie=current["Cookie"])[0], 401)
        self.assertEqual(self.call("/api/action", {}, Cookie=current["Cookie"])[0], 403)
        self.assertEqual(self.call("/api/logout", {}, Cookie=current["Cookie"])[0], 403)
        self.assertFalse(self.installation.actions)
        self.assertEqual(self.call("/api/action", {"action": "doctor"}, **current)[0], 200)
        status, headers, _ = self.call("/api/logout", {}, **current)
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        self.credentials.logout.assert_called_once_with("session-2", "csrf-2")
        self.assertEqual(self.call("/api/state", **current)[0], 401)
        self.assertEqual(self.call("/api/state", **old)[0], 200)
        self.active.clear()  # Sessions expired in the manager.
        self.assertEqual(self.call("/api/state", **old)[0], 401)
        self.assertEqual(self.call("/api/state", **self.login())[0], 200)

    def test_roles_and_account_routes(self):
        self.start()
        auth = self.login()
        cookie = {"Cookie": auth["Cookie"]}
        self.assertEqual(self.call("/api/accounts", **cookie)[0], 401)
        self.assertEqual(self.call("/api/accounts", {}, **cookie)[0], 403)
        self.credentials.accounts.assert_not_called()
        self.credentials.change.assert_not_called()
        self.assertEqual(json.loads(self.call("/api/state", **auth)[2])["account"], ACCOUNT)
        self.credentials.identity.assert_called_once_with("session-1", "csrf-1")
        self.credentials.identity.return_value = None
        self.assertEqual(self.call("/api/state", **auth)[0], 401)
        self.assertEqual(json.loads(self.call("/api/accounts", **auth)[2]), {"accounts": [ACCOUNT]})
        self.credentials.accounts.assert_called_once_with("session-1", "csrf-1")
        self.credentials.accounts.side_effect = panel_auth.Denied()
        self.assertEqual(self.call("/api/accounts", **auth)[0], 403)
        self.credentials.authorize.return_value = False
        data = {"action": "doctor"}
        self.assertEqual(self.call("/api/action", data, **auth)[0], 403)
        self.credentials.authorize.assert_called_once_with("session-1", "csrf-1", data)
        self.assertFalse(self.installation.actions)
        self.credentials.change.side_effect = panel_auth.Invalid("Invalid role")
        self.assertEqual(self.call("/api/accounts", {}, **auth)[0], 400)
        self.credentials.change.side_effect = panel_auth.Denied()
        self.assertEqual(self.call("/api/accounts", {}, **auth)[0], 403)

        def reauth(cookie, key, change):
            self.active.remove((cookie, key))
            return {"ok": True, "reauth": True}

        self.credentials.change.side_effect = reauth
        status, _, reply = self.call("/api/accounts", {"change": "fixture"}, **auth)
        self.assertEqual((status, json.loads(reply)), (200, {"ok": True, "reauth": True}))
        self.credentials.change.assert_called_with("session-1", "csrf-1", {"change": "fixture"})
        self.assertEqual(self.call("/api/state", **auth)[0], 401)

    def test_revocation_during_body_read(self):
        self.start()
        auth = self.login()
        for path in ("/api/action", "/api/accounts", "/api/logout"):
            self.credentials.verify.side_effect = ["csrf-1", ""]
            self.assertEqual(self.call(path, {}, **auth)[0], 403)
        self.credentials.change.assert_not_called()
        self.credentials.authorize.assert_not_called()
        self.credentials.logout.assert_not_called()

    def test_identity_is_not_cached_with_the_shared_snapshot(self):
        self.start()
        admin, viewer = self.login(), self.login()
        other = {"id": "test-2", "login": "fixture-viewer", "role": "viewer"}
        self.credentials.identity.side_effect = lambda c, k: ACCOUNT if c == "session-1" else other
        for auth, expected in ((admin, ACCOUNT), (viewer, other), (admin, ACCOUNT)):
            body = json.loads(self.call("/api/state", **auth)[2])
            self.assertEqual(body["account"], expected)
            self.assertNotIn("account", body["state"])
        self.assertEqual(self.installation.reads, 1)

    def test_only_one_verification_while_session_keeps_working(self):
        self.start()
        auth = self.login()
        entered, release = threading.Event(), threading.Event()

        def login(*args):
            entered.set()
            release.wait(5)
            return self.accept(*args)

        self.credentials.login.side_effect = login
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.login)
            try:
                self.assertTrue(entered.wait(2))
                self.assertEqual(self.call("/api/login", FORM)[0], 429)
                self.assertEqual(self.call("/api/enroll", SETUP)[0], 429)
                self.assertEqual(self.credentials.login.call_count, 2)
                self.credentials.enroll.assert_not_called()
                self.assertEqual(self.call("/api/state", **auth)[0], 200)
            finally:
                release.set()
            self.assertEqual(self.call("/api/state", **pending.result())[0], 200)
        self.assertEqual(self.call("/api/state", **auth)[0], 200)
