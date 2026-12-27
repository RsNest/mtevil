"""Accounts with an isolated directory and real PyOTP, no network or private data."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock

import panel_auth as auth
import panel_gateway as gateway


PASSWORD = "example-only-password"
OTHER = "separate-example-password"


class StorageTests(unittest.TestCase):
    def test_io_failure_is_not_an_empty_installation(self):
        with patch.object(os, "lstat", side_effect=OSError("I/O")):
            with self.assertRaises(OSError):
                auth.required(Path("/unused"))

    def test_serve_cannot_fall_back_if_database_disappears_during_tls(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / gateway.DIRECTORY
            directory.mkdir(mode=0o700)
            mark = directory / auth.MARK
            mark.touch(mode=0o600)
            panel = Mock()
            cfg = dict(kind="domain", host="panel.example.org", port=8443)
            with patch.object(gateway, "load", return_value=cfg), patch.object(gateway, "ensure_gateway"), \
                    patch.object(gateway, "wait_tls", side_effect=lambda _: mark.unlink()), \
                    patch.object(gateway.sys.stdout, "isatty", return_value=True):
                with self.assertRaises((gateway.SetupError, auth.Invalid)):
                    gateway.control(Path(tmp), "serve", panel)
            panel.PublicServer.assert_not_called()

    def test_real_scrypt_unicode_and_unique_salt(self):
        first = auth._fresh("admin", PASSWORD + "é", "admin")
        second = auth._fresh("admin", PASSWORD + "é", "admin")
        self.assertNotEqual(first["salt"], second["salt"])
        self.assertNotEqual(first["digest"], second["digest"])
        self.assertTrue(auth._matches(first, PASSWORD + "e\u0301"))
        self.assertFalse(auth._matches(first, OTHER))
        for value in ("", " " * 16, None, "a" * 14, "a" * 129, "a" * 16 + "\ud800"):
            with self.assertRaises(auth.Invalid):
                auth._password(value)


class AccountsTests(unittest.TestCase):
    """Exercise the manager with a real database, real TOTP and independent clocks."""

    @staticmethod
    def fast_derive(raw, salt):
        # Only the cost of the password calculation is stubbed for these state tests.
        return hashlib.sha256(bytes.fromhex(salt) + auth._password(raw)).hexdigest()

    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = self.directory / auth.DB
        self.wall, self.elapsed = 1_800_000_000, 0
        clock = Mock(time=lambda: self.wall, monotonic=lambda: self.elapsed)
        self.enterContext(patch.object(auth, "time", clock))
        self.enterContext(patch.object(auth, "_derive", self.fast_derive))
        self.otp = auth.otp_module()
        owner = auth._fresh("owner", PASSWORD, "admin")
        self.key = "A" * 32  # Fixed synthetic seed for time-window and replay tests.
        owner.update(secret=self.key, counter=self.wall // 30 - 1)
        auth._save(self.directory, {owner["id"]: owner})
        self.manager = auth.Accounts(self.directory)
        self.admin = self.sign_in("owner", PASSWORD, self.key)

    def advance(self, seconds):
        self.wall += seconds
        self.elapsed += seconds

    def code(self, key, delta=0):
        return self.otp.TOTP(key).at(self.wall + delta)

    def sign_in(self, login, password, key):
        session = self.manager.login(login, password, self.code(key))
        # Never pass credentials or the returned pair to assertion diagnostics.
        self.assertTrue(session is not None)
        self.assertTrue(self.manager.verify(*session) == session[1])
        return session

    def row(self, login):
        rows = self.manager.accounts(*self.admin)["accounts"]
        for row in rows:
            self.assertEqual(set(row), {"id", "login", "role", "enabled", "ready", "version"})
        return next(row for row in rows if row["login"] == login)

    def change(self, action, row=None, *, session=None, current=PASSWORD, **values):
        if row is not None:
            values.update(id=row["id"], version=row["version"])
        return self.manager.change(*(session or self.admin), dict(action=action, current=current, **values))

    def create(self, login, role="viewer"):
        result = self.change("create", login=login, role=role, password=OTHER)
        self.assertTrue(result == {"ok": True, "reauth": False})
        return self.row(login)

    def join(self, login, role="viewer"):
        self.create(login, role)
        key = self.manager.enroll(login, OTHER)["secret"]
        return self.sign_in(login, OTHER, key), key

    def test_role_matrix_and_independent_sessions(self):
        operator, _ = self.join("op", "operator")
        viewer, _ = self.join("reader")
        operations = {"doctor", "flow", "weight", "strategy", "pause", "resume"}
        all_actions = operations | {"add", "remove", "rotate", "link"}
        for session, allowed in ((viewer, set()), (operator, operations), (self.admin, all_actions)):
            for action in [*sorted(all_actions), "accounts", "unknown", None]:
                self.assertEqual(self.manager.authorize(*session, {"action": action}), action in allowed)
            self.assertFalse(self.manager.authorize(*session, {"action": ["link"]}))
            self.assertEqual(set(self.manager.identity(*session)), set(self.row("owner")))
        for session in (operator, viewer):
            with self.assertRaises(auth.Denied):
                self.manager.accounts(*session)
            with self.assertRaises(auth.Denied):
                self.change("create", session=session, current=OTHER, login="alien", role="admin", password=OTHER)
        self.assertFalse(bool(self.manager.verify(operator[0], viewer[1])))
        self.assertFalse(bool(self.manager.verify("ø" * 43, self.admin[1])))
        self.manager.logout(*viewer)
        self.assertFalse(bool(self.manager.verify(*viewer)))
        self.assertTrue(bool(self.manager.verify(*operator)))
        self.assertTrue(bool(self.manager.verify(*self.admin)))

    def test_first_enrollment_only_commits_after_code(self):
        row = self.create("First")
        self.assertFalse(row["ready"])
        self.assertTrue(self.manager.login("First", OTHER, "000000") is None)
        self.assertTrue(self.manager.enroll("First", PASSWORD) is None)
        issued = self.manager.enroll("first", OTHER)
        self.assertTrue(self.manager.enroll("FIRST", OTHER) == issued)
        self.assertEqual(set(issued), {"secret", "uri"})
        expected = self.otp.TOTP(issued["secret"]).provisioning_uri(name="First", issuer_name="mtevil")
        self.assertTrue(issued["uri"] == expected)
        self.assertFalse(issued["secret"] in self.db.read_text())
        self.assertTrue(row["id"] not in self.manager.sessions)
        session = self.sign_in("First", OTHER, issued["secret"])
        saved = self.manager.identity(*session)
        self.assertTrue(saved["ready"] and saved["version"] == row["version"] + 1)
        self.assertTrue(row["id"] not in self.manager.pending)
        self.assertTrue(self.manager.enroll("First", OTHER) is None)
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        self.assertFalse(any(value in self.db.read_text() for value in (PASSWORD, OTHER, *session)))

    def test_pending_enrollment_expires_and_is_invalidated_by_change_and_restart(self):
        row = self.create("new")
        first = self.manager.enroll("new", OTHER)
        self.advance(599)
        self.assertTrue(self.manager.enroll("new", OTHER) == first)
        self.advance(1)
        self.assertTrue(self.manager.login("new", OTHER, self.code(first["secret"])) is None)
        second = self.manager.enroll("new", OTHER)
        self.assertFalse(second == first)
        restarted = auth.Accounts(self.directory)
        self.assertTrue(restarted.login("new", OTHER, self.code(second["secret"])) is None)
        self.change("revoke", row)
        self.assertTrue(self.manager.login("new", OTHER, self.code(second["secret"])) is None)
        self.assertFalse(self.row("new")["ready"])

    def test_code_window_replay_restart_and_replacement(self):
        self.assertTrue(self.manager.login("owner", PASSWORD, self.code(self.key)) is None)
        self.assertTrue(self.manager.login("owner", PASSWORD, self.code(self.key, 60)) is None)
        self.assertTrue(self.manager.login("owner", PASSWORD, "１２３４５６") is None)
        self.advance(60)
        # One interval of skew is allowed. Once accepted it cannot be reused.
        previous = self.code(self.key, -30)
        replacement = self.manager.login("OWNER", PASSWORD, previous)
        self.assertTrue(replacement is not None)
        self.assertFalse(bool(self.manager.verify(*self.admin)))
        self.assertTrue(self.manager.login("owner", PASSWORD, previous) is None)
        self.assertTrue(bool(self.manager.verify(*replacement)))
        self.manager = auth.Accounts(self.directory)
        self.assertFalse(bool(self.manager.verify(*replacement)))
        self.assertTrue(self.manager.login("owner", PASSWORD, previous) is None)
        self.sign_in("owner", PASSWORD, self.key)
        self.wall -= 30
        self.assertTrue(self.manager.login("owner", PASSWORD, self.code(self.key)) is None)

    def test_session_timeout_uses_monotonic_time(self):
        self.elapsed += 8 * 3600 - 1
        self.wall -= 86400
        self.assertTrue(bool(self.manager.verify(*self.admin)))
        self.elapsed += 1
        self.assertTrue(self.manager.identity(*self.admin) is None)
        with self.assertRaises(auth.Denied):
            self.manager.accounts(*self.admin)

    def test_edit_revoke_disable_enable_and_recreate_never_restore_old_access(self):
        session, key = self.join("member")
        row = self.row("member")
        self.change("edit", row, login="renamed", role="operator", password="")
        self.assertFalse(bool(self.manager.verify(*session)))
        self.advance(30)
        renamed = self.sign_in("renamed", OTHER, key)
        self.assertTrue(self.manager.authorize(*renamed, {"action": "flow"}))
        self.change("revoke", self.row("renamed"))
        self.assertFalse(bool(self.manager.verify(*renamed)))
        self.advance(30)
        active = self.sign_in("renamed", OTHER, key)
        self.change("disable", self.row("renamed"))
        self.assertFalse(bool(self.manager.verify(*active)))
        self.advance(30)
        self.assertTrue(self.manager.login("renamed", OTHER, self.code(key)) is None)
        self.change("enable", self.row("renamed"))
        self.assertFalse(bool(self.manager.verify(*active)))
        active = self.sign_in("renamed", OTHER, key)
        deleted = self.row("renamed")
        self.change("delete", deleted)
        self.assertFalse(bool(self.manager.verify(*active)))
        new_row = self.create("renamed")
        self.assertNotEqual(deleted["id"], new_row["id"])
        with self.assertRaises(auth.Invalid):
            self.change("delete", deleted)
        self.assertTrue(self.manager.login("renamed", OTHER, self.code(key)) is None)

    def test_admin_resets_second_factor_only_with_a_new_password(self):
        session, old_key = self.join("member")
        row = self.row("member")
        with self.assertRaises(auth.Invalid):
            self.change("reset_2fa", row, password=OTHER)
        self.assertTrue(bool(self.manager.verify(*session)))
        self.change("reset_2fa", row, password=PASSWORD)
        self.assertFalse(bool(self.manager.verify(*session)))
        self.assertFalse(self.row("member")["ready"])
        self.advance(30)
        self.assertTrue(self.manager.enroll("member", OTHER) is None)
        self.assertTrue(self.manager.login("member", PASSWORD, self.code(old_key)) is None)
        key = self.manager.enroll("member", PASSWORD)["secret"]
        self.assertFalse(key == old_key)
        self.sign_in("member", PASSWORD, key)

    def test_self_changes_need_current_password_and_never_grant_a_role(self):
        for role in ("viewer", "operator", "admin"):
            with self.subTest(role=role):
                session, key = self.join(role, role)
                row = self.manager.identity(*session)
                args = dict(session=session, login=role+"-new", password=PASSWORD)
                with self.assertRaises(auth.Denied):
                    self.change("self", row, current=PASSWORD, **args)
                with self.assertRaises(auth.Invalid):
                    self.change("self", row, current=OTHER, role="admin", **args)
                result = self.change("self", row, current=OTHER, **args)
                self.assertTrue(result == {"ok": True, "reauth": True})
                self.assertFalse(bool(self.manager.verify(*session)))
                self.advance(30)
                self.assertTrue(self.manager.login(role+"-new", OTHER, self.code(key)) is None)
                new = self.sign_in(role+"-new", PASSWORD, key)
                self.assertEqual(self.manager.identity(*new)["role"], role)

    def test_self_admin_restrictions_and_last_ready_admin(self):
        owner = self.row("owner")
        invited = self.create("future", "admin")
        before = self.db.read_bytes()
        for action in ("enable", "disable", "delete", "revoke", "reset_2fa", "edit"):
            fields = {"password": OTHER} if action in ("edit", "reset_2fa") else {}
            if action == "edit":
                fields.update(role="viewer", login="owner")
            with self.subTest(action=action), self.assertRaises(auth.Denied):
                self.change(action, owner, **fields)
        with self.assertRaises(auth.Denied):
            self.change("self", invited, login="other", password="")
        rows = auth._read(self.directory)
        rows[owner["id"]]["enabled"] = False
        with self.assertRaises(auth.Invalid):
            auth._save(self.directory, rows)
        self.assertTrue(self.db.read_bytes() == before)

    def test_stale_version_duplicate_login_and_invalid_fields_do_not_write(self):
        row = self.create("member")
        # A JSON boolean compares equal to integer version 1 in Python.
        with self.assertRaises(auth.Invalid):
            self.change("disable", dict(row, version=True))
        self.change("disable", row)
        before = self.db.read_bytes()
        with self.assertRaises(auth.Invalid):
            self.change("delete", row)
        with self.assertRaises(auth.Invalid):
            self.create("MEMBER")
        with self.assertRaises(auth.Invalid):
            self.create("bad-role", "root")
        with self.assertRaises(auth.Invalid):
            self.change("enable", self.row("member"), extra="unused")
        self.assertTrue(self.db.read_bytes() == before)

    def test_per_name_and_global_attempt_limits_reset_on_monotonic_deadline(self):
        for _ in range(3):
            self.assertTrue(self.manager.login("OWNER", OTHER, "123456") is None)
        self.assertTrue(self.manager.enroll("Owner", OTHER) is None)
        with self.assertRaises(auth.Denied):
            self.change("create", current=OTHER, login="blocked", password=OTHER, role="viewer")
        self.elapsed += 59
        with self.assertRaises(auth.RateLimited):
            self.manager.enroll("owner", OTHER)
        self.assertTrue(bool(self.manager.verify(*self.admin)))
        self.elapsed += 1
        for i in range(30):
            self.assertTrue(self.manager.enroll(f"sample{i}", OTHER) is None)
        with self.assertRaises(auth.RateLimited):
            self.manager.login("owner", PASSWORD, self.code(self.key))
        self.advance(60)
        self.sign_in("owner", PASSWORD, self.key)

    def test_concurrent_login_is_bounded_and_logout_cancels_pending_change(self):
        started, release = threading.Event(), threading.Event()
        outcome = []

        def hold(raw, salt):
            started.set()
            if not release.wait(5):
                raise TimeoutError()
            return self.fast_derive(raw, salt)

        def change():
            try:
                self.create("new")
            except Exception as exc:
                outcome.append(type(exc))

        before = self.db.read_bytes()
        with patch.object(auth, "_derive", hold):
            worker = threading.Thread(target=change, daemon=True)
            worker.start()
            try:
                self.assertTrue(started.wait(3))
                with self.assertRaises(auth.RateLimited):
                    self.manager.login("owner", PASSWORD, self.code(self.key))
                with self.assertRaises(auth.RateLimited):
                    self.create("other")
                self.assertTrue(bool(self.manager.verify(*self.admin)))
                self.manager.logout(*self.admin)
            finally:
                release.set()
                worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcome, [auth.Denied])
        self.assertTrue(self.db.read_bytes() == before)

    def test_enospc_before_commit_never_issues_session_or_revokes_target(self):
        import errno

        row = self.create("new")
        key = self.manager.enroll("new", OTHER)["secret"]
        before = self.db.read_bytes()
        for step in ("fsync", "replace"):
            with self.subTest(step=step), patch.object(os, step, side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(OSError):
                    self.manager.login("new", OTHER, self.code(key))
            self.assertTrue(self.db.read_bytes() == before)
            self.assertEqual({p.name for p in self.directory.iterdir()}, {auth.DB})
            self.assertTrue(row["id"] not in self.manager.sessions)
        session = self.sign_in("new", OTHER, key)
        fresh = self.row("new")
        with patch.object(os, "replace", side_effect=OSError(errno.ENOSPC, "full")):
            with self.assertRaises(OSError):
                self.change("disable", fresh)
        self.assertTrue(bool(self.manager.verify(*session)))
        self.assertTrue(self.row("new")["enabled"])

    def test_directory_sync_failure_never_issues_session_and_code_stays_spent(self):
        import errno
        import stat

        fsync = os.fsync

        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.ENOSPC, "full")
            return fsync(fd)

        self.advance(30)
        used = self.code(self.key)
        with patch.object(os, "fsync", fail_directory), self.assertRaises(OSError):
            self.manager.login("owner", PASSWORD, used)
        # The file was already renamed, but no replacement cookie was issued.
        self.assertTrue(bool(self.manager.verify(*self.admin)))
        self.manager = auth.Accounts(self.directory)
        self.assertTrue(self.manager.login("owner", PASSWORD, used) is None)
        self.advance(30)
        self.sign_in("owner", PASSWORD, self.key)

    def test_two_simultaneous_logins_accept_a_code_exactly_once(self):
        start = threading.Barrier(2, timeout=5)
        self.advance(30)
        code = self.code(self.key)
        outcomes = []

        def login():
            try:
                start.wait()
                session = self.manager.login("owner", PASSWORD, code)
                outcomes.append("accepted" if session else "replayed")
            except auth.RateLimited:
                outcomes.append("busy")
            except Exception:
                outcomes.append("failed")

        workers = [threading.Thread(target=login, daemon=True) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(6)
            self.assertFalse(worker.is_alive())
        self.assertEqual(outcomes.count("accepted"), 1)
        self.assertEqual(outcomes.count("busy") + outcomes.count("replayed"), 1)
        self.assertFalse(bool(self.manager.verify(*self.admin)))
        self.assertTrue(self.manager.login("owner", PASSWORD, code) is None)

    def test_existing_session_cannot_authorize_after_external_damage(self):
        source = self.db.read_bytes()
        rows = json.loads(source)
        rows[0]["enabled"] = False
        for data in (b"{", b"[]", json.dumps(rows).encode()):
            self.db.write_bytes(data)
            with self.assertRaises(auth.Invalid):
                self.manager.authorize(*self.admin, {"action": "link"})
            with self.assertRaises(auth.Invalid):
                auth.Accounts(self.directory)
        self.db.write_bytes(source)
        self.db.chmod(0o644)
        with self.assertRaises(auth.Invalid):
            self.manager.accounts(*self.admin)
        self.db.chmod(0o600)
        self.assertTrue(bool(self.manager.verify(*self.admin)))

    def test_full_account_list_rejects_an_extra_invitation(self):
        rows = auth._read(self.directory)
        for number in range(127):
            invited = auth._fresh(f"member-{number}", OTHER, "viewer")
            rows[invited["id"]] = invited
        auth._save(self.directory, rows)
        before = self.db.read_bytes()
        self.assertEqual(len(self.manager.accounts(*self.admin)["accounts"]), 128)
        with self.assertRaises(auth.Invalid):
            self.create("overflow")
        self.assertTrue(self.db.read_bytes() == before)
