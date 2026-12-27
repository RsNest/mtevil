"""Panel accounts. The gateway holds the installation's panel lock throughout."""
from __future__ import annotations

import collections
import contextlib
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
import threading
import time
import unicodedata
import warnings


class RateLimited(Exception):
    pass


class Denied(Exception):
    pass


class Invalid(ValueError):
    """Only non-sensitive, fixed messages are safe for the API."""


WHEEL = "pyotp-2.12.5-py3-none-any.whl"
DIGEST = "c1048a63b47a22bf59baa322f7799f0cac8fcf509d411fd1ca92dce0b087c827"
ROLES = ("admin", "operator", "viewer")
OPERATIONS = frozenset(("doctor", "flow", "weight", "strategy", "pause", "resume"))
ADMIN = OPERATIONS.union(("link", "add", "remove", "rotate"))
MAX_ACCOUNTS = 128
LOGIN = re.compile(r"[a-zA-Z0-9._@-]{1,64}")
CODE = re.compile(r"[0-9]{6}")
SESSION_SECONDS = 8 * 3600
DB = "accounts.json"
MARK = "auth.required"


def otp_module():
    # Installed panel.pyz includes only the pinned PyOTP sources and license.
    # A source checkout uses that same wheel, without installing a package.
    directory = Path(__file__).parent
    if directory.is_dir():
        wheel = directory / "vendor" / WHEEL
        if wheel.is_symlink() or hashlib.sha256(wheel.read_bytes()).hexdigest() != DIGEST:
            raise Invalid("Не удалось проверить модуль 2FA. Повторите установку панели.")
        if str(wheel) not in sys.path:
            sys.path.insert(0, str(wheel))
    import pyotp
    return pyotp


def _password(raw):
    if not isinstance(raw, str) or not 15 <= len(raw) <= 128 or not raw.strip():
        raise Invalid("Нужен пароль длиной от 15 до 128 символов.")
    try:
        return unicodedata.normalize("NFC", raw).encode("utf-8")
    except UnicodeError:
        raise Invalid("Проверьте символы пароля.") from None


def _derive(raw, salt):
    return hashlib.scrypt(_password(raw), salt=bytes.fromhex(salt), n=2**17, r=8, p=1,
                          maxmem=192 * 1024 * 1024, dklen=32).hex()


def _set_password(account, raw):
    salt = secrets.token_hex(16)
    account.update(salt=salt, digest=_derive(raw, salt))


def _login(name):
    if not isinstance(name, str) or not LOGIN.fullmatch(name):
        raise Invalid("Логин от 1 до 64 символов. Используйте латинские буквы, цифры и знаки . _ @ -")
    return name


def _stage(path, data):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            tmp = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def required(directory):
    for name in (DB, MARK):
        try:
            os.lstat(directory / name)
        except FileNotFoundError:
            continue
        return True
    return False


def _valid(row):
    return (isinstance(row, dict) and set(row) ==
            {"id", "login", "role", "enabled", "version", "salt", "digest", "secret", "counter"}
            and all(isinstance(row[k], str) for k in ("id", "login", "salt", "digest", "secret"))
            and LOGIN.fullmatch(row["login"]) and row["role"] in ROLES
            and type(row["enabled"]) is bool and type(row["counter"]) is int
            and -1 <= row["counter"] < 2**63 and type(row["version"]) is int
            and 1 <= row["version"] < 2**63
            and re.fullmatch("[0-9a-f]{32}", row["id"])
            and re.fullmatch("[0-9a-f]{32}", row["salt"])
            and re.fullmatch("[0-9a-f]{64}", row["digest"])
            and ((not row["secret"] and row["counter"] == -1)
                 or (re.fullmatch("[A-Z2-7]{32}", row["secret"]) and row["counter"] >= 0)))


def _read(directory):
    damaged = Invalid("Не удалось проверить учётные записи. Проверьте владельца, права 0600 и резервную копию.")
    path = directory / DB
    try:
        meta = path.lstat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_size > 131072 or meta.st_nlink != 1):
            raise damaged
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            rows = json.loads(stream.read(131073))
    except (OSError, ValueError, RecursionError):
        raise damaged from None
    if (not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ACCOUNTS or not all(_valid(r) for r in rows)
            or len({r["id"] for r in rows}) != len(rows)
            or len({r["login"].lower() for r in rows}) != len(rows)
            or not any(r["enabled"] and r["secret"] and r["role"] == "admin" for r in rows)):
        raise damaged
    return {r["id"]: r for r in rows}


def _save(directory, rows):
    if not any(r["enabled"] and r["secret"] and r["role"] == "admin" for r in rows.values()):
        raise Invalid("Сохраните хотя бы одного действующего администратора с настроенной 2FA.")
    _stage(directory / DB, json.dumps(list(rows.values()), separators=(",", ":")).encode("ascii"))


def _code(secret, code):
    if not isinstance(code, str) or not CODE.fullmatch(code):
        return -1
    otp = otp_module()
    try:
        return otp.TOTP(secret).verify_and_get_timecode(code, for_time=int(time.time()), valid_window=1)
    except otp.OTPVerificationError:
        return -1


def _fresh(name, password, role):
    user = dict(id=secrets.token_hex(16), login=_login(name), role=role,
                enabled=True, secret="", version=1, counter=-1)
    _set_password(user, password)
    return user


def _public(row):
    return {k: row[k] for k in ("id", "login", "role", "version", "enabled")} | {"ready": bool(row["secret"])}


def configure(directory):
    """Bootstrap or recover an administrator, only over a trusted terminal."""
    if not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        raise Invalid("Откройте mtevilctl panel auth в терминале без перенаправления вывода.")
    rows = _read(directory) if required(directory) else {}
    if rows:
        names = [row["login"] for row in rows.values() if row["role"] == "admin"]
        print("Восстановление администратора. Доступны " + ", ".join(names))
        print("Старый пароль и ключ 2FA перестанут действовать после подтверждения.")
    name = _login(input("Логин администратора: ").strip())
    previous = next((r for r in rows.values() if r["login"].lower() == name.lower()), None)
    if rows and (not previous or previous["role"] != "admin"):
        raise Invalid("Выберите логин существующего администратора.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            user = _fresh(name, getpass.getpass("Пароль от 15 до 128 символов: "), "admin")
            if not hmac.compare_digest(_derive(getpass.getpass("Повторите пароль: "), user["salt"]), user["digest"]):
                raise Invalid("Пароли не совпали. Повторите настройку.")
            secret = otp_module().random_base32()
            print("Добавьте в приложение-аутентификатор запись mtevil, тип по времени (TOTP).")
            print("Сохраните этот ключ только в приложении. Не пересылайте его.")
            print(" ".join(secret[i:i+4] for i in range(0, len(secret), 4)))
            step = _code(secret, getpass.getpass("Шесть цифр из приложения: ").strip())
        except getpass.GetPassWarning:
            raise Invalid("Не удалось скрыть ввод. Используйте интерактивный терминал.") from None
    if step < 0:
        raise Invalid("Код не подошёл. Сверьте время на обоих устройствах и повторите настройку.")
    if previous:
        user.update(id=previous["id"], version=previous["version"] + 1)
    user.update(secret=secret, counter=step)
    rows[user["id"]] = user
    _save(directory, rows)
    _stage(directory / MARK, b"1\n")
    print("Вход по логину, паролю и 2FA включён. Для первого входа дождитесь следующего кода.")



def _matches(row, password):
    try:
        # Keep valid-length attempts equally expensive for unknown and disabled accounts.
        actual = _derive(password, row["salt"] if row else "00" * 16)
    except Invalid:
        return False
    return bool(row and row["enabled"] and hmac.compare_digest(row["digest"], actual))


class Accounts:
    """One gateway process, one current session per account, no persistent cookies."""

    def __init__(self, directory):
        _read(directory)
        otp_module()
        self.directory = directory
        self.lock = threading.Lock()
        self.costly = threading.Lock()
        self.attempts = collections.deque()
        self.pending = {}
        self.sessions = {}

    @contextlib.contextmanager
    def _slot(self):
        if not self.costly.acquire(False):
            raise RateLimited()
        try:
            yield
        finally:
            self.costly.release()

    def _limit(self, name):
        # Do not keep a dictionary of attacker-controlled keys or trust proxy headers.
        now = time.monotonic()
        while self.attempts and self.attempts[0][0] <= now - 60:
            self.attempts.popleft()
        if len(self.attempts) >= 30 or sum(n == name for _, n in self.attempts) >= 5:
            raise RateLimited()
        self.attempts.append((now, name))

    def _success(self, name):
        self.attempts = collections.deque(pair for pair in self.attempts if pair[1] != name)

    def enroll(self, login, password):
        return self._signin(login, password, None, enroll=True)

    def login(self, login, password, code):
        return self._signin(login, password, code, enroll=False)

    def _signin(self, login, password, code, *, enroll):
        if not isinstance(login, str) or not LOGIN.fullmatch(login):
            return None
        name = login.lower()
        with self._slot():
            self._limit(name)
            rows = _read(self.directory)
            row = next((r for r in rows.values() if r["login"].lower() == name), None)
            if not _matches(row, password):
                return None
            uid = row["id"]
            with self.lock:
                if _read(self.directory).get(uid) != row:
                    return None
                now = time.monotonic()
                self.pending = {k: v for k, v in self.pending.items() if v[0] > now}
                secret = row["secret"]
                pending = self.pending.get(uid)
                if enroll:
                    if secret:
                        return None
                    otp = otp_module()
                    if not pending or pending[1] != row["version"]:
                        pending = (now + 600, row["version"], otp.random_base32())
                        self.pending[uid] = pending
                    uri = otp.TOTP(pending[2]).provisioning_uri(name=row["login"], issuer_name="mtevil")
                    return {"secret": pending[2], "uri": uri}
                if not secret:
                    if not pending or pending[1] != row["version"]:
                        return None
                    secret = pending[2]
                counter = _code(secret, code)
                if counter <= row["counter"]:
                    return None
                if not row["secret"]:
                    row["version"] += 1
                row.update(secret=secret, counter=counter)
                _save(self.directory, rows)
                self._success(name)
                self.pending.pop(uid, None)
                cookie, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
                self.sessions[uid] = (now + SESSION_SECONDS, row["version"], cookie, csrf)
                return cookie, csrf

    def _actor(self, cookie, csrf):
        if not all(isinstance(s, str) and s.isascii() and len(s) == 43 for s in (cookie, csrf)):
            return None
        now = time.monotonic()
        for uid, (until, version, token, key) in self.sessions.items():
            if hmac.compare_digest(cookie, token) and hmac.compare_digest(csrf, key):
                if until > now:
                    row = _read(self.directory).get(uid)
                    if row and row["enabled"] and row["secret"] and row["version"] == version:
                        return row
                self.sessions.pop(uid)
                return None
        return None

    def identity(self, cookie, csrf):
        with self.lock:
            actor = self._actor(cookie, csrf)
            return _public(actor) if actor else None

    def verify(self, cookie, csrf):
        return csrf if self.identity(cookie, csrf) else ""

    def logout(self, cookie, csrf):
        with self.lock:
            actor = self._actor(cookie, csrf)
            if actor:
                self.sessions.pop(actor["id"], None)

    def authorize(self, cookie, csrf, data):
        actor = self.identity(cookie, csrf)
        action = data.get("action")
        if not actor or not isinstance(action, str):
            return False
        return ((actor["role"] == "admin" and action in ADMIN)
                or (actor["role"] == "operator" and action in OPERATIONS))

    def accounts(self, cookie, csrf):
        with self.lock:
            actor = self._actor(cookie, csrf)
            if not actor or actor["role"] != "admin":
                raise Denied()
            return {"accounts": [_public(row) for row in _read(self.directory).values()]}

    def change(self, cookie, csrf, data):
        action = data.get("action")
        with self._slot():
            with self.lock:
                actor = self._actor(cookie, csrf)
                if not actor or (action != "self" and actor["role"] != "admin"):
                    raise Denied()
            name = actor["login"].lower()
            self._limit(name)
            if not _matches(actor, data.get("current")):
                raise Denied()
            self._success(name)
            rows = _read(self.directory)
            uid = self._edit(rows, actor, data)
            with self.lock:
                if self._actor(cookie, csrf) != actor:
                    raise Denied()
                _save(self.directory, rows)
                self.pending.pop(uid, None)
                self.sessions.pop(uid, None)
            return {"ok": True, "reauth": action == "self"}

    @staticmethod
    def _edit(rows, actor, data):
        action = data.get("action")
        fields = {"action", "current"}
        if action != "create":
            fields.update(("id", "version"))
        if action in ("create", "edit", "self"):
            fields.update(("login", "password"))
            if action != "self":
                fields.add("role")
        elif action == "reset_2fa":
            fields.add("password")
        elif action not in ("disable", "enable", "delete", "revoke"):
            raise Invalid("Неизвестная операция с учётной записью.")
        if data.keys() != fields or not all(isinstance(data[k], str) for k in fields - {"version"}):
            raise Invalid("Проверьте поля формы.")
        if "role" in fields and data["role"] not in ROLES:
            raise Invalid("Выберите роль из списка.")
        if "login" in fields:
            name = _login(data["login"])
            if any(r["login"].lower() == name.lower() and r["id"] != data.get("id") for r in rows.values()):
                raise Invalid("Этот логин уже занят.")
        if action == "create":
            if len(rows) >= MAX_ACCOUNTS:
                raise Invalid("Достигнут лимит в 128 учётных записей.")
            row = _fresh(name, data["password"], data["role"])
            rows[row["id"]] = row
            return row["id"]
        uid = data["id"]
        if (actor["id"] == uid) != (action == "self"):
            raise Denied()
        row = rows.get(uid)
        if not row or type(data["version"]) is not int or data["version"] != row["version"]:
            raise Invalid("Запись изменилась. Откройте список заново.")
        if action == "delete":
            del rows[uid]
        elif action in ("disable", "enable"):
            row["enabled"] = action == "enable"
        elif action == "reset_2fa":
            if _matches(dict(row, enabled=True), data["password"]):
                raise Invalid("Для сброса 2FA укажите другой пароль.")
            _set_password(row, data["password"])
            row.update(secret="", counter=-1)
        elif action in ("self", "edit"):
            if name == row["login"] and not data["password"] and data.get("role", row["role"]) == row["role"]:
                raise Invalid("Укажите хотя бы одно изменение.")
            row["login"] = name
            if action == "edit":
                row["role"] = data["role"]
            if data["password"]:
                _set_password(row, data["password"])
        row["version"] += 1
        return uid
