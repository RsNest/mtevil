"""Owner panel on loopback or a private Unix socket behind the TLS terminator."""
from __future__ import annotations

import hmac
import json
import os
import pkgutil
import re
import secrets
import socketserver
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import panel_auth
from panel_data import Installation, PanelError

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/panel.js": ("panel.js", "text/javascript; charset=utf-8"),
    "/panel_accounts.js": ("panel_accounts.js", "text/javascript; charset=utf-8"),
    "/qr.js": ("qr.js", "text/javascript; charset=utf-8"),
    "/panel.css": ("panel.css", "text/css; charset=utf-8"),
    "/panel_accounts.css": ("panel_accounts.css", "text/css; charset=utf-8"),
    "/font.woff2": ("font.woff2", "font/woff2"),
    "/LICENSE.txt": ("LICENSE.txt", "text/plain; charset=utf-8"),
}
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
          "font-src 'self'; connect-src 'self'; base-uri 'none'; "
          "frame-ancestors 'none'; object-src 'none'; form-action 'none'")
COOKIE = "mtevil_owner"
PUBLIC_COOKIE = "__Secure-mtevil_owner"
LIMIT = 4096


def read_asset(name: str) -> bytes:
    data = pkgutil.get_data(__name__, "panel_assets/" + name)
    if not data:
        raise ImportError("Неполный комплект файлов панели. Повторите установку.")
    return data


# Import while the installer holds its lock, so the session serves one version.
ASSETS = {key: (mime, read_asset(name)) for key, (name, mime) in STATIC.items()}


def same(value, expected: str) -> bool:
    return bool(expected and isinstance(value, str) and value.isascii()
                and hmac.compare_digest(value, expected))


def unique_fields(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return data


class Owner:
    def __init__(self, *, ready=True):
        self.lock = threading.Lock()
        self.token = ""
        self.token_deadline = 0
        self.session = self.csrf = ""
        self.expires = 0
        if ready:
            self.issue()

    def issue(self) -> str:
        with self.lock:
            self.token = secrets.token_urlsafe(32)
            self.token_deadline = time.monotonic() + 300
            return self.token

    def active(self) -> bool:
        with self.lock:
            return time.monotonic() < (self.token_deadline if self.token else self.expires)

    def exchange(self, token: str):
        with self.lock:
            if time.monotonic() >= self.token_deadline or not same(token, self.token):
                return None
            self.token = ""
            self.session = secrets.token_urlsafe(32)
            self.csrf = secrets.token_urlsafe(32)
            self.expires = time.monotonic() + 8 * 3600
            return self.session, self.csrf

    def verify(self, cookie: str, csrf: str) -> str:
        with self.lock:
            if time.monotonic() >= self.expires or not same(cookie, self.session):
                return ""
            if not same(csrf, self.csrf):
                return ""
            return self.csrf

    def logout(self):
        with self.lock:
            self.token = self.session = self.csrf = ""
            self.expires = self.token_deadline = 0


def rates(current: dict, previous: dict | None):
    """Compare two samples of the same running process, never across a restart."""
    previous = previous or {}
    fields = ("ts_unix_ms","started_unix_ms")
    if (any(type(row.get(key)) is not int for row in (previous, current) for key in fields)
            or any(row.get("stale") or not row.get("running") for row in (previous,current))
            or current["started_unix_ms"] != previous["started_unix_ms"]):
        return
    elapsed = current["ts_unix_ms"] - previous["ts_unix_ms"]
    if not 250 <= elapsed <= 30_000:
        return

    def speed(now, before):
        if type(now) is int and type(before) is int and now >= before:
            return (now-before) * .008 / elapsed
        return None

    current["to_clients_mbps"] = speed(current.get("downstream_tx_bytes"),previous.get("downstream_tx_bytes"))
    old = {(u["name"],u["primary"]):u for u in previous.get("users", [])}
    for user in current.get("users", []):
        last = old.get((user["name"], user["primary"]), {})
        up = speed(user.get("from_client_bytes"), last.get("from_client_bytes"))
        down = speed(user.get("to_client_bytes"), last.get("to_client_bytes"))
        if up is not None and down is not None:
            user["rate_mbps"] = up + down


class _Panel:
    daemon_threads = True
    request_queue_size = 16
    cookie = COOKIE
    secure = False
    credentials = None

    def __init__(self, installation, address):
        self.installation = installation
        self.owner = self.credentials if self.credentials is not None else Owner(ready=not self.secure)
        self.slots = threading.BoundedSemaphore(12)
        self.logout_reply = threading.Lock()
        self.action = threading.Lock()
        self.poll = threading.Lock()
        self.until = 0
        self.cached = None
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        request.settimeout(6)
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Never print a request line, authentication headers or a traceback.
        pass

    def snapshot(self):
        with self.poll:
            started = time.monotonic()
            if self.cached is None or started >= self.until:
                try:
                    snapshot = self.installation.snapshot()
                    rates(snapshot, self.cached)
                except Exception:
                    snapshot = dict(self.cached or {}, stale=True, unavailable=True)
                self.cached = snapshot
                self.until = started + 4.5
            return self.cached

    def perform(self, data):
        if not self.action.acquire(False):
            raise PanelError("Другая операция ещё идёт. Повторите через несколько секунд.")
        try:
            return self.installation.perform(data)
        finally:
            with self.poll:
                self.until = 0
            self.action.release()


class Server(_Panel, ThreadingHTTPServer):
    def __init__(self, installation, port=8787):
        super().__init__(installation, ("127.0.0.1", port))
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.authority


class PublicServer(_Panel, socketserver.ThreadingUnixStreamServer):
    """Local backend only. The caller owns the directory, lock and unlink."""
    cookie = PUBLIC_COOKIE
    secure = True
    timeout = 0.2

    def __init__(self, installation, path: Path, authority: str, *, credentials=None):
        # A caller supplies the canonical authority after checking the public
        # target. Only that literal authority can appear on the terminal.
        if not re.fullmatch(r"[a-z0-9.:\[\]-]+", authority):
            raise ValueError("Некорректный адрес панели.")
        address = urlsplit("https://" + authority)
        hostname = address.hostname or ""
        host = f"[{hostname}]" if ":" in hostname else hostname
        port = address.port
        if not hostname or port in (0, 443) or authority != host + (f":{port}" if port else ""):
            raise ValueError("Некорректный адрес панели.")
        mode = path.parent.lstat().st_mode
        if (not path.is_absolute() or len(os.fsencode(path)) >= 100
                or not stat.S_ISDIR(mode) or stat.S_IMODE(mode) != 0o700):
            raise ValueError("Нужен короткий путь в закрытом каталоге панели.")
        self.authority = authority
        self.origin = "https://" + authority
        self.credentials = credentials
        self.login_slot = threading.BoundedSemaphore(1)
        super().__init__(installation, str(path))
        try:
            path.chmod(0o600)
        except OSError:
            self.server_close()
            raise


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.close_connection = True
        self.reply(code, {"error": "Запрос отклонён. Откройте панель заново."})

    def output(self, status, mime, body, cookie=None):
        self.send_response_only(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", POLICY)
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Connection", "close")
        if cookie is not None:
            extra = "" if cookie else "; Max-Age=0"
            secure = "; Secure" if self.server.secure else ""
            self.send_header("Set-Cookie", f"{self.server.cookie}={cookie}{secure}; HttpOnly; SameSite=Strict; Path=/api{extra}")
        self.end_headers()
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def reply(self, status, data, cookie=None):
        self.output(status, "application/json; charset=utf-8",
                    json.dumps(data, ensure_ascii=False, allow_nan=False).encode(), cookie)

    def valid(self, write=False):
        origins = self.headers.get_all("Origin", [])
        return (self.headers.get_all("Host") == [self.server.authority]
                and (origins == [self.server.origin] or (not write and not origins))
                and not self.headers.get_all("Transfer-Encoding")
                and not self.headers.get_all("Expect")
                and not self.requestline.split()[1].startswith("//"))

    def session(self):
        values = [item.strip().partition("=")[2] for line in self.headers.get_all("Cookie", [])
                  for item in line.split(";") if item.strip().partition("=")[0] == self.server.cookie]
        return values[0] if len(values) == 1 else ""

    def do_GET(self):
        self.dispatch(write=False)

    def do_POST(self):
        self.dispatch(write=True)

    def dispatch(self, write):
        if not self.valid(write=write):
            return self.send_error(403)
        if not write and self.path in ASSETS:
            return self.output(200, *ASSETS[self.path])
        if getattr(self.server, "checking", False):
            return self.send_error(503)
        try:
            if write:
                return self.post()
            return self.get()
        except panel_auth.RateLimited:
            return self.reply(429, {"error": "Слишком много попыток. Повторите позже."})
        except panel_auth.Denied:
            return self.send_error(401 if self.path in ("/api/login", "/api/enroll") else 403)
        except panel_auth.Invalid as exc:
            return self.reply(400, {"error": str(exc)})
        except Exception:
            if self.server.credentials is None:
                raise
            return self.reply(503, {"error": "Панель временно недоступна. Повторите позже."})

    def authorization(self):
        keys = self.headers.get_all("X-Mtevil-Csrf", [])
        if len(keys) == 1:
            pair = self.session(), keys[0]
            if self.server.owner.verify(*pair):
                return pair
        return None

    def get(self):
        manager = self.server.credentials
        if not (self.path == "/api/state" or (self.path == "/api/auth" and self.server.secure)
                or (self.path == "/api/accounts" and manager is not None)):
            return self.send_error(404)
        if self.headers.get_all("X-Mtevil-Request") != ["panel"]:
            return self.send_error(403)
        if self.path == "/api/auth":
            return self.reply(200, {"mode": "password" if manager is not None else "link"})
        auth = self.authorization()
        if not auth:
            return self.send_error(401)
        if self.path == "/api/accounts":
            result = manager.accounts(*auth)
        else:
            result = {"state": self.server.snapshot()}
            if manager is not None:
                # Identity belongs to the request, never to the shared snapshot.
                result["account"] = manager.identity(*auth)
                if result["account"] is None:
                    return self.send_error(401)
        if not self.server.owner.verify(*auth):
            return self.send_error(401)
        self.reply(200, result)

    def post(self):
        manager = self.server.credentials
        public = ("/api/session",) if manager is None else ("/api/login", "/api/enroll")
        if (self.path not in public and self.path not in ("/api/action", "/api/logout")
                and not (self.path == "/api/accounts" and manager is not None)):
            return self.send_error(404)
        if manager is not None and self.headers.get_all("X-Mtevil-Request") != ["panel"]:
            return self.send_error(403)
        sizes = self.headers.get_all("Content-Length", [])
        if (len(sizes) != 1 or len(sizes[0]) > 5 or not sizes[0].isascii()
                or not sizes[0].isdigit() or not 1 <= int(sizes[0]) <= LIMIT):
            return self.send_error(413)
        if self.headers.get_all("Content-Type") != ["application/json"]:
            return self.send_error(415)
        if self.path not in public:
            auth = self.authorization()
            if not auth:
                return self.send_error(403)
        try:
            raw = self.rfile.read(int(sizes[0]))
            if len(raw) != int(sizes[0]):
                return self.send_error(400)
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
            if not isinstance(data, dict):
                return self.send_error(400)
        except (ValueError, RecursionError):
            return self.send_error(400)
        if self.path in ("/api/login", "/api/enroll"):
            return self.sign_in(data)
        if self.path == "/api/session":
            exchanged = self.server.owner.exchange(data.get("token"))
            if not exchanged:
                return self.send_error(401)
            cookie, csrf = exchanged
            return self.reply(200, {"csrf": csrf}, cookie)
        if not self.server.owner.verify(*auth):
            return self.send_error(403)
        if self.path == "/api/logout":
            if manager is not None:
                manager.logout(*auth)
                return self.reply(200, {"ok": True}, "")
            with self.server.logout_reply:
                self.server.owner.logout()
                return self.reply(200, {"ok": True}, "")
        if self.path == "/api/accounts":
            # A successful change may revoke this very session.
            return self.reply(200, manager.change(*auth, data))
        if manager is not None and not manager.authorize(*auth, data):
            return self.send_error(403)
        try:
            result = self.server.perform(data)
        except PanelError as exc:
            return self.reply(400, {"error": str(exc)})
        except Exception:
            return self.reply(503, {"error": "Команда не завершилась. Проверьте состояние прокси в терминале."})
        if self.server.secure and not self.server.owner.verify(*auth):
            return self.send_error(403)
        self.reply(200, result)

    def sign_in(self, data):
        enroll = self.path == "/api/enroll"
        keys = {"login", "password"} if enroll else {"login", "password", "code"}
        if data.keys() != keys or not all(isinstance(value, str) for value in data.values()):
            return self.send_error(400)
        # Bound costly password checks without blocking existing sessions.
        if not self.server.login_slot.acquire(False):
            raise panel_auth.RateLimited()
        try:
            if enroll:
                result = self.server.owner.enroll(data["login"], data["password"])
            else:
                result = self.server.owner.login(data["login"], data["password"], data["code"])
        finally:
            self.server.login_slot.release()
        if result is None:
            return self.send_error(401)
        if enroll:
            return self.reply(200, result)
        cookie, csrf = result
        self.reply(200, {"csrf": csrf}, cookie)


def serve_public(server: PublicServer) -> int:
    """Call only after TLS is ready. Never write the bearer URL to a pipe."""
    with server:
        if server.credentials is not None:
            return 1
        try:
            if not sys.stdout.isatty():
                return 1
            print(f"{server.origin}/#{server.owner.issue()}", flush=True)
            while server.owner.active():
                server.handle_request()
        except KeyboardInterrupt:
            pass
        except OSError:
            return 1
        finally:
            # Do not let the calling process exit before Set-Cookie is sent.
            with server.logout_reply:
                server.owner.logout()
    return 0


def main(deploy_dir: Path) -> int:
    try:
        server = Server(Installation(deploy_dir))
    except OSError:
        print("Порт 8787 занят или недоступен. Закройте другую панель и повторите.", file=sys.stderr)
        return 1
    with server:
        print("На своём компьютере откройте туннель к серверу. Замените user@server на адрес для SSH.")
        print("ssh -L 8787:127.0.0.1:8787 user@server")
        print("Откройте ссылку в браузере в течение пяти минут. Она одноразовая, не пересылайте её.")
        print(f"{server.origin}/#{server.owner.token}", flush=True)
        print("Чтобы остановить панель, нажмите Ctrl+C.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
