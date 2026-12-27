"""Owner-only control process. All network access to this server is loopback."""
from __future__ import annotations

import hmac
import json
import pkgutil
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from panel_data import Installation, PanelError

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/panel.js": ("panel.js", "text/javascript; charset=utf-8"),
    "/qr.js": ("qr.js", "text/javascript; charset=utf-8"),
    "/panel.css": ("panel.css", "text/css; charset=utf-8"),
    "/font.woff2": ("font.woff2", "font/woff2"),
    "/LICENSE.txt": ("LICENSE.txt", "text/plain; charset=utf-8"),
}
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
          "font-src 'self'; connect-src 'self'; base-uri 'none'; "
          "frame-ancestors 'none'; object-src 'none'; form-action 'none'")
COOKIE = "mtevil_owner"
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


class Owner:
    def __init__(self):
        self.lock = threading.Lock()
        self.token = secrets.token_urlsafe(32)
        self.token_deadline = time.monotonic() + 300
        self.session = self.csrf = ""
        self.expires = 0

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
            self.session = self.csrf = ""
            self.expires = 0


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


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, installation, port=8787):
        self.installation = installation
        self.owner = Owner()
        self.slots = threading.BoundedSemaphore(12)
        self.action = threading.Lock()
        self.poll = threading.Lock()
        self.until = 0
        self.cached = None
        super().__init__(("127.0.0.1", port), Handler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.authority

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
            self.send_header("Set-Cookie", f"{COOKIE}={cookie}; HttpOnly; SameSite=Strict; Path=/api{extra}")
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
                  for item in line.split(";") if item.strip().partition("=")[0] == COOKIE]
        return values[0] if len(values) == 1 else ""

    def do_GET(self):
        if not self.valid():
            return self.send_error(403)
        if self.path in ASSETS:
            return self.output(200, *ASSETS[self.path])
        if self.path != "/api/state":
            return self.send_error(404)
        if self.headers.get_all("X-Mtevil-Request") != ["panel"]:
            return self.send_error(403)
        keys = self.headers.get_all("X-Mtevil-Csrf", [])
        if len(keys) != 1 or not self.server.owner.verify(self.session(), keys[0]):
            return self.send_error(401)
        snapshot = self.server.snapshot()
        if not self.server.owner.verify(self.session(), keys[0]):
            return self.send_error(401)
        self.reply(200, {"state": snapshot})

    def do_POST(self):
        if not self.valid(write=True):
            return self.send_error(403)
        if self.path not in ("/api/session", "/api/action", "/api/logout"):
            return self.send_error(404)
        sizes = self.headers.get_all("Content-Length", [])
        if (len(sizes) != 1 or len(sizes[0]) > 5 or not sizes[0].isascii()
                or not sizes[0].isdigit() or not 1 <= int(sizes[0]) <= LIMIT):
            return self.send_error(413)
        if self.headers.get_all("Content-Type") != ["application/json"]:
            return self.send_error(415)
        if self.path != "/api/session":
            tokens = self.headers.get_all("X-Mtevil-Csrf", [])
            if len(tokens) != 1 or not self.server.owner.verify(self.session(), tokens[0]):
                return self.send_error(403)
        try:
            raw = self.rfile.read(int(sizes[0]))
            if len(raw) != int(sizes[0]):
                return self.send_error(400)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                return self.send_error(400)
        except (ValueError, RecursionError):
            return self.send_error(400)
        if self.path == "/api/session":
            exchanged = self.server.owner.exchange(data.get("token"))
            if not exchanged:
                return self.send_error(401)
            cookie, csrf = exchanged
            return self.reply(200, {"csrf": csrf}, cookie)
        if not self.server.owner.verify(self.session(), tokens[0]):
            return self.send_error(403)
        if self.path == "/api/logout":
            self.server.owner.logout()
            return self.reply(200, {"ok": True}, "")
        try:
            result = self.server.perform(data)
        except PanelError as exc:
            return self.reply(400, {"error": str(exc)})
        except Exception:
            return self.reply(503, {"error": "Команда не завершилась. Проверьте состояние прокси в терминале."})
        self.reply(200, result)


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
