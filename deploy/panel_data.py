"""Private adapter between the owner panel, local runtime statistics and mtevilctl."""
import datetime
import hashlib
import hmac
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

# run_panel_command registers its own module before loading panel.pyz.
import setup


class PanelError(Exception):
    """Only these fixed messages may be sent to the browser."""


SETUP = Path(setup.__file__).resolve()
STRATEGIES = ("ordered", "smart", "round-robin")
NAME = re.compile(r"[A-Za-z0-9_-]{1,32}")
RELEASES = "https://api.github.com/repos/RsNest/mtevil/releases?per_page=30"
STATS = ("/var/lib/mtevil-replay/runtime-stats.json", "/var/lib/mtevil/runtime-stats.json")
EVENTS = {
    "startup": "Прокси запущен",
    "metrics_listener_stopped": "Сервер метрик остановлен из-за ошибки приёма соединений",
    "users_reloaded": "Список пользователей обновлён",
    "users_reload_failed": "Не удалось применить настройки доступа или трафика",
    "allowed_sni_reloaded": "Список доменов SNI обновлён",
    "runtime_stats_write_error": "Ошибка записи статистики",
    "runtime_stats_write_recovered": "Запись статистики восстановлена",
    "runtime_stats_shutdown_timeout": "При остановке не удалось дождаться записи статистики",
    "replay_flush_failed": "Не удалось сохранить защиту от повторных подключений",
    "me_config_loaded": "Настройки Middle Proxy загружены",
    "relay_failed": "Соединение прервалось при передаче данных",
}


def _run(args, timeout=2, *, logs=False, lock_fd=None):
    child = {}
    if lock_fd is not None:
        child = {"pass_fds": (lock_fd,), "env": dict(os.environ, MTEVIL_PANEL_LOCK_FD=str(lock_fd))}
    try:
        return subprocess.run(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if logs else subprocess.DEVNULL,
            timeout=timeout, encoding="utf-8", errors="replace", check=False, **child,
        )
    except subprocess.TimeoutExpired:
        raise PanelError("Время ожидания истекло. Проверьте состояние перед повтором.") from None
    except (OSError, ValueError, subprocess.SubprocessError):
        raise PanelError("Не удалось запустить команду. Проверьте установку и Docker Compose.") from None


def _object(raw):
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _rows(items):
    if isinstance(items, list):
        yield from (row for row in items if isinstance(row, dict))


def _counts(data, *fields):
    return {k: data.get(k) if setup.valid_count(data.get(k)) else None for k in fields}


def _bool(value):
    return value if type(value) is bool else None


def _dc(value):
    # Rust uses an i16 and tags media DCs with a negative sign.
    return value if type(value) is int and -32768 <= value <= 32767 else None


def _tag(value):
    if isinstance(value, str) and len(value) <= 48 and value.isascii():
        if setup.SEMVER_TAG_RE.fullmatch("v" + value.removeprefix("v")):
            return value
    return None


def _host(host):
    try:
        return setup.validate_sni(host) if isinstance(host, str) else None
    except ValueError:
        return None


def _node_name(number, endpoint):
    # The WebSocket path and query may carry credentials.
    if isinstance(endpoint, str):
        try:
            target = urlsplit(endpoint if "://" in endpoint else "//" + endpoint)
            if not target.username and not target.password and _host(target.hostname):
                return target.hostname
        except ValueError:
            pass
    return f"Выход {number}"


def _events(raw):
    events = []
    for line in raw.splitlines():
        obj = _object(line)
        event, ts = obj.get("event"), obj.get("ts_unix_ms")
        if isinstance(event, str) and event in EVENTS and setup.valid_count(ts) and ts < 253402300800000:
            when = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(milliseconds=ts)
            events.append(f"{when:%d.%m %H:%M:%S} UTC · {EVENTS[event]}")
    return events[-12:][::-1]


def _history(source):
    source = source if isinstance(source, dict) else {}
    result = {}
    for period, limit in (("minutes", 1440), ("days", 30)):
        rows = source.get(period)
        rows = rows[-limit:] if isinstance(rows, list) else []
        result[period] = [row for row in rows
                          if isinstance(row, list) and len(row) == 3 and all(map(setup.valid_count, row))]
    return result


def _users(source, weights):
    users = []
    for item in _rows(source):
        name = item.get("name")
        if not isinstance(name, str) or not NAME.fullmatch(name) or type(item.get("primary")) is not bool:
            continue
        row = _counts(item, "active", "from_client_bytes", "to_client_bytes", "last_seen_unix_ms", "bucket_minutes")
        row.update(name=name, primary=item["primary"], weight=weights.get(name, 1) if weights is not None else None)
        for period in ("bytes_24h", "bytes_30d"):
            pair = item.get(period)
            row[period] = pair if isinstance(pair, list) and len(pair) == 2 and all(map(setup.valid_count, pair)) else None
        users.append(row)
    return users


def _nodes(source, endpoints, paused, stale):
    reported = {r["node"]: r for r in _rows(source) if setup.valid_count(r.get("node"))}
    for number, endpoint in enumerate(endpoints, 1):
        item = reported.get(number, {})
        node = _counts(item, "checked_unix_ms", "probe_ms", "ack_ms", "ack_unix_ms")
        node.update(node=number, name=_node_name(number, endpoint),
                    stale=stale or not item or item.get("stale") is True,
                    paused=_bool(item.get("paused", number in paused if paused is not None else None)))
        state = item.get("breaker")
        node["breaker"] = state if state in ("closed", "open", "half_open") else None
        result = item.get("probe_result")
        node["probe_result"] = result if result in ("positive_ack", "negative_ack", "transport_failure") else None
        node["probe_dc"] = _dc(item.get("probe_dc"))
        if node["stale"]:
            node.update(probe_result=None, probe_ms=None)
        if stale:
            node.update(ack_ms=None, breaker=None)
        yield node


def _dcs(source, stale):
    for item in _rows(source):
        dc = _dc(item.get("dc"))
        if dc is None:
            continue
        row = _counts(item, "checked_unix_ms", "rtt_ms")
        row.update(dc=dc, stale=stale or item.get("stale") is True, reachable=_bool(item.get("reachable")))
        if row["stale"]:
            row.update(rtt_ms=None, reachable=None)
        yield row


def _me(role, cfg, stats):
    source = stats.get("me")
    data = source if isinstance(source, dict) else {}
    me = _counts(data, "alive_connections", "total_slots", "configured_dcs", "active_sessions",
                 "fallback_direct_total", "refresh_errors", "backpressure_drops")
    # Edge uses its configured ME relay while the runtime ME field only describes local pools.
    clean = {"enabled": data.get("enabled") is True,
             "mode": data.get("mode") if isinstance(data.get("mode"), str) else None}
    me.update(setup._me_summary(role, cfg, {"me": clean}))
    me.update(degraded=_bool(data.get("degraded")), fallback_to_direct=_bool(data.get("fallback_to_direct")))
    return me


def _read_runtime(base, service):
    # A successful exec already proves that the container is running. Use ps
    # only if both paths fail (stopped, starting up or missing runtime file).
    for path in STATS:
        proc = _run(base + ["exec", "-T", service, "/bin/cat", path])
        if proc.returncode == 0:
            return True, _object(proc.stdout)
    ps = _run(base + ["ps", "-q", service])
    if ps.returncode:
        raise PanelError("Не удалось проверить контейнер. Проверьте Docker Compose и права доступа.")
    return bool(ps.stdout.strip()), {}


def _policy(base, service, stats):
    revision = stats.get("policy_revision", 0)
    if revision == 0 and type(revision) is int:
        return {}
    if setup.valid_count(revision):
        try:
            proc = _run(base + ["exec", "-T", service, "/bin/cat", setup.LiveTraffic.path])
        except PanelError:
            return None
        data = _object(proc.stdout)
        if not proc.returncode and setup.valid_count(data.get("revision")) and data["revision"] == revision:
            return data
    return None


def _file_stamps(base, service, cfg, view, revision, checked):
    """Detect writes newer than the last successful access reload, without reading keys."""
    primary = cfg.get("secret_file")
    users = cfg.get("users_file")
    policy = setup.LiveTraffic.path
    files = [p for p in (primary, users, policy) if p]
    if not all(isinstance(p, str) and p.startswith("/") and not re.search(r"[\0\t\n\r]", p) for p in files):
        return None
    # / is a sentinel. Missing optional users/policy files also produce exit 1.
    # ctime covers atomic renames, including copies preserving the old mtime.
    proc = _run(base + ["exec", "-T", service, "/usr/bin/stat", "-L",
                        "--printf=%n\\t%d:%i:%.9Y:%.9Z\\n", "--", "/", *files])
    if proc.returncode not in (0, 1):
        return None
    stamps = {}
    for line in proc.stdout.splitlines():
        path, _, stamp = line.partition("\t")
        if path not in ["/", *files] or not re.fullmatch(r"[0-9]+:[0-9]+:[0-9]+\.[0-9]{9}:[0-9]+\.[0-9]{9}", stamp):
            return None
        if path != "/":
            times = (int(t.replace(".", "")) for t in stamp.split(":")[2:])
            if max(times) >= checked * 1_000_000:
                return None
        stamps[path] = stamp
    if stamps.pop("/", None) is None or (policy in stamps) != bool(revision):
        return None
    if primary and primary not in stamps:
        return None
    if any(not u["primary"] for u in view["users"]) and users not in stamps:
        return None
    return stamps


def _snapshot(role, cfg, running, stats, policy):
    value = _counts(stats, "started_unix_ms", "ts_unix_ms", "uptime_ms", "active_sessions",
                    "completed_sessions", "failed_sessions", "downstream_rx_bytes", "downstream_tx_bytes",
                    "flow_mbps", "flow_waits", "flow_queued_users", "egress_failover_total")
    for field in ("flow_auto", "policy_reload_failed", "access_reload_failed",
                  "history_load_failed", "history_save_failed", "clock_jump", "disk_low",
                  "certificate_expiring", "certificate_unavailable"):
        value[field] = _bool(stats.get(field))
    stamp = value["ts_unix_ms"]
    stale = not stamp or abs(int(time.time() * 1000) - stamp) > setup.RUNTIME_STATS_STALE_AFTER_MS
    endpoints = cfg.get("egress_upstreams") or []
    weights = paused = None
    ceiling = stats.get("flow_ceiling")
    strategy = stats.get("live_strategy")
    if policy is not None:
        ceiling = stats.get("flow_ceiling", policy.get("ceiling", cfg.get("flow_mbps", 0)))
        strategy = strategy or policy.get("strategy") or cfg.get("egress_strategy", "round-robin")
        raw = policy.get("weights", {})
        if isinstance(raw, dict):
            weights = {k: w for k, w in raw.items() if NAME.fullmatch(k) and type(w) is int and 1 <= w <= 16}
        raw = policy.get("paused", [])
        if isinstance(raw, list):
            paused = {idx + 1 for idx in raw if setup.valid_count(idx) and idx < len(endpoints)}
    nodes = list(_nodes(stats.get("egress_nodes"), endpoints, paused, stale))
    users = _users(stats.get("users"), weights)
    if weights is not None:
        # A policy may outlive the account it used to configure.
        weights = {u["name"]: u["weight"] for u in users if u["name"] in weights}
    value.update(
        role=role, sni=_host(cfg.get("sni")), version=_tag(stats.get("version")), running=running, stale=stale,
        policy_synced=policy is not None, strategy=strategy if role == "edge" and strategy in STRATEGIES else None,
        flow_ceiling=ceiling if setup.valid_count(ceiling) and ceiling <= 10000 else None,
        users=users, weights=weights,
        paused=[n["node"] for n in nodes if n["paused"]], egress_nodes=nodes,
        telegram_dc=list(_dcs(stats.get("telegram_dc"), stale)), history=_history(stats.get("history")),
        me=_me(role, cfg, stats),
    )
    return value


def _positive(value, maximum, error):
    if type(value) is str and re.fullmatch(r"[1-9][0-9]{0,4}", value):
        value = int(value)
    if type(value) is not int or not 1 <= value <= maximum:
        raise PanelError(error)
    return str(value)


def _arguments(data, role, cfg):
    """Translate a closed set of operations into positional CLI arguments."""
    action = data.get("action")
    value = data.get("value")
    if action == "doctor":
        return ["doctor", "--json", "--all-dcs"]
    if role == "egress":
        raise PanelError("Управление доступно на входном сервере direct или edge.")
    if action == "add" and not cfg.get("users_file"):
        raise PanelError("В старой установке не настроен список пользователей. Укажите users_file и перезапустите прокси.")
    if action in ("add", "remove", "rotate", "weight", "link"):
        name = data.get("name")
        primary = data.get("primary", False)
        if not isinstance(name, str) or not NAME.fullmatch(name) or name.startswith("-"):
            raise PanelError("Имя должно содержать от 1 до 32 латинских букв, цифр, дефисов или подчёркиваний. Дефис в начале недопустим.")
        if type(primary) is not bool or (primary and (name != "default" or not cfg.get("secret_file"))):
            raise PanelError("Основная учётная запись не найдена.")
        if action == "link":
            # 'link --user default' always picks the first matching credential.
            # Only for a named default do we need to disambiguate by position.
            return ["link", "--all"] if name == "default" and not primary else ["link", "--user", name]
        if action == "weight":
            return ["user", "weight", name, _positive(value, 16, "Укажите вес от 1 до 16.")]
        if primary:
            raise PanelError("Основной ключ нельзя заменить или удалить через управление пользователями.")
        return ["user", "del" if action == "remove" else action, name]
    if action == "flow":
        if value in ("off", "auto"):
            return ["flow", value]
        auto = isinstance(value, str) and value.startswith("auto ")
        limit = value[5:] if auto else value
        limit = _positive(limit, 10000, "Укажите ограничение Flow от 1 до 10 000 Мбит/с.")
        return ["flow", "auto", limit] if auto else ["flow", limit]
    if action in ("strategy", "pause", "resume"):
        if role != "edge":
            raise PanelError("Выходы настраиваются на сервере edge.")
        if action == "strategy":
            if value not in STRATEGIES:
                raise PanelError("Выберите стратегию маршрутизации из списка.")
            return ["egress", "strategy", value]
        count = len(cfg.get("egress_upstreams") or [])
        return ["egress", action, _positive(data.get("node"), count, "Проверьте номер выхода.")]
    raise PanelError("Неизвестная команда панели.")


_PROXY = re.compile(r"https://t\.me/proxy\?server=(?:[a-zA-Z0-9.\-]|%3A|%5B|%5D){1,759}"
                    r"&port=([1-9][0-9]{0,4})&secret=ee[0-9a-f]{32}(?:[0-9a-f]{2}){1,253}")
_WEB = re.compile(r"(https://t\.me/|tg://)webproxy\?server=[A-Za-z0-9.-]{1,253}"
                  r"(?:%2F[A-Za-z0-9_-]+)*&secret=(?:[0-9a-f]{32}|[a-zA-Z0-9_-]{23})")


def _links(output, name, second):
    found = {}
    for line in output.splitlines():
        # Require the CLI's explicit user label even when a single URL was returned.
        if line.startswith(name + ": "):
            url = line[len(name) + 2:]
            proxy = _PROXY.fullmatch(url)
            if not proxy or int(proxy[1]) > 65535:
                continue
            label = "FakeTLS"
        elif line.startswith(f"[{name}] "):
            url = line[len(name) + 3:]
            if not _WEB.fullmatch(url):
                continue
            label = "WEB через t.me" if url.startswith("https://") else "WEB в Telegram"
        else:
            continue
        found.setdefault(label, []).append(url)
    index = 1 if second else 0
    if not found or any(len(urls) != index + 1 for urls in found.values()):
        raise PanelError("Не удалось однозначно определить ссылку пользователя. Обновите список.")
    priority = ("WEB в Telegram", "FakeTLS", "WEB через t.me")
    return {"links": [{"label": label, "url": found[label][index]} for label in priority if label in found]}


def _public_check(root, domain):
    """Read an optional owner-supplied result. No outbound request from the panel."""
    if not domain or setup.is_ip_literal(domain):
        return None
    try:
        fd = os.open(root / "public-https.json", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 256:
                return None
            data = _object(os.read(fd, 257).decode("ascii"))
        finally:
            os.close(fd)
        if set(data) != {"checked_unix_ms", "status", "domain_sha256"}:
            return None
        if data["domain_sha256"] != hashlib.sha256(domain.lower().encode("ascii")).hexdigest():
            return None
        at, status = data["checked_unix_ms"], data["status"]
        if type(at) is not int or not 0 < at <= int(time.time() * 1000) + 30000:
            return None
        if status not in ("ok", "redirect", "http_error", "dns_error", "tls_error", "network_error", "timeout"):
            return None
        return {"checked_unix_ms": at, "status": status}
    except (OSError, ValueError):
        return None


def _doctor(report):
    checks = []

    def add(label, ok, detail):
        checks.append({"label": label, "ok": ok, "detail": detail})

    def timeout(label):
        # Compose returned no measurement. This is not a failed connection.
        checks.append({"label": label, "ok": False, "skipped": True,
                       "detail": "Docker Compose не ответил вовремя. Повторите проверку."})

    if "error" in report:
        error = report["error"]
        if error == "compose_timeout":
            timeout("Контейнер")
        elif error == "container_stopped":
            add("Контейнер", False, "Прокси остановлен. Запустите контейнер и повторите проверку.")
        else:
            add("Диагностика", False, "Проверьте установку и доступ к Docker Compose.")
        return checks
    if report.get("stats_error") == "compose_timeout":
        timeout("Статистика")
    elif setup.valid_count(report.get("stats_stale_ms")):
        add("Статистика", False, "Данные устарели. Проверьте запись статистики.")
    https = _bool(report.get("https"))
    if https is not None:
        add("Локальный HTTPS", https, "Сервер ответил" if https else "Проверьте сертификат и домен SNI.")
    days = report.get("certificate_days")
    if type(days) is int and -100000 <= days <= 100000:
        add("Сертификат HTTPS", days >= 14, f"Осталось дней — {days}. Обновите сертификат." if days < 14
            else f"Ещё {days} дн.")
    dcs = report.get("dcs")
    if isinstance(dcs, dict):
        for dc in ("1", "2", "3", "4", "5"):
            item = dcs.get(dc)
            if not isinstance(item, dict) or type(item.get("ok")) is not bool:
                continue
            if not item["ok"] and item.get("error") == "compose_timeout":
                timeout(f"Telegram DC {dc}")
                continue
            rtt = item.get("rtt_ms")
            detail = f"Ответ за {rtt} мс" if setup.valid_count(rtt) else "Получен ответ"
            add(f"Telegram DC {dc}", item["ok"], detail if item["ok"] else "Не удалось подключиться через прокси.")
    if not checks:
        raise PanelError("Диагностика не вернула результатов. Проверьте Docker Compose.")
    return checks


class Installation:
    def __init__(self, root: Path):
        self.root = root
        self._version = None
        self._next_lookup = 0.0
        self._version_lock = threading.Lock()
        self._revision_key = secrets.token_bytes(32)

    def _config(self):
        try:
            saved = setup.load_existing_defaults(self.root)
            cfg = saved.get("config")
            if not isinstance(cfg, dict) or not cfg or not (self.root / "compose.yaml").is_file() or not (self.root / ".env").is_file():
                raise PanelError("Установка не найдена. Проверьте каталог mtevilctl.")
            role = cfg.get("role", "direct")
            if role not in ("edge", "direct", "egress") or not isinstance(cfg.get("egress_upstreams", []), list):
                raise PanelError("Проверьте роль сервера и список выходов в конфигурации.")
            if role == "direct" and cfg.get("egress_upstreams"):
                role = "edge"
            project = saved.get("MTEVIL_PROJECT") or f"mtevil-{role}"
            if not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project):
                raise PanelError("Проверьте имя проекта Docker Compose.")
            host = saved.get("MTEVIL_PUBLIC_HOST")
            if saved.get("webproxy"):
                tp = saved.get("tproxy_config", {})
                host = tp.get("public_hostname") or saved.get("MTEVIL_WEBPROXY_HOST")
            return role, cfg, setup.compose_cmd(self.root, project), _host(host)
        except (OSError, ValueError):
            raise PanelError("Не удалось прочитать конфигурацию установки.") from None

    def _revision(self, base, service, cfg, stats, view):
        issued = stats.get("started_unix_ms")
        generation = stats.get("access_generation")
        checked = stats.get("access_checked_unix_ms")
        policy = stats.get("policy_revision")
        if (view["stale"] or not view["running"] or not view["users_supported"]
                or not view["policy_synced"] or view["access_reload_failed"] or view["policy_reload_failed"]
                or not all(setup.valid_count(i) and i for i in (issued, generation, checked))
                or not setup.valid_count(policy)):
            return None
        try:
            stamps = _file_stamps(base, service, cfg, view, policy, checked)
        except PanelError:
            return None
        if stamps is None:
            return None
        # Only a per-session MAC crosses the HTTP boundary. Even two nodes
        # sharing a hostname can differ by a private path or by position.
        identity = [issued, generation, policy, service, base, cfg, stamps, view["public_host"],
                    [(u["name"], u["primary"]) for u in view["users"]]]
        payload = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
        return hmac.digest(self._revision_key, payload, "sha256").hex()

    def _read(self, role, cfg, base, public_host, *, logs):
        try:
            service = setup.compose_service(base)
        except (OSError, ValueError):
            raise PanelError("Не удалось прочитать описание контейнера.") from None
        running, stats = _read_runtime(base, service)
        if stats.get("role", role) != role:
            stats = {}
        value = _snapshot(role, cfg, running, stats, _policy(base, service, stats))
        value["public_host"] = public_host
        value["users_supported"] = (isinstance(stats.get("users"), list)
                                    and len(value["users"]) == len(stats["users"]))
        value["revision"] = self._revision(base, service, cfg, stats, value)
        if not logs:
            return value
        value.update(available_version=self._version, events=[], public_check=_public_check(self.root, public_host))
        try:
            log = _run(base + ["logs", "--no-color", "--no-log-prefix", "--tail", "80", service], logs=True)
            if not log.returncode:
                value["events"] = _events(log.stdout)
        except PanelError:
            pass  # An unavailable log driver must not hide working statistics.
        return value

    def snapshot(self) -> dict:
        return self._read(*self._config(), logs=True)

    def _lookup_version(self):
        # Anonymous, fixed URL. Neither credentials nor installation details
        # are sent. Failed lookups are rate limited just like successful ones.
        with self._version_lock:
            if time.monotonic() < self._next_lookup:
                return
            self._next_lookup = time.monotonic() + 3600
        try:
            latest = setup.select_latest_release(setup.fetch_json_url(RELEASES))
            self._version = _tag(latest)
        except (OSError, ValueError, RuntimeError, TypeError, HTTPException):
            pass

    def perform(self, data: dict) -> dict:
        if not isinstance(data, dict):
            raise PanelError("Ожидалась команда панели.")
        if data.get("action") == "doctor":
            role, cfg, _, _ = self._config()
            proc = _run([sys.executable, "-I", str(SETUP), "--dir", str(self.root),
                         *_arguments(data, role, cfg)], timeout=45)
            report = _object(proc.stdout)
            checks = _doctor(report)
            # Keep partial diagnostics within the HTTPS gateway deadline.
            if "error" not in report and not any(check.get("skipped") for check in checks):
                self._lookup_version()
            return {"checks": checks, "available_version": self._version}
        try:
            with setup._traffic_lock(self.root) as fd:
                return self._perform_locked(data, fd)
        except (RuntimeError, ValueError, OSError):
            raise PanelError("Не удалось получить блокировку установки. Повторите после завершения другой команды.") from None

    def _perform_locked(self, data, fd):
        role, cfg, base, public_host = self._config()
        argv = _arguments(data, role, cfg)
        revision = data.get("revision")
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{64}", revision):
            raise PanelError("Нет подтверждённых данных. Обновите страницу и откройте действие заново.")
        current = self._read(role, cfg, base, public_host, logs=False)
        if not current["revision"] or not hmac.compare_digest(current["revision"], revision):
            raise PanelError("Настройки изменились или данные устарели. Обновите страницу и откройте действие заново.")
        if data["action"] == "remove" and not cfg.get("secret_file") and len(current["users"]) == 1:
            raise PanelError("Это последний ключ. Перевыпустите его или добавьте нового пользователя, иначе прокси не запустится после перезагрузки.")
        if data["action"] in ("remove", "rotate", "weight", "link"):
            if not any(u["name"] == data["name"] and u["primary"] == data.get("primary", False)
                       for u in current["users"]):
                raise PanelError("Пользователь не найден. Обновите список.")
        proc = _run([sys.executable, "-I", str(SETUP), "--dir", str(self.root), *argv],
                    timeout=45, lock_fd=fd)
        if proc.returncode:
            if argv[0] == "egress" and argv[1] == "pause":
                raise PanelError("Не удалось приостановить выход. Оставьте хотя бы один работающий выход.")
            if argv[0] == "user":
                raise PanelError("Изменение не подтверждено. Обновите список пользователей и проверьте имя.")
            raise PanelError("Команда не выполнена. Проверьте состояние прокси и повторите попытку.")
        if argv[0] == "link":
            return _links(proc.stdout, data["name"], "--all" in argv and bool(cfg.get("secret_file")))
        return {"ok": True}
