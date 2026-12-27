"""An opt-in HTTPS terminator. Only Caddy faces the public network."""
from __future__ import annotations

import contextlib
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time

import panel_auth
import setup

IMAGE = "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
DIRECTORY = ".panel-https"
LABEL = "org.mtevil.panel"
DEFAULT_PORT = 8443
SOCKET = "panel.sock"


class SetupError(Exception):
    pass


def target(value, kind):
    if not isinstance(value, str) or not value or len(value) > 253 or any(c.isspace() for c in value):
        raise SetupError("Введите адрес без пробелов.")
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            raise SetupError("Укажите один публичный IP без порта и скобок.") from None
        if ("%" in value or ip.is_multicast or not ip.is_global or ip.is_reserved
                or (ip.version == 6 and (ip.packed[0] >> 5 != 1
                    or ip.sixtofour is not None or ip.teredo is not None))):
            raise SetupError("Для сертификата нужен публичный IP. Для локальной сети выберите SSH.")
        return str(ip)
    if kind == "domain":
        try:
            host = setup.validate_webproxy_hostname(value)
        except ValueError:
            raise SetupError("Укажите полное имя сайта без схемы, пути и порта.") from None
        if (not re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]+", host.rsplit(".", 1)[-1]) or
                host.endswith((".localhost", ".local", ".internal", ".invalid", ".test", ".example", ".onion", ".arpa"))):
            raise SetupError("Укажите публичное DNS-имя для сертификата.")
        return host
    raise SetupError("Неизвестный режим доступа. Повторите mtevilctl panel setup.")


def port_number(value):
    if (type(value) is not int or (value != 443 and not 1024 <= value <= 65535)
            or value == 8787):
        raise SetupError("Выберите 443 или порт от 1024 до 65535, кроме 8787.")
    return value


def authority(cfg):
    name = target(cfg["host"], cfg["kind"])
    host = f"[{name}]" if ":" in name else name
    port = port_number(cfg["port"])
    return host if port == 443 else f"{host}:{port}"


def caddyfile(cfg):
    host = target(cfg["host"], cfg["kind"])
    ip = cfg["kind"] == "ip"
    default = "default_sni " + host if ip else ""
    profile = "profile shortlived" if ip else ""
    site = f"[{host}]" if ":" in host else host
    return f"""{{
    admin off
    persist_config off
    auto_https disable_redirects
    http_port 8080
    {default}
    log {{
        output discard
    }}
    servers {{
        protocols h1 h2
        max_header_size 16KB
        timeouts {{
            read_header 5s
            read_body 8s
            write 60s
            idle 30s
        }}
    }}
}}

https://{site}:8443 {{
    tls {{
        issuer acme {{
            dir https://acme-v02.api.letsencrypt.org/directory
            {profile}
            disable_tlsalpn_challenge
        }}
    }}
    header -Server
    request_body {{
        max_size 4096
    }}
    handle /_panel_health {{
        respond "{cfg['id']}" 200
    }}
    handle {{
        reverse_proxy unix//run/mtevil/{SOCKET} {{
            header_up Host {{hostport}}
            header_up -Forwarded
            header_up -X-Forwarded-*
            header_up -X-Real-IP
            transport http {{
                dial_timeout 2s
                response_header_timeout 55s
            }}
        }}
    }}
    handle_errors 413 {{
        respond "Request too large." 413
    }}
    handle_errors {{
        respond "Panel unavailable. Run mtevilctl panel on the server." 502
    }}
}}
"""


def private_folder(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise SetupError("Небезопасный каталог панели. Проверьте владельца и права 0700.")


@contextlib.contextmanager
def locked(directory):
    private_folder(directory)
    with contextlib.closing(os.fdopen(os.open(directory / "lock", os.O_WRONLY | os.O_CREAT |
                                               os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "wb")) as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError("Панель уже открыта. Завершите её через Ctrl+C и повторите команду.") from None
        yield


def load(directory):
    path = directory / "access.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_size > 2048 or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise SetupError("Проверьте владельца и права 0600 файла .panel-https/access.json.")
    try:
        cfg = json.loads(path.read_bytes())
        if (not isinstance(cfg, dict) or set(cfg) != {"host", "kind", "port", "id", "daemon"}
                or not isinstance(cfg["daemon"], str) or not re.fullmatch("[a-zA-Z0-9:-]{1,128}", cfg["daemon"])
                or not isinstance(cfg["id"], str) or not re.fullmatch("[0-9a-f]{32}", cfg["id"])
                or target(cfg["host"], cfg["kind"]) != cfg["host"]):
            raise ValueError()
        authority(cfg)
        return cfg
    except (ValueError, KeyError, TypeError, RecursionError):
        raise SetupError("Настройки HTTPS повреждены. Проверьте .panel-https/access.json или используйте panel ssh.") from None


def docker(*args, timeout=20):
    try:
        proc = subprocess.run(["docker", *args], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=timeout, errors="replace")
    except (OSError, subprocess.SubprocessError):
        raise SetupError("Docker не ответил вовремя. Проверьте docker info и повторите команду.") from None
    if proc.returncode:
        if "port is already allocated" in proc.stderr or "address already in use" in proc.stderr:
            raise SetupError("Порт занят. Проверьте TCP 80 и выбранный порт панели. Другие службы не остановлены.")
        raise SetupError("Docker не выполнил команду. Проверьте docker info и доступность образа Caddy.")
    return proc.stdout.strip()


def name_for(cfg):
    return "mtevil-panel-" + cfg["id"]


def local_daemon(cfg):
    endpoint = os.environ.get("DOCKER_HOST")
    if not endpoint or os.environ.get("DOCKER_CONTEXT"):
        endpoint = docker("context", "inspect", "--format", '{{(index .Endpoints "docker").Host}}')
    if not endpoint.startswith("unix:///"):
        raise SetupError("Панели нужен локальный Docker. Проверьте docker context show и DOCKER_HOST.")
    daemon = docker("info", "--format", "{{.ID}}")
    if not re.fullmatch("[a-zA-Z0-9:-]{1,128}", daemon) or cfg.get("daemon", daemon) != daemon:
        raise SetupError("Сменился сервер Docker. Верните исходный контекст или используйте panel ssh.")
    cfg["daemon"] = daemon


def find_owned(cfg):
    local_daemon(cfg)
    name = name_for(cfg)
    lines = docker("ps", "-a", "--no-trunc", "--filter", f"name=^/{name}$",
                   "--format", '{{.ID}} {{.Names}} {{.Label "' + LABEL + '"}} {{.State}}')
    if not lines:
        return None
    fields = lines.split()
    if (len(fields) != 4 or fields[1:3] != [name, cfg["id"]]
            or not re.fullmatch("[a-f0-9]{64}", fields[0])):
        raise SetupError("Имя контейнера занято. Проверьте список docker ps -a. Чужой контейнер сохранён.")
    return fields[0], fields[3]


def current_image(cid):
    if docker("inspect", "--format", "{{.Config.Image}}", cid) != IMAGE:
        raise SetupError("Изменился образ шлюза. Выполните mtevilctl panel disable и panel setup заново.")


def check_ports(cfg):
    for port in (80, cfg["port"]):
        try:
            # A non-root owner need not be allowed to bind TCP 80 on the host.
            with socket.socket() as test:
                test.bind(("0.0.0.0", port))
        except PermissionError:
            continue
        except OSError:
            raise SetupError(f"TCP {port} занят. Нужен свободный порт. Другие службы не остановлены.") from None


def command(directory, cfg, uid):
    return ["run", "--detach", "--name", name_for(cfg), "--label", f"{LABEL}={cfg['id']}",
            "--restart", "unless-stopped", "--read-only", "--security-opt", "no-new-privileges",
            "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--user", uid,
            "--pids-limit", "128", "--memory", "192m", "--cpus", "1",
            "--log-driver", "none", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m",
            "--tmpfs", "/config:rw,noexec,nosuid,size=4m,mode=1777",
            "--mount", f"type=bind,src={directory / 'run'},dst=/run/mtevil,readonly",
            "--mount", f"type=bind,src={directory / 'data'},dst=/data",
            "--mount", f"type=bind,src={directory / 'Caddyfile'},dst=/etc/caddy/Caddyfile,readonly",
            "-p", "80:8080/tcp", "-p", f"{port_number(cfg['port'])}:8443/tcp",
            IMAGE, "caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]


def socket_path(directory):
    path = directory / "run" / SOCKET
    if len(os.fsencode(path)) >= 100:
        raise SetupError("Для сокета нужен путь короче 100 байт. Укоротите путь установки или выберите panel ssh.")
    return path


def ensure_gateway(directory, cfg):
    if any(c in str(directory) for c in (",", '"', "\n", "\r")):
        raise SetupError("В пути установки запятая, кавычки или перенос строки. Используйте panel ssh.")
    socket_path(directory)
    content = caddyfile(cfg).encode()
    existing = find_owned(cfg)
    if existing is not None:
        cid, state = existing
        current_image(cid)
        path = directory / "Caddyfile"
        if path.is_symlink() or not path.is_file() or path.read_bytes() != content:
            raise SetupError("Настройки шлюза изменились. Выполните panel disable и panel setup заново.")
        if state != "running":
            check_ports(cfg)
            docker("start", cid)
        return
    check_ports(cfg)
    for name in ("run", "data"):
        private_folder(directory / name)
    rootless = "name=rootless" in docker("info", "--format", "{{json .SecurityOptions}}")
    uid = "0:0" if rootless else f"{os.geteuid()}:{os.getegid()}"
    setup.replace_config(directory / "Caddyfile", content)
    # Persist ownership first. Even a failed or interrupted docker run can
    # leave a stopped container which the owner should be able to remove.
    if not (directory / "access.json").exists():
        setup.replace_config(directory / "access.json", json.dumps(cfg).encode())
    docker(*command(directory, cfg, uid), timeout=180)


def checked_get(cfg, address, path, expected, pinned=None):
    context = ssl.create_default_context()
    context.hostname_checks_common_name = False
    with socket.create_connection((address, cfg["port"]), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname=cfg["host"]) as tls:
            der = tls.getpeercert(binary_form=True)
            if pinned is not None and der != pinned:
                raise SetupError("У адреса другой сертификат. Проверьте DNS и отключите CDN для панели.")
            request = f"GET {path} HTTP/1.1\r\nHost: {authority(cfg)}\r\nConnection: close\r\n\r\n"
            tls.sendall(request.encode("ascii"))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if response.status != 200 or response.read(len(expected) + 1) != expected:
                    raise SetupError("Не получен ответ панели. Проверьте адрес, порт и доступ Caddy к сокету.")
            return ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]), der


def certificate(cfg):
    return checked_get(cfg, "127.0.0.1", "/_panel_health", cfg["id"].encode())[0]


def public_addresses(cfg):
    if cfg["kind"] == "ip":
        return [target(cfg["host"], "ip")]
    answers = socket.getaddrinfo(cfg["host"] + ".", cfg["port"], type=socket.SOCK_STREAM)
    addresses = {target(entry[4][0], "ip") for entry in answers}
    if not 1 <= len(addresses) <= 8:
        raise SetupError("Проверьте записи A и AAAA. Панели нужен выделенный адрес без CDN.")
    return sorted(addresses)


def verify_public(cfg, server, panel):
    # Do not mint a bearer URL before checking the actual route to this socket.
    # Never send credentials, follow redirects or trust a second certificate.
    worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    worker.start()
    try:
        html = panel.ASSETS["/"][1]
        _, local = checked_get(cfg, "127.0.0.1", "/", html)
        for address in public_addresses(cfg):
            checked_get(cfg, address, "/", html, pinned=local)
    except (OSError, http.client.HTTPException, KeyError, ValueError):
        raise SetupError("Сервер не смог открыть свой публичный адрес. Проверьте DNS, порты и NAT. "
                         "Запасной вход через mtevilctl panel ssh.") from None
    finally:
        server.shutdown()
        worker.join()


def wait_tls(cfg, timeout=90):
    deadline = time.monotonic() + timeout
    while True:
        try:
            until = certificate(cfg)
            if until - time.time() <= 300:
                raise SetupError("Сертификат скоро истекает. Проверьте TCP 80 и автоматическое продление.")
            print("Сертификат HTTPS действителен до " + time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(until)))
            if until - time.time() < 24 * 3600:
                print("До окончания меньше суток. Проверьте DNS и доступность TCP 80 для продления.")
            return
        except (OSError, http.client.HTTPException, KeyError, ValueError):
            if time.monotonic() >= deadline:
                raise SetupError("Доверенный сертификат пока не получен. Проверьте IP, DNS, порты и часы. "
                                 "Повторите mtevilctl panel status. Для входа по SSH используйте mtevilctl panel ssh.") from None
            time.sleep(2)


def prompt(root):
    print("\nКак открывать панель владельца?")
    print("  1. Только через SSH, без публичного порта (по умолчанию)")
    print("  2. HTTPS по публичному IP")
    print("  3. HTTPS по домену")
    choice = input("Выберите 1–3 или нажмите Enter для SSH: ").strip()
    if choice in ("", "1"):
        return None
    if choice not in ("2", "3"):
        raise SetupError("Неизвестный вариант. Повторите mtevilctl panel setup.")
    kind = "ip" if choice == "2" else "domain"
    print("Для выпуска и продления сертификата оставьте TCP 80 свободным и открытым снаружи.")
    print("Выберите отдельный порт панели. Порт прокси и правила сетевого экрана мы не меняем.")
    saved = setup.load_existing_defaults(root)
    if kind == "ip":
        value = str(saved.get("MTEVIL_PUBLIC_HOST") or "")
        try:
            default = target(value, kind)
        except SetupError:
            default = ""
        label = f"Публичный IP сервера [{default}]" if default else "Публичный IP сервера"
        host = target(input(label + ": ").strip() or default, kind)
    else:
        print("Используйте выделенное имя без CDN. Проверьте записи A и AAAA у регистратора.")
        host = target(input("Домен панели (например, panel.example.org): ").strip(), kind)
    raw = input(f"Порт HTTPS [{DEFAULT_PORT}]: ").strip() or str(DEFAULT_PORT)
    if not re.fullmatch(r"[1-9][0-9]{0,4}", raw):
        raise SetupError("Нужен номер порта без пробелов и знаков.")
    port = port_number(int(raw))
    if (str(port) in (str(saved.get("MTEVIL_PORT")), str(saved.get("MTEVIL_PUBLIC_PORT")))
            or "80" in (str(saved.get("MTEVIL_PORT")), str(saved.get("MTEVIL_PUBLIC_PORT")))
            or saved.get("managed_caddy")):
        raise SetupError("Порт нужен прокси или встроенному веб-серверу. Используйте SSH или другой свободный порт.")
    cfg = {"kind": kind, "host": host, "port": port, "id": secrets.token_hex(16)}
    print(f"Панель по адресу https://{authority(cfg)}. Caddy займёт TCP 80 и {port}.")
    print("Адрес передаётся в Let's Encrypt и станет публичным в журналах сертификатов.")
    print("Caddy остаётся запущенным для продления. Для входа по паролю и 2FA выполните mtevilctl panel auth.")
    if not setup.ask_yes_no("Открыть HTTPS и запросить сертификат?", default=False):
        return None
    return cfg


def disable(directory, cfg):
    existing = find_owned(cfg)
    if existing is not None:
        docker("rm", "--force", existing[0])
    (directory / "access.json").unlink()
    print("Публичный вход отключён. Сертификаты сохранены. Для входа используйте mtevilctl panel.")


def open_session(directory, cfg, root, panel, *, require_accounts=False):
    accounts = panel_auth.Accounts(directory) if require_accounts or panel_auth.required(directory) else None
    if accounts is None and not sys.stdout.isatty():
        raise SetupError("Откройте панель в терминале. Одноразовую ссылку нельзя записывать в журнал.")
    path = socket_path(directory)
    private_folder(path.parent)
    if path.is_symlink() or (path.exists() and not path.is_socket()):
        raise SetupError("Проверьте содержимое закрытого каталога .panel-https/run.")
    path.unlink(missing_ok=True)
    with panel.PublicServer(panel.Installation(root), path, authority(cfg), credentials=accounts) as server:
        try:
            server.checking = True
            verify_public(cfg, server, panel)
            server.checking = False
            if accounts is not None:
                print("Вход по логину, паролю и 2FA доступен. Для остановки нажмите Ctrl+C.", flush=True)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
                return 0
            return panel.serve_public(server)
        finally:
            path.unlink(missing_ok=True)


def instructions(directory):
    if panel_auth.required(directory):
        print("Настроены учётные записи и 2FA. Запуск панели — mtevilctl panel serve.")
    else:
        print("Для одноразовой ссылки выполните mtevilctl panel.")
        print("Для входа по логину, паролю и 2FA выполните mtevilctl panel auth.")


def control(root, action, panel):
    directory = root / DIRECTORY
    if action == "ssh" or (not action and not directory.exists() and not directory.is_symlink()):
        return panel.main(root)
    if action in ("setup", "install") and not sys.stdin.isatty():
        raise SetupError("Для настройки HTTPS нужен интерактивный терминал. Выполните mtevilctl panel setup.")
    # Status does not modify the installation and must work during a long-lived session.
    if action == "status":
        if directory.exists() or directory.is_symlink():
            private_folder(directory)
        cfg = load(directory)
        if not cfg:
            print("Публичный вход выключен. Для настройки выполните mtevilctl panel setup.")
            return 0
        print(f"Адрес панели https://{authority(cfg)}")
        existing = find_owned(cfg)
        if not existing or existing[1] != "running":
            raise SetupError("Шлюз остановлен. Для запуска выполните mtevilctl panel.")
        current_image(existing[0])
        wait_tls(cfg, timeout=0)
        print("Шлюз отвечает.")
        instructions(directory)
        return 0
    with locked(directory):
        cfg = load(directory)
        if action in ("setup", "install"):
            if cfg:
                print("Проверяем сохранённые настройки. Для смены адреса выполните mtevilctl panel disable.")
            else:
                cfg = prompt(root)
            if not cfg:
                print("Панель доступна только через SSH. Для запуска выполните mtevilctl panel.")
                return 0
        if not cfg:
            if action in ("auth", "serve"):
                raise SetupError("Для учётных записей нужен HTTPS. Сначала выполните mtevilctl panel setup.")
            if action:
                print("Публичный вход выключен. Для настройки выполните mtevilctl panel setup.")
                return 0
        elif action == "disable":
            disable(directory, cfg)
            return 0
        elif action == "auth":
            panel_auth.configure(directory)
            instructions(directory)
            return 0
        else:
            require_accounts = panel_auth.required(directory)
            if action == "serve" and not require_accounts:
                raise SetupError("Сначала настройте администратора через mtevilctl panel auth.")
            if not action and not sys.stdout.isatty() and not require_accounts:
                raise SetupError("Запустите mtevilctl panel в терминале без перенаправления вывода.")
            print(f"Адрес панели https://{authority(cfg)}")
            ensure_gateway(directory, cfg)
            print("Проверяем сертификат. Первый выпуск может занять до 90 секунд.", flush=True)
            wait_tls(cfg)
            if action in ("setup", "install"):
                print("HTTPS настроен.")
                instructions(directory)
                return 0
            if not require_accounts:
                print("Проверяем доступ по публичному адресу. Откройте полную ссылку в течение пяти минут.")
                print("Не пересылайте её. Оставьте команду работать. Для завершения сеанса нажмите Ctrl+C.")
            return open_session(directory, cfg, root, panel, require_accounts=require_accounts)
    return panel.main(root)


def run(root, action, panel):
    try:
        return control(root, action, panel)
    except (SetupError, panel_auth.Invalid) as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, RuntimeError, ValueError):
        print("Не удалось открыть панель. Проверьте место на диске и права на .panel-https.", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("Остановлено. Состояние HTTPS можно проверить командой mtevilctl panel status.", file=sys.stderr)
    return 1
