"""Encrypted owner backups for standard Docker Compose installations.

Only validated data crosses the boundary. Never execute, extract or load a
Compose file, Dockerfile, image reference or helper supplied by an archive.
"""
import base64
import contextlib
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import warnings

import setup


MAX_FILE = 256 * 1024
MAX_CLEAR = 4 * 1024 * 1024
MAX_ARCHIVE = MAX_CLEAR + 65536
STATE = ("proxy-secret", "users.json", "allowed-sni.txt", "traffic-policy.json",
         "egress-token", "ad-tag", "tproxy-token.key", "tproxy-profiles.json")
FIELDS = {"format", "version", "config", "env", "network_host", "state", "tproxy", "cluster"}
ENV = {"MTEVIL_BIND", "MTEVIL_PORT", "MTEVIL_PUBLIC_HOST", "MTEVIL_PUBLIC_PORT",
       "MTEVIL_SHARED_443", "MTEVIL_EGRESS_DOMAIN", "MTEVIL_WEBPROXY", "MTEVIL_MANAGED_CADDY",
       "MTEVIL_WEBPROXY_CDN", "MTEVIL_WEBPROXY_HOST", "MTEVIL_WEBPROXY_BASE_PATH",
       "MTEVIL_WEBPROXY_CARRIER", "MTEVIL_TPROXY_LISTEN", "MTEVIL_TPROXY_ADMIN"}
LOCKS = (".traffic.lock", ".sni.lock", ".cluster.lock")
TOOLS = {"setup.py", "mtevilctl", "panel.pyz", "backup.py", "__pycache__", *LOCKS}
OFFICIAL = "ghcr.io/rsnest/mtevil:"


class BackupError(Exception):
    """Only fixed operator messages, never a path, data or subprocess output."""


def _require(condition):
    if not condition:
        raise BackupError("Некорректная или неподдерживаемая конфигурация резервной копии.")


def _password(confirm: bool) -> bytes:
    number = os.environ.get("MTEVIL_BACKUP_PASSPHRASE_FD")
    if number is not None:
        fd = int(number)
        _require(fd >= 3)
        with os.fdopen(os.dup(fd), "rb") as stream:
            value = stream.readline(1026).removesuffix(b"\n")
    else:
        with warnings.catch_warnings():
            # Never let getpass fall back to echoing input.
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass("Пароль резервной копии: ").encode()
            if confirm and value != getpass.getpass("Повторите пароль: ").encode():
                raise BackupError("Пароли не совпадают.")
    if len(value) > 1024 or len(value.decode()) < 12 or any(c in value for c in (b"\x00", b"\n", b"\r")):
        raise BackupError("Используйте длинный пароль от 12 символов без переноса строки.")
    return value


def _gpg(data: bytes, password: bytes, *, decrypt=False) -> bytes:
    """One password-only, authenticated GnuPG message. No keyring, agent or plaintext file."""
    _require(len(data) <= (MAX_ARCHIVE if decrypt else MAX_CLEAR))
    # A private home ignores personal agents, keys, options and trust settings.
    # An explicit S2K count keeps encryption independent of gpg-agent.
    with tempfile.TemporaryDirectory(prefix="mtevil-gpg-") as home, open(os.devnull, "wb") as log:
        r, w = os.pipe()
        with os.fdopen(r, "rb") as read_end:
            with os.fdopen(w, "wb") as write_end:
                write_end.write(password + b"\n")
            args = ["gpg", "--no-options", "--homedir", home, "--batch", "--no-autostart",
                    "--no-tty", "--no-symkey-cache", "--pinentry-mode", "loopback",
                    "--passphrase-fd", str(read_end.fileno()), "--logger-fd", str(log.fileno()),
                    "--status-fd", "2", "--output", "-", "--max-output", str(MAX_CLEAR)]
            if decrypt:
                args += ["--decrypt"]
            else:
                args += ["--symmetric", "--cipher-algo", "AES256", "--compress-algo", "none",
                         "--s2k-count", "65011712"]
            try:
                result = subprocess.run(args, input=data, capture_output=True, timeout=30,
                                        pass_fds=(read_end.fileno(), log.fileno()))
            except FileNotFoundError:
                raise BackupError("Для резервных копий установите GnuPG (gpg).") from None
    status = result.stderr.splitlines()
    markers = (b"BEGIN_DECRYPTION", b"DECRYPTION_OKAY", b"GOODMDC", b"END_DECRYPTION") if decrypt else (
        b"END_ENCRYPTION",)
    if (result.returncode or not result.stdout
            or any(status.count(b"[GNUPG:] " + key) != 1 for key in markers)):
        raise BackupError("Не удалось проверить пароль или целостность копии." if decrypt
                          else "GnuPG не смог зашифровать копию.")
    _require(len(result.stdout) <= (MAX_CLEAR if decrypt else MAX_ARCHIVE))
    return result.stdout


def _read(path: Path, limit=MAX_FILE) -> bytes:
    # O_NONBLOCK prevents a FIFO or a device from stalling the operation.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit)
        contents = stream.read(limit + 1)
        _require(len(contents) == info.st_size)
        return contents


def _write_archive(archive: Path, data: bytes):
    # Publish only a complete encrypted file, with no overwrite race.
    with tempfile.NamedTemporaryFile(dir=archive.parent, prefix=".backup-") as candidate:
        candidate.write(data)
        candidate.flush()
        os.fsync(candidate.fileno())
        os.link(candidate.name, archive)
    setup._sync_directory(archive.parent)


def _json(raw: bytes):
    def unique(pairs):
        obj = dict(pairs)
        _require(len(obj) == len(pairs))
        return obj

    def invalid(_value):
        raise ValueError

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)


def _docker(args, data=None, *, timeout=120):
    # A failed Docker command may echo credentials or raw configuration.
    # Compose gives ambient variables priority over the restored .env.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("MTEVIL_", "MTVEIL_", "COMPOSE_"))}
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=env, timeout=timeout)
    if result.returncode:
        raise BackupError("Операция Docker не удалась. Проверьте образ, тома и состояние Docker.")
    return result.stdout


# Transfer only fixed file names via positional arguments. The right side
# never sees the archive as shell source. Base64 preserves binary token keys.
_READ_STATE = """
cd /var/lib/mtevil
for file do
    test ! -L "$file"
    if test ! -e "$file"; then
        echo -
        continue
    fi
    test -f "$file"
    size=$(wc -c < "$file")
    test "$size" -le 262144
    printf '%s:' "$size"
    head -c 262145 "$file" | base64 -w 0
    echo
done
"""
_WRITE_STATE = """
cd /var/lib/mtevil
umask 077
set -C
for file do
    IFS= read -r value
    if test "$value" = -; then continue; fi
    test ! -L "$file"
    test ! -e "$file"
    printf '%s' "$value" | base64 -d > "$file"
done
"""


def _read_state(project, image):
    _require(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", project))
    volume = project + "_state"
    # A missing volume must never silently become a new empty volume.
    actual = _docker(["docker", "volume", "inspect", "--format", "{{.Name}}", volume])
    _require(actual.strip() == volume.encode())
    output = _docker(["docker", "run", "--rm", "--pull=never", "--network", "none",
                      "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                      "--user", "10001:10001", "--mount",
                      f"type=volume,source={volume},target=/var/lib/mtevil,readonly",
                      "--entrypoint", "/bin/sh", image, "-ec", _READ_STATE, "backup", *STATE])
    rows = output.decode("ascii").splitlines()
    _require(len(rows) == len(STATE))
    files = {}
    for key, row in zip(STATE, rows):
        if row != "-":
            length, encoded = row.split(":", 1)
            _require(len(base64.b64decode(encoded, validate=True)) == int(length) <= MAX_FILE)
            files[key] = encoded
    return files


def _credentials(files: dict, cfg: dict):
    paths = {"secret_file": "/var/lib/mtevil/proxy-secret", "users_file": "/var/lib/mtevil/users.json",
             "egress_token_file": "/var/lib/mtevil/egress-token", "replay_file": "/var/lib/mtevil-replay/replay.bin"}
    for key, value in cfg.items():
        if key.endswith(("_file", "_dir")) and value is not None:
            _require(key in paths and value == paths[key])
            # Config::secrets permits the named file to be absent on a
            # primary-only installation until the first user is created.
            if key != "replay_file" and not (key == "users_file" and cfg.get("secret_file")):
                _require(Path(value).name in files)
    me = cfg.get("me", {})
    _require(me.get("ad_tag_file") in (None, "/var/lib/mtevil/ad-tag"))
    _require(me.get("cache_dir") in (None, "/var/lib/mtevil-replay/me-cache"))
    if cfg.get("role") in ("edge", "egress"):
        _require(cfg.get("egress_token_file"))
    if cfg.get("role") != "egress":
        _require(cfg.get("secret_file") or cfg.get("users_file"))
        setup.validate_sni(cfg["sni"])
    for key in ("proxy-secret", "egress-token", "ad-tag"):
        if key in files and (key != "ad-tag" or files[key].strip()):
            _require(re.fullmatch(rb"[0-9a-fA-F]{32}", files[key].strip()))
    for name in re.split(r"[,\r\n]", files.get("allowed-sni.txt", b"").decode()):
        if name.strip():
            setup.validate_sni(name.strip())
    users = _json(files.get("users.json", b"{}"))
    _require(isinstance(users, dict))
    secret = files.get("proxy-secret", b"").decode().strip() if cfg.get("secret_file") else ""
    seen = {secret.lower()}
    for name, value in users.items():
        _require(re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name) and isinstance(value, str))
        _require(re.fullmatch(r"[A-Fa-f0-9]{32}", value.strip()) and value.strip().lower() not in seen)
        seen.add(value.strip().lower())
    if cfg.get("role") != "egress":
        _require(secret or (cfg.get("users_file") and users))
    return secret, users


def _policy(raw, cfg):
    policy = _json(raw)
    _require(isinstance(policy, dict) and set(policy) <=
             {"revision", "ceiling", "adaptive", "weights", "strategy", "paused", "diagnostics"})
    revision = policy.get("revision")
    ceiling = policy.get("ceiling", 0)
    _require(type(revision) is int and 0 < revision < 2**64)
    _require(type(ceiling) is int and 0 <= ceiling <= 10000)
    _require(type(policy.get("adaptive", False)) is bool and (not policy.get("adaptive") or ceiling))
    _require(type(policy.get("diagnostics", False)) is bool)
    _require(policy.get("strategy") in (None, "smart", "round-robin", "ordered"))
    for name, weight in policy.get("weights", {}).items():
        _require(1 <= len(name) <= 32 and type(weight) is int and 1 <= weight <= 16)
    paused = policy.get("paused", [])
    nodes = len(cfg.get("egress_upstreams", []))
    _require(isinstance(paused, list) and (not paused or len(paused) < nodes))
    _require(all(type(index) is int and 0 <= index < nodes for index in paused))


def _validate(payload):
    _require(isinstance(payload, dict) and set(payload) == FIELDS and payload["format"] == "mtevil-1")
    version = payload["version"]
    _require(version is None or (version.isascii() and setup.SEMVER_TAG_RE.fullmatch(version)))
    cfg, env = payload["config"], payload["env"]
    _require(isinstance(cfg, dict) and cfg.get("role", "direct") in ("edge", "direct", "egress"))
    _require(type(payload["network_host"]) is bool and isinstance(env, dict) and set(env) <= ENV)
    _require(all(isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9.:/\[\]_-]{0,253}", v) for v in env.values()))
    setup.validate_ip(env["MTEVIL_BIND"])
    setup.validate_port(env["MTEVIL_PORT"])
    if "MTEVIL_PUBLIC_PORT" in env:
        setup.validate_port(env["MTEVIL_PUBLIC_PORT"])
    for key in ("MTEVIL_PUBLIC_HOST", "MTEVIL_EGRESS_DOMAIN"):
        if key in env:
            setup.validate_host(env[key])
    cluster = payload["cluster"]
    _require(isinstance(cluster, list) and all(setup.cluster_host(h) for h in cluster)
             and len(cluster) == len(set(cluster)))
    state = payload["state"]
    _require(isinstance(state, dict) and set(state) <= set(STATE))
    files = {name: base64.b64decode(value, validate=True) for name, value in state.items()}
    _require(all(len(value) <= MAX_FILE for value in files.values()))
    secret, users = _credentials(files, cfg)
    if "traffic-policy.json" in files:
        _policy(files["traffic-policy.json"], cfg)
    tp = payload["tproxy"]
    _require((tp is not None) == (env.get("MTEVIL_WEBPROXY") == "1"))
    if tp is not None:
        _require(payload["network_host"] and len(files["tproxy-token.key"]) == 32)
        _require(tp.get("public_dir") in (None, "/srv/tproxy-site"))
        expected = setup.render_tproxy_config(
            env["MTEVIL_WEBPROXY_HOST"], env["MTEVIL_WEBPROXY_BASE_PATH"],
            env["MTEVIL_TPROXY_LISTEN"], env["MTEVIL_TPROXY_ADMIN"],
            public_dir=tp.get("public_dir"), public_upstream=tp.get("public_upstream"))
        _require(tp == expected)
        # A stale sidecar profile must not bring a revoked credential back.
        profiles = setup.build_tproxy_profiles_data(secret, users, "127.0.0.1:" + env["MTEVIL_PORT"],
                                                     env["MTEVIL_WEBPROXY_CARRIER"])
        _require(_json(files["tproxy-profiles.json"]) == profiles)


def _image(value: str) -> str:
    _require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,254}", value))
    return value


def _snapshot(root: Path) -> bytes:
    pending = root / setup._PENDING
    if pending.exists() or pending.is_symlink():
        raise BackupError("Сначала завершите восстановление прерванного обновления.")
    _require(not (root / "cluster.json").is_symlink())
    settings = {}
    for line in _read(root / ".env").decode().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, value = line.split("=", 1)
        key = key.strip().replace("MTVEIL_", "MTEVIL_", 1)
        _require(key not in settings)
        settings[key] = value.strip()
    image = _image(settings["MTEVIL_IMAGE"])
    version = image.removeprefix(OFFICIAL) if image.startswith(OFFICIAL) else None
    webproxy = settings.get("MTEVIL_WEBPROXY") == "1"
    payload = dict(format="mtevil-1", version=version if setup.parse_semver_tag(version or "") else None,
                   config=_json(_read(root / "config.json")),
                   env={k: v for k, v in settings.items() if k in ENV},
                   network_host=b"network_mode: host" in _read(root / "compose.yaml"),
                   state=_read_state(settings["MTEVIL_PROJECT"], image),
                   cluster=_json(_read(root / "cluster.json")) if (root / "cluster.json").exists() else [],
                   tproxy=_json(_read(root / "tproxy.json")) if webproxy else None)
    _validate(payload)
    return json.dumps(payload, separators=(",", ":"), allow_nan=False).encode()


def _render(root: Path, project: str, payload: dict):
    """Use only the local templates. Do not copy executable content from the old host."""
    version = payload["version"]
    image = os.environ.get("MTEVIL_IMAGE") or (OFFICIAL + version if version else setup.DEFAULT_IMAGE)
    env = dict(payload["env"], MTEVIL_PROJECT=project, MTEVIL_IMAGE=_image(image))
    cfg, tp = payload["config"], payload["tproxy"]
    role = cfg.get("role", "direct")
    services = ["mtevil"]
    files = {"config.json": json.dumps(cfg, indent=2) + "\n"}
    if payload["cluster"]:
        files["cluster.json"] = json.dumps(payload["cluster"]) + "\n"
    sidecar = caddy = None
    if tp:
        services.append("tproxy")
        custom = os.environ.get("MTEVIL_TPROXY_IMAGE")
        if custom:
            env["MTEVIL_TPROXY_IMAGE"] = _image(custom)
        sidecar = dict(admin_listen=tp["admin_listen"], include_build=not custom)
        files["tproxy.Dockerfile"] = setup.render_tproxy_dockerfile()
        files["tproxy.json"] = json.dumps(tp, indent=2) + "\n"
        if tp.get("public_dir"):
            sidecar["site_host_dir"] = "./site"
            files["site/index.html"] = "<!doctype html><title>Service online</title>\n"
        if env.get("MTEVIL_MANAGED_CADDY") == "1":
            services.append("caddy")
            caddy = dict(caddyfile_name="Caddyfile")
            files["Caddyfile"], _ = setup.render_webproxy_reverse_proxy_snippets(
                tp["public_hostname"], tp["base_path"], tp["listen"])
    host_network = payload["network_host"]
    port = int(env["MTEVIL_PORT"])
    _, health_host = setup.compute_listen_and_health(env["MTEVIL_BIND"], port, host_network)
    hosts = ["host.docker.internal:host-gateway"] if "host.docker.internal" in cfg.get("cover", "") else None
    files[".env"] = "".join(f"{key}={value}\n" for key, value in env.items())
    files["compose.yaml"] = setup.render_compose(
        root, root, role, network_host=host_network, health_host=health_host, health_port=port,
        include_build=False, max_connections=cfg.get("max_connections"), extra_hosts=hosts,
        tproxy_sidecar=sidecar, managed_caddy=caddy)
    for name, body in files.items():
        path = root / name
        if path.parent != root:
            path.parent.mkdir(mode=0o755)
            path.parent.chmod(0o755)
        with path.open("x", encoding="utf-8") as stream:
            # Bind-mounted files must be readable by the service UID 10001.
            # The containing host directory is private (0700).
            path.chmod(0o600 if name in (".env", "cluster.json", "compose.yaml") else 0o644)
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
    return files, services


def _restore(root, payload):
    project = "mtevil-restore-" + secrets.token_hex(10)
    if (_docker(["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"]).strip()
            or _docker(["docker", "volume", "ls", "-q", "--filter", f"name=^{project}_"]).strip()):
        raise BackupError("Не удалось выделить новый проект Docker.")
    with tempfile.TemporaryDirectory(dir=root, prefix=".restore-") as directory:
        staging = Path(directory)
        files, services = _render(staging, project, payload)
        prepare = setup.compose_cmd(staging, project)
        live = setup.compose_cmd(root, project)
        _docker(prepare + ["config", "--quiet"])
        state = payload["state"]
        data = "".join(state.get(key, "-") + "\n" for key in STATE).encode("ascii")
        published = []
        site = False
        try:
            _docker(prepare + ["run", "--rm", "-T", "--no-deps", "--entrypoint", "/bin/sh",
                               "init", "-ec", _WRITE_STATE, "restore", *STATE], data=data)
            _docker(prepare + ["run", "--rm", "-T", "--no-deps", "mtevil", "--config",
                               "/etc/mtevil/config.json", "--check-config"])
            if "tproxy" in services:
                if not os.environ.get("MTEVIL_TPROXY_IMAGE"):
                    _docker(prepare + ["build", "tproxy"], timeout=600)
                _docker(prepare + ["run", "--rm", "-T", "--no-deps", "tproxy", "-config",
                                   "/etc/tproxy-server/config.json", "-check"])
            # Bind mounts must refer to the final paths even after a reboot.
            for name in files:
                if name == "site/index.html":
                    (root / "site").mkdir(mode=0o755)
                    site = True
                    (root / "site").chmod(0o755)
                os.link(staging / name, root / name)
                published.append(name)
            setup._sync_directory(root)
            _docker(live + ["up", "-d", "--no-build", *services])
            for service in services:
                if service != "caddy":
                    setup.wait_service_healthy(live, service)
        except BaseException:
            try:
                # The random project was empty at preflight. Never run down
                # against a project name supplied by the backup.
                _docker(prepare + ["down", "--volumes"])
            except (OSError, BackupError, subprocess.SubprocessError):
                print(f"Не удалось убрать временный проект Docker {project}.", file=sys.stderr)
            for name in reversed(published):
                with contextlib.suppress(FileNotFoundError):
                    if (root / name).samefile(staging / name):
                        (root / name).unlink()
            if site:
                (root / "site").rmdir()
            raise


@contextlib.contextmanager
def _locked(root):
    with contextlib.ExitStack() as stack:
        for name in LOCKS:
            fd = os.open(root / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def _empty_target(root, archive):
    if not root.exists():
        return
    for entry in root.iterdir():
        if entry.is_symlink() or (entry.name not in TOOLS and entry != archive):
            raise BackupError("Для восстановления нужен пустой каталог без действующей установки.")


def run(root: Path, action: str, archive: Path) -> int:
    try:
        root, archive = root.absolute(), archive.absolute()
        _require(root.resolve() == root and archive.resolve() == archive)
        if action == "backup":
            if archive.exists():
                raise BackupError("Файл уже существует. Выберите новый путь для копии.")
            password = _password(confirm=True)
            with _locked(root):
                data = _snapshot(root)
            _write_archive(archive, _gpg(data, password))
            print("Зашифрованная копия создана. Храните её отдельно от сервера и пароля.")
        elif action == "restore":
            _empty_target(root, archive)
            raw = _read(archive, MAX_ARCHIVE)
            payload = _json(_gpg(raw, _password(confirm=False), decrypt=True))
            _validate(payload)
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            with _locked(root):
                _empty_target(root, archive)
                mode = stat.S_IMODE(root.stat().st_mode)
                root.chmod(0o700)
                try:
                    _restore(root, payload)
                except BaseException:
                    root.chmod(mode)
                    raise
            print("Настройки и доступы восстановлены. Прокси запущен. Проверьте DNS и mtevilctl check.")
        else:
            return 2
        return 0
    except BackupError as exc:
        print(str(exc), file=sys.stderr)
    except BlockingIOError:
        print("Установка занята. Повторите команду позже.", file=sys.stderr)
    except (getpass.GetPassWarning, EOFError):
        print("Для пароля нужен защищённый терминал.", file=sys.stderr)
    except (Exception, KeyboardInterrupt):
        # Validators and subprocess exceptions can contain secret values.
        print("Операция не завершена. Проверьте файлы, доступ к Docker и свободное место.", file=sys.stderr)
    return 1
