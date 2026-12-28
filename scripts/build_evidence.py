#!/usr/bin/env python3
"""Build the optional release evidence. Stdout lists only assets to publish."""
import argparse
import hashlib
import io
from pathlib import Path
import re
import zipfile


ROOT = Path(__file__).resolve().parents[1]
GUIDES = ("docs/agent/measurements-p2.md", "docs/threat-model.md", "docs/panel/README.md")
SCREENS = tuple(
    f"docs/panel/{state}-{theme}-{width}.png"
    for state in ("normal", "direct", "empty", "error", "stale", "long", "200")
    for theme in ("dark", "light")
    for width in (360, 768, 1440)
)
PREVIEWS = ("normal-dark-1440.png", "normal-light-360.png")
HTTPS_TESTS = ("scripts/check_panel_gateway.py", "scripts/check_panel_renewal.py",
               "scripts/check_https_compat.py")
ACCOUNT_FILES = ("docs/panel/auth.md", "docs/panel/login-dark-360.png",
                 "docs/panel/create-light-360.png", "docs/panel/accounts-light-1440.png",
                 "scripts/panel_browser_accounts.cjs")


def _read(root, name):
    path = root / name
    if path.resolve() != path or not path.is_file():
        raise ValueError(f"missing or linked release input: {name}")
    data = path.read_bytes()
    if name.endswith(".png"):
        width = int(path.stem.rsplit("-", 1)[1])
        if (not data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
                or int.from_bytes(data[16:20], "big") != width
                or not data.endswith(b"IEND\xaeB\x60\x82")):
            raise ValueError(f"invalid panel screenshot: {name}")
    elif name.endswith(".jpg"):
        if not data.startswith(b"\xff\xd8\xff") or not data.endswith(b"\xff\xd9"):
            raise ValueError(f"invalid release cover: {name}")
    elif not data.decode("utf-8").strip() or re.search(
            rb"(?i)[?&]secret=[a-z0-9_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----", data):
        raise ValueError(f"empty document or possible credential: {name}")
    return data


def _archive(files):
    # Stored entries avoid zlib/version differences, including on a later rerun.
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, files[name])
    return output.getvalue()


def build(root: Path, tag: str, output: Path, commit: str, repo: str = "RsNest/mtevil"):
    match = re.fullmatch(r"v([0-9]+)\.([0-9]+)\.([0-9]+)(?:-(?:alpha|beta|rc)\.[0-9]+)?", tag)
    if not match:
        raise ValueError("invalid release tag")
    root = root.resolve()
    report = f"docs/releases/{tag}.tests.md"
    if tag not in ("v0.8.0", "v0.8.1"):
        if tuple(map(int, match.groups())) <= (0, 8, 0):
            return ()
        if not (root / report).exists() and not (root / report).is_symlink():
            return ()
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo, re.ASCII):
        raise ValueError("invalid tested revision or repository")

    # Never enumerate dist or a documentation directory. Logs, local state
    # and unrelated reports must not enter the publication list or the ZIP.
    files = {path: _read(root, path) for path in (report, *GUIDES, *SCREENS, *HTTPS_TESTS)}
    accounts = ""
    if tag == "v0.8.1":
        files.update({path: _read(root, path) for path in ACCOUNT_FILES})
        accounts = """
## Проверка входа и ролей

[Инструкция и ещё три снимка](docs/panel/auth.md) показывают вход и настройку аккаунтов.
Распакуйте исходники по ссылке ниже в отдельный каталог. Из корня этого архива
с проверками выполните команды, заменив путь к исходникам на свой.

```bash
repo=/path/to/mtevil
(cd "$repo/deploy" && python3 -B -m unittest test_panel_accounts test_panel_auth_cli test_panel_login test_panel_delivery)
python3 -I -B scripts/check_panel_gateway.py caddy --repo "$repo" --accounts
```

Для второго шага нужны Caddy, OpenSSL, certutil, Chromium и Node.js с Playwright.
Укажите абсолютный путь к каталогу node_modules в NODE_PATH. Если Chromium
не входит в PATH, передайте путь к нему через --chromium. Оставьте
`panel_browser_accounts.cjs` рядом с `check_panel_gateway.py`. Сценарий создаёт
временные учётные записи и проверяет вход по HTTPS на локальном стенде.
"""
    files["README.md"] = f"""# Проверки mtevil {tag}

[Отчёт]({report}) · [Измерения](docs/agent/measurements-p2.md) · [Модель угроз](docs/threat-model.md)

[Руководство по панели](docs/panel/README.md) и 42 снимка находятся в каталоге `docs/panel`.

В каталоге `scripts` есть три проверки HTTPS. Для запуска нужны исходники той же версии.
Укажите путь к распакованным исходникам параметром `--repo-root` для check_panel_renewal.py
и `--repo` для check_panel_gateway.py. Для check_https_compat.py передайте путь к
собранному двоичному файлу mtevil. Зависимости и команды приведены в отчёте.
{accounts}
[Исходники этой версии](https://github.com/{repo}/tree/{commit}) можно
[скачать одним архивом](https://github.com/{repo}/archive/{commit}.zip).
Тесты находятся в каталогах `tests`, `crates`, `deploy` и `scripts`.
Порядок их запуска указан в `.github/workflows/ci.yml`.
""".encode("utf-8")
    assets = {
        f"{tag}.jpg": _read(root, f"docs/releases/{tag}.jpg"),
        **{name: files[f"docs/panel/{name}"] for name in PREVIEWS},
        f"{tag}.tests.md": files[report],
        f"{tag}.tests.zip": _archive(files),
    }
    assets["evidence-SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in assets.items()
    ).encode("ascii")
    output.mkdir(parents=True, exist_ok=True)
    for name, data in assets.items():
        path = output / name
        if path.is_symlink():
            raise ValueError(f"linked release output: {name}")
        path.write_bytes(data)
    return tuple(assets)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("output", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repo", default="RsNest/mtevil")
    args = parser.parse_args()
    for asset in build(ROOT, args.tag, args.output, args.commit, args.repo):
        print(asset)
