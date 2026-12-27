#!/usr/bin/env python3
"""Build a reproducible panel.pyz and its matching release setup.py."""
import argparse
import hashlib
from pathlib import Path
import zipfile


FILES = (
    "backup.py",
    "panel.py",
    "panel_data.py",
    "panel_gateway.py",
    "panel_assets/index.html",
    "panel_assets/panel.js",
    "panel_assets/panel.css",
    "panel_assets/qr.js",
    "panel_assets/font.woff2",
    "panel_assets/LICENSE.txt",
)


def build(source: Path, output: Path) -> None:
    if output.resolve() == source.resolve():
        raise ValueError("use a separate release directory")
    output.mkdir(parents=True, exist_ok=True)
    package = output / "panel.pyz"
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in FILES:
            path = source / name
            if path.resolve() != source.resolve() / name or not path.is_file():
                raise ValueError(f"missing or linked panel file: {name}")
            data = path.read_bytes()
            if name.endswith(".py"):
                compile(data, name, "exec")
            # No timestamps, local paths, platform defaults or compiled .pyc.
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    helper = (source / "setup.py").read_bytes()
    marker = b'PANEL_SHA256 = ""'
    if helper.count(marker) != 1:
        raise ValueError("missing or ambiguous release digest marker")
    (output / "setup.py").write_bytes(helper.replace(marker, f'PANEL_SHA256 = "{digest}"'.encode()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(Path(__file__).resolve().parent, parser.parse_args().output)
