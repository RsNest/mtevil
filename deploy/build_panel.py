#!/usr/bin/env python3
"""Build a reproducible panel.pyz and its matching release setup.py."""
import argparse
import ast
import hashlib
import io
from pathlib import Path
import re
import zipfile


FILES = (
    "backup.py",
    "panel.py",
    "panel_data.py",
    "panel_gateway.py",
    "panel_auth.py",
    "panel_assets/index.html",
    "panel_assets/panel.js",
    "panel_assets/panel.css",
    "panel_assets/panel_accounts.js",
    "panel_assets/panel_accounts.css",
    "panel_assets/qr.js",
    "panel_assets/font.woff2",
    "panel_assets/LICENSE.txt",
)


def source_file(source, name):
    path = source / name
    if path.resolve() != source.resolve() / name or not path.is_file():
        raise ValueError(f"missing or linked panel file: {name}")
    return path.read_bytes()


def otp_files(source, auth):
    # Read the pins from the exact panel_auth.py going into this bundle.
    # Do not import build inputs, installed packages or the wheel itself.
    pins = {node.targets[0].id: node.value.value for node in ast.parse(auth).body
            if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)}
    name = pins.get("WHEEL", "")
    if not re.fullmatch(r"pyotp-[0-9.]+-py3-none-any\.whl", name):
        raise ValueError("invalid PyOTP wheel name")
    data = source_file(source, "vendor/" + name)
    if hashlib.sha256(data).hexdigest() != pins.get("DIGEST"):
        raise ValueError("PyOTP wheel checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        modules = {path: wheel.read(path) for path in sorted(wheel.namelist())
                   if re.fullmatch(r"pyotp/(?:\w+/)*\w+\.py", path)}
        license_file = name.split("-py3-")[0] + ".dist-info/licenses/LICENSE"
        license_bytes = wheel.read(license_file)
        if "pyotp/__init__.py" not in modules or not license_bytes:
            raise ValueError("missing PyOTP package or license")
        modules["pyotp/LICENSE"] = license_bytes
        return modules


def build(source: Path, output: Path) -> None:
    if output.resolve() == source.resolve():
        raise ValueError("use a separate release directory")
    inputs = {name: source_file(source, name) for name in FILES}
    inputs.update(otp_files(source, inputs["panel_auth.py"]))
    output.mkdir(parents=True, exist_ok=True)
    package = output / "panel.pyz"
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in inputs.items():
            if name.endswith(".py"):
                compile(data, name, "exec")
            # No timestamps, local paths, platform defaults or compiled .pyc.
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    helper = source_file(source, "setup.py")
    marker = b'PANEL_SHA256 = ""'
    if helper.count(marker) != 1:
        raise ValueError("missing or ambiguous release digest marker")
    (output / "setup.py").write_bytes(helper.replace(marker, f'PANEL_SHA256 = "{digest}"'.encode()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(Path(__file__).resolve().parent, parser.parse_args().output)
