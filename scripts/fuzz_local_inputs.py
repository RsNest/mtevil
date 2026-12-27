#!/usr/bin/env python3
"""Reproducible, bounded parser checks. No deployment, network or GPG required.

python3 -I scripts/fuzz_local_inputs.py --seconds 600 --out checks.json

Every round runs all targets in order. A check is one generated case compared
against its expected outcome, including inputs that must be rejected.
"""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import random
import stat
import string
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(SCRIPTS.parent / "deploy"), str(SCRIPTS)]
import backup
import check_public_https
import panel_auth
import panel_data
import panel_gateway
import setup


SEED = 0x4D544556
NOW_MS = 1_800_000_000_000
ENTRY = "entry.example.org"
ENTRY_DIGEST = hashlib.sha256(ENTRY.encode("ascii")).hexdigest()
PRIVATE = "fixture/never-display"
STATUSES = ("ok", "redirect", "http_error", "dns_error", "tls_error", "network_error", "timeout")
LIMITS = (None, False, True, "", "1", [], {}, -32769, -32768, -1, 0, 1, 16, 17,
          10000, 10001, 32767, 32768, 2**64 - 1, 2**64)


def small_value(rng):
    return rng.choice(LIMITS) if rng.randrange(2) else rng.randint(-10, 25)


def panel_snapshot(rng):
    dc, count = small_value(rng), small_value(rng)
    stale = bool(rng.randrange(2))
    row = [NOW_MS, count, 10]
    stats = {"ts_unix_ms": 1 if stale else NOW_MS, "private": PRIVATE,
             "history": {"minutes": [row, [0], PRIVATE]},
             "telegram_dc": [{"dc": dc, "rtt_ms": 5, "reachable": True}],
             "users": [{"name": "phone", "primary": False, "active": count, "other": PRIVATE}]}
    cfg = {"egress_upstreams": ["wss://node.example.org/" + PRIVATE]}
    view = panel_data._snapshot("edge", cfg, True, panel_data._object(json.dumps(stats)), {})
    valid_count = type(count) is int and 0 <= count < 2**64
    valid_dc = type(dc) is int and -32768 <= dc < 32768
    centers = view["telegram_dc"]
    return (view["stale"] == stale and PRIVATE not in json.dumps(view, allow_nan=False)
            and view["history"]["minutes"] == ([row] if valid_count else [])
            and view["users"][0]["active"] == (count if valid_count else None)
            and len(centers) == int(valid_dc)
            and (not centers or (centers[0]["dc"] == dc
                 and centers[0]["reachable"] is (None if stale else True))))


def panel_action(rng):
    name = "".join(rng.choices(string.ascii_letters + "012_-", k=rng.randrange(36)))
    if rng.randrange(4) == 0:
        name += rng.choice((" ", "/", "\x00", "\n", "я"))
    weight = small_value(rng)
    valid_name = (0 < len(name) <= 32 and not name.startswith("-")
                  and all(c.isascii() and (c.isalnum() or c in "_-") for c in name))
    valid = valid_name and type(weight) in (str, int) and str(weight) in map(str, range(1, 17))
    try:
        args = panel_data._arguments({"action": "weight", "name": name, "value": weight}, "direct", {})
    except panel_data.PanelError:
        return not valid
    return valid and args == ["user", "weight", name, str(weight)]


def panel_events(rng):
    stamp = rng.choice((NOW_MS, 0, 253402300799999, 253402300800000, small_value(rng)))
    count = rng.randrange(17)
    event = json.dumps({"ts_unix_ms": stamp, "event": "users_reloaded", "details": PRIVATE})
    lines = [event] * count
    lines.insert(rng.randrange(count + 1), json.dumps({"ts_unix_ms": NOW_MS, "event": PRIVATE}))
    events = panel_data._events("\n".join(["{", "[]", *lines]))
    valid = type(stamp) is int and 0 <= stamp < 253402300800000
    return (len(events) == (min(count, 12) if valid else 0)
            and all(PRIVATE not in item and item.endswith(panel_data.EVENTS["users_reloaded"]) for item in events))


def panel_links(rng):
    # Synthetic text only. Verify disambiguation of named and primary accounts.
    second = bool(rng.randrange(2))
    links = [f"tg://webproxy?server=node.example.org&secret={index:032x}"
             for index in range(rng.randrange(4))]
    lines = ["[default] " + url for url in links]
    lines.insert(rng.randrange(len(lines) + 1), "[other] tg://webproxy?server=other.example.org&secret=" + "a" * 32)
    valid = len(links) == 1 + int(second)
    try:
        result = panel_data._links("\n".join(lines), "default", second)
    except panel_data.PanelError:
        return not valid
    return valid and [item["url"] for item in result["links"]] == [links[int(second)]]


def backup_document(rng):
    # This is the clear JSON schema. The placeholder is fixed, never a real credential.
    revision = rng.choice((rng.randint(1, 1_000_000), small_value(rng)))
    ceiling = rng.choice((rng.randint(1, 10000), small_value(rng)))
    adaptive = bool(rng.randrange(2))
    policy = {"revision": revision, "ceiling": ceiling, "adaptive": adaptive}
    payload = {"format": "mtevil-1", "version": "v0.7.0", "network_host": False,
               "config": {"role": "direct", "sni": "example.org",
                          "secret_file": "/var/lib/mtevil/proxy-secret"},
               "env": {"MTEVIL_BIND": "127.0.0.1", "MTEVIL_PORT": str(rng.randint(1, 65535))},
               "state": {"proxy-secret": base64.b64encode(b"0" * 32).decode(),
                         "traffic-policy.json": base64.b64encode(json.dumps(policy).encode()).decode()},
               "tproxy": None, "cluster": []}
    valid = (type(revision) is int and 1 <= revision < 2**64
             and type(ceiling) is int and int(adaptive) <= ceiling <= 10000)
    raw = json.dumps(payload).encode()
    if rng.randrange(3) == 0:
        valid = False
        raw = rng.choice((raw[:-1], raw + b"\xff", b'{"network_host":false,' + raw[1:],
                          b'{"extra":true,' + raw[1:], raw.replace(b'"format"', b'"missing"'),
                          raw.replace(b'"cluster": []', b'"cluster": [NaN]')))
    try:
        backup._validate(backup._json(raw))
    except (backup.BackupError, ValueError):
        return not valid
    return valid


def backup_traffic_policy(rng):
    # A paused index must refer to an existing node and cannot pause the only one.
    nodes = rng.randrange(6)
    index = rng.choice((0, nodes - 1, nodes, small_value(rng)))
    weight = rng.choice((1, 16, small_value(rng)))
    strategy = rng.choice(("smart", "round-robin", "ordered", PRIVATE))
    policy = {"revision": 1, "weights": {"phone": weight}, "strategy": strategy, "paused": [index]}
    valid = (nodes > 1 and type(index) is int and 0 <= index < nodes
             and type(weight) is int and 1 <= weight <= 16 and strategy != PRIVATE)
    try:
        backup._policy(json.dumps(policy).encode(), {"egress_upstreams": ["node.example.org:443"] * nodes})
    except backup.BackupError:
        return not valid
    return valid


class ResultFile:
    """Only panel_data's view of os is replaced. No actual result file is opened."""
    O_RDONLY, O_NONBLOCK, O_NOFOLLOW = os.O_RDONLY, os.O_NONBLOCK, os.O_NOFOLLOW
    data = b""

    def open(self, path, flags):
        if path.name != "public-https.json" or not flags & self.O_NOFOLLOW:
            raise AssertionError
        return io.BytesIO(self.data)

    def fstat(self, stream):
        return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=len(self.data))

    read = staticmethod(io.BytesIO.read)
    close = staticmethod(io.BytesIO.close)


def public_result(rng):
    stamp = rng.choice((NOW_MS, NOW_MS + 30000, NOW_MS + 30001, small_value(rng)))
    status = rng.choice((*STATUSES, PRIVATE, small_value(rng)))
    host = rng.choice((ENTRY, ENTRY.upper(), ENTRY, "spare.example.org", "192.0.2.1", None))
    # Compare against a separately constructed public view. A correct digest
    # ties this record to the old address and must never cross the panel API.
    view = {"status": status, "checked_unix_ms": stamp}
    data = dict(view, domain_sha256=ENTRY_DIGEST)
    mutation = rng.randrange(8)
    if mutation == 0:
        del data["domain_sha256"]
    elif mutation == 1:
        data["domain_sha256"] = rng.choice(("", small_value(rng), "0" * 64))
    elif mutation == 2:
        data["other"] = PRIVATE
    raw = json.dumps(data).encode().ljust(rng.choice((0, 255, 256, 257)), b" ")
    if rng.randrange(5) == 0:
        raw = raw[:rng.randrange(1, 15)] + b"\xff"
    panel_data.os.data = raw
    valid = (host in (ENTRY, ENTRY.upper()) and mutation >= 3
             and type(stamp) is int and 0 < stamp <= NOW_MS + 30000
             and status in STATUSES and raw.isascii() and len(raw) <= 256)
    return panel_data._public_check(Path("memory"), host) == (view if valid else None)


def http_status(rng):
    code = rng.randrange(200, 600)
    interim = b"HTTP/1.1 103 Early Hints\r\n\r\n" * rng.randrange(3)
    prefix = interim + f"HTTP/1.1 {code} Reply\r\nX-Test: ".encode()
    size = rng.randrange(128)
    if rng.randrange(64) == 0:
        size = 65536 - len(prefix) - 4 + rng.randint(-1, 1)
    response = prefix + b"x" * size + b"\r\n\r\n"
    expected = "ok" if code < 300 else "redirect" if code < 400 else "http_error"
    if len(response) > 65536:
        expected = "http_error"
    elif rng.randrange(8) == 0:
        response = response.replace(b"X-Test:", b"Bad Header:")
        expected = "http_error"
    elif rng.randrange(4) == 0:
        response = response[:-rng.randint(1, 4)]
        expected = "network_error"
    return check_public_https.read_status(io.BytesIO(response)) == expected


def domain(rng):
    label = "".join(rng.choices(string.ascii_letters + string.digits, k=rng.randrange(66)))
    separator = rng.choice((".", ".", "..", "@", "\n", ":", " "))
    name = label + separator + "example.org"
    valid = 1 <= len(label) <= 63 and separator == "."
    if check_public_https.valid_domain(name) != valid:
        return False
    try:
        normalized = setup._public_domain(name)
    except ValueError:
        return not valid
    return valid and normalized == name.lower()


def gateway_address(rng):
    kind, host, expected = rng.choice((
        ("ip", "127.0.0.1", None), ("ip", "10.0.0.1", None),
        ("ip", "2606:4700:4700::1111", "[2606:4700:4700::1111]"),
        ("ip", "1.1.1.1", "1.1.1.1"), ("ip", "1.1.1.1:443", None),
        ("domain", ENTRY.upper(), ENTRY), ("domain", ENTRY, ENTRY),
        ("domain", rng.choice((None, 42, False, [], {})), None),
        ("domain", ENTRY + rng.choice((" ", ":", ".", "/x", "\x00", "\n{", "#", "@", ":80")), None),
        ("domain", "localhost", None), ("domain", "example.test", None), ("other", ENTRY, None),
        ("domain", "0x7f.0x1", None), ("ip", "fec0::1", None), ("ip", "::ffff:1.1.1.1", None),
    ))
    port = rng.choice((443, 8443, 8787, 65535, 65536, 1024, 1023, small_value(rng), rng.randrange(65537)))
    valid = expected and type(port) is int and (port == 443 or 1024 <= port <= 65535) and port != 8787
    try:
        result = panel_gateway.authority({"kind": kind, "host": host, "port": port})
    except panel_gateway.SetupError:
        return not valid
    return valid and result == (expected if port == 443 else f"{expected}:{port}")


def offline(event, args):
    if event.startswith(("socket.", "subprocess.")) or event in ("os.system", "os.exec", "os.posix_spawn"):
        raise RuntimeError("offline parser check")


def account_record(rng):
    row = dict(id="0" * 32, login="User.A-1", role="viewer", enabled=True,
               version=1, salt="2" * 32, digest="1" * 64, secret="", counter=-1)
    if rng.randrange(2):
        row.update(secret="A" * 32, counter=rng.randrange(2**62))
    mode = rng.randrange(6)
    if mode == 1:
        del row[rng.choice(list(row))]
    elif mode == 2:
        row[rng.choice(list(row))] = rng.choice((None, {}, [], "!", -5))
    elif mode == 3:
        row["other"] = small_value(rng)
    elif mode == 4:
        row["counter"] = -1 if row["secret"] else 0
    elif mode == 5:
        row["version"] = rng.choice((True, 0, 2**63, 1.0))
    return bool(panel_auth._valid(row)) == (mode == 0)


def run(seconds):
    targets = (panel_snapshot, panel_action, panel_links, panel_events, backup_document,
               backup_traffic_policy, public_result, http_status, domain, gateway_address, account_record)
    counts = {target.__name__: 0 for target in targets}
    rng = random.Random(SEED)
    failure = None
    rounds = 0
    started = time.monotonic()
    with patch.object(panel_data, "os", ResultFile()), patch.object(
            panel_data, "time", SimpleNamespace(time=lambda: NOW_MS / 1000)):
        while time.monotonic() - started < seconds and failure is None:
            for target in targets:
                counts[target.__name__] += 1
                try:
                    if not target(rng):
                        raise AssertionError
                except Exception as exc:
                    failure = {"round": rounds + 1, "target": target.__name__, "error": type(exc).__name__}
                    break
            else:
                rounds += 1
    return {"ok": failure is None and rounds > 0, "seed": SEED, "seconds": seconds,
            "elapsed_seconds": round(time.monotonic() - started, 6), "rounds": rounds,
            "checks": sum(counts.values()), "targets": counts, "failure": failure}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error("--seconds must be positive")
    sys.addaudithook(offline)
    result = run(args.seconds)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
