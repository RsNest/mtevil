#!/usr/bin/env python3
"""Exercise two local builds in a single Linux Compose container using loopback only."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
import setup


def output(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def image_version(image):
    info = json.loads(output("docker", "image", "inspect", image))[0]
    return info["Config"]["Labels"]["org.opencontainers.image.version"]


def event(container, name, number=1):
    deadline = time.monotonic() + 15
    while True:
        logs = subprocess.check_output(
            ["docker", "logs", container], text=True, stderr=subprocess.STDOUT, timeout=10,
        )
        matches = []
        for line in logs.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict) and record.get("event") == name:
                matches.append(record["details"])
        if len(matches) >= number:
            return matches[number - 1]
        if time.monotonic() >= deadline:
            raise TimeoutError(f"missing {name} #{number}")
        time.sleep(0.1)


def worker(container, details, version, executable):
    pid = details["pid"]
    require(details["version"] == version, f"expected worker {version}, got {details}")
    running, expected = output(
        "docker", "exec", container, "stat", "-Lc", "%d:%i", f"/proc/{pid}/exe", executable,
    ).splitlines()
    require(running == expected, f"worker {pid} is not running {executable}")
    print(f"Serving worker {pid}, version {version}, executable {running}", flush=True)
    return pid, running


def receive(sock, expected):
    while expected:
        data = sock.recv(len(expected))
        if not data or not expected.startswith(data):
            raise RuntimeError("egress stream closed or returned unexpected bytes")
        expected = expected[len(data):]


def exchange(edge, dc, address, token):
    data = os.urandom(256)
    edge.sendall(data)
    receive(dc, data)
    dc.sendall(data[::-1])
    receive(edge, data[::-1])
    with socket.create_connection(address, timeout=5) as probe:
        probe.sendall(struct.pack("<4sh2x16s64x", b"MTV2", 0, token))
        receive(probe, b"\x00")


@contextmanager
def traffic(address, listener, token):
    # Keep both ends of a real relay open. Also probe new admissions using DC 0
    # (authenticated health check), which does not create an upstream socket.
    with socket.create_connection(address, timeout=5) as edge:
        edge.sendall(struct.pack("<4sh2x16s", b"MTV2", 2, token))
        receive(edge, b"\x00")
        with listener.accept()[0] as dc, ThreadPoolExecutor(max_workers=1) as pool:
            dc.settimeout(5)
            stop = threading.Event()

            def pump():
                count = 0
                while not stop.wait(0.025):
                    exchange(edge, dc, address, token)
                    count += 1
                return count

            exchange(edge, dc, address, token)
            task = pool.submit(pump)
            try:
                yield
            finally:
                stop.set()
                count = task.result()
            exchange(edge, dc, address, token)
            print(f"{count + 2} bidirectional exchanges and fresh connections", flush=True)


def exercise(container, deploy, address, listener, token):
    bundled = "/usr/local/bin/mtevil"
    original = image_version("mtevil:ci")
    candidate = image_version("mtevil:ci-hot")
    require(candidate != original, "the test needs two distinct builds")
    initial = worker(container, event(container, "upgrade_ready"), original, bundled)
    update = ["bash", ROOT / "deploy/mtevilctl", "update", "--hot"]
    env = dict(os.environ, MTEVIL_DIR=str(deploy))
    signal = ["docker", "kill", "--signal=USR2", container]

    with traffic(address, listener, token):
        broken = deploy / "workers/mtevil"
        broken.write_bytes(b"\x7fELF")  # Truncated executable.
        broken.chmod(0o755)
        output(*signal)
        require(event(container, "upgrade_failed")["stage"] == "prepare", "unexpected failure stage")
        broken.unlink()
        subprocess.run(
            [*update, "--version", candidate], check=True, timeout=45,
            env=dict(env, MTEVIL_UPDATE_IMAGE="mtevil:ci-hot"),
        )
        next_worker = worker(
            container, event(container, "upgrade_complete"), candidate, "/opt/mtevil-worker/mtevil",
        )
        require(next_worker[0] != initial[0] and next_worker[1] != initial[1], "worker did not change")
        output(*signal)
        event(container, "upgrade_busy")
        time.sleep(1.25)  # Hold the session past the normal shutdown drain timeout.
    require(event(container, "upgrade_drained")["clean"], "initial worker failed to drain")

    with traffic(address, listener, token):
        subprocess.run([*update, "--bundled"], check=True, env=env, timeout=45)
        restored = worker(container, event(container, "upgrade_complete", 2), original, bundled)
        require(restored[0] != next_worker[0] and restored[1] == initial[1], "bundled worker not restored")
        time.sleep(1.25)
    require(event(container, "upgrade_drained", 2)["clean"], "candidate failed to drain")


def check(deploy, listener):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        address = reservation.getsockname()
    port = address[1]
    project = "mtevil-hot-" + secrets.token_hex(6)
    token = secrets.token_bytes(16)
    (deploy / "workers").mkdir()
    (deploy / "workers").chmod(0o755)
    (deploy / "token").write_text(token.hex())
    (deploy / "config.json").write_text(json.dumps({
        "role": "egress", "listen": f"127.0.0.1:{port}",
        "dc": [f"2=127.0.0.1:{listener.getsockname()[1]}"],
        "dc_probe_interval_secs": 0, "drain_timeout_secs": 1,
        "egress_allow_from": ["127.0.0.1/32"], "egress_accept_legacy": True,
        "egress_token_file": "/etc/mtevil/token",
    }))
    for name in ("config.json", "token"):
        (deploy / name).chmod(0o644)  # Test files shared with container UID 10001.
    (deploy / ".env").write_text(
        f"MTEVIL_PROJECT={project}\nMTEVIL_IMAGE=mtevil:ci\nMTEVIL_PORT={port}\nMTEVIL_BIND=127.0.0.1\n"
    )
    (deploy / "compose.yaml").write_text(setup.render_compose(
        ROOT, deploy, "egress", network_host=True, health_port=port, include_build=False,
        extra_volumes=["./token:/etc/mtevil/token:ro"], hot_upgrade=True,
    ))
    compose = setup.compose_cmd(deploy, project)
    try:
        output(*compose, "up", "-d", "--pull", "never", "mtevil")
        container = output(*compose, "ps", "-q", "mtevil")
        inspect = ["docker", "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", container]
        initial = output(*inspect)
        exercise(container, deploy, address, listener, token)
        require(output(*compose, "ps", "-q", "mtevil") == container, "container replaced")
        require(output(*inspect) == initial, "container restarted")
    except Exception:
        subprocess.run([*compose, "logs", "--tail=100"], timeout=10)
        raise
    finally:
        subprocess.run([*compose, "down", "-v"], timeout=30, check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, socket.socket() as dc_listener:
        dc_listener.bind(("127.0.0.1", 0))
        dc_listener.listen()
        dc_listener.settimeout(5)
        check(Path(directory), dc_listener)
