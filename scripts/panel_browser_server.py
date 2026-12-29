"""In-memory fixtures for panel_browser.cjs. No real installation or Docker."""
from copy import deepcopy
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sys
import threading
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
import panel
import panel_data

NOW = int(datetime(2026, 1, 16, 15, 42, 49, tzinfo=timezone.utc).timestamp() * 1000)
MINUTE = 60_000
DAY = 1440 * MINUTE


def history(stamp, step, count):
    """UTC bucket start (ms), bytes from clients, bytes to clients."""
    result = []
    for i in range(count):
        start = (stamp // step - count + i + 1) * step
        seconds = min(step, stamp - start) / 1000
        wave = 6 + 2.4 * math.sin(i / 5) + 1.4 * math.cos(i / 1.8)
        down = wave + 4 * max(0, math.sin(i * 0.63)) ** 4
        up = 0.5 + wave / 6 + 0.4 * math.sin(i / 2)
        result.append([start, round(up * seconds * 125000), round(down * seconds * 125000)])
    return result


def fixture(case):
    direct = case in ("direct", "empty")
    stamp = NOW - (11 * MINUTE if case == "stale" else 1000)
    names = ["main", "alex", "maria", "tablet", "laptop", "office"]
    hosts = ["north.example", "west.example", "east.example"]
    if case == "200":
        names.extend(f"user-{i:03d}" for i in range(7, 201))
    elif case == "long":
        names = [f"office-network-administrator-{i:03d}" for i in range(6)]
        hosts = [f"secondary-regional-egress-route-number-{i}.example" for i in range(1, 4)]
    elif case == "empty":
        names = []
    cfg = dict(sni="example.org", egress_upstreams=[] if direct else hosts,
               flow_mbps=90, egress_strategy="ordered")
    minutes = history(stamp, MINUTE, 1440) if names else []
    days = history(stamp, DAY, 30) if names else []
    totals = [[sum(p[j] for p in series) for j in (1, 2)] for series in (minutes, days)]
    users = []
    for i, name in enumerate(names):
        share = (len(names) - i) * 2 / (len(names) * (len(names) + 1))
        day, month = [[round(n * share) for n in pair] for pair in totals]
        active = (5, 3, 2, 1)[i] if i < 4 else 0
        users.append(dict(name=name, primary=i == 0, active=active,
                          last_seen_unix_ms=stamp if active else stamp - (i - 3) * 65 * MINUTE,
                          from_client_bytes=month[0], to_client_bytes=month[1],
                          bytes_24h=day, bytes_30d=month, bucket_minutes=1))
    stats = dict(version="v0.7.0", ts_unix_ms=stamp, started_unix_ms=stamp - 34 * DAY,
                 uptime_ms=34 * DAY, active_sessions=sum(u["active"] for u in users),
                 downstream_rx_bytes=totals[1][0], downstream_tx_bytes=totals[1][1],
                 flow_mbps=90, flow_auto=False, flow_queued_users=0, flow_waits=0,
                 completed_sessions=6231 if names else 0, failed_sessions=0,
                 history=dict(minutes=minutes, days=days), users=users)
    if direct:
        stats["telegram_dc"] = [
            dict(dc=i, checked_unix_ms=stamp - 3000 * i, rtt_ms=ms, reachable=True, stale=False)
            for i, ms in enumerate((53, 38, 76, 52, 94), 1) if names
        ]
    else:
        stats["egress_nodes"] = [
            dict(node=i, paused=False, breaker="closed", probe_result="positive_ack",
                 probe_ms=ms, probe_dc=2, checked_unix_ms=stamp - 2400 * i,
                 ack_ms=ms - 2, ack_unix_ms=stamp - 1000 * i)
            for i, ms in enumerate((24, 48, 71), 1)
        ]
    policy = {"weights": {names[1]: 3, names[2]: 2}} if names else {}
    running = case != "error"
    with patch.object(panel_data, "time") as clock:
        clock.time.return_value = NOW / 1000
        state = panel_data._snapshot("direct" if direct else "edge", cfg, running,
                                     stats if running else {}, policy if running else {})
    state.update(revision="fixture-0", users_supported=True, available_version=None,
                 events=["16.01 10:12:34 UTC · Список пользователей обновлён"])
    for user in state["users"]:
        user["rate_mbps"] = None if state["stale"] else user["active"] * 0.8
    state["to_clients_mbps"] = None if state["stale"] else round(stats["active_sessions"] * 0.8, 1)
    return state


class FakeInstallation:
    """Keep the live HTTP and command adapters, replace the CLI with memory."""

    def __init__(self):
        self.state = fixture("normal")
        self.state["public_check"] = {"status": "ok", "checked_unix_ms": int(datetime.now().timestamp() * 1000)}
        self.state["users"][0]["name"] = "default"
        self.lock = threading.Lock()
        self.changes = 0
        self.keys = {}

    def snapshot(self):
        with self.lock:
            return deepcopy(self.state)

    def perform(self, data):
        with self.lock:
            nodes = self.state["egress_nodes"]
            users = self.state["users"]
            cfg = {"egress_upstreams": [n["name"] for n in nodes], "secret_file": "fixture", "users_file": "fixture-users"}
            args = panel_data._arguments(data, "edge", cfg)
            if args[0] != "doctor" and data.get("revision") != self.state["revision"]:
                raise panel.PanelError("Unexpected fixture revision")
            user = next((u for u in users if u["name"] == data.get("name")), None)
            match args:
                case ["user", "add", name] if not user:
                    users.append(dict(name=name, primary=False, weight=1, active=0, rate_mbps=0,
                                      bucket_minutes=1, bytes_24h=[0, 0], bytes_30d=[0, 0]))
                case ["user", "del", _] if user:
                    users.remove(user)
                case ["user", "rotate", name] if user:
                    self.keys[name] = self.keys.get(name, 1) + 1
                case ["user", "weight", _, value] if user:
                    user["weight"] = int(value)
                case ["link", "--user", name] if user:
                    # A reserved example host with a deterministic dummy value.
                    url = f"https://t.me/proxy?server=proxy.example&port=443&secret=ee{self.keys.get(name, 1):032x}"
                    traditional = f"{name}: {url}" + b"example.org".hex()
                    web = f"[{name}] tg://webproxy?server=proxy.example&secret={self.keys.get(name, 1):032x}"
                    tme = web.replace("tg://", "https://t.me/")
                    return panel_data._links("\n".join([traditional, web, tme]), name, False)
                case ["flow", limit] if limit.isdigit():
                    self.state.update(flow_mbps=int(limit), flow_ceiling=int(limit), flow_auto=False)
                case ["egress", "strategy", mode]:
                    self.state["strategy"] = mode
                case ["egress", "pause" | "resume", index]:
                    nodes[int(index) - 1]["paused"] = args[1] == "pause"
                    self.state["paused"] = [n["node"] for n in nodes if n["paused"]]
                case ["doctor", "--json", "--all-dcs"]:
                    return {"checks": panel_data._doctor({
                        "https": True, "certificate_days": 60,
                        "dcs": {
                            "1": {"ok": True, "rtt_ms": 32},
                            "2": {"ok": True, "rtt_ms": 43},
                            "3": {"ok": False, "rtt_ms": None, "error": "compose_timeout"},
                            "4": {"ok": False, "rtt_ms": None},
                            "5": {"ok": True, "rtt_ms": 58},
                        },
                    })}
                case _:
                    raise panel.PanelError("Unexpected fixture command")
            self.changes += 1
            self.state["revision"] = f"fixture-{self.changes}"
            return {"ok": True}


def main(case):
    if sys.stdout.isatty() or sys.stdin.isatty():
        raise SystemExit("Run panel_browser.cjs to start the fixture server")
    with panel.Server(FakeInstallation() if case == "actions" else None, port=0) as server:
        info = dict(origin=server.origin, now=NOW, name=panel.COOKIE)
        if case == "actions":
            # One fresh login per viewport, exchanged by the actual panel JS.
            info.update(token=server.owner.token)
        else:
            # Pin the visual snapshots, including rates, across all refreshes.
            state = fixture(case)
            server.cached = state
            server.until = float("inf")
            session, csrf = server.owner.exchange(server.owner.token)
            info.update(value=session, csrf=csrf, users=len(state["users"]),
                        routes=len(state["egress_nodes"] or state["telegram_dc"]))
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        # Only the parent process reads this private pipe. Never log its contents.
        print(json.dumps(info), flush=True)
        sys.stdin.read(1)
        server.shutdown()


if __name__ == "__main__":
    main(sys.argv[1])
