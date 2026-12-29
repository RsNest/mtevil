"""Owner panel adapter tests. No Docker, GitHub or external hosts."""
from contextlib import redirect_stderr, redirect_stdout
import io
import hashlib
import os
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import DEFAULT, patch

import panel_data as panel


def output(text="", code=0):
    return subprocess.CompletedProcess([], code, text, "private-error")


class PanelDataTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = {
            "role": "edge", "secret_file": "/private-key", "users_file": "/var/lib/mtevil/users.json",
            "egress_upstreams": ["wss://node.example/secret-path?token=private", "192.0.2.1:443"],
            "sni": "example.org", "flow_mbps": 90, "egress_strategy": "ordered",
        }
        self.write_config()
        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n  init:\n")
        (self.root / ".env").write_text("MTEVIL_PROJECT=entry\nMTEVIL_TOKEN=private\n")
        self.install = panel.Installation(self.root)
        self.now = int(time.time() * 1000)
        self.run = self.enter_patch(subprocess, "run")
        self.fetch = self.enter_patch(panel.setup, "fetch_json_url")
        self.fetch.side_effect = AssertionError("Unexpected external request")
        self.stats = {
            "role": "edge", "version": "v0.7.0", "ts_unix_ms": self.now,
            "access_checked_unix_ms": self.now - 500, "access_generation": 1, "policy_reload_failed": False,
            "started_unix_ms": self.now - 20000, "failed_sessions": 2, "active_sessions": 1,
            "downstream_rx_bytes": 6, "downstream_tx_bytes": 7,
            "flow_mbps": 80, "flow_auto": True, "policy_revision": 23, "access_reload_failed": False,
            "history": {"minutes": [[0, 1, 2], [60000, 3, 4], ["private", 0, 0]], "days": [[0, 4, 6]]},
            "users": [{"name": "alice", "primary": False, "active": 1, "key": "private",
                       "bytes_24h": [3, 4], "bytes_30d": [5, 6], "bucket_minutes": 5}],
            "egress_nodes": [{"node": 1, "breaker": "closed", "probe_result": "positive_ack",
                              "ack_ms": 3, "probe_ms": 4, "paused": False, "url": "private"},
                             {"node": 2, "breaker": "open", "stale": True, "paused": True}],
            "me": {"enabled": True, "mode": "me", "ad_tag": "private", "alive_connections": 3},
            "unknown": "private",
        }
        self.stats["users"].extend([{"name": "bob", "primary": False}, {"name": "default", "primary": True},
                                    {"name": "default", "primary": False}])
        self.edited_ms = self.now - 2000
        self.policy = {"revision": 23, "ceiling": 120, "weights": {"alice": 3}, "paused": [1],
                       "strategy": "smart", "unknown": "private"}
        self.logs = "\n".join(["private", json.dumps({"event": "unknown", "details": "private"}),
                               json.dumps({"event": "users_reloaded", "ts_unix_ms": self.now,
                                           "details": {"token": "private"}})])

    def test_measurement_tracks_public_domain_without_reusing_previous_address(self):
        self.run.side_effect = self.docker
        measurement = dict(status="ok", checked_unix_ms=self.now)
        digest = hashlib.sha256(b"entry.example.org").hexdigest()
        (self.root / "public-https.json").write_text(json.dumps(dict(measurement, domain_sha256=digest)))
        for domain in ("entry.example.org", "spare.example.org"):
            (self.root / ".env").write_text(f"MTEVIL_PROJECT=entry\nMTEVIL_PUBLIC_HOST={domain}\n")
            view = self.install.snapshot()
            self.assertEqual(view["public_host"], domain)
            self.assertEqual(view["sni"], "example.org")
            self.assertEqual(view["public_check"], measurement if domain.startswith("entry.") else None)
            self.assertNotIn(digest, json.dumps(view))

    def test_only_bounded_host_alerts_cross_the_api(self):
        self.stats.update(clock_jump=True, disk_low=True, certificate_expiring=True, certificate_unavailable=True,
                          certificate_details="private")
        view = panel._snapshot("edge", self.cfg, True, self.stats, self.policy)
        for key in ("clock_jump", "disk_low", "certificate_expiring", "certificate_unavailable"):
            self.assertIs(view[key], True)
        self.assertNotIn("private", json.dumps(view))

    def enter_patch(self, obj, method):
        # Keep tests compatible with Python 3.10.
        mocked = patch.object(obj, method)
        self.addCleanup(mocked.stop)
        return mocked.start()

    def write_config(self):
        (self.root / "config.json").write_text(json.dumps(self.cfg))

    def docker(self, args, **kwargs):
        self.assertIn("timeout", kwargs)
        self.assertFalse(kwargs.get("shell"))
        self.assertEqual(args[:4], ["docker", "compose", "-p", "entry"])
        self.assertNotIn("run", args)
        if "logs" in args:
            self.assertIn("--tail", args)
            return output(self.logs)
        if "ps" in args:
            return output("running")
        if "/usr/bin/stat" in args:
            paths = ["/", self.cfg.get("secret_file"), self.cfg["users_file"]]
            if self.stats.get("policy_revision"):
                paths.append(panel.setup.LiveTraffic.path)
            sec, ms = divmod(self.edited_ms, 1000)
            stamp = f"{sec}.{ms:03}000000"
            return output("".join(f"{p}\t64:123:{stamp}:{stamp}\n" for p in paths if p))
        self.assertIn("/bin/cat", args)
        self.assertIn("-T", args)
        if args[-1].endswith("runtime-stats.json"):
            return output(json.dumps(self.stats))
        if args[-1].endswith("traffic-policy.json"):
            return output(json.dumps(self.policy))
        self.fail("Unexpected file read")

    def dialog(self):
        def simulate(args, **kw):
            return self.docker(args, **kw) if args[0] == "docker" else DEFAULT
        self.run.side_effect = simulate
        rev = self.install.snapshot()["revision"]
        self.assertIsInstance(rev, str)
        return rev

    def test_sanitized_edge_snapshot(self):
        self.run.side_effect = self.docker
        view = self.install.snapshot()
        self.assertTrue(view["running"])
        self.assertFalse(view["stale"])
        self.assertEqual(view["sni"], "example.org")
        self.assertEqual(view["version"], "v0.7.0")
        self.assertEqual(view["flow_mbps"], 80)
        self.assertEqual(view["flow_ceiling"], 120)
        self.assertEqual(view["strategy"], "smart")
        self.assertEqual(view["users"][0]["weight"], 3)
        self.assertEqual(view["users"][0]["bytes_30d"], [5, 6])
        self.assertEqual(view["users"][0]["bucket_minutes"], 5)
        self.assertEqual(view["paused"], [2])
        self.assertEqual(view["me"]["alive_connections"], 3)
        self.assertIn("node.example", view["egress_nodes"][0]["name"])
        self.assertEqual(view["egress_nodes"][0]["ack_ms"], 3)
        self.assertEqual(view["history"]["minutes"], [[0, 1, 2], [60000, 3, 4]])
        self.assertEqual(len(view["events"]), 1)
        self.assertNotRegex(json.dumps(view), "private|secret-path|wss://")
        self.fetch.assert_not_called()

    def test_direct_and_stale(self):
        self.cfg.update(role="direct", egress_upstreams=[])
        self.write_config()
        self.stats.update(role="direct", egress_nodes=[], policy_revision=0,
                          telegram_dc=[{"dc": 2, "rtt_ms": 23, "reachable": True, "stale": False,
                                        "checked_unix_ms": self.now, "address": "private"}])
        self.run.side_effect = self.docker
        view = self.install.snapshot()
        self.assertEqual(view["telegram_dc"][0]["rtt_ms"], 23)
        self.assertEqual(view["users"][0]["weight"], 1)
        self.assertNotIn("private", json.dumps(view))
        self.stats["ts_unix_ms"] = self.now - 30000
        old = self.install.snapshot()
        self.assertTrue(old["stale"])
        self.assertIsNone(old["telegram_dc"][0]["rtt_ms"])
        self.assertIsNone(old["telegram_dc"][0]["reachable"])

    def test_stopped_container_does_not_run_a_new_one(self):
        def stopped(args, **kw):
            self.assertNotIn("run", args)
            return output() if "ps" in args else output("private", 1)
        self.run.side_effect = stopped
        view = self.install.snapshot()
        self.assertFalse(view["running"])
        self.assertTrue(view["stale"])
        self.assertIsNone(view["downstream_rx_bytes"])
        self.assertFalse(view["users"])

    def test_revision_mismatch_never_shows_unconfirmed_policy(self):
        self.run.side_effect = self.docker
        self.policy["revision"] += 1
        view = self.install.snapshot()
        self.assertFalse(view["policy_synced"])
        self.assertIsNone(view["flow_ceiling"])
        self.assertIsNone(view["users"][0]["weight"])
        self.assertIsNone(view["strategy"])

    def test_untrusted_fields_do_not_bypass_schema(self):
        self.stats.update(version="private", failed_sessions=True, access_reload_failed="private",
                          downstream_rx_bytes=-1, downstream_tx_bytes=1.5, flow_mbps="private",
                          telegram_dc=[None, "private", {"dc": 1, "rtt_ms": "private"}])
        self.stats["users"] += [{"name": "bad?private", "primary": True}, None]
        self.stats["users"][0].update(bytes_24h=["private", 0], last_seen_unix_ms="private")
        self.stats["egress_nodes"][0].update(probe_result="private", breaker="private")
        self.stats["me"].update(mode="private", enabled="private")
        self.run.side_effect = self.docker
        self.assertNotIn("private", json.dumps(self.install.snapshot(), allow_nan=False))

    def test_argv_only_and_no_output_on_mutation(self):
        revision = self.dialog()
        self.run.return_value = output("private")
        for payload, argv in [
            (dict(action="add", name="alice-1"), ["user", "add", "alice-1"]),
            (dict(action="remove", name="bob"), ["user", "del", "bob"]),
            (dict(action="rotate", name="alice"), ["user", "rotate", "alice"]),
            (dict(action="weight", name="alice", value=16), ["user", "weight", "alice", "16"]),
            (dict(action="strategy", value="round-robin"), ["egress", "strategy", "round-robin"]),
            (dict(action="flow", value="auto 100"), ["flow", "auto", "100"]),
            (dict(action="flow", value="off"), ["flow", "off"]),
            (dict(action="flow", value=10000), ["flow", "10000"]),
            (dict(action="pause", node=1), ["egress", "pause", "1"]),
            (dict(action="resume", node="2"), ["egress", "resume", "2"]),
        ]:
            with self.subTest(payload=payload):
                self.assertEqual(self.install.perform(dict(payload, revision=revision)), {"ok": True})
                args, options = self.run.call_args
                cmd = args[0]
                self.assertEqual(cmd[0], sys.executable)
                self.assertEqual(Path(cmd[cmd.index("--dir") - 1]), Path(panel.__file__).with_name("setup.py"))
                self.assertEqual(cmd[cmd.index("--dir") + 1:], [str(self.root)] + argv)
                self.assertGreater(options["timeout"], 0)
                self.assertFalse(options.get("shell"))

    def test_rejects_bad_names_flags_numbers_and_actions_before_subprocess(self):
        for data in [
            None, {"action": []}, {}, dict(action="upgrade"),
            dict(action="remove", name="--all"), dict(action="rotate", name="a;b"),
            dict(action="add", name="a\nb"), dict(action="add", name="a" * 33),
            dict(action="link", name="bob", primary=True), dict(action="link", name="bob", primary="false"),
            dict(action="remove", name="default", primary=True), dict(action="rotate", name="default", primary=True),
            dict(action="weight", name="z", value=17), dict(action="weight", name="z", value=True),
            dict(action="flow", value="auto 0"), dict(action="flow", value=10001),
            dict(action="flow", value=1.5), dict(action="flow", value=["50"]),
            dict(action="strategy", value="smart --force"), dict(action="pause", node=0),
            dict(action="resume", node=3), dict(action="resume", node=False),
        ]:
            with self.subTest(data=data), self.assertRaises(panel.PanelError):
                self.install.perform(data)
        self.run.assert_not_called()

    def test_named_default_and_primary_never_cross(self):
        revision = self.dialog()
        first = "https://t.me/proxy?server=example.org&port=443&secret=ee" + "11" * 16 + "6162"
        other = first.replace("11" * 16, "22" * 16)
        self.run.return_value = output(f"default: {first}\ndefault: {other}")
        result = self.install.perform(dict(action="link", revision=revision, name="default", primary=False))
        self.assertEqual([link["url"] for link in result["links"]], [other])
        self.assertIn("--all", self.run.call_args.args[0])
        self.run.return_value = output(f"default: {first}")
        with self.assertRaises(panel.PanelError):
            self.install.perform(dict(action="link", revision=revision, name="default", primary=False))
        result = self.install.perform(dict(action="link", revision=revision, name="default", primary=True))
        self.assertEqual([link["url"] for link in result["links"]], [first])
        self.cfg.pop("secret_file")
        self.write_config()
        with self.assertRaises(panel.PanelError):
            self.install.perform(dict(action="link", revision=revision, name="default", primary=True))

    def test_link_filters_names_and_telegram_urls(self):
        revision = self.dialog()
        link = "https://t.me/webproxy?server=example.org&secret=" + "a" * 32
        self.run.return_value = output(f"[alice] {link}\n[bob] {link.replace('example', 'private')}")
        result = self.install.perform(dict(action="link", revision=revision, name="alice"))
        self.assertEqual([row["url"] for row in result["links"]], [link])
        for bad in ["[bob] " + link, "[alice] javascript:private", "[alice] " + link + "&extra=private"]:
            self.run.return_value = output(bad)
            with self.assertRaises(panel.PanelError):
                self.install.perform(dict(action="link", revision=revision, name="alice"))

    def test_doctor_checks_and_explicit_version_lookup_only(self):
        self.run.return_value = output(json.dumps({"https": False, "certificate_days": 3,
            "dcs": {"2": {"ok": True, "rtt_ms": 15, "address": "private"}},
            "recommendations": ["private"]}), 1)
        self.fetch.side_effect = None
        self.fetch.return_value = [{"tag_name": "v0.8.0", "assets": [
            {"name": file, "browser_download_url": "private"} for file in ("install.sh", "setup.py")]}]
        for _ in range(2):
            answer = self.install.perform({"action": "doctor"})
            self.assertEqual(answer["available_version"], "v0.8.0")
            self.assertNotIn("private", json.dumps(answer))
            self.assertTrue(any(not row["ok"] for row in answer["checks"]))
            self.assertTrue(any("15" in row["detail"] for row in answer["checks"]))
        self.fetch.assert_called_once()

    def test_doctor_compose_timeout_does_not_imply_stopped_container(self):
        self.run.return_value = output(json.dumps({"error": "compose_timeout", "stderr": "private"}), 1)
        answer = self.install.perform({"action": "doctor"})
        self.fetch.assert_not_called()
        (check,) = answer["checks"]
        self.assertIs(check["ok"], False)
        self.assertIs(check.get("skipped"), True)
        self.assertIn("Docker Compose", check["detail"])
        self.assertNotIn("private", json.dumps(answer))
        (stopped,) = panel._doctor({"error": "container_stopped"})
        self.assertNotIn("skipped", stopped)
        self.assertIs(stopped["ok"], False)

    def test_doctor_partial_timeouts_preserve_measured_results(self):
        report = {
            "stats_error": "compose_timeout", "https": True, "certificate_days": 60,
            "dcs": {
                "1": {"ok": False, "rtt_ms": None, "error": "compose_timeout", "stdout": "private"},
                "2": {"ok": False, "rtt_ms": None},
                "3": {"ok": True, "rtt_ms": 32},
                "4": {"ok": "private", "error": "compose_timeout"},
                "5": {"ok": False, "error": "private", "skipped": True},
                "6": {"ok": False, "error": "compose_timeout"},
            },
        }
        self.run.return_value = output(json.dumps(report), 1)
        checks = self.install.perform({"action": "doctor"})["checks"]
        self.fetch.assert_not_called()
        self.assertNotIn("private", json.dumps(checks))
        rows = {item["label"]: item for item in checks}
        self.assertEqual(list(rows), ["Статистика", "Локальный HTTPS", "Сертификат HTTPS",
                                      "Telegram DC 1", "Telegram DC 2", "Telegram DC 3", "Telegram DC 5"])
        for label in ("Статистика", "Telegram DC 1"):
            self.assertIs(rows[label]["ok"], False)
            self.assertIs(rows[label].get("skipped"), True)
            self.assertIn("Docker Compose", rows[label]["detail"])
        for label in ("Telegram DC 2", "Telegram DC 5"):
            self.assertIs(rows[label]["ok"], False)
            self.assertNotIn("skipped", rows[label])
            self.assertNotEqual(rows[label]["detail"], rows["Telegram DC 1"]["detail"])
        for label in ("Локальный HTTPS", "Сертификат HTTPS", "Telegram DC 3"):
            self.assertIs(rows[label]["ok"], True)
            self.assertNotIn("skipped", rows[label])
        self.assertIn("60", rows["Сертификат HTTPS"]["detail"])
        self.assertIn("32 мс", rows["Telegram DC 3"]["detail"])

    def test_failure_messages_never_contain_process_output(self):
        revision = self.dialog()
        captured = io.StringIO()
        with redirect_stdout(captured), redirect_stderr(captured):
            for failure in (subprocess.TimeoutExpired("private", 1), OSError("private"), output("private", 1)):
                def simulate(args, **kw):
                    if args[0] == "docker":
                        return self.docker(args, **kw)
                    if isinstance(failure, Exception):
                        raise failure
                    return failure
                self.run.side_effect = simulate
                with self.assertRaises(panel.PanelError) as err:
                    self.install.perform(dict(action="add", name="new", revision=revision))
                self.assertNotIn("private", str(err.exception))
        self.assertEqual(captured.getvalue(), "")

    def test_command_templates_dispatch_to_real_handlers(self):
        for operation, payload in (
            ("run_user_command", dict(action="rotate", name="alice-1")),
            ("run_live", dict(action="weight", name="bob", value=2)),
            ("run_live", dict(action="pause", node=2)),
            ("run_transport_command", dict(action="flow", value="auto 95")),
            ("run_egress_command", dict(action="strategy", value="smart")),
            ("run_link_command", dict(action="link", name="default", primary=False)),
            ("run_doctor_command", dict(action="doctor")),
        ):
            with self.subTest(operation=operation), patch.object(panel.setup, operation, return_value=0) as handler:
                argv = panel._arguments(payload, "edge", self.cfg)
                result = panel.setup.main(["--dir", str(self.root), *argv])
                self.assertEqual(result, 0)
                self.assertEqual(handler.call_count, 1)
                self.assertEqual(handler.call_args.args[0], self.root.resolve())
        self.run.assert_not_called()

    def test_no_removed_accounts_or_stale_route_observations(self):
        self.run.side_effect = self.docker
        self.policy["weights"]["removed"] = 2
        self.stats["egress_nodes"][0].update(stale=True, probe_ms=3, ack_ms=4)
        self.stats.update(live_strategy="ordered", flow_ceiling=150)
        view = self.install.snapshot()
        self.assertNotIn("removed", view["weights"])
        self.assertEqual(view["flow_ceiling"], 150)
        self.assertEqual(view["strategy"], "ordered")
        self.assertIsNone(view["egress_nodes"][0]["probe_ms"])
        self.assertIsNone(view["egress_nodes"][0]["probe_result"])
        # Per-request ACK has its own freshness check in the Rust writer.
        self.assertEqual(view["egress_nodes"][0]["ack_ms"], 4)

    def test_incomplete_release_download_does_not_hide_doctor_results(self):
        from http.client import IncompleteRead
        self.run.return_value = output(json.dumps({"https": True}))
        self.fetch.side_effect = IncompleteRead(b"private")
        for _ in range(2):
            report = self.install.perform({"action": "doctor"})
            self.assertTrue(report["checks"][0]["ok"])
            self.assertIsNone(report["available_version"])
        self.fetch.assert_called_once()

    def test_missing_and_unreadable_runtime_never_invent_activity(self):
        def starting(args, **kw):
            if "ps" in args:
                return output("running")
            if "logs" in args:
                raise subprocess.TimeoutExpired("private", 2)
            return output("private", 1)
        self.run.side_effect = starting
        view = self.install.snapshot()
        self.assertTrue(view["running"])
        self.assertTrue(view["stale"])
        self.assertIsNone(view["active_sessions"])
        self.assertFalse(view["events"])
        self.assertFalse(view["history"]["minutes"])

    def test_legacy_location_and_policy_read_timeout(self):
        def legacy(args, **kw):
            if args[-1].endswith("traffic-policy.json"):
                raise subprocess.TimeoutExpired("private", 2)
            if args[-1].startswith("/var/lib/mtevil-replay/"):
                return output("", 1)
            return self.docker(args, **kw)
        self.run.side_effect = legacy
        view = self.install.snapshot()
        self.assertFalse(view["policy_synced"])
        self.assertEqual(view["downstream_rx_bytes"], 6)
        self.assertIsNone(view["users"][0]["weight"])
        self.assertNotIn("private", json.dumps(view))

    def test_signed_dc_includes_negative_media_probes(self):
        self.cfg.update(role="direct", egress_upstreams=[])
        self.write_config()
        self.stats.update(role="direct", egress_nodes=[], policy_revision=0,
                          telegram_dc=[{"dc": dc, "rtt_ms": 12, "reachable": True}
                                       for dc in (-2, 2, False, "-2", -32769, 32768)])
        self.run.side_effect = self.docker
        rows = self.install.snapshot()["telegram_dc"]
        self.assertEqual([row["dc"] for row in rows], [-2, 2])
        self.assertEqual(rows[0]["rtt_ms"], 12)

    def test_legacy_or_failed_reload_has_no_mutation_revision(self):
        self.run.side_effect = self.docker
        old = self.stats.pop("users")
        legacy = self.install.snapshot()
        self.assertFalse(legacy["users_supported"])
        self.assertIsNone(legacy["revision"])
        self.stats["users"] = old
        for changes in ({"access_reload_failed": True}, {"policy_reload_failed": True},
                        {"access_checked_unix_ms": None}, {"access_generation": None},
                        {"ts_unix_ms": self.now - 30000}, {"policy_revision": 999}):
            with self.subTest(changes=changes), patch.dict(self.stats, changes):
                self.assertIsNone(self.install.snapshot()["revision"])

    def test_dialog_revision_survives_traffic_not_same_name_reissue_or_restart(self):
        rev = self.dialog()
        self.stats["active_sessions"] += 1
        self.stats["ts_unix_ms"] += 1
        self.stats["access_checked_unix_ms"] += 1
        self.assertEqual(self.install.snapshot()["revision"], rev)
        self.assertNotIn("private", rev)
        for changes in ({"access_generation": 2}, {"started_unix_ms": self.now - 1200},
                        {"policy_revision": 8}, {"access_reload_failed": True}):
            with self.subTest(changes=changes), patch.dict(self.stats, changes):
                for action in ("remove", "rotate", "weight", "link"):
                    with self.assertRaises(panel.PanelError):
                        self.install.perform(dict(action=action, name="alice", value=2, revision=rev))
        self.assertTrue(all(c.args[0][0] == "docker" for c in self.run.call_args_list))

    def test_disk_change_blocks_old_link_even_before_runtime_has_reloaded(self):
        rev = self.dialog()
        self.edited_ms = self.now - 100
        self.assertIsNone(self.install.snapshot()["revision"])
        with self.assertRaises(panel.PanelError):
            self.install.perform(dict(action="link", name="alice", revision=rev))
        self.stats["access_checked_unix_ms"] = self.now
        new = self.install.snapshot()["revision"]
        self.assertIsInstance(new, str)
        self.assertNotEqual(rev, new)
        with self.assertRaises(panel.PanelError):
            self.install.perform(dict(action="rotate", name="alice", revision=rev))
        self.assertTrue(all(c.args[0][0] == "docker" for c in self.run.call_args_list))

    def test_ordered_private_paths_and_policy_change_invalidate_route_dialogs(self):
        self.cfg["egress_upstreams"] = ["wss://node.example/first", "wss://node.example/second"]
        self.write_config()
        rev = self.dialog()
        for change in ("policy", "order"):
            if change == "policy":
                self.policy["revision"] = self.stats["policy_revision"] = 24
            else:
                self.policy["revision"] = self.stats["policy_revision"] = 23
                self.cfg["egress_upstreams"].reverse()
                self.write_config()
            for action in ("pause", "resume", "strategy"):
                with self.subTest(action=action), self.assertRaises(panel.PanelError):
                    self.install.perform(dict(action=action, value="smart", node=1, revision=rev))
        self.assertTrue(all(c.args[0][0] == "docker" for c in self.run.call_args_list))

    def test_lock_covers_recheck_and_command_and_fd_is_reused(self):
        rev = self.dialog()
        with panel.setup._traffic_lock(self.root):
            with self.assertRaises(panel.PanelError):
                self.install.perform(dict(action="rotate", name="alice", revision=rev))

        def locked(args, **kw):
            with self.assertRaises(RuntimeError), panel.setup._traffic_lock(self.root):
                self.fail("revision check outside lock")
            if args[0] == "docker":
                return self.docker(args, **kw)
            fd, = kw["pass_fds"]
            self.assertEqual(kw["env"]["MTEVIL_PANEL_LOCK_FD"], str(fd))
            # The subprocess receives a duplicate of the same open file description.
            with patch.dict(os.environ, MTEVIL_PANEL_LOCK_FD=str(os.dup(fd))):
                self.assertEqual(panel.setup.with_traffic_lock(self.root, lambda root: 42), 42)
            with self.assertRaises(RuntimeError), panel.setup._traffic_lock(self.root):
                self.fail("child released parent's lock")
            return output()
        self.run.side_effect = locked
        self.assertEqual(self.install.perform(dict(action="rotate", name="alice", revision=rev)), {"ok": True})

    def test_missing_revision_or_unknown_target_is_not_a_wildcard(self):
        rev = self.dialog()
        for action in ("remove", "rotate", "link", "weight", "add", "flow", "strategy", "pause", "resume"):
            with self.subTest(action=action), self.assertRaises(panel.PanelError):
                self.install.perform(dict(action=action, name="alice", value="smart" if action=="strategy" else 3, node=1))
        with self.assertRaises(panel.PanelError):
            self.install.perform(dict(action="link", name="absent", revision=rev))
        self.assertTrue(all(c.args[0][0] == "docker" for c in self.run.call_args_list))

    def test_removing_last_key_cannot_break_next_start(self):
        self.stats["users"] = self.stats["users"][:1]
        del self.cfg["secret_file"]
        self.write_config()
        self.run.return_value=output("")
        rev=self.dialog()
        with self.assertRaisesRegex(panel.PanelError, "последний"):
            self.install.perform(dict(action="remove",name="alice",revision=rev))
        self.assertTrue(all(call.args[0][0]=="docker" for call in self.run.call_args_list))

    def test_add_requires_live_reload_in_legacy_config(self):
        with self.assertRaisesRegex(panel.PanelError, "перезапустите"):
            panel._arguments({"action":"add","name":"adam"}, "direct", {"secret_file":"/private-key"})
