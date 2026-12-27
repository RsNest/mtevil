"""Management commands must never require a live SSH host in CI."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import setup


class Cluster(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "config.json").write_text(json.dumps({
            "role": "edge", "egress_upstreams": ["127.0.0.1:1234", "127.0.0.2:2345"]}))
        self.inventory = self.root / "cluster.json"
        self.hosts = ["eu1", "eu2"]
        self.reports = {h: dict(version="v0.6.0", instance=str(i)*24, address=f"127.0.0.{i+1}", active=i, draining=False)
                        for i, h in enumerate(self.hosts)}
        self.updates = []

    def cli(self, *args):
        return setup.main(["cluster", "--dir", str(self.root), *args])

    def remote(self, host, target=None):
        if target:
            self.updates.append(host)
            self.reports[host]["version"] = target
        return dict(self.reports[host])

    def test_inventory_and_argument_boundaries(self):
        with patch.object(setup.subprocess, "run") as ssh:
            for host in ["name;id", "x y", "a\nb", "bad@host", "host/dir"]:
                self.assertEqual(self.cli("join", host), 1)
            ssh.assert_not_called()
            ssh.return_value = Mock(returncode=0, stdout=json.dumps(self.reports["eu1"]))
            self.assertEqual(self.cli("join", "eu1"), 0)
            self.assertEqual(self.cli("join", "eu1"), 0)
            self.assertEqual(ssh.call_count, 1)
            self.assertIn("-oStrictHostKeyChecking=yes", ssh.call_args.args[0])
            self.assertEqual(self.inventory.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(self.inventory.read_text()), ["eu1"])
            self.assertEqual(self.cli("remove", "eu1"), 0)
            self.assertEqual(json.loads(self.inventory.read_text()), [])

    def test_rolling_verifies_routes_between_hosts_and_skips_current(self):
        self.inventory.write_text(json.dumps(self.hosts))
        with patch.object(setup, "cluster_remote", self.remote), patch.object(
                setup, "run_egress_command", side_effect=[0, 0, 0, 0]) as check:
            self.assertEqual(self.cli("update", "v0.6.1"), 0)
            self.assertEqual(check.call_count, 3)
            self.assertEqual(self.cli("update", "v0.6.1"), 0)
            self.assertEqual(self.updates, self.hosts)

    def test_stops_before_touching_reserve(self):
        self.inventory.write_text(json.dumps(self.hosts))
        with patch.object(setup, "cluster_remote", self.remote), patch.object(
                setup, "run_egress_command", side_effect=[0, 1]):
            self.assertEqual(self.cli("update", "v0.6.1"), 1)
            self.assertEqual(self.updates, ["eu1"])

    def test_refuses_downgrade_duplicate_instances_and_unverified_target(self):
        self.inventory.write_text(json.dumps(self.hosts))
        with patch.object(setup, "cluster_remote", self.remote), patch.object(
                setup, "run_egress_command", return_value=0):
            self.assertEqual(self.cli("update", "v0.6.1;exit"), 1)
            self.assertEqual(self.cli("update", "v0.6.0-rc.1"), 1)
            self.reports["eu2"]["instance"] = self.reports["eu1"]["instance"]
            self.assertEqual(self.cli("update", "v0.6.1"), 1)
            self.assertEqual(self.updates, [])

    def test_local_report_omits_raw_container_and_runtime_data(self):
        import contextlib
        import io
        import time

        self.root.joinpath("config.json").write_text('{"role":"egress"}')
        stats = dict(ts_unix_ms=int(time.time()*1000), role="egress",
                     draining=False, active_relays=2, extra="private-data")
        output = io.StringIO()
        with patch.multiple(setup, run=Mock(return_value=Mock(returncode=0, stdout="privatecid")),
                            inspect_current_deployment=Mock(return_value=(None, None, "v0.6.0")),
                            read_container_runtime_stats=Mock(return_value=stats)), contextlib.redirect_stdout(output):
            self.assertEqual(self.cli("report"), 0)
        self.assertNotIn("private", output.getvalue())
        self.assertEqual(set(json.loads(output.getvalue())), {"version", "draining", "instance", "active"})

    def test_require_complete_positive_route_check(self):
        good = {"dc_tested": 2, "dc_reachable": True, "status": "ok"}
        self.assertTrue(setup.confirmed_routes(json.dumps([good, good]), 2))
        for output in ("", "[]", "{}", json.dumps([good]), json.dumps([good, None]),
                       json.dumps([good, dict(good, dc_tested=4)]),
                       json.dumps([good, dict(good, dc_reachable=False)])):
            self.assertFalse(setup.confirmed_routes(output, 2))
