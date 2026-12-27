"""Exercise the installed Bash entrypoint without touching a deployment."""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import setup


class CliTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="proxy test ")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "setup.py").write_text("import json,sys; print(json.dumps(sys.argv[1:]))")

    def cli(self, *args, check=True):
        return subprocess.run(["bash", str(Path(__file__).with_name("mtevilctl")), *args],
                              env=dict(os.environ, MTEVIL_DIR=str(self.root)), text=True,
                              capture_output=True, check=check)

    def test_shortcuts(self):
        for short, full in [
            (["check", "--json"], ["doctor", "--json"]),
            (["watch"], ["traffic", "--live"]),
            (["users", "add", "phone"], ["user", "add", "phone"]),
            (["users", "remove", "bob"], ["user", "del", "bob"]),
            (["routes", "check"], ["egress", "check"]),
            (["traf", "--live"], ["traffic", "--live"]),
            (["reconfigure"], ["setup"]),
        ]:
            with self.subTest(short=short):
                self.assertEqual(self.cli(*short).stdout, self.cli(*full).stdout)
                self.assertEqual(json.loads(self.cli(*short).stdout),
                                 [full[0], "--dir", str(self.root), *full[1:]])

    def test_help_never_dispatches(self):
        self.assertIn("watch", self.cli().stdout)
        self.assertIn("tuning", self.cli("help", "all").stdout)
        topic = self.cli("users", "remove", "phone", "--help").stdout
        self.assertEqual(topic, self.cli("help", "user").stdout)
        self.assertIn("user add", topic)
        self.assertNotIn("rollback", topic)
        self.assertNotEqual(self.cli("help", "unknown", check=False).returncode, 0)

    def test_documented_commands_reach_setup_handlers(self):
        # Keep the original regressions even if the examples change.
        commands = {
            "users add phone", "users list", "users weight phone 2", "flow auto 90", "flow off",
            "routes strategy smart", "routes pause 2", "egress add 192.0.2.1:443", "egress hedge 250",
            "sni example.com", "adtag show", "multipath on", "schedule 04:30",
            "users remove phone", "flow auto", "sni", "traf", "reconfigure",
            "egress strategy ordered", "egress strategy round-robin", "link --all",
            "link --user phone", "link --sni example.com", "link --webproxy",
            "setup --self-steal", "setup --webproxy --managed-caddy", "setup --webproxy --cdn",
            "update --proxy-protocol-allow-from 192.0.2.0/24",
        }
        deploy = Path(__file__).resolve().parent
        for readme in (deploy / "README.md", deploy.parent / "README.md"):
            for line in readme.read_text(encoding="utf-8").splitlines():
                if line.strip().startswith("mtevilctl"):
                    commands.add(line.strip().removeprefix("mtevilctl").partition("#")[0].strip())
        help_all = self.cli("help", "all").stdout
        for line in help_all.splitlines():
            if line.startswith("  mtevilctl "):
                example = line.removeprefix("  mtevilctl ")
                commands.add(re.split(r"\s+(?=[А-ЯЁ]|\[experimental\])", example, maxsplit=1)[0])
        values = {
            "<команда>": "users", "<имя>": "phone", "[домен]": "example.com",
            "<адр>": "192.0.2.1:443", "<адрес>": "192.0.2.1:443", "<мс>": "250",
            "<ordered|round-robin|smart>": "smart", "<hex>": "ab" * 16,
            "[--json]": "--json", "[--live]": "--live", "[90]": "90",
        }

        # Replay the Bash wrapper's exact argv through the real parser in this
        # test runner's Python. Stop at dispatch, before Docker, SSH or prompts.
        class Dispatched(Exception):
            pass

        def stop(*args, **kwargs):
            raise Dispatched

        handlers = (
            "run_comparison", "run_doctor_command", "run_status_command", "run_update_command",
            "perform_rollback", "run_link_command", "run_sni_command", "run_user_command",
            "run_adtag_command", "run_egress_command", "run_cluster_command", "run_transport_command",
            "run_tuning_command", "run_traffic_command", "run_schedule", "run_live", "print_wizard_banner",
        )
        with patch.multiple(setup, **dict.fromkeys(handlers, stop)):
            for command in sorted(commands):
                for placeholder, value in values.items():
                    command = command.replace(placeholder, value)
                with self.subTest(command=command):
                    args = shlex.split(command)
                    output = self.cli(*args).stdout
                    if not args or args[0] in ("help", "--help"):
                        self.assertIn("mtevilctl", output)
                        continue
                    argv = json.loads(output)
                    self.assertEqual(argv[1:3], ["--dir", str(self.root)])
                    with self.assertRaises(Dispatched):
                        setup.main(argv)

    def test_stray_operands_stop_before_mutation(self):
        for command, handler in (
            ("update v0.2.0", "run_update_command"),
            ("rollback v0.6.1", "perform_rollback"),
            ("users del phone tablet", "run_user_command"),
            ("routes del 1 2", "run_egress_command"),
            ("sni example.com extra", "run_sni_command"),
            ("adtag clear extra", "run_adtag_command"),
            ("tuning extra", "run_tuning_command"),
        ):
            with self.subTest(command=command), patch.object(setup, handler) as dispatch:
                argv = json.loads(self.cli(*shlex.split(command)).stdout)
                with patch("sys.stderr"), self.assertRaises(SystemExit) as exc:
                    setup.main(argv)
                self.assertEqual(exc.exception.code, 2)
                dispatch.assert_not_called()
        with patch.object(setup, "run_update_command") as update:
            setup.main(json.loads(self.cli("update", "--version", "v0.2.0").stdout))
            self.assertEqual(update.call_args.kwargs["target_version_override"], "v0.2.0")

    def test_operands_and_flags_survive_mixed_order(self):
        with patch.object(setup, "run_user_command") as user:
            setup.main(json.loads(self.cli("users", "add", "test-a", "--sni", "example.com").stdout))
            user.assert_called_once_with(self.root.resolve(), "add", "test-a", sni_override="example.com")
        with patch.object(setup, "run_egress_command") as egress:
            setup.main(json.loads(self.cli("routes", "add", "--force", "node-2.example:443").stdout))
            egress.assert_called_once_with(self.root.resolve(), "add", "node-2.example:443", force=True)
