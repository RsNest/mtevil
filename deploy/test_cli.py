"""Exercise the installed Bash entrypoint without touching a deployment."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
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
        shutil.copyfile(Path(__file__).with_name("mtevilctl"), self.root / "mtevilctl")

    def cli(self, *args, check=True):
        return subprocess.run(["bash", str(self.root / "mtevilctl"), *args],
                              env=dict(os.environ, MTEVIL_DIR=str(self.root)), text=True,
                              capture_output=True, check=check)

    def test_shortcuts(self):
        for short, full in [
            (["check", "--json"], ["doctor", "--json"]),
            (["watch"], ["traffic", "--live"]),
            (["users", "add", "phone"], ["user", "add", "phone"]),
            (["users", "rotate", "phone"], ["user", "rotate", "phone"]),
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
        self.assertIn("panel", self.cli().stdout)
        self.assertIn("mtevilctl panel", self.cli("panel", "--help").stdout)
        self.assertIn("domain", self.cli().stdout)
        domain = self.cli("help", "domain").stdout
        self.assertEqual(self.cli("domain", "--help").stdout, domain)
        self.assertIn("mtevilctl domain backup.example.org", domain)
        self.assertIn("setup --webproxy", domain)
        self.assertIn("HTTPS", domain)
        self.assertIn("tuning", self.cli("help", "all").stdout)
        topic = self.cli("users", "remove", "phone", "--help").stdout
        self.assertEqual(topic, self.cli("help", "user").stdout)
        self.assertIn("user add", topic)
        self.assertIn("user rotate", topic)
        self.assertNotIn("rollback", topic)
        self.assertNotEqual(self.cli("help", "unknown", check=False).returncode, 0)

    def test_documented_commands_reach_setup_handlers(self):
        # Keep the original regressions even if the examples change.
        commands = {
            "users add phone", "users list", "users weight phone 2", "flow auto 90", "flow off",
            "routes strategy smart", "routes pause 2", "egress add 192.0.2.1:443", "egress hedge 250",
            "sni example.com", "adtag show", "multipath on", "schedule 04:30",
            "users remove phone", "flow auto", "sni", "traf", "reconfigure",
            "domain", "domain new-node.example.org",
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
            "run_archive_command", "run_panel_command", "run_comparison", "run_doctor_command", "run_status_command", "run_update_command",
            "perform_rollback", "run_link_command", "run_domain_command", "run_sni_command", "run_user_command",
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
            ("panel start", "run_panel_command"),
            ("backup a b", "run_archive_command"),
            ("restore", "run_archive_command"),
            ("update v0.2.0", "run_update_command"),
            ("rollback v0.6.1", "perform_rollback"),
            ("users del phone tablet", "run_user_command"),
            ("users rotate phone tablet", "run_user_command"),
            ("routes del 1 2", "run_egress_command"),
            ("sni example.com extra", "run_sni_command"),
            ("domain example.org extra", "run_domain_command"),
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

    def test_rotate_uses_init_and_resyncs_webproxy_without_displaying_keys(self):
        users = "/var/lib/mtevil/users.json"
        (self.root / "config.json").write_text(json.dumps({"role": "edge", "users_file": users}))
        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n  init:\n  tproxy:\n")
        (self.root / ".env").write_text("MTEVIL_WEBPROXY=1\n")
        argv = json.loads(self.cli("users", "rotate", "my-phone").stdout)
        captured = io.StringIO()
        dummy = subprocess.CompletedProcess([], 0, "private-value", "private-error")
        with patch.object(setup, "check_prerequisites"), patch.object(setup, "run", return_value=dummy) as run, \
                patch.object(setup, "run_link_command") as links, \
                patch.object(setup, "sync_tproxy_profiles_in_volume") as sync, \
                redirect_stdout(captured), redirect_stderr(captured):
            self.assertEqual(setup.main(argv), 0)
            commands = [c.args[0] for c in run.call_args_list]
            self.assertTrue(any(c[-7:] == ["/usr/local/bin/mtevil", "init", "user-rotate",
                                            "--users-file", users, "--name", "my-phone"] for c in commands))
            self.assertEqual(commands[-1][-2:], ["restart", "tproxy"])
            sync.assert_called_once()
            self.assertEqual(sync.call_args.kwargs["users_path"], users)
            links.assert_not_called()
            sync.side_effect = RuntimeError("private-value")
            self.assertEqual(setup.main(argv), 1)
            self.assertIn("tproxy", captured.getvalue())
            sync.reset_mock()
            dummy.returncode = 1
            self.assertEqual(setup.main(argv), 1)
            sync.assert_not_called()
        self.assertNotIn("private", captured.getvalue())

    def test_rotate_missing_users_file_never_creates_default_or_changes_config(self):
        cfg = self.root / "config.json"
        cfg.write_text(json.dumps({"secret_file": "/var/lib/mtevil/proxy-secret"}))
        before = cfg.read_bytes()
        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n")
        (self.root / ".env").touch()
        with patch.object(setup, "check_prerequisites"), patch.object(setup, "run") as run, \
                redirect_stderr(io.StringIO()):
            self.assertEqual(setup.run_user_command(self.root, "rotate", "default"), 1)
            self.assertEqual(cfg.read_bytes(), before)
            run.assert_not_called()

    def test_webproxy_preserves_both_default_keys_after_rotation(self):
        primary = "11" * 16
        named = {"default": "22" * 16, "default-user": "33" * 16}
        profiles = setup.build_tproxy_profiles_data(primary, named, "127.0.0.1:2398")["profiles"]
        self.assertEqual(len(profiles), 3)
        self.assertEqual(len({p["name"] for p in profiles}), 3)
        self.assertTrue(profiles[0]["secret"] == primary)
        self.assertTrue(any(p["secret"] == named["default"] for p in profiles))

    def test_add_default_refuses_primary_collision_before_any_write_or_link(self):
        config = self.root / "config.json"
        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n  init:\n")
        for webproxy in (False, True):
            (self.root / ".env").write_text("MTEVIL_WEBPROXY=1\n" if webproxy else "")
            cfg = {"secret_file": "/var/lib/mtevil/proxy-secret"}
            if webproxy:
                cfg["users_file"] = "/var/lib/mtevil/users.json"
            config.write_text(json.dumps(cfg))
            before = config.read_bytes()
            argv = json.loads(self.cli("users", "add", "default", "--sni", "example.org").stdout)
            log = io.StringIO()
            proc = subprocess.CompletedProcess([], 0, "private", "")
            with self.subTest(webproxy=webproxy), patch.object(setup, "check_prerequisites"), \
                    patch.object(setup, "run", return_value=proc) as run, \
                    patch.object(setup, "sync_tproxy_profiles_in_volume") as sync, \
                    patch.object(setup, "run_link_command", return_value=0) as links, \
                    redirect_stdout(log), redirect_stderr(log):
                self.assertEqual(setup.main(argv), 1)
                self.assertEqual(config.read_bytes(), before)
                self.assertIn("default", log.getvalue())
                self.assertNotIn("private", log.getvalue())
                run.assert_not_called()
                sync.assert_not_called()
                links.assert_not_called()

    def test_named_default_without_primary_gets_only_its_own_webproxy_link(self):
        cfg = {"users_file": "/var/lib/mtevil/users.json"}
        (self.root / "config.json").write_text(json.dumps(cfg))
        (self.root / "compose.yaml").write_text("services:\n  mtevil:\n  init:\n")
        (self.root / ".env").write_text(
            "MTEVIL_WEBPROXY=1\nMTEVIL_WEBPROXY_HOST=proxy.example.org\nMTEVIL_BIND=127.0.0.1\n")
        argv = json.loads(self.cli("users", "add", "default").stdout)
        proc = subprocess.CompletedProcess([], 0, "", "")
        named, inactive = "11" * 16, "22" * 16
        for leftover in (True, False):
            log = io.StringIO()
            with self.subTest(leftover=leftover), patch.object(setup, "check_prerequisites"), \
                    patch.object(setup, "run", return_value=proc), \
                    patch.object(setup, "volume_file_exists", return_value=leftover), \
                    patch.object(setup, "read_volume_secret", return_value=inactive), \
                    patch.object(setup, "read_users_map_from_volume", return_value={"default": named}), \
                    patch.object(setup, "write_volume_secret_stdin") as write, \
                    redirect_stdout(log), redirect_stderr(log):
                self.assertEqual(setup.main(argv), 0)
                self.assertTrue(named in log.getvalue() and inactive not in log.getvalue())
                profiles = json.loads(write.call_args.args[2])["profiles"]
                self.assertTrue(len(profiles) == 1 and profiles[0]["secret"] == named)

    def test_existing_webproxy_default_links_keep_primary_then_named_order(self):
        saved = {"config": {"secret_file": "/primary", "users_file": "/users.json"},
                 "MTEVIL_WEBPROXY_HOST": "proxy.example.org"}
        primary, named = "33" * 16, "44" * 16
        with patch.object(setup, "volume_file_exists", return_value=True), \
                patch.object(setup, "read_volume_secret", return_value=primary), \
                patch.object(setup, "read_users_map_from_volume", return_value={"default": named}):
            links = setup.render_webproxy_links_output([], saved, all_users=True)
            selected = setup.render_webproxy_links_output([], saved, user="default")
        self.assertEqual(len(links), 4)
        self.assertTrue(selected == links[:2])
        self.assertTrue(all(primary in link for link in selected))
        self.assertTrue(all(named in link for link in links[2:]))
