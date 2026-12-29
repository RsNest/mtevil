import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import textwrap
import unittest
from unittest.mock import patch

from ci_scope import ALL, DEPLOY_FLAGS, deploy_matrix, scope, select

ROOT = Path(__file__).resolve().parent.parent
FULL_DEPLOY = {"docker", *DEPLOY_FLAGS}
PANEL_DEPLOY = FULL_DEPLOY | {"browser"}
DATA_PLANE = {"rust", "docker", "deploy_smoke"}
CORE = {"rust", "docker", "deploy_smoke", "fuzz"}
SENSITIVE_DEPLOY = {"rust", *FULL_DEPLOY}


def _load_deploy_runner():
    path = ROOT / "deploy" / "run_tests.py"
    spec = importlib.util.spec_from_file_location("mtevil_deploy_run_tests", path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


class RequiredChecksTests(unittest.TestCase):
    def test_browser_is_required_exactly_when_selected(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        gate = workflow.split("\n  required:\n", 1)[1]
        self.assertIn("browser", gate.split("needs: [", 1)[1].split("]", 1)[0].split(", "))
        self.assertIn("browser: ${{ steps.paths.outputs.browser }}", workflow)
        script = textwrap.dedent(gate.split("python3 - <<'PY'\n", 1)[1]).split("\nPY\n", 1)[0]
        for flag, result, ok in (
            ("true", "success", True), ("true", "skipped", False),
            ("true", "failure", False), ("true", "cancelled", False),
            ("false", "skipped", True), ("false", "success", False),
            (None, "skipped", False),
        ):
            with self.subTest(flag=flag, result=result):
                outputs = {key: "false" for key in ALL if key != "browser"}
                if flag is not None:
                    outputs["browser"] = flag
                outputs["deploy_matrix"] = "[]"
                jobs = {key: {"result": "skipped"} for key in
                        ("unit", "check", "security", "fuzz", "docker", "deploy")}
                jobs["scope"] = {"result": "success", "outputs": outputs}
                jobs["browser"] = {"result": result}
                run = subprocess.run([sys.executable, "-c", script], env={"NEEDS": json.dumps(jobs)},
                                     text=True, capture_output=True, timeout=10)
                self.assertEqual(run.returncode == 0, ok, run.stderr)
                if not ok:
                    self.assertIn("browser", run.stderr)


class ScopeTests(unittest.TestCase):
    def test_documentation_paths_only_need_hygiene(self):
        for path in (
            "README.md",
            "docs/media-check.md",
            "docs/failure-matrix.md",
            "docs/releases/v0.5.0.md",
            "docs/adr/007-module-boundaries.md",
            "task.md",
            "deploy/README.md",
            ".gitignore",
            ".github/ISSUE_TEMPLATE/feedback.yml",
        ):
            with self.subTest(path=path):
                self.assertEqual(select([path]), set())

    def test_pr_summary_runs_only_mandatory_python_checks(self):
        paths = [".github/announce_pr.py", "scripts/test_community.py"]
        self.assertEqual(select(paths), set())
        self.assertEqual(select(paths + ["deploy/install.sh"]), FULL_DEPLOY)

    def test_rust_crate_categories(self):
        for path, expected in {
            "crates/data-plane/src/main.rs": SENSITIVE_DEPLOY,
            "crates/data-plane/src/config.rs": SENSITIVE_DEPLOY,
            "crates/data-plane/src/access.rs": SENSITIVE_DEPLOY,
            "crates/data-plane/src/background.rs": SENSITIVE_DEPLOY,
            "crates/data-plane/src/config/runtime.rs": SENSITIVE_DEPLOY,
            "crates/data-plane/src/relay.rs": DATA_PLANE,
            "crates/data-plane/src/ws_egress.rs": CORE,
            "crates/proto/src/ws.rs": CORE,
            "tests/inv/chaos_egress.rs": DATA_PLANE,
            "crates/proto/src/wire.rs": CORE,
            "crates/me-pool/src/conn.rs": CORE,
            "crates/egress/src/lib.rs": CORE,
            "crates/guard/src/replay.rs": {"rust", "docker", "deploy_smoke"},
            "crates/harness/src/main.rs": {"rust"},
            "fuzz/fuzz_targets/test.rs": {"fuzz"},
            "deny.toml": {"security"},
        }.items():
            with self.subTest(path=path):
                self.assertEqual(select([path]), expected)

    def test_deploy_and_docker_changes_require_full_deploy_suite(self):
        for path in (
            "deploy/run_tests.py",
            "deploy/install.sh",
            "deploy/mtevilctl",
            "deploy/compose.yaml",
            "scripts/check_docker_hot.py",
            "Dockerfile",
            ".dockerignore",
        ):
            with self.subTest(path=path):
                self.assertEqual(select([path]), FULL_DEPLOY)
                self.assertTrue({"deploy_integration", "deploy_upgrade"} <= select([path]))

    def test_panel_changes_also_require_browser_checks(self):
        for path in (
            "deploy/setup.py",
            "deploy/build_panel.py",
            "deploy/panel.py",
            "deploy/panel_auth.py",
            "deploy/panel_data.py",
            "deploy/panel_gateway.py",
            "deploy/panel_assets/index.html",
            "deploy/panel_assets/nested/theme.css",
            "deploy/vendor/otp.whl",
        ):
            with self.subTest(path=path):
                self.assertEqual(select([path]), PANEL_DEPLOY)

    def test_browser_harness_only_and_mixed_changes(self):
        for path in (
            "scripts/panel_browser.cjs",
            "scripts/panel_browser_accounts.cjs",
            "scripts/panel_browser_login.cjs",
            "scripts/panel_browser_server.py",
            "scripts/panel_browser_connections.cjs",
            "scripts/panel_browser_deps/package-lock.json",
        ):
            with self.subTest(path=path):
                self.assertEqual(select([path]), {"browser"})
                mixed = select([path, "crates/data-plane/src/relay.rs"])
                self.assertEqual(mixed, DATA_PLANE | {"browser"})
                self.assertEqual(deploy_matrix(mixed), [])

    def test_full_ci_paths(self):
        self.assertIn("browser", ALL)
        for path in (
            "Cargo.toml",
            "Cargo.lock",
            "crates/guard/Cargo.toml",
            "crates/proto/Cargo.lock",
            "fuzz/Cargo.toml",
            ".github/workflows/ci.yml",
            ".github/workflows/release.yml",
            ".github/announce_release.py",
            "scripts/ci_scope.py",
            "unknown",
        ):
            with self.subTest(path=path):
                self.assertEqual(select([path]), set(ALL))

    def test_multiple_categories_are_unioned(self):
        self.assertEqual(
            select(["crates/data-plane/src/relay.rs", "crates/proto/src/wire.rs"]),
            DATA_PLANE | {"fuzz"},
        )
        self.assertEqual(
            select(["crates/data-plane/src/main.rs", "crates/proto/src/wire.rs"]),
            SENSITIVE_DEPLOY | {"fuzz"},
        )
        self.assertEqual(
            select(["deploy/setup.py", "deny.toml"]),
            PANEL_DEPLOY | {"security"},
        )
        self.assertEqual(
            select(["crates/guard/src/lib.rs", "fuzz/fuzz_targets/test.rs"]),
            {"rust", "docker", "deploy_smoke", "fuzz"},
        )
        self.assertEqual(
            select(["README.md", "crates/data-plane/src/main.rs"]),
            SENSITIVE_DEPLOY,
        )
        self.assertEqual(
            select(["docs/releases/v0.5.0.md", "crates/data-plane/src/main.rs", "README.md"]),
            SENSITIVE_DEPLOY,
        )
        self.assertEqual(select(["docs/releases/v0.5.0.md", "deploy/setup.py"]), PANEL_DEPLOY)
        self.assertEqual(
            select(["crates/data-plane/src/main.rs", "unknown"]),
            set(ALL),
        )

    def test_deploy_matrix_selection(self):
        smoke_only = {"rust", "docker", "deploy_smoke"}
        self.assertEqual(deploy_matrix(smoke_only), [])
        self.assertEqual(deploy_matrix(set(ALL)), ["smoke", "integration", "upgrade"])
        self.assertEqual(
            deploy_matrix(FULL_DEPLOY),
            ["smoke", "integration", "upgrade"],
        )
        self.assertEqual(deploy_matrix(set()), [])

    def test_scope_uses_complete_diff_without_renames(self):
        calls = []

        def fake_run(argv, stdout=None, check=False):
            calls.append(argv)
            class Result:
                returncode = 0
                stdout = b"crates/data-plane/src/main.rs\0README.md\0deleted/old\0"
            return Result()

        with patch("ci_scope.subprocess.run", side_effect=fake_run), patch.dict(
            "os.environ", GITHUB_EVENT_NAME="pull_request", GITHUB_REF_TYPE="branch", BASE_SHA="a" * 40
        ):
            self.assertEqual(scope(), ALL)
        argv = calls[0]
        self.assertIn("--no-renames", argv)
        self.assertIn("--name-only", argv)
        self.assertIn("-z", argv)
        self.assertEqual(argv[-1], "--")
        self.assertIn("a" * 40, argv)
        self.assertIn("HEAD", argv)

    def test_deleted_and_renamed_paths_are_classified(self):
        # --no-renames reports a rename as delete(old)+add(new); both paths must
        # be considered, so a rename out of a sensitive file still runs deploy tests.
        self.assertEqual(
            select(["crates/data-plane/src/relay.rs", "crates/data-plane/src/main.rs"]),
            SENSITIVE_DEPLOY,
        )
        self.assertEqual(
            select(["docs/releases/v0.5.0.md", "crates/data-plane/src/config.rs"]),
            SENSITIVE_DEPLOY,
        )
        self.assertEqual(select(["docs/old.md", "unknown/new"]), set(ALL))

    def test_mixed_docs_and_code_does_not_suppress_code_jobs(self):
        self.assertEqual(
            select(["docs/media-check.md", "crates/data-plane/src/config.rs", "deploy/setup.py"]),
            SENSITIVE_DEPLOY | PANEL_DEPLOY,
        )
        self.assertEqual(
            select(["README.md", "crates/proto/src/wire.rs"]),
            CORE,
        )

    def test_tag_always_builds_full_matrix_even_for_docs(self):
        with patch.dict("os.environ", GITHUB_EVENT_NAME="push", GITHUB_REF_TYPE="tag", BASE_SHA="abc"):
            with patch("ci_scope.subprocess.run") as diff:
                selected = scope()
                diff.assert_not_called()
        self.assertEqual(selected, set(ALL))
        self.assertEqual(deploy_matrix(selected), ["smoke", "integration", "upgrade"])

    def test_fallback(self):
        for event, base in (
            ("workflow_dispatch", "abc"),
            ("workflow_call", "abc"),
            ("schedule", "abc"),
            ("push", "0" * 40),
            ("pull_request", ""),
        ):
            with patch.dict("os.environ", GITHUB_EVENT_NAME=event, GITHUB_REF_TYPE="branch", BASE_SHA=base):
                self.assertEqual(scope(), set(ALL))


class DeploySuiteTests(unittest.TestCase):
    def test_all_deploy_tests_are_distributed_across_suites(self):
        runner = _load_deploy_runner()
        all_ids = runner.discover_all_ids()
        self.assertGreaterEqual(len(all_ids), 79)
        suites = {
            suite: runner.suite_test_ids(suite, all_ids)
            for suite in ("unit", "smoke", "integration", "upgrade")
        }
        assigned: list[str] = []
        for suite, ids in suites.items():
            self.assertTrue(ids, f"deploy suite {suite} is empty")
            self.assertEqual(ids, [tid for tid in ids if tid in set(all_ids)], suite)
            assigned.extend(ids)
        self.assertEqual(len(assigned), len(set(assigned)), "a deploy test is assigned to multiple suites")
        self.assertEqual(set(assigned), set(all_ids), "a deploy test is missing from all suites")
        for suite, expected in {
            "smoke": 6,
            "integration": 2,
            "upgrade": 5,
            "unit": len(all_ids) - 13,
        }.items():
            self.assertEqual(len(suites[suite]), expected, suite)
        self.assertEqual(set(runner.suite_test_ids("full", all_ids)), set(all_ids))
        self.assertEqual(
            {runner.classify(tid) for tid in all_ids},
            {"unit", "smoke", "integration", "upgrade"},
        )
        self.assertTrue(set(runner.SUITE_TESTS["smoke"]) <= set(all_ids))
        self.assertTrue(set(runner.SUITE_TESTS["integration"]) <= set(all_ids))
        self.assertTrue(set(runner.SUITE_TESTS["upgrade"]) <= set(all_ids))

    def test_smoke_and_upgrade_cover_required_workflows(self):
        runner = _load_deploy_runner()
        all_ids = set(runner.discover_all_ids())
        smoke = set(runner.suite_test_ids("smoke"))
        upgrade = set(runner.suite_test_ids("upgrade"))
        self.assertIn("test_backup.BackupDockerTests.test_restore_on_fresh_project_preserves_telegram_link", smoke)
        self.assertIn("test_panel_gateway_docker.PanelGatewayDockerTests.test_loopback_https_restart_and_disable", smoke)
        self.assertIn("test_upgrade070.Upgrade070Tests.test_linux_real_v070_links_update_and_rollback", upgrade)
        # Container start/config/link/stop + Edge/Egress + connection probe.
        for suffix in (
            "test_short_direct_path_defaults_non_tty_no_ansi",
            "test_busy_443_prompts_new_port_and_starts_container",
            "test_real_container_token_rotation_rollback_reconnects_edge_to_egress",
            "test_cover_cert_hostname_mismatch_from_container",
        ):
            test_id = f"test_setup.SetupValidationTests.{suffix}"
            self.assertIn(test_id, all_ids)
            self.assertIn(test_id, smoke)
        for suffix in (
            "test_linux_real_v040_to_head_update_matrix_and_rollback",
            "test_linux_real_v041_to_head_direct_split_and_rollback",
            "test_linux_real_v060_traffic_upgrade",
            "test_linux_real_two_image_rollback_restores_image_id_and_telegram",
        ):
            test_id = f"test_setup.SetupValidationTests.{suffix}"
            self.assertIn(test_id, all_ids)
            self.assertIn(test_id, upgrade)
