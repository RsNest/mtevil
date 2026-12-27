#!/usr/bin/env python3
"""Deploy test suite runner with strict skip enforcement (MTEVIL_REQUIRE_ALL_TESTS=1).

Suites:
  unit        pure Python/mock tests (no Docker required)
  smoke       real container startup, Direct, Edge/Egress, connection, config and stop checks
  integration real WebProxy, WSS/shared-443 and edge/egress rollout integration checks
  upgrade     full update matrix from previous versions and rollback checks
  full        every discovered deploy test (default, backward compatible)

Independent tests can run in parallel with --jobs N; each worker receives a
disjoint port range and unique container/compose names (see test_setup.py).
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
import unittest

DEPLOY_DIR = Path(__file__).resolve().parent
SUITES = ("unit", "smoke", "integration", "upgrade", "full")

# Explicit non-unit assignment. Every other discovered deploy test is unit.
# Order inside each tuple is longest-first to balance parallel workers.
# Smoke coverage: container startup + Direct + config load + link + clean stop
# (short_direct, busy_443), Edge/Egress connection probe + rollback
# (real_container_token_rotation), config/cover check in container (cover_cert).
SUITE_TESTS = {
    "smoke": (
        "test_panel_gateway_docker.PanelGatewayDockerTests.test_loopback_https_restart_and_disable",
        "test_backup.BackupDockerTests.test_restore_on_fresh_project_preserves_telegram_link",
        "test_setup.SetupValidationTests.test_real_container_token_rotation_rollback_reconnects_edge_to_egress",
        "test_setup.SetupValidationTests.test_busy_443_prompts_new_port_and_starts_container",
        "test_setup.SetupValidationTests.test_short_direct_path_defaults_non_tty_no_ansi",
        "test_setup.SetupValidationTests.test_cover_cert_hostname_mismatch_from_container",
    ),
    "integration": (
        "test_setup.SetupValidationTests.test_linux_real_webproxy_tproxy_sidecar_bridge_site_and_user_sync",
        "test_setup.SetupValidationTests.test_linux_real_wss_egress_and_shared443_e2e",
    ),
    "upgrade": (
        "test_upgrade070.Upgrade070Tests.test_linux_real_v070_links_update_and_rollback",
        "test_setup.SetupValidationTests.test_linux_real_v060_traffic_upgrade",
        "test_setup.SetupValidationTests.test_linux_real_v040_to_head_update_matrix_and_rollback",
        "test_setup.SetupValidationTests.test_linux_real_v041_to_head_direct_split_and_rollback",
        "test_setup.SetupValidationTests.test_linux_real_two_image_rollback_restores_image_id_and_telegram",
    ),
}
_SUITE_MEMBERS = {suite: frozenset(tests) for suite, tests in SUITE_TESTS.items()}


def discover_all_ids(deploy_dir: Path = DEPLOY_DIR) -> list[str]:
    loader = unittest.defaultTestLoader
    suite = loader.discover(start_dir=str(deploy_dir), pattern="test_*.py", top_level_dir=str(deploy_dir))

    def flatten(item):
        if isinstance(item, unittest.TestSuite):
            for child in item:
                yield from flatten(child)
        else:
            yield item.id()

    return list(flatten(suite))


def classify(test_id: str) -> str:
    for suite, members in _SUITE_MEMBERS.items():
        if test_id in members:
            return suite
    return "unit"


def suite_test_ids(suite: str, all_ids: list[str] | None = None) -> list[str]:
    if suite not in SUITES:
        raise ValueError(f"unknown deploy suite: {suite}")
    if all_ids is None:
        all_ids = discover_all_ids()
    if suite == "full":
        return list(all_ids)
    if suite == "unit":
        non_unit = set().union(*_SUITE_MEMBERS.values())
        return [test_id for test_id in all_ids if test_id not in non_unit]
    known = set(all_ids)
    missing = [test_id for test_id in SUITE_TESTS[suite] if test_id not in known]
    if missing:
        raise RuntimeError(f"deploy suite {suite} references missing tests: {', '.join(missing)}")
    return [test_id for test_id in SUITE_TESTS[suite] if test_id in known]


def _print_summary(result: unittest.TestResult, prefix: str = "DEPLOY_TEST_SUMMARY") -> None:
    failed = len(result.failures)
    errors = len(result.errors)
    skipped = len(result.skipped)
    passed = result.testsRun - failed - errors - skipped
    print(
        f"{prefix}: total={result.testsRun} passed={passed} failed={failed} errors={errors} skipped={skipped}",
        flush=True,
    )


def _require_all() -> bool:
    return os.environ.get("MTEVIL_REQUIRE_ALL_TESTS") == "1"


def _run_one_worker(test_id: str) -> int:
    sys.path.insert(0, str(DEPLOY_DIR))
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromName(test_id)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    _print_summary(result, prefix="DEPLOY_WORKER_SUMMARY")
    if _require_all() and result.skipped:
        print(
            f"ERROR: MTEVIL_REQUIRE_ALL_TESTS=1 but {len(result.skipped)} deploy test(s) were skipped",
            file=sys.stderr,
        )
        return 1
    return 0 if result.wasSuccessful() else 1


def _run_sequential(test_ids: list[str]) -> int:
    sys.path.insert(0, str(DEPLOY_DIR))
    loader = unittest.defaultTestLoader
    suites = loader.loadTestsFromNames(test_ids)

    class TextResult(unittest.TextTestResult):
        pass

    runner = unittest.TextTestRunner(verbosity=2, resultclass=TextResult)
    result = runner.run(suites)
    _print_summary(result)
    if _require_all() and result.skipped:
        print(
            f"ERROR: MTEVIL_REQUIRE_ALL_TESTS=1 but {len(result.skipped)} deploy test(s) were skipped",
            file=sys.stderr,
        )
        return 1
    return 0 if result.wasSuccessful() else 1


def _run_parallel(test_ids: list[str], jobs: int) -> int:
    slots: queue.Queue[int] = queue.Queue()
    for index in range(jobs):
        slots.put(index)
    pattern = re.compile(
        r"DEPLOY_WORKER_SUMMARY: total=(\d+) passed=(\d+) failed=(\d+) errors=(\d+) skipped=(\d+)"
    )
    totals = {"total": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    crashed = False

    def run_child(test_id: str):
        slot = slots.get()
        try:
            env = os.environ.copy()
            env["MTEVIL_TEST_WORKER_INDEX"] = str(slot)
            env["PYTHONPATH"] = str(DEPLOY_DIR) + os.pathsep + env.get("PYTHONPATH", "")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--worker-test",
                    test_id,
                ],
                env=env,
                cwd=str(DEPLOY_DIR.parent),
                capture_output=True,
                text=True,
            )
            match = pattern.search(proc.stdout)
            summary = None
            if match:
                keys = ("total", "passed", "failed", "errors", "skipped")
                summary = {key: int(match.group(idx)) for idx, key in enumerate(keys, 1)}
            return test_id, proc.returncode, proc.stdout, proc.stderr, summary
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(run_child, test_id) for test_id in test_ids]
        for future in as_completed(futures):
            test_id, returncode, stdout, stderr, summary = future.result()
            if stdout:
                print(stdout, end="" if stdout.endswith("\n") else "\n", flush=True)
            if stderr:
                print(stderr, end="" if stderr.endswith("\n") else "\n", file=sys.stderr, flush=True)
            if summary is None:
                crashed = True
                print(f"ERROR: worker for {test_id} produced no summary (rc={returncode})", file=sys.stderr)
                totals["errors"] += 1
                continue
            for key in totals:
                totals[key] += summary[key]
            if returncode not in (0, 1):
                crashed = True
                print(f"ERROR: worker for {test_id} exited with {returncode}", file=sys.stderr)

    print(
        "DEPLOY_TEST_SUMMARY: "
        f"total={totals['total']} passed={totals['passed']} failed={totals['failed']} "
        f"errors={totals['errors']} skipped={totals['skipped']}",
        flush=True,
    )
    if _require_all() and totals["skipped"] > 0:
        print(
            f"ERROR: MTEVIL_REQUIRE_ALL_TESTS=1 but {totals['skipped']} deploy test(s) were skipped",
            file=sys.stderr,
        )
        return 1
    if crashed or totals["failed"] or totals["errors"]:
        return 1
    return 0


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run mtevil deploy tests by suite")
    parser.add_argument("--suite", choices=SUITES, default="full", help="test group to run (default: full)")
    parser.add_argument(
        "--jobs",
        type=int,
        default=int(os.environ.get("MTEVIL_TEST_JOBS") or 1),
        help="number of parallel test workers (default: 1)",
    )
    parser.add_argument("--worker-test", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.jobs < 1:
        parser.error("--jobs must be >= 1")
    return args


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.worker_test:
        return _run_one_worker(args.worker_test)
    all_ids = discover_all_ids()
    test_ids = suite_test_ids(args.suite, all_ids)
    print(f"DEPLOY_TEST_SUITE: suite={args.suite} tests={len(test_ids)} jobs={args.jobs}", flush=True)
    if not test_ids:
        print(f"ERROR: no deploy tests selected for suite {args.suite}", file=sys.stderr)
        return 1
    if args.jobs > 1 and len(test_ids) > 1:
        return _run_parallel(test_ids, args.jobs)
    return _run_sequential(test_ids)


if __name__ == "__main__":
    raise SystemExit(main())
