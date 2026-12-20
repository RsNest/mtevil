#!/usr/bin/env bash
# Reproducible local isolated-stand performance measurements.
# Runs the mock-DC child-process benchmark and the ME queue memory benchmark.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT_DIR="${MTEVIL_BENCH_OUT_DIR:-/tmp/opencode/mtevil-local-bench}"
mkdir -p "$OUT_DIR"
PROXY_OUT="$OUT_DIR/proxy.json"
ME_OUT="$OUT_DIR/me-queue.json"

MTEVIL_BENCH_OUT="$PROXY_OUT" cargo test --release -p mtevil-data-plane --locked --bin mtevil -- \
    perf_bench_local_isolated --ignored --nocapture --test-threads=1

MTEVIL_ME_BENCH_OUT="$ME_OUT" cargo test --release -p mtevil-data-plane --locked --bin mtevil -- \
    pr6_me_queue_memory_measurement --ignored --nocapture --test-threads=1

printf 'proxy results: %s\nme queue results: %s\n' "$PROXY_OUT" "$ME_OUT"
