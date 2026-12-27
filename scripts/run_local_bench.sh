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

run_bench() {
    local test_path="$1"
    local log_file="$2"
    shift 2
    local output
    if ! output="$("$@" 2>&1)"; then
        printf '%s\n' "$output" >&2
        return 1
    fi
    printf '%s\n' "$output" > "$log_file"
    if ! printf '%s\n' "$output" | grep -Eq 'test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out'; then
        printf 'ERROR: benchmark %s did not run exactly one test (false-positive guard)\n' "$test_path" >&2
        printf '%s\n' "$output" | grep -E 'running [0-9]+ tests|test result:|test .* \.\.\.' >&2 || true
        return 1
    fi
}

run_bench tests::bench::perf_bench_local_isolated "$OUT_DIR/proxy.log" \
    env MTEVIL_BENCH_OUT="$PROXY_OUT" cargo test --release -p mtevil-data-plane --locked --bin mtevil -- \
    tests::bench::perf_bench_local_isolated --exact --ignored --nocapture --test-threads=1

run_bench me::tests::pr6_me_queue_memory_measurement "$OUT_DIR/me-queue.log" \
    env MTEVIL_ME_BENCH_OUT="$ME_OUT" cargo test --release -p mtevil-data-plane --locked --bin mtevil -- \
    me::tests::pr6_me_queue_memory_measurement --exact --ignored --nocapture --test-threads=1

printf 'proxy results: %s\nme queue results: %s\n' "$PROXY_OUT" "$ME_OUT"
