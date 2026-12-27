#!/usr/bin/env bash
# Reproducible local media streaming / bad-network benchmark.
# Usage: scripts/run_media_bench.sh [quick|standard|stress|soak|bad-network]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SUITE="${1:-quick}"
OUT_DIR="${MTEVIL_MEDIA_BENCH_OUT_DIR:-/tmp/opencode/mtevil-media-bench}"
mkdir -p "$OUT_DIR"
OUT_JSON="$OUT_DIR/media-${SUITE}.json"
LOG_FILE="$OUT_DIR/media-${SUITE}.log"

case "$SUITE" in
    quick) test_path="tests::media_bench::media_bench_quick" ;;
    standard) test_path="tests::media_bench::media_bench_standard" ;;
    stress) test_path="tests::media_bench::media_bench_stress" ;;
    soak) test_path="tests::media_bench::media_bench_soak" ;;
    bad-network) test_path="tests::media_bench::media_bench_bad_network" ;;
    me-relay) test_path="me::tests::me_media_relay_pause_resume_and_close" ;;
    *)
        echo "usage: $0 [quick|standard|stress|soak|bad-network|me-relay]" >&2
        exit 2
        ;;
esac

set +e
output="$({
    MTEVIL_MEDIA_BENCH_OUT="$OUT_JSON" \
    MTEVIL_MEDIA_SOAK_SECONDS="${MTEVIL_MEDIA_SOAK_SECONDS:-600}" \
    MTEVIL_MEDIA_SOAK_RATE_MBPS="${MTEVIL_MEDIA_SOAK_RATE_MBPS:-80}" \
    MTEVIL_ME_MEDIA_MIB="${MTEVIL_ME_MEDIA_MIB:-256}" \
    cargo test --release -p mtevil-data-plane --locked --bin mtevil -- \
        "$test_path" --exact --ignored --nocapture --test-threads=1
} 2>&1)"
status=$?
set -e
printf '%s\n' "$output" > "$LOG_FILE"
if [ "$status" -ne 0 ]; then
    printf '%s\n' "$output" >&2
    exit "$status"
fi
if ! printf '%s\n' "$output" | grep -Eq 'test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out'; then
    printf 'ERROR: media benchmark %s did not run exactly one test (false-positive guard)\n' "$test_path" >&2
    printf '%s\n' "$output" | grep -E 'running [0-9]+ tests|test result:|test .* \.\.\.' >&2 || true
    exit 1
fi
if [ ! -s "$OUT_JSON" ]; then
    printf 'ERROR: media benchmark did not produce %s\n' "$OUT_JSON" >&2
    exit 1
fi
printf 'media benchmark suite=%s results=%s log=%s\n' "$SUITE" "$OUT_JSON" "$LOG_FILE"
