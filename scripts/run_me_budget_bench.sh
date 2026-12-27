#!/usr/bin/env bash
# Compare ME inbound queue byte budgets (unlimited/main, 1/2/4/8 MiB) on local mock ME.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OUT_DIR="${MTEVIL_ME_BUDGET_OUT_DIR:-/tmp/opencode/mtevil-media-bench}"
mkdir -p "$OUT_DIR"
OUT_JSON="$OUT_DIR/me-budget-matrix.json"
LOG_FILE="$OUT_DIR/me-budget-matrix.log"

set +e
output="$({
    MTEVIL_ME_BUDGET_OUT="$OUT_JSON" \
    cargo test --release -p mtevil-data-plane --locked --bin mtevil -- \
        me::tests::me_queue_budget_matrix --exact --ignored --nocapture --test-threads=1
} 2>&1)"
status=$?
set -e
printf '%s\n' "$output" > "$LOG_FILE"
if [ "$status" -ne 0 ]; then
    printf '%s\n' "$output" >&2
    exit "$status"
fi
if ! printf '%s\n' "$output" | grep -Eq 'test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out'; then
    printf 'ERROR: ME budget benchmark did not run exactly one test (false-positive guard)\n' >&2
    printf '%s\n' "$output" | grep -E 'running [0-9]+ tests|test result:|test .* \.\.\.' >&2 || true
    exit 1
fi
if [ ! -s "$OUT_JSON" ]; then
    printf 'ERROR: ME budget benchmark did not produce %s\n' "$OUT_JSON" >&2
    exit 1
fi
printf 'ME budget matrix results=%s log=%s\n' "$OUT_JSON" "$LOG_FILE"
