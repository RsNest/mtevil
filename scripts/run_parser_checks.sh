#!/usr/bin/env bash
# Run in a private directory. Never mutate the seed corpus or export raw inputs.
set -euo pipefail
cd "$(dirname "$0")/.."
dest=$(mktemp -d "${TMPDIR:-/tmp}/mtevil-fuzz.XXXXXXXX")
export dest
echo "Results $dest"
target=x86_64-unknown-linux-gnu
export target
cargo +nightly fuzz build --target "$target"
targets=$(cargo +nightly fuzz list)
test -n "$targets"
mkdir "$dest/corpus"
cp -R fuzz/corpus/. "$dest/corpus/"
# shellcheck disable=SC2016
printf '%s\n' "$targets" | xargs -P "${FUZZ_JOBS:-4}" -n 1 bash -eu -c '
    name=$1
    log="$dest/$name.log"
    mkdir -p "$dest/corpus/$name" "$dest/$name"
    cargo +nightly fuzz run --target "$target" "$name" "$dest/corpus/$name" -- \
        -artifact_prefix="$dest/$name/" -max_total_time=600 -timeout=10 \
        -rss_limit_mb=1024 -max_len=131072 -print_final_stats=1 > "$log" 2>&1
    grep -Eq "^Done [1-9][0-9]* runs in ([6-9][0-9]{2}|[1-9][0-9]{3,}) second" "$log"
    echo "$name $(grep "^Done " "$log")"
' check
python3 -I scripts/fuzz_local_inputs.py --seconds 600 --out "$dest/python.json"
