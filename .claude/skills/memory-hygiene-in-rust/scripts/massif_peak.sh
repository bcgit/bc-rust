#!/usr/bin/env bash
# Stack used by one or more mem_usage_benches functions, via valgrind massif.
#
#   massif_peak.sh <bin> <label> <bench_fn>...
#   e.g. massif_peak.sh bench_mldsa_mem_usage after bench_mldsa44_sign bench_mldsa44_verify
#
# For each function it rewrites main() of mem_usage_benches/src/<bin>.rs to call only that function
# (an argument with a parenthesis in it is taken as the whole call), builds --release, and runs the
# binary under massif twice, as mem_usage_benches/src/measure.rs describes: once as it is, and once
# with the argument `baseline`, which enters the frame the operation is measured in and runs
# nothing. It prints "<label> <fn> <used> <peak> <baseline_peak>", `used` being the difference:
# the stack the operation used, in bytes. The bench source is restored afterwards (also on failure).
# It stops with an error for a bench that does not use `mem_usage_benches::measure`, whose own
# `measure` ignores `baseline`, and reports a function as FAILED when its two peaks are equal,
# which is a function that measured nothing: either way the difference would be a plausible 0.
# TOOLCHAIN=1.100.0 builds with that toolchain; give each toolchain its own CARGO_TARGET_DIR.
# MASSIF_STDIN names a file for both runs to read as standard input (bench_slhdsa_mem_usage's
# verify benches read the signature there).
# Per-run artifacts go to $MASSIF_OUT (default /tmp/massif_peak): the massif files, stdout and
# stderr of the bench, so outputs can be diffed between labels (signatures must be identical,
# verifies must succeed) and the massif time series can be inspected:
#   awk -F= '/^time=/{t=$2} /^mem_stacks_B=/{print t, $2}' $MASSIF_OUT/massif_<label>_<fn>.out
#
# Run from the repository root. Do not edit the bench source while this is running.
set -euo pipefail
BIN=$1; LABEL=$2; shift 2
OUT=${MASSIF_OUT:-/tmp/massif_peak}; mkdir -p "$OUT"
TARGET=${CARGO_TARGET_DIR:-target}
CARGO=(cargo); [ -n "${TOOLCHAIN:-}" ] && CARGO=(rustup run "$TOOLCHAIN" cargo)
F="mem_usage_benches/src/$BIN.rs"
if ! grep -q 'use mem_usage_benches::measure::' "$F"; then
  echo "$BIN does not use mem_usage_benches::measure: massif cannot measure it (see mem_usage_benches/src/measure.rs)" >&2
  exit 1
fi
SAVED="$OUT/${BIN}_saved_${LABEL}.rs"
cp "$F" "$SAVED"
trap 'cp "$SAVED" "$F"' EXIT

# The peak of one run, or nothing if the bench failed (a panic, "Verification failed").
# massif keeps a peak only to within --peak-inaccuracy of the total, 1% by default, which is
# 10 kB under the padding `measure` runs the operation below.
peak() { # <name> [argument]
  local massif="$OUT/massif_$1.out"
  valgrind --tool=massif --heap=no --stacks=yes --peak-inaccuracy=0.0 \
    --massif-out-file="$massif" \
    -- "$TARGET/release/$BIN" ${2:+"$2"} <"${MASSIF_STDIN:-/dev/null}" \
    >"$OUT/out_$1.txt" 2>"$OUT/err_$1.txt" || return 0
  grep '^mem_stacks_B=' "$massif" | cut -d= -f2 | sort -n | tail -1
}

for fn in "$@"; do
  cp "$SAVED" "$F"
  python3 - "$F" "$fn" <<'PY'
import sys
path, fn = sys.argv[1], sys.argv[2]
src = open(path).read()
i = src.index("fn main() {")
call = fn if "(" in fn else fn + "()"
open(path, "w").write(src[:i] + "fn main() {\n    " + call + "\n}\n")
PY
  "${CARGO[@]}" build -q --release -p mem_usage_benches --bin "$BIN"
  name=$(printf '%s' "${LABEL}_${fn}" | tr -c 'A-Za-z0-9_.\n-' '_')
  run=$(peak "$name")
  base=$(peak "${name}_baseline" baseline)
  if [ -z "$run" ] || [ -z "$base" ]; then
    echo "$LABEL $fn FAILED (see $OUT/err_${name}.txt)"
    continue
  fi
  if [ "$run" -eq "$base" ]; then
    echo "$LABEL $fn FAILED (run and baseline both peak at $run: nothing ran under measure)"
    continue
  fi
  echo "$LABEL $fn $((run - base)) $run $base"
done
