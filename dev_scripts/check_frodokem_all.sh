#!/usr/bin/env bash
# Runs every FrodoKEM stack check, and the constant-time check, on the host it is started on, each
# over the working tree as it stands, and exits 0 only if none fails:
#
#   dev_scripts/check_frodokem_stack.sh     the wipes against the depths the operations write
#   dev_scripts/check_frodokem_slot.sh      what a by-value refusal leaves in its result slot
#   dev_scripts/check_frodokem_ct.sh        no conditional branch, address or system-call
#                                           argument depending on a secret, under valgrind
#                                           memcheck; on macOS, which has no valgrind, it exits 3
#                                           and is shown as skipped, not as passing; on Linux
#                                           without valgrind it fails
#
# Each runs to its end whatever the others found; their exit statuses are printed in a summary.
# The builds need crates.io (or a cargo registry already holding the dependencies), and a Linux
# host or image needs valgrind for the third check (rust:1.94-bookworm or rust:1.88-bookworm with
# `apt-get install valgrind` is enough; the scripts also run git). The builds the wipes are checked
# on are macOS aarch64, arm64 Linux and x86-64 Linux, rustc 1.88 and 1.100.1. The x86-64 results
# that count are a native Intel host's; under emulation (--platform linux/amd64 on an arm64 host)
# they are shown but not relied on. A pass on one host says nothing of the others: run it on each.
#
#   ./dev_scripts/check_frodokem_all.sh
set -uo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
names=()
statuses=()
run() {
    local name="$1"
    shift
    echo "######## $name"
    "$@"
    local status=$?
    echo "######## $name: exit $status"
    names+=("$name")
    statuses+=("$status")
}

run check_frodokem_stack ./dev_scripts/check_frodokem_stack.sh
run check_frodokem_slot ./dev_scripts/check_frodokem_slot.sh
run check_frodokem_ct ./dev_scripts/check_frodokem_ct.sh

failed=0
echo "summary:"
for i in "${!names[@]}"; do
    if [ "${statuses[$i]}" = 0 ]; then
        echo "  ok    ${names[$i]}"
    elif [ "${names[$i]}" = check_frodokem_ct ] && [ "${statuses[$i]}" = 3 ]; then
        echo "  skip  ${names[$i]} (no valgrind on this host: not checked)"
    else
        echo "  FAIL  ${names[$i]} (exit ${statuses[$i]})"
        failed=1
    fi
done
echo "not run here: dev_scripts/check_frodokem_ct_asm.sh (needs nightly), run it separately"
exit "$failed"
