#!/usr/bin/env bash
# Checks that no refusal of a by-value operation of FrodoKEM's two forms
# (bouncycastle_pqc::frodokem and bouncycastle_pqc::frodokem_lowmemory) leaves anything of the key
# or the other secrets it was handed in the result slot the caller handed it, over
# dev_scripts/frodokem_slot_harness: each refusal runs into a painted heap slot, with the stack
# painted before the call, and the slot is searched for its secrets; its twin, the same
# operation's success, must show its key there, or the line fails as blind. What the slot is and
# how it is searched is dev_scripts/stack_result_slot.rs's; the lines, the operations left out
# and why, and the controls are the harness's own docs.
#
# Everything is built from a fresh scratch copy of the tree under test, whose tree hash is
# printed: FRODOKEM_SLOT_TREE (a tree or commit) if it is set, otherwise the working tree as it
# stands (tracked and untracked files, not ignored ones); with the caller's RUSTFLAGS, printed.
#
#   ./dev_scripts/check_frodokem_slot.sh            # release build
#   ./dev_scripts/check_frodokem_slot.sh --debug    # debug build
#
# Both exit 0 on a pass and 1 on a fail: what a refusal may leave in its caller's slot does not
# depend on the profile, so a debug build is held to the same criterion.
#
# It runs on the host it is started on. It has been run on macOS aarch64, arm64 Linux in docker
# (rust:1.94 and rust:1.88), and natively on x86-64 Linux on an Intel host (rustc 1.88 and
# 1.100.1). A run under amd64 emulation in docker (--platform linux/amd64 on an arm64 host,
# rust:1.94, rust:1.88, and rust:1.94 with RUSTFLAGS="-C target-cpu=x86-64-v3") is not
# relied on.
set -euo pipefail

profile=release
case "${1:-}" in
    "") ;;
    --debug) profile=debug ;;
    *) echo "usage: $0 [--debug]" >&2; exit 2 ;;
esac

repo=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/frodokem_slot.XXXXXX")
trap 'rm -rf "${scratch:?}"' EXIT
src="$scratch/src"
mkdir -p "$src"

if [[ -n "${FRODOKEM_SLOT_TREE:-}" ]]; then
    tree=$(git -C "$repo" rev-parse "${FRODOKEM_SLOT_TREE}^{tree}")
    # Checked out through an index of its own, so that nothing of the repository's changes.
    GIT_INDEX_FILE="$scratch/index" git -C "$repo" read-tree "$tree"
    GIT_INDEX_FILE="$scratch/index" git -C "$repo" checkout-index -a --prefix="$src/"
else
    # File by file, a symbolic link as a link; a name that ends in a slash is a directory with a
    # repository of its own, copied whole.
    made=""
    (cd "$repo" && git ls-files -co --exclude-standard -z) \
        | while IFS= read -r -d '' file; do
            file="${file%/}"
            case "$file" in */*) dir="${file%/*}" ;; *) dir=. ;; esac
            if [[ "$dir" != "$made" ]]; then
                mkdir -p "$src/$dir"
                made="$dir"
            fi
            cp -RPp "$repo/$file" "$src/$file"
        done
    tree=$(cd "$src" && git init -q && git add -A && git write-tree)
fi
echo "tree under test: $tree"
echo "RUSTFLAGS: ${RUSTFLAGS:-}"
echo "profile: $profile"

build=(cargo build -q --target-dir "$scratch/target")
[[ "$profile" == release ]] && build+=(--release)
(cd "$src/dev_scripts/frodokem_slot_harness" && "${build[@]}")

status=0
"$scratch/target/$profile/frodokem_slot_harness" || status=$?
exit "$status"
