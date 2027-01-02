#!/usr/bin/env bash
# Runs every test of the workspace at one commit, in parts side by side, over a build that is kept
# from run to run, so that a change to one crate rebuilds that crate and what depends on it.
#
#   dev_scripts/test_workspace.sh [--fresh] [<commit>]      (HEAD when none is named)
#
# The commit is checked out in a worktree of the script's own, so uncommitted changes are not
# tested and the checkout it is run from is not touched. It is `cargo test --workspace` under the
# `mutants` profile, optimised and without debug assertions, where CI's run has them: it does not
# take that run's place. --fresh deletes the kept build first.
#
# Environment:
#   BC_TEST_DATA_DIR, BC_WYCHEPROOF_DIR  the test data, at the commits CI pins; when not set,
#                                        bc-test-data and wycheproof beside the main checkout
#   BC_OPENSSL                           an OpenSSL 3.5 or later, for the TLS interoperation tests
#   TEST_WORKSPACE_DIR   the worktree, build and logs (default ~/.cache/bc-rust-test-workspace);
#                        the build takes about 9 GB
#   TEST_WORKSPACE_MAX_GB   a kept build over this is deleted first (default 30)
#   TEST_TOOLCHAIN          the rustup toolchain (default stable)
#   CARGO_BUILD_JOBS        compiler processes at once (default cargo's, one for each CPU)
#
# Each part's log is under <directory>/results/<commit>/. The last line is CLEAN or NOT CLEAN with
# the commit, and the exit status is 0 only for CLEAN: every part passed, and the tests left
# nothing in their TMPDIR.
set -u

fresh=false
if [ "${1:-}" = --fresh ]; then fresh=true; shift; fi
case "${1:-}" in -*) sed -n '2,/^set -u/p' "$0" | sed '$d;s/^# \{0,1\}//'; exit 2 ;; esac

repo=$(cd "$(dirname "$0")/.." && pwd) || exit 1
commit=$(git -C "$repo" rev-parse --short=9 "${1:-HEAD}^{commit}") || exit 1
# The checkout that holds the repository, where this one may be a worktree of it.
main=$(dirname "$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)")
export BC_TEST_DATA_DIR=${BC_TEST_DATA_DIR:-$main/../bc-test-data}
export BC_WYCHEPROOF_DIR=${BC_WYCHEPROOF_DIR:-$main/../wycheproof}
for data in "$BC_TEST_DATA_DIR" "$BC_WYCHEPROOF_DIR"; do
  [ -d "$data" ] || { echo "no test data at $data"; exit 1; }
done

base=${TEST_WORKSPACE_DIR:-$HOME/.cache/bc-rust-test-workspace}
mkdir -p "$base" && base=$(cd "$base" && pwd) || exit 1
tree=$base/tree target=$base/target logs=$base/results/$commit
mkdir "$base/lock" 2> /dev/null || { echo "a run is using $base; if none is, remove $base/lock"; exit 1; }
trap 'rmdir "$base/lock"' EXIT
trap 'exit 130' INT TERM

if [ ! -d "$tree" ]; then
  git -C "$repo" worktree prune
  git -C "$repo" worktree add -q --detach "$tree" "$commit" || exit 1
fi
[ -z "$(git -C "$tree" status --porcelain)" ] || { echo "$tree has changes of its own"; exit 1; }
git -C "$tree" checkout -q --detach "$commit" || exit 1
# Cargo.lock is not in git: the versions the checkout resolved, so that a release of a dependency
# does not rebuild everything.
[ ! -f "$repo/Cargo.lock" ] || cmp -s "$repo/Cargo.lock" "$tree/Cargo.lock" || cp "$repo/Cargo.lock" "$tree/"

if [ -d "$target" ]; then
  gb=$(($(du -sk "$target" | cut -f1) / 1048576))
  if $fresh || [ "$gb" -gt "${TEST_WORKSPACE_MAX_GB:-30}" ]; then
    echo "deleting the kept build ($gb GB)"
    rm -rf "$target"
  fi
fi

export CARGO_TARGET_DIR=$target TMPDIR=$base/tmp RUST_TEST_THREADS=${RUST_TEST_THREADS:-4}
rm -rf "$TMPDIR" "$logs"
mkdir -p "$TMPDIR" "$logs"
cd "$tree" || exit 1
test="rustup run ${TEST_TOOLCHAIN:-stable} cargo test --workspace --profile mutants --no-fail-fast"

start=$(date +%s)
if ! $test --no-run --all-targets > "$logs/build.log" 2>&1; then
  tail -n 40 "$logs/build.log"
  echo "NOT CLEAN $commit: it does not build ($logs/build.log)"
  exit 1
fi
built=$(date +%s)

parts=0
part() {
  local name=$1 began status
  shift
  began=$(date +%s)
  $test "$@" > "$logs/$name.log" 2>&1
  status=$?
  echo "$name: exit $status, $(($(date +%s) - began)) s" | tee -a "$logs/summary"
}
run() { parts=$((parts + 1)); part "$@" & }
# The integration tests by the first letter of their program's name, in parts that take about as
# long as each other; `rest` has every letter the others do not.
run lib --lib --bins --examples
run bench --bench '*'
run doc --doc
run ab --test '[ab]*'
run ce --test '[ce]*'
run f --test 'f*'
run m --test 'm*'
run r --test 'r*'
run st --test '[st]*'
run rest --test '[!abcefmrst]*'
wait
ended=$(date +%s)

cat "$logs"/*.log | awk '/^test result/ { n++; p += $4; f += $6; i += $8 }
  END { print n " programs: " p " passed, " f " failed, " i " ignored" }'
grep -h '^test .*\.\.\. FAILED' "$logs"/*.log
left=$(find "$TMPDIR" -mindepth 1 | sed -n '1,20p')
[ -z "$left" ] || printf 'the tests left these in TMPDIR:\n%s\n' "$left"
echo "build $((built - start)) s, tests $((ended - built)) s; logs in $logs"
if [ "$(grep -c ': exit 0,' "$logs/summary")" = "$parts" ] && [ -z "$left" ]; then
  echo "CLEAN $commit"
else
  echo "NOT CLEAN $commit"
  exit 1
fi
