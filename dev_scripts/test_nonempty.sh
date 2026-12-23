#!/usr/bin/env bash
# Runs the `cargo test` command given as its arguments and fails if that fails, or if a test
# binary it ran held no test. For the test binaries that are empty unless the build has a
# `cfg` (`#![cfg(bouncycastle_fips_integrity)]`, `#![cfg(bouncycastle_fips_corrupt_kat = ..)]`):
# with the `cfg` misspelt on either side such a binary is empty and passes. Name the binaries
# with `--test`; a whole-package run has doc-test and example binaries that hold none.
#
#   RUSTFLAGS='--cfg bouncycastle_fips_integrity' dev_scripts/test_nonempty.sh \
#       cargo test -p bouncycastle-digest --features fips --test integrity_fips_sha1_gate_tests
set -euo pipefail

log=$(mktemp)
trap 'rm -f "$log"' EXIT

"$@" 2>&1 | tee "$log"

if ! grep -q '^running [0-9]* tests\?$' "$log"; then
    echo "error: no test binary ran: $*" >&2
    exit 1
fi
if grep -q '^running 0 tests$' "$log"; then
    echo "error: a test binary held no test (is the cfg it needs set, and spelt as the file spells it?): $*" >&2
    exit 1
fi
