#!/usr/bin/env bash
# A dudect-style statistical timing test of FrodoKEM (Reparaz, Balasch and Verbauwhede, "Dude, is
# my code constant time?", 2017), over dev_scripts/frodokem_timing_harness, in both modules
# (bouncycastle_pqc::frodokem and frodokem_lowmemory). Each test times one operation, with
# Instant, over two classes of input picked at random per measurement from a seeded generator,
# and applies Welch's t-test to the two classes' times, uncropped and cropped at five
# percentiles of the pooled times. A |t| of 4.5 or more is a leak.
#
# - decaps-random: decapsulation of a fixed valid ciphertext against random ones (the implicit
#   rejection path).
# - decaps-valid: a fixed valid ciphertext against other valid ones under the same key.
# - keygen: key generation from a fixed seed against random seeds (KeyPairFromSeed::from_seed_out).
#
# Two controls must be flagged, or the run fails, since a quiet tool would otherwise pass:
# an early-exit comparison of a secret against itself or random bytes, and the standard form's
# decapsulation followed by eight passes of that comparison of the ciphertext with the fixed one,
# a leak of about 1% of a decapsulation (tens of microseconds) under the noise of a real one. A
# single pass, a few microseconds, was not detected at the default count on an M-series laptop,
# so leaks that small are below what a default run can see.
#
# What a pass shows: on this machine, build and toolchain, at this number of measurements, no
# difference between the classes' mean times was large enough to detect, while a planted one of
# the control's size was. What it does not show: that the code is constant time. The test is
# statistical, so a leak smaller than the noise, one these input classes do not separate, one
# in an operation not run (encapsulation, the other key forms), or one on another CPU, compiler
# or target, passes. A failure can also be noise (frequency scaling, another process): rerun
# on an idle machine before trusting it, and with more measurements before dismissing it.
#
#   ./dev_scripts/measure_frodokem_timing.sh               # FrodoKEM-976-SHAKE, the default count
#   FRODOKEM_TIMING_MEASUREMENTS=100000 ./dev_scripts/measure_frodokem_timing.sh   # a long run
#   FRODOKEM_TIMING_SETS=all ./dev_scripts/measure_frodokem_timing.sh            # all eight sets
#   FRODOKEM_TIMING_SEED=7 ...                             # another class sequence and inputs
#
# The default, 8,000 measurements per test, takes about four minutes for one set on a laptop.
# Exit 0 on a pass, 1 on a leak or an undetected control, 2 if the build fails. It builds into
# the harness's own target/, whatever CARGO_TARGET_DIR says, offline.
set -uo pipefail

cd "$(dirname "$0")/frodokem_timing_harness"
measurements=${FRODOKEM_TIMING_MEASUREMENTS:-8000}
sets=${FRODOKEM_TIMING_SETS:-976shake}
seed=${FRODOKEM_TIMING_SEED:-1}

echo "toolchain: $(rustc --version)"
echo "host: $(uname -sm)"
cargo build -q --release --offline --target-dir target || exit 2

target/release/frodokem_timing_harness --sets "$sets" --measurements "$measurements" --seed "$seed"
