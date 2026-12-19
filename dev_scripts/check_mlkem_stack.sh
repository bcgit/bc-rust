#!/usr/bin/env bash
# Checks that the operations of ML-KEM's two forms (bouncycastle_pqc::mlkem and
# bouncycastle_pqc::mlkem_lowmemory) and of X25519MLKEM768
# (bouncycastle_hybrid::x25519mlkem768) leave nothing of what they handled on the stack they
# used, over dev_scripts/mlkem_stack_harness: for each operation it paints the stack, runs the
# operation, copies the dead stack out and searches the copy for the words of every secret the
# operation handled (the seed's d and z, the noise seed, s-hat as dkPKE encodes it and as the
# coefficients a key holds, the encapsulation randomness m, K and r, the implicit-rejection
# value, what a KDF derived, and for the hybrid the X25519 keys and both halves of the shared
# secret). The operations, for each of the three parameter sets in each form, are the
# generation of a key pair from an RNG and from a seed, into a key the caller holds and by
# value, the decoding, encoding, copying, comparing and expanding of a private key, the
# derivation of its public key where that reads the seed, encapsulation to the plain and the
# expanded public key through the key role, by value, with supplied randomness and through the
# HKDF pairing, and decapsulation with the plain and the expanded private key likewise, of a
# ciphertext made to the key and of one that is rejected.
#
# Each operation is also run twice at the same addresses over different secrets (two seeds, two
# draws of the RNG), and the two copies of the stack compared: but for the public key and the
# ciphertext, they must be the same, to the byte below the call. That needs no known value, so
# it reaches the arithmetic's intermediates, which the search has no name for.
#
# Controls: nothing run must leave nothing and the same stack twice, and a copy of a seed left
# in a frame must be found by the search and by the comparison, so that a check that finds
# nothing is noticed.
#
# Reported and not failed (lines marked `left`): the comparison of X25519MLKEM768 over two
# X25519 keys, X25519's scalar multiplication leaving part of its field inversion, by decision.
# The hybrid's own frames are decided by the lines that run over one X25519 key.
#
# What a pass shows: that in a release build for the host, by the installed toolchain, the
# wipes reach as far as the operations write. The wipes are sized by measurement on x86-64
# and arm64 Linux, and CI runs this on both (.github/workflows/mlkem-stack.yml). A pass
# says nothing of another target or another compiler, and nothing of a debug build, whose frames
# are larger and are not covered. It does not look at registers, at the heap, or at what a caller
# does with a key it was returned, and what the caller's own registers held is out of its
# scope: the harness zeroes them before each operation.
#
# To size a wipe again, or to size the wipes for another target:
#
#   ./dev_scripts/check_mlkem_stack.sh measure [toolchain]
#
# (MLKEM_STACK_MEASURE=1 does the same.) It runs the program the check runs, built the same
# way, with the argument `measure`. A wipe overwrites its frame through `memset`, and the
# harness is linked with its own, which copies the stack before it zeroes a piece of it: so for
# each operation there is the stack as it was before the operation's own wipe, with the wipes
# below it done, and nothing of the library is compiled differently to get it. No line fails,
# and one `least` line is printed for each constant: how far below where the wipe starts the
# deepest byte lies that differs between the two runs or is a word of a secret, the deepest of
# the constant's operations for each parameter set, and that with a quarter more.
# `<name>_WIPE_VECS` vectors and `<name>_WIPE_WORDS` 64-bit words have to come to the least
# with the constant's headroom, the deepest of every compiler and target measured. `None` is a
# constant with an operation whose wipe was not seen, which is then not measured.
#
# A least counts on the inner wipes as they are: after one of them is made smaller, measure
# again. The two runs are one executable, and the script ends by comparing them: how far below
# the call each operation wrote, with every wipe done, in a run of the check and in the
# measuring run. That guards against the measuring run's own copying writing into the stack it
# measures and against an operation missing from one of the two: a line that differs by more
# than 64 bytes, or is in one run only, is printed as DISAGREE and the script exits 1.
#
# The check's run uses the harness's `memset` and `memcpy` too. They are byte loops with a frame
# of their own, so they can only add writes below a wipe, a false FAIL, and never hide residue.
#
# On another target (arm64, say), from the repository root, with stable and with the minimum
# supported Rust, and then the check itself with the sizes as they are:
#
#   ./dev_scripts/check_mlkem_stack.sh measure
#   ./dev_scripts/check_mlkem_stack.sh measure 1.88.0
#   ./dev_scripts/check_mlkem_stack.sh
#   ./dev_scripts/check_mlkem_stack.sh check 1.88.0
#
# or, as cargo commands that set no variable and need no script (`depths` is the check with
# each line's depth printed, for comparing with `measure`'s by eye):
#
#   cargo run --release --manifest-path dev_scripts/mlkem_stack_harness/Cargo.toml --target-dir target/mlkem-stack -- measure
#   cargo run --release --manifest-path dev_scripts/mlkem_stack_harness/Cargo.toml --target-dir target/mlkem-stack -- depths
#   cargo +1.88.0 run --release --manifest-path dev_scripts/mlkem_stack_harness/Cargo.toml --target-dir target/mlkem-stack-msrv -- measure
#   cargo +1.88.0 run --release --manifest-path dev_scripts/mlkem_stack_harness/Cargo.toml --target-dir target/mlkem-stack-msrv -- depths
#
# MLKEM_STACK_ONLY=<text> runs the lines whose label contains the text, and STACK_DETAIL=1 prints
# where each finding lies and, when measuring, each operation's line.
#
#   ./dev_scripts/check_mlkem_stack.sh [check|measure] [toolchain]
set -euo pipefail

cd "$(dirname "$0")/mlkem_stack_harness"

mode="${1:-check}"
if [ "$mode" != check ] && [ "$mode" != measure ]; then
    echo "usage: $0 [check|measure] [toolchain]" >&2
    exit 2
fi
if [ -n "${MLKEM_STACK_MEASURE:-}" ]; then
    mode=measure
fi
cargo=(cargo)
if [ -n "${2:-}" ]; then
    cargo=(cargo "+$2")
fi

# Built where it is then run from, whatever CARGO_TARGET_DIR or a cargo config says.
rm -rf target
"${cargo[@]}" build --release --target-dir target
if [ "$mode" != measure ]; then
    target/release/mlkem_stack_harness
    exit
fi

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
# The check's own result is not this run's: only its depths are read.
env -u MLKEM_STACK_MEASURE target/release/mlkem_stack_harness depths > "$out/checked" || true
target/release/mlkem_stack_harness measure > "$out/measuring"
if [ -n "${STACK_DETAIL:-}" ]; then
    cat "$out/measuring"
else
    grep -v '^depth ' "$out/measuring"
fi
awk -F': used ' '
    /^depth / {
        split($2, rest, ",")
        if (FILENAME == ARGV[1]) { checked[$1] = rest[1]; next }
        if (!($1 in checked)) { print "DISAGREE " substr($1, 7) ": not in the checked run"; bad++; next }
        d = rest[1] - checked[$1]
        if (d < 0) d = -d
        lines++
        if (d > largest) largest = d
        if (d > 64) {
            print "DISAGREE " substr($1, 7) ": wrote to " checked[$1] " in the checked run, " rest[1] " in the measuring run"
            bad++
        }
    }
    END {
        printf "the two runs: %d operations compared, %d differ by more than 64 bytes, the largest difference %d bytes\n", lines, bad, largest
        exit (bad > 0 || lines == 0)
    }' "$out/checked" "$out/measuring"
