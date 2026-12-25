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
# What a pass shows: that in a release build for the host, by the installed toolchain, the
# wipes reach as far as the operations write. The wipes are sized by measurement on x86-64
# and arm64 Linux, and CI runs this on both, under the minimum supported Rust and under stable
# (.github/workflows/mlkem-stack.yml). A pass
# says nothing of another target or another compiler, and nothing of a debug build, whose frames
# are larger and are not covered. It does not look at registers, at the heap, or at what a caller
# does with a key it was returned, and what the caller's own registers held is out of its
# scope: the harness zeroes them before each operation.
#
# An X25519MLKEM768 line that fails over two X25519 keys and passes over one is X25519's wipe
# not reaching: WIPED_STACK_WORDS in crypto/ec/src/x25519.rs, sized by check_ecdsa_stack.sh.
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
# A least is counted from the call: a wipe whose zeroing begins within 160 bytes of the call is
# taken as starting there, so a frame above a wipe counts toward its least, and one of more
# than that is a wipe not seen. `STACK_DETAIL=1` prints each line's `depth`, with where its
# zeroing begins (`its zeroing's top`): the same in both builds, when no gate has a frame
# above a wipe.
# A constant whose least is 0 is not one to make 0: nothing was found under its wipe in the
# builds measured, and it is sized over the frames under that wipe, as its comment says. For
# X25519MLKEM768's `generate_out`, `encaps_out` and `decaps_out` the check reads those frames
# from its binary with objdump and fails when one outgrows its size less the quarter.
#
# A least counts on the inner wipes as they are: after one of them is made smaller, measure
# again. The two runs are one executable, and the script ends by comparing them: how far below
# the call each operation wrote, with every wipe done, in a run that copies nothing (`depths`)
# and in the measuring run. That guards against the copying writing into the stack it is of
# and against an operation missing from one of the two: a line that differs by more than 64
# bytes, or is in one run only, is printed as DISAGREE and the script exits 1.
#
# The check's run uses the harness's `memset` and `memcpy` too, and copies as the measuring run
# does. They are byte loops with a frame of their own, so they can only add writes below a
# wipe, a false FAIL, and never hide residue. With the copy, a line whose operation has a wipe
# fails when no wipe of its own is seen to end it, at the call and with nothing written after
# it: a wipe that was taken out fails, wherever its frames happen to be left clean, unless an
# inner wipe starts within 160 bytes of the call or the first frame begins by zeroing 256 bytes
# or more, and nothing is written after it, which the harness cannot tell from the wipe. The
# lines for which a wipe cannot be seen are named in the harness (`not_seen`), with the reason.
#
# On another target (arm64, say), from the repository root, with stable and with the minimum
# supported Rust, and then the check itself with the sizes as they are:
#
#   ./dev_scripts/check_mlkem_stack.sh measure
#   ./dev_scripts/check_mlkem_stack.sh measure 1.88.0
#   ./dev_scripts/check_mlkem_stack.sh
#   ./dev_scripts/check_mlkem_stack.sh check 1.88.0
#
# or, as cargo commands that set no variable and need no script (`depths` is the check without
# its copies, with each line's depth printed, for comparing with `measure`'s by eye):
#
#   cargo run --release --manifest-path dev_scripts/mlkem_stack_harness/Cargo.toml --target-dir target/mlkem-stack -- measure
#   cargo run --release --manifest-path dev_scripts/mlkem_stack_harness/Cargo.toml --target-dir target/mlkem-stack -- depths
#   cargo +1.88.0 run --release --manifest-path dev_scripts/mlkem_stack_harness/Cargo.toml --target-dir target/mlkem-stack-msrv -- measure
#   cargo +1.88.0 run --release --manifest-path dev_scripts/mlkem_stack_harness/Cargo.toml --target-dir target/mlkem-stack-msrv -- depths
#
# The check builds and runs the harness twice, without and with its `fips` feature: the second
# with the FIPS 140-3 gates, every self-test passed before the first line, and the pair-wise
# consistency test at the end of each key generation, an encapsulation and a decapsulation
# under key generation's wipe. `measure` does the same and prints both sets of leasts: a size is
# over the deeper of the two builds.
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

# Built where it is then run from, whatever CARGO_TARGET_DIR or a cargo config says: `build`
# with the features given.
rm -rf target
build() {
    "${cargo[@]}" build --release --target-dir target "$@"
    # Every stack wipe this program holds must be one check_stack_wipe.sh checks: see
    # list_stack_wipe_instances.py.
    python3 -I ../list_stack_wipe_instances.py --check --skip-legacy target/release
    # The harness's own `memset` and `memcpy`, which every wipe here is made through, are to be
    # leaves that save nothing, as the C library's are: what one pushed would lie directly below
    # the frame a wipe had just zeroed. Neither may name the stack pointer.
    if objdump -d --no-show-raw-insn target/release/mlkem_stack_harness | awk '
        /^[0-9a-f]+ <(memset|memcpy)>:$/ { fn = $2; seen++; next }
        /^$/ { fn = "" }
        fn != "" && /%rsp|[ \t,\[]sp[],]|\tpush|\tstp/ { print fn " " $0; bad = 1 }
        END { exit !(bad || seen != 2) }'; then
        echo "FAIL the harness's memset or memcpy uses the stack, or one of them was not found" >&2
        exit 1
    fi
}

# The frame audit. `measure` finds nothing left under X25519MLKEM768's three `_out` wipes on
# x86-64, so their sizes are not leasts but the frames under them with a quarter more. This
# reads, from the binary just built, the frames of the functions named after the constant
# (`concatenate` has none where it is inlined), each as its prologue up to the first branch:
# on x86-64 the return address, each push and each `sub` from %rsp (`add $-128`, as 128 is
# written), on arm64 each `sub` from sp and each store or load that moves it. A frame over a
# page has a probe between two `sub`s; one probed in a loop is not read, and fails. Not read:
# the call into these functions (at most 32 bytes) and the leaves under them that nothing
# wipes, X25519's `agree_out` (80 bytes on x86-64, 96 on arm64) and, under rustc 1.88,
# `KeyMaterial::set_bytes_as_type` (64), which the quarter is also for.
read_frames() {
    objdump -d --no-show-raw-insn target/release/mlkem_stack_harness | awk '
        /^[0-9a-f]+ <.*>:$/ {
            fn = ""
            if ($0 ~ /x25519mlkem768/ && $0 !~ /\.cold|hazardous/ &&
                match($0, /generate_cleared|encaps_cleared|decaps_cleared|concatenate/))
                fn = substr($0, RSTART, RLENGTH)
            next
        }
        fn == "" { next }
        /\tcmp.*(%rsp|\tsp,)/ { sum[fn] = sum[fn] "+loop" }
        /\t(call|jmp|ret|j[a-z]+|bl|blr|br|b|b\.[a-z]+|cbn?z|tbn?z)([ \t]|$)/ { fn = ""; next }
        /\tpush/ { sum[fn] = sum[fn] "+8"; x86[fn] = 1 }
        /\tsub +\$0x[0-9a-f]+,%rsp/ {
            v = $NF; sub(/^\$/, "", v); sub(/,.*/, "", v); sum[fn] = sum[fn] "+" v; x86[fn] = 1
        }
        /\tadd +\$0xffffffffffffff80,%rsp/ { sum[fn] = sum[fn] "+128"; x86[fn] = 1 }
        /\tsub\tsp, sp, #/ {
            v = $0; sub(/.*sp, sp, #/, "", v); if (sub(/, lsl #12/, "", v)) v = v "*4096"
            sum[fn] = sum[fn] "+" v
        }
        /\[sp, #-[0-9]+\]!|\[sp\], #-[0-9]+/ {
            v = $0; sub(/.*\[sp(\], #-|, #-)/, "", v); sub(/[^0-9].*/, "", v)
            sum[fn] = sum[fn] "+" v
        }
        END { for (f in sum) print f, (x86[f] ? "8" : "0") sum[f] }'
}
audit() {
    local words bytes=0 fn sum
    words="$(sed -n "s/^const $1_WIPE_WORDS: usize = \([0-9]*\);/\1/p" \
        ../../crypto/hybrid/src/x25519mlkem768/mod.rs)"
    for fn in "${@:2}"; do
        sum="$(sed -n "s/^$fn //p" <<< "$frames")"
        if { [ -z "$sum" ] && [ "$fn" != concatenate ]; } || [[ "$sum" == *loop* ]]; then
            echo "FAIL frame audit, ${1}_WIPE_WORDS: the frame of $fn was not read"
            return 1
        fi
        bytes=$((bytes + ${sum:-0}))
    done
    if [ -z "$words" ] || [ $((bytes + (bytes + 3) / 4)) -gt $((words * 8)) ]; then
        echo "FAIL frame audit, ${1}_WIPE_WORDS: ${words:-no} words are not a quarter over" \
            "the $bytes bytes of the frames of ${*:2}"
        return 1
    fi
    echo "ok   frame audit, ${1}_WIPE_WORDS: $words words are a quarter over the $bytes bytes" \
        "of the frames of ${*:2}, the call into them and their leaves apart"
}

# One build's check: the harness, then the frame audit.
check() {
    local status=0
    target/release/mlkem_stack_harness || status=1
    frames="$(read_frames)"
    audit GENERATE generate_cleared || status=1
    audit ENCAPS encaps_cleared concatenate || status=1
    audit DECAPS decaps_cleared concatenate || status=1
    return "$status"
}

# One build's measuring run, and its comparison with the check's depths.
measure() {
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
            if (!($1 in checked)) {
                print "DISAGREE " substr($1, 7) ": not in the checked run"
                bad++
                next
            }
            d = rest[1] - checked[$1]
            if (d < 0) d = -d
            lines++
            if (d > largest) largest = d
            if (d > 64) {
                print "DISAGREE " substr($1, 7) ": wrote to " checked[$1] \
                    " in the checked run, " rest[1] " in the measuring run"
                bad++
            }
        }
        END {
            printf "the two runs: %d operations compared, ", lines
            printf "%d differ by more than 64 bytes, ", bad
            printf "the largest difference %d bytes\n", largest
            exit (bad > 0 || lines == 0)
        }' "$out/checked" "$out/measuring"
}

# The second build is run even if the first one's run fails, so that one run of the script
# reports every finding; a build that does not compile stops it.
status=0
if [ "$mode" != measure ]; then
    echo "== without the fips feature =="
    build
    check || status=1
    echo "== with the fips feature =="
    build --features fips
    check || status=1
    exit "$status"
fi

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
echo "== without the fips feature =="
build
measure || status=1
echo "== with the fips feature =="
build --features fips
measure || status=1
exit "$status"
