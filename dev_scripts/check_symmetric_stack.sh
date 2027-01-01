#!/usr/bin/env bash
# Checks that HMAC (over SHA-256, SHA-512, SHA3-256, SM3 and RIPEMD-160), HKDF (over SHA-256,
# SHA-512 and SHA3-256), BLAKE3 in its three modes, Argon2id, AES-GCM-SIV and TSS1 leave nothing of what they
# handled on the stack they used, over dev_scripts/symmetric_stack_harness: for each operation it
# paints the stack, runs the operation, copies the dead stack out and searches the copy for the
# words of every secret the operation handled (the key and the message; HMAC's padded key
# blocks, its two pad states and the inner hash's states; HKDF's IKM, PRK, PRK-keyed pads, each
# T(i) and the OKM; BLAKE3's chaining values and derived key; GCM-SIV's per-nonce keys, POLYVAL
# accumulators and key stream; TSS1's secret, coefficients and shares). The operations are HMAC's key construction, one-shots and
# streaming workers with their in-place finals; HKDF's extract, expand, the two together and its
# KDF derivation; BLAKE3's hash, XOF, streaming in 64-byte steps and in one, squeezer and its
# suspend and resume, keyed hash and derive_key, over one chunk and over several; GCM-SIV's
# encryption and decryption in place, a decryption that fails its tag included; and TSS1's split
# and recombination over both polynomials; and GCM's, GMAC's, CCM's and ChaCha20-Poly1305's
# one-shots, in place and from one buffer to another, each call of GCM's and CCM's workers, and a
# worker's whole message and its drop before the final, the block cipher modes over AES, SM4,
# ARIA and Camellia (H as the multiplier holds it, CIPH_K(J0), GHASH's Y_i, CCM's CBC-MAC states
# and S_0, Poly1305's key and accumulators, and the key stream); and every way of making a
# cipher key, and its copy: a block cipher key over every cipher and key length under a mode of
# each kind of key state, a Triple-DES, an XTS, the Ascon-AEAD128, a ChaCha20 and a
# ChaCha20-Poly1305 key (a block cipher, Triple-DES, XTS or Ascon key returned is also made
# over two paints, and a byte of it that nothing wrote fails); and HMAC_DRBG and Hash_DRBG over
# SHA-256 and SHA-512, and CTR_DRBG over AES with and without its derivation function,
# instantiated, reseeded and generating without and with additional input, and each again in a
# ReseedingDRBG, made, reseeded and generating after a reseed, and made from the operating system
# (the seed material, every value of Key and V or of V and C, each HMAC's pad states, each
# derivation's chaining values and key, and the output blocks); and Argon2id on one thread and on
# four, the stacks of the threads it starts read after they have ended (H_0, every V_i of H', every
# block of the memory and R and Z of the compressions that made it, and the tag). Reported, and not failing the
# check: an HMAC or AEAD worker finished by value, PBKDF2, the calls
# of a ChaCha20-Poly1305 worker before its final or drop, which wipes for them, every row of
# CMAC and Poly1305, which wipe nothing, and the second line of each AEAD row, `..., its nonce`,
# which searches for the nonce and the counter blocks made from it: public to the mode, and
# most of the lines marked `left`.
#
# It also runs what holds a secret in a struct with padding and hands it over by value: cSHAKE,
# KMAC, KMACXOF and TupleHashXOF with their squeezers, HKDF's streaming extract and the `HKDF`
# and the keys its by-value forms return, and `KeyMaterial` made, copied and cut short. For
# these a search that finds a secret fails the check; the comparison fails it where the operation
# ends in a wipe of its own and is reported elsewhere (the harness's `sponge` and `by_value`
# modules say which); and the bytes of each returned value are compared over the two runs as the
# stack is, which reports, without failing, what its padding carried out.
#
# Each operation is also run twice at the same addresses over different secrets, and the two
# copies of the stack compared: but for what it hands out, an address of the harness's that a
# frame saved from a register and the address of a block the operation allocated (TSS1's
# recombine, reported on a `left` line), they must be the same, to the byte below the call. That needs
# no known value, so it reaches the intermediates the search has no name for.
#
# The harness is built and run twice: as the crates are by default, and with its `fips` feature,
# which adds the FIPS 140-3 gates, some of them called inside a wiped frame, whose own frames the
# wipes must cover as well. The `fips` run makes every self-test pass first, so that none runs
# inside a measured operation.
#
# Each build is run twice: on the AES engine the CPU gives it, and under the engine cap
# `BC_AES_ENGINE=portable`, the module's configuration without processor acceleration, in which
# AES and GHASH are the portable code and their frames other ones.
#
# Controls: nothing run must leave nothing and the same stack twice, a copy of a key left in a
# frame must be found by the search and by the comparison, and a u32 left over an address or a
# byte left zero-extended by the comparison, so that a check that finds nothing is noticed; the
# address of a block a run allocated must be taken for one though the block has since been
# unmapped, and what is not the same place in the two runs' blocks must not; and a
# value returned by value must leave no copy in the harness's own frames, and what is put in its
# padding must show in its bytes.
#
# What a pass shows: that in a release build for the host, by the installed toolchain, the wipes
# reach as far as the operations write. The wipes are sized by measurement on x86-64 and arm64 Linux, and
# the depth of the frames they must reach differs by target, so CI runs this on x86-64 and arm64 Linux
# (.github/workflows/symmetric-stack.yml). A pass says
# nothing of another target or another compiler, and nothing of a debug build, whose frames are
# larger and are not covered. It does not look at registers, at the heap, or at what a caller
# does with a key it was returned.
#
#   ./dev_scripts/check_symmetric_stack.sh
set -euo pipefail

cd "$(dirname "$0")/symmetric_stack_harness"

# Built where it is then run from, whatever CARGO_TARGET_DIR or a cargo config says. The second
# build is run even if the first one's run fails, so that one run of the check reports every
# finding; a build that does not compile stops the script.
rm -rf target
status=0
# The harness as it was last built: uncapped, then under the portable cap.
run_harness() {
    echo "-- the CPU's AES engine --"
    env -u BC_AES_ENGINE target/release/symmetric_stack_harness || status=1
    echo "-- BC_AES_ENGINE=portable --"
    BC_AES_ENGINE=portable target/release/symmetric_stack_harness || status=1
}
echo "== without the fips feature =="
cargo build --release --target-dir target
# Every stack wipe this program holds must be one check_stack_wipe.sh checks: see
# list_stack_wipe_instances.py.
python3 -I ../list_stack_wipe_instances.py --check --skip-legacy target/release
run_harness
echo "== with the fips feature =="
cargo build --release --features fips --target-dir target
python3 -I ../list_stack_wipe_instances.py --check --skip-legacy target/release
run_harness
exit "$status"
