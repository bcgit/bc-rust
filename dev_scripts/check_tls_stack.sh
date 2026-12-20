#!/usr/bin/env bash
# Checks that the TLS key exchange (bouncycastle_tls::group) leaves nothing of what it handled
# on the stack it used, over dev_scripts/tls_stack_harness and each of its groups
# (X25519MLKEM768, x25519, secp256r1, secp384r1, curveSM2, mlkem512, mlkem768, mlkem1024): for
# each operation it paints the stack, runs the operation, copies the dead stack out and searches
# the copy for the words of every secret the operation handled (the RNG's output, the private
# half of the share, as an X25519 scalar, an EC scalar's bytes and limbs or ML-KEM's seeds and
# secret vector, and the shared secret, with the y of an ECDH point and the m and r of an ML-KEM
# encapsulation). The operations are a client's generation of its share, by value and into a
# slot, typed and for a group chosen at run time, the writing of its key_exchange, the
# agreement that consumes it, and the server's half.
#
# A client's connection is then run over each group and each kind of suite: made, which
# generates its shares and returns it by value, and given a ServerHello, on which it agrees and
# derives its handshake keys. Searched for there are also the handshake traffic keys and IVs,
# and, in the connection itself afterwards, the shares it has dropped.
#
# Whole connections follow, a client's and a server's against each other under each suite: a
# full handshake, a resumed one, one resumed after a HelloRetryRequest and one whose ends have a
# device derive their secrets, each with its tickets and sessions, a key update of both
# directions and an exported key. Every call of either end is run over a painted stack, which
# is searched for every secret of the connection: the pre-shared keys, the binder key, the
# Early, Handshake and Main Secrets, the traffic secrets with their keys and IVs, the exporter
# and resumption secrets and the private keys of the credentials.
#
# Each operation is also run twice at the same addresses over different secrets (two draws of
# the RNG), and the two copies of the stack compared: but for the shares, they must be the same,
# to the byte below the call. That needs no known value, so it reaches the arithmetic's
# intermediates, which the search has no name for.
#
# A call that seals or opens a record is searched for the record's nonce and the limbs of its
# key as well: the AEAD wipes its own frames, and the record layer its nonce. On x86-64 rustc
# 1.88 leaves one byte that differs between the two runs after the server's ClientHello and
# Finished: a byte of a transcript hash, which is public, and which the comparison flags only
# because it takes a difference for public in runs of four bytes. Under that compiler it is
# reported (`left`) and does not fail (TRANSCRIPT_BYTE in src/whole.rs); under any other, and
# for any other difference, it fails. arm64 last ran this check before the record
# layer wiped its nonce.
#
# Controls: nothing run must leave nothing and the same stack twice, and a copy of a key left
# in a frame must be found by the search and by the comparison, so that a check that finds
# nothing is noticed.
#
# What a pass shows: that in a release build for the host, by the installed toolchain, the
# wipes reach as far as the operations write. The wipes are sized by measurement on x86-64
# Linux, and CI runs this on x86-64 and arm64 Linux (.github/workflows/tls-stack.yml). A pass
# says nothing of another target or another compiler, and nothing of a debug build, whose frames
# are larger and are not covered. It does not look at registers, at the heap, or at what a caller
# does with a share or a secret it was returned. Not run: the sending and receiving of
# application data, a client's authentication, authentication after the handshake and a
# handshake that fails.
#
#   ./dev_scripts/check_tls_stack.sh
set -euo pipefail

cd "$(dirname "$0")/tls_stack_harness"

# Built where it is then run from, whatever CARGO_TARGET_DIR or a cargo config says.
rm -rf target
case "$(rustc --version)" in
"rustc 1.88."*) export STACK_TRANSCRIPT_BYTE=1 ;;
esac
cargo build --release --target-dir target
target/release/tls_stack_harness
