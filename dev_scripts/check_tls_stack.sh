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
# device derive their secrets, each with its tickets and sessions, a key update by each end,
# an exported key and the channel binding, a request for the client's certificate after the
# handshake, which it declines, application data sent and received each way and each end's
# closure; and a handshake that fails, the record of the client's Finished changed on its way, so that it
# does not open (the Finished itself is not reached). Every call of either end is
# run over a painted stack, which is searched for every secret of the connection: the
# pre-shared keys, the binder key, the Early, Handshake and Main Secrets, the traffic secrets
# with their keys and IVs, the finished keys, the exporter and resumption secrets, the
# application data and the private keys of the credentials.
#
# Each operation is also run twice at the same addresses over different secrets (two draws of
# the RNG), and the two copies of the stack compared: but for the shares, they must be the same,
# to the byte below the call. That needs no known value, so it reaches the arithmetic's
# intermediates, which the search has no name for.
#
# The memory of each connection is searched too: as it is made, after each call once its
# handshake is done, after it fails or is closed and after it is dropped, for every secret of
# its run that it does not then hold and for a second copy of one it does. That is what a
# secret moved out of its place and not cleared there leaves, and what the stack a connection
# was built over leaves in the parts of it that are never written. The two runs' images are
# compared as well, byte for byte: they may differ in what the connection then holds and in
# what is public of each run, and in nothing else, which reaches the payload of a slot that
# was emptied and a padding byte, where no named secret need lie. What an end holds is its
# traffic secrets and their keys, the exporter secret until it closes, and the resumption
# secret if it is a client that takes tickets. A difference that is an address of this
# program's heap in both runs is printed on a `left` line and not failed. Not looked at: a connection after a call
# within its handshake, between its making and its Finished, and the buffers it was lent.
#
# A call that seals or opens a record is searched for the record's nonce and the limbs of its
# key as well: the AEAD wipes its own frames, the record layer its nonce, and a
# connection the frames of this crate under each `process`, each Finished it checks or writes
# and each request for a certificate.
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
# does with a share or a secret it was returned. Not run: a client's authentication with a
# certificate, in the handshake or after it, so that the client's signing key under `process`
# rests on the signature's own wipes (the two runs' transcripts must be of one length, and an
# ECDSA signature's varies); a handshake that fails anywhere but at the record of the client's
# Finished, a Finished that does not verify among them; `end_of_input`; and a key update or
# a flight that waits for room.
#
#   ./dev_scripts/check_tls_stack.sh
set -euo pipefail

cd "$(dirname "$0")/tls_stack_harness"

# Built where it is then run from, whatever CARGO_TARGET_DIR or a cargo config says.
rm -rf target
cargo build --release --target-dir target
# Every stack wipe this program holds must be one check_stack_wipe.sh checks: see
# list_stack_wipe_instances.py.
python3 -I ../list_stack_wipe_instances.py --check --skip-legacy target/release
target/release/tls_stack_harness
