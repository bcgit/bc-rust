#!/usr/bin/env bash
# Checks bouncycastle_utils::stack_wipe's wipe itself, over dev_scripts/stack_wipe_harness: for
# each instance (none, one word, the sizes around a 4 KiB page, and the instances in its list) it
# paints the stack, makes a call that writes a marker below the caller's stack
# pointer under the wipe's guard, copies the dead stack out, and checks that the wipe's zeros run
# unbroken from the caller's stack pointer (on x86-64, from the return address just below it)
# down at least as far as the instance's size, that no word of the marker is left, and that what
# lies directly below the zeros is the paint or, on x86-64, rule S's slot (stack_wipe_slot.rs):
# a second word there fails.
#
# The instances whose whole frame (size and `MARGIN_WORDS`) is a whole number of 4 KiB pages are
# the ones `wipe_frame` makes a word longer: without that, on x86-64 under rustc 1.88 and 1.100,
# the stack probe allocates the frame's last 8 bytes with a `push`, below the array the wipe
# zeroes, and a second word is left below the zeros.
#
# The list is stack_wipe_harness/src/instances.rs, which list_stack_wipe_instances.py writes from
# the programs its header names: the workspace's test programs and CLIs and the stack harnesses
# under dev_scripts. CI's test job and each check_*_stack.sh run that script with --check over
# what they built, which fails on an instance the list lacks; an instance only another program
# holds is not checked here.
#
# Controls, each of which must fail: a marker written deeper than the wipe reaches, a marker
# written with no guard, a smaller wipe judged against the instance's size, and the instance's
# own capture with one byte of its zeros put back to the paint.
#
# What a pass shows: that in a release build for the host, by the installed toolchain, the wipe
# writes the region its size names, its margin and the words above it, with no gap. It says nothing of how
# large a caller's wipe must be, which is the callers' own stack checks'.
#
#   ./dev_scripts/check_stack_wipe.sh
set -euo pipefail

cd "$(dirname "$0")/stack_wipe_harness"

# Built where it is then run from, whatever CARGO_TARGET_DIR or a cargo config says.
rm -rf target
cargo build --release --target-dir target
target/release/stack_wipe_harness
