#!/usr/bin/env python3
"""Lists the instances of bouncycastle_utils::stack_wipe's `wipe_frame` that compiled programs
hold, as the list dev_scripts/stack_wipe_harness checks (its src/instances.rs).

    dev_scripts/list_stack_wipe_instances.py DIR [DIR ...]           print the list
    dev_scripts/list_stack_wipe_instances.py --check DIR [DIR ...]   compare with the one checked in
    dev_scripts/list_stack_wipe_instances.py --check --skip-legacy DIR [DIR ...]

DIR is searched, at any depth, for ELF executables, and their symbols for
`stack_wipe::wipe_frame::<T, COUNT, FIXED>` (`nm -C`, so the build must mangle symbols the v0
way, which is rustc 1.100's default and before it RUSTFLAGS="-C symbol-mangling-version=v0", and
`nm` must demangle them, which binutils does from 2.36).

The harness depends on `bouncycastle-utils` alone and cannot name every `T`, so each instance is
listed with a row of `u64` as long as `T`: the wipe's frame is `repr(C)` over `u64` words, so its
size and alignment, which are all its code depends on, are those of the instance it stands for.
`row_words` below has the size of each `T`; a `T` it does not know stops the run. With the first
form, on x86-64, each size is checked against the length the instance's code zeroes, where an
optimised program holds the instance.

The list checked in is the union, on x86-64 Linux under rustc 1.100, of the programs of

    cargo test --workspace --no-run                                  (as CI's test job builds)
    cargo test --profile mutants --workspace --all-features --no-run
    cargo build --profile mutants -p cli -p cli-fips --all-features
    cargo build --release [--features fips]     in each dev_scripts/*_stack_harness, as its
                                                check_*_stack.sh builds it

and to regenerate it is to run the first form over those target directories and write its output
to dev_scripts/stack_wipe_harness/src/instances.rs. The stack harnesses are in it because each
holds wipes of the library that no program of the workspace does, and some a wipe of their own.
The wipes sized by target or by build are `tls`'s under the `asm` feature: its key-schedule
steps (the `*_STACK_WORDS` of tls/src/suite.rs with an AArch64 arm) and the wipe under its
record keys' slot, sized from the keys (`forget_words`), which are larger where the AES
engine is asked for at run time than where the build declares the CPU's AES. An arm64 build
and an x86-64 build that declares AES-NI hold sizes the builds above do not, so the list has
those as well, added from that file's constants and the keys' sizes (263 and 262 words on
x86-64, 222 and 220 on arm64), and a list written again from the builds above needs them put
back.

`--check` fails on an instance the programs under DIR hold that the list lacks, and counts the
ones the list has that they do not: a build with fewer features holds fewer. It says nothing of
a program that is not under DIR. CI's test job runs it over what `cargo test --all` built, and
each check_*_stack.sh over the harness it built, with `--skip-legacy`: programs whose symbols
are mangled the legacy way (rustc 1.88) do not name their instances, and are then reported as
not checked where without it they fail.
"""

import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
LIST = os.path.join(HERE, "stack_wipe_harness", "src", "instances.rs")
# stack_wipe's MARGIN_WORDS and PROBE_BYTES, for the check of a size against the code.
MARGIN_BYTES = 256
PROBE_BYTES = 4096

SYMBOL = re.compile(r"stack_wipe::wipe_frame::<(.+), (\d+), (\d+)>$")
# The same function under the legacy mangling, demangled: no generic arguments.
LEGACY = re.compile(r"stack_wipe::wipe_frame(::h[0-9a-f]{16})?$")


def row_words(t):
    """The size of the row type `t`, as its symbol names it, in 64-bit words."""
    if m := re.fullmatch(r"u(8|16|32|64)", t):
        size = int(m.group(1)) // 8
    elif m := re.fullmatch(r"\[u(8|16|32|64); (\d+)\]", t):
        size = int(m.group(1)) // 8 * int(m.group(2))
    # `k` polynomials of 256 `i16` coefficients.
    elif m := re.fullmatch(r"bouncycastle_pqc::mlkem::matrix::Vector<(\d+)>", t):
        size = 512 * int(m.group(1))
    else:
        sys.exit(f"unknown row type `{t}`: add its size to row_words in {__file__}")
    if size % 8:
        sys.exit(f"`{t}` is {size} bytes, not a whole number of words")
    return size // 8


def executables(dirs):
    found = []
    for d in dirs:
        if not os.path.isdir(d):
            sys.exit(f"{d}: not a directory")
        for root, _, files in os.walk(d):
            for name in files:
                path = os.path.join(root, name)
                if os.path.islink(path) or not os.access(path, os.X_OK):
                    continue
                with open(path, "rb") as f:
                    # An ELF file of type ET_EXEC or ET_DYN, and not a shared library by name.
                    head = f.read(18)
                shared = name.endswith(".so") or ".so." in name
                if head[:4] == b"\x7fELF" and head[16] in (2, 3) and not shared:
                    found.append(path)
    return sorted(found)


def instances_of(path):
    """The instances `path` holds, {(t, count, fixed): (address, length) of its code}, and
    whether it has a `wipe_frame` whose symbol does not name its instance."""
    nm = subprocess.run(["nm", "-C", "-S", path], capture_output=True, text=True)
    if nm.returncode:
        sys.exit(f"nm {path}: exit {nm.returncode}: {nm.stderr.strip()}")
    held, unnamed = {}, False
    for name in nm.stdout.splitlines():
        if m := SYMBOL.search(name):
            address, length = (int(x, 16) for x in name.split()[:2])
            held[(m.group(1), int(m.group(2)), int(m.group(3)))] = (address, length)
        elif LEGACY.search(name):
            unnamed = True
    return held, unnamed


def zeroed_lengths(path, code):
    """On x86-64, the lengths the code at `code` passes to the calls that zero its frame."""
    start, stop = code[0], code[0] + code[1]
    out = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", f"--start-address={start}", f"--stop-address={stop}", path],
        capture_output=True,
        text=True,
    ).stdout
    return {int(x, 16) for x in re.findall(r"mov\s+\$0x([0-9a-f]+),%edx", out)}


def size_of(instance):
    t, count, fixed = instance
    return 8 * (row_words(t) * count + fixed)


def line(instance):
    t, count, fixed = instance
    return f'    instance!(f, "<{t}, {count}, {fixed}>", [u64; {row_words(t)}], {count}, {fixed});'


def listed():
    with open(LIST) as f:
        return set(re.findall(r'^    instance!\(f, "<.*>", .*\);$', f.read(), re.M))


def main():
    args = sys.argv[1:]
    check = args[:1] == ["--check"]
    args = args[1:] if check else args
    skip_legacy = check and args[:1] == ["--skip-legacy"]
    dirs = args[1:] if skip_legacy else args
    if not dirs or dirs[0].startswith("-"):
        sys.exit(__doc__)
    paths = executables(dirs)
    with ThreadPoolExecutor(max_workers=3) as pool:
        held = list(pool.map(instances_of, paths))
    where = {}
    for path, (instances, _) in zip(paths, held):
        for instance, code in instances.items():
            where.setdefault(instance, []).append((path, code))
    if not where:
        under = f"the {len(paths)} programs under {' '.join(dirs)}"
        if not any(unnamed for _, unnamed in held):
            sys.exit(f"no wipe_frame in {under}")
        why = (
            f"the wipe_frame symbols of {under} do not name their instances: built with the "
            "legacy symbol mangling (before rustc 1.100, without "
            "-C symbol-mangling-version=v0), or read by an nm that does not demangle v0 "
            "(binutils before 2.36)"
        )
        if not skip_legacy:
            sys.exit(why)
        print(f"stack wipe instances NOT CHECKED against the list: {why}")
        return
    lines = {line(i) for i in where}
    if check:
        missing, unseen = sorted(lines - listed()), listed() - lines
        print(
            f"stack wipe instances: {len(lines)} in {len(paths)} programs, {len(listed())} "
            f"listed, {len(unseen)} of those not in these programs"
        )
        for l in missing:
            print(f"NOT LISTED:{l}")
        if missing:
            sys.exit(f"add them to {LIST} (see {__file__})")
        return
    if os.uname().machine == "x86_64":
        unchecked = 0
        for instance, holders in sorted(where.items()):
            frame = size_of(instance) + MARGIN_BYTES
            frame += 8 if frame % PROBE_BYTES == 0 else 0
            # An unoptimised build's code shows no length: the smallest programs first.
            for path, code in sorted(holders, key=lambda h: os.path.getsize(h[0]))[:4]:
                if lengths := zeroed_lengths(path, code):
                    if lengths != {frame}:
                        sys.exit(f"{instance} in {path}: a frame of {frame} bytes, and its code zeroes {lengths}")
                    break
            else:
                unchecked += 1
        if unchecked:
            print(f"{unchecked} of {len(where)} sizes not checked: no optimised program holds them", file=sys.stderr)
    print("//! The instances of `wipe_frame` in the programs `dev_scripts/list_stack_wipe_instances.py`")
    print("//! was run over, which its header names, each with a row of `u64` as long as its own.")
    print("//! Written by that script: do not edit.")
    print()
    print("use super::*;")
    print()
    print("#[rustfmt::skip]")
    print("pub fn run(f: &mut bool) {")
    key = lambda i: (row_words(i[0]), i[0], i[1], i[2])
    for instance in sorted(where, key=key):
        print(line(instance))
    print("}")


if __name__ == "__main__":
    try:
        main()
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader has gone (`| head`): nothing more to say, and nothing to flush at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
