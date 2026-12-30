#!/usr/bin/env python3
"""Independently recompute the FIPS module's per-crate source HMACs and the module HMAC.

Standard library only, and it shares no code with the Rust build script of `bouncycastle-fips`:
the point is that an operator or lab can check the published constant without trusting the
program that produced it.

Usage:
    dev_scripts/fips_module_hmac.py [--write-expected FILE] --lock CARGO_LOCK CRATE_DIR [CRATE_DIR ...]
    dev_scripts/fips_module_hmac.py [--write-expected FILE] --lock CARGO_LOCK --list FILE

CRATE_DIR is a boundary crate's directory (the one holding its Cargo.toml). `--list` reads one
directory per line (blank lines and `#` comments ignored; relative paths are relative to the
list file). The package name of each crate is read from its Cargo.toml.

CARGO_LOCK is the `Cargo.lock` of the build to check, resolved for that program alone. A lock
shared by several programs, such as this checkout's workspace `Cargo.lock`, lists every optional
dependency that any of them turns on, dev-dependencies included. The lock does not say which
feature an edge needs, so this script would count such a crate as inside the boundary. In this
workspace `getrandom` lists `rand_core`, which only `pkix`'s dev-dependencies turn on. For this
checkout, use the lock Cargo resolves for a package that depends on `bouncycastle-fips` alone,
as crypto/fips/tests/common/module_lock.rs makes it, then:

    dev_scripts/fips_module_hmac.py --lock MODULE_LOCK crypto/core crypto/digest crypto/ec \
        crypto/fips crypto/fips-image crypto/hybrid crypto/modexp crypto/pqc crypto/rng crypto/symmetric crypto/utils

`crypto/fips`, the module's own crate, is inside the boundary too.

`--write-expected FILE` also writes the module HMAC computed to FILE, as the whole of it: 128
lowercase hex digits and a line feed, the form of crypto/digest/expected_module_hmac.hex, which
the build of `bouncycastle-fips` reads. CI does this to its own checkout, so that the
`--cfg bouncycastle_fips_validated` build is tested against the sources it builds.

The external crates are read from the lock, not from any list in the Rust code. They are the normal dependencies of the boundary crates (from each crate's
Cargo.toml, since a workspace member's lock entry lists its dev-dependencies too) that are not
boundary crates, resolved to versions through the lock, and then everything in the lock's
`dependencies` lists of those, recursively. Each must come from crates.io with a checksum;
anything else (a path or git package outside the boundary, `[patch]`, another registry, two
versions of one crate) is refused. See crypto/fips/EXTERNAL_CRATES.md.

Definitions (from the FIPS module integrity issue, "Per-crate source HMAC" and "The table and the
module HMAC"):
  key        = b"Legion of the Bouncy Castle FIPS Rust API"
  per crate  = HMAC-SHA-512(key, concat over files of
                 relpath || 0x00 || len(bytes) as 8 bytes big-endian || bytes)
               files = Cargo.toml, build.rs, and every regular file under src/, at any depth,
               whose name ends in `.rs` and does not start with `.` (anything else, such as an
               editor's `.x.rs.swp`, `x.rs~` or `.#x.rs`, or `x.rs.orig`, is ignored), in bytewise
               order of their '/'-separated path relative to the crate directory (so Cargo.toml,
               build.rs, then src/...); bytes = file contents with every CRLF turned into LF. In
               bouncycastle-fips, the module's own crate, nothing under src/ is ignored: a file
               there that is not hashed is refused. The one file compiled into the module that
               no row hashes is expected_module_hmac.hex, beside bouncycastle-digest's
               Cargo.toml: it holds the module HMAC, which depends on every row, as 128 hex
               digits.
               A build.rs or a hashed file under src/ with a line that names `include_str!`,
               `include_bytes!`, `include!`, `env!` or `option_env!`, a `use` of one of them,
               or `path = "..."`, outside test-only code, is refused, as the Rust build
               refuses it (check_no_include in crypto/fips-build, which has the rule and what
               it lets through): what those bring in is not hashed. So is a Cargo.toml whose
               `build` is not build.rs, whose `[lib] path` is not src/lib.rs, or with a
               `[[bin]]`, `[[example]]`, `[[test]]` or `[[bench]]` `path` that is absolute
               or has a `..` in it.
  external   = HMAC-SHA-512(key, name || 0x00 || version || 0x00 || 32 checksum bytes)
               for each external crate, name, version and checksum as in CARGO_LOCK
  table      = (package name, 64-byte HMAC) entries, per crate and external, sorted bytewise
               by package name
  module     = HMAC-SHA-512(key, concat over table of name || 0x00 || 64 hash bytes)

Output (the format `bc-rust fips-info` prints for the table, module HMAC and external crates):
  <package name> <128 lowercase hex digits>     one line per table entry, in table order
  module-hmac <128 lowercase hex digits>
  external <name> <version> <64 lowercase hex digits>   one line per external crate, in order
"""
import hashlib
import hmac
import os
import re
import sys

KEY = b"Legion of the Bouncy Castle FIPS Rust API"
# The module's own crate, where every file under src/ must be a hashed one, and the one file
# compiled into the module that no row hashes: the published module HMAC, as hex, beside the
# Cargo.toml of UNHASHED_MODULE_FILE_CRATE, whose UNHASHED_MODULE_INCLUDE_SOURCE reads it in.
MODULE_CRATE = "bouncycastle-fips"
UNHASHED_MODULE_FILE = "expected_module_hmac.hex"
UNHASHED_MODULE_FILE_CRATE = "bouncycastle-digest"
UNHASHED_MODULE_INCLUDE_SOURCE = "src/integrity.rs"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# The macros that compile a file or a value that is not hashed into the program, and what of
# them is let through, as in crypto/fips-build (UNHASHED_MACROS, check_no_include).
UNHASHED_MACROS = ("include_str", "include_bytes", "include", "option_env", "env")
# The targets of a manifest that take a `path`, beside `[lib]`.
TARGET_TABLES = ("bin", "example", "test", "bench")
UNHASHED_MODULE_INCLUDE = 'include_str!("../expected_module_hmac.hex")'
GENERATED_TABLE_INCLUDE = 'include!(concat!(env!("OUT_DIR"), "/module_table.rs"))'
GENERATED_TABLE_SOURCE = "src/module_table.rs"
CARGO_ENV = 'env!("CARGO_'
# An identifier's characters, as far as a name's boundary goes: a letter outside ASCII beside
# one of UNHASHED_MACROS leaves it that name, and refused. As is_ascii_ident in
# crypto/fips-build.
ASCII_IDENT = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
# White space to rustc (The Rust Reference, "Whitespace"): what a line of Rust is stripped of,
# which is not what str.strip() takes (that has U+001C to U+001F, and not the two marks).
RUST_SPACE = "\t\n\x0b\x0c\r \x85\u200e\u200f\u2028\u2029"


ESCAPED_KEY = "a `\\` in a key or a table header is not supported"


def strip_toml_comment(line: str) -> str:
    """`line` up to the first `#` outside a string."""
    quote = None
    escaped = False
    for i, c in enumerate(line):
        if quote == '"' and escaped:
            escaped = False
        elif quote == '"' and c == "\\":
            escaped = True
        elif quote is not None:
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "#":
            return line[:i]
    return line


def dotted_key(key: str):
    """The segments of a TOML dotted key, unquoted: `target.'cfg(unix)'.dependencies`."""
    return [seg.strip().strip("\"'") for seg in re.findall(r"""(?:"[^"]*"|'[^']*'|[^.])+""", key)]


def is_dependency_path(path) -> bool:
    """Whether the full key `path` (table header and key) is, or is inside, a table of normal
    dependencies: `dependencies...` or `target.<cfg>.dependencies...`."""
    return (len(path) >= 1 and path[0] == "dependencies") or (
        len(path) >= 3 and path[0] == "target" and path[2] == "dependencies")


def check_target_path(full, value: str):
    """What is wrong with one key of a manifest, `full` (table header and key, an array of
    tables' header as `[[name`) with its `value`, against what is hashed (src/, build.rs and
    the manifest), or None: `[package] build` other than "build.rs"; `[lib] path` other than
    "src/lib.rs"; the `path` of a `[[bin]]`, `[[example]]`, `[[test]]` or `[[bench]]` that is
    absolute or has a `..` in it; `lib` or one of those four given as an inline table or
    array, which is not read."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    if full == ["package", "build"] and value != "build.rs":
        return (f"`build = {value}`: the build script the source pin hashes is build.rs, the "
                f"default")
    if full == ["lib", "path"] and value != "src/lib.rs":
        return (f"`[lib] path = {value}`: the sources the source pin hashes are those under "
                f"src/, from src/lib.rs, the default")
    if (len(full) == 2 and full[1] == "path" and full[0].startswith("[[")
            and full[0][2:] in TARGET_TABLES
            and (value[:1] in ("/", "\\") or ":" in value
                 or ".." in re.split(r"[/\\]", value))):
        return f"`{full[0]}]] path = {value}` may lie outside the crate directory"
    if (len(full) == 1 and (full[0] == "lib" or full[0] in TARGET_TABLES)) or (
            len(full) == 2 and full[0] in TARGET_TABLES):
        return (f"`{full[0]}` given as an inline table, an inline array or by a dotted key is "
                f"not supported: write it as a table, so that its `path` is read")
    return None


def normal_dependencies(cargo_toml: bytes, where: str = "Cargo.toml"):
    """The names of the normal dependencies in a Cargo.toml, target-specific ones included:
    `[dependencies]` and `[target.<cfg>.dependencies]` entries, and `[dependencies.<name>]` and
    `[target.<cfg>.dependencies.<name>]` tables. Refuses a dependency table reached by a dotted
    key or given as an inline table from outside it (`dependencies.x = "1"` or
    `dependencies = { x = "1" }` at the top, `dependencies.x = "1"` under `[target.<cfg>]`),
    which Cargo accepts, rather than miss a dependency. Refuses also a manifest that puts the
    build script, the library or a target outside the hashed files or the crate directory
    (check_target_path)."""
    deps = set()
    table = "other"  # "deps": a table of dependencies; "one": one dependency's table
    header = []  # the segments of the current table header; empty for the top-level table
    depth = 0  # open brackets of a value that continues onto the next lines
    # A line ends at a line feed alone, as `str::lines` has it in crypto/fips-build.
    for n, raw in enumerate(cargo_toml.decode("utf-8").split("\n"), 1):
        line = strip_toml_comment(raw).strip()
        plain = re.sub(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'', "", line)
        if depth > 0:
            depth += plain.count("[") + plain.count("{") - plain.count("]") - plain.count("}")
            continue
        if line.startswith("[["):
            if re.search(r"""["'\\]""", line[2:]):
                raise SystemExit(f"{where}: line {n}: a quoted name in a `[[...]]` header is "
                                 f"not supported")
            table = "other"
            header = ["[[" + line[2:].rstrip("]").strip()]
        elif line.startswith("["):
            if "\\" in line:
                raise SystemExit(f"{where}: line {n}: {ESCAPED_KEY}")
            seg = dotted_key(line.strip("[]"))
            header = seg
            table = "other"
            if seg == ["dependencies"] or (len(seg) == 3 and seg[0] == "target"
                                           and seg[2] == "dependencies"):
                table = "deps"
            elif (len(seg) == 2 and seg[0] == "dependencies") or (
                    len(seg) == 4 and seg[0] == "target" and seg[2] == "dependencies"):
                table = "one"
                deps.add(seg[-1])
        elif "=" in plain:
            key = line[:line.index("=")] if "=" in line else ""
            if "\\" in key:
                raise SystemExit(f"{where}: line {n}: {ESCAPED_KEY}")
            value = plain[plain.index("=") + 1:]
            depth = value.count("[") + value.count("{") - value.count("]") - value.count("}")
            if table == "other":
                refusal = check_target_path(header + dotted_key(key),
                                            line[line.index("=") + 1:])
                if refusal is not None:
                    raise SystemExit(f"{where}: line {n}: {refusal}")
            if table == "deps":
                deps.add(dotted_key(key)[0])
            elif table == "other" and is_dependency_path(header + dotted_key(key)):
                raise SystemExit(
                    f"{where}: line {n}: dependencies given by a dotted key or an inline table "
                    f"from outside their [dependencies] or [target.<cfg>.dependencies] table are "
                    f"not supported")
    return deps


def package_name(cargo_toml: bytes) -> str:
    # Read the [package] table's `name` without a TOML library (tomllib needs Python 3.11).
    in_package = False
    for line in cargo_toml.decode("utf-8").split("\n"):
        s = line.strip()
        if s.startswith("["):
            in_package = s == "[package]"
            continue
        if in_package:
            m = re.fullmatch(r'name\s*=\s*"([^"]+)"\s*(#.*)?', s)
            if m:
                return m.group(1)
    raise SystemExit("no [package] name in Cargo.toml")


def is_hashed_source(file_name: str) -> bool:
    """Whether a file under src/ named `file_name` is hashed: it ends in `.rs` and does not start
    with `.`."""
    return file_name.endswith(".rs") and not file_name.startswith(".")


def source_files(crate_dir: str, name: str):
    """Relative '/'-separated paths of the hashed files of the package `name`, sorted bytewise.
    For MODULE_CRATE, anything under src/ that is not a hashed file or a directory is refused
    rather than ignored."""
    paths = ["Cargo.toml", "build.rs"]
    for root, _dirs, files in os.walk(os.path.join(crate_dir, "src")):
        # `files` is everything that is not a directory, a dangling symlink included.
        for f in files:
            rel = os.path.relpath(os.path.join(root, f), crate_dir).replace(os.sep, "/")
            if is_hashed_source(f):
                paths.append(rel)
            elif name == MODULE_CRATE:
                raise SystemExit(
                    f"{crate_dir}: {rel} is not hashed (only `.rs` files whose name does not "
                    f"start with `.` are); under the src/ of {MODULE_CRATE}, the module's own "
                    f"crate, such a file is refused, not skipped. Remove it. The one unhashed "
                    f"file of the module is {UNHASHED_MODULE_FILE}, beside the Cargo.toml of "
                    f"{UNHASHED_MODULE_FILE_CRATE}")
    for p in paths:
        if not os.path.isfile(os.path.join(crate_dir, p)):
            raise SystemExit(f"{crate_dir}: missing {p}")
    return sorted(paths, key=lambda p: p.encode("utf-8"))


def is_module_opening(text: str) -> bool:
    """Whether `text`, a line without its indentation, opens an inline module."""
    text = text.rstrip(RUST_SPACE)
    at = text.find(" mod ")
    declaration = text[at + 1:] if text.startswith("pub") and at >= 0 else text
    return declaration.startswith("mod ") and text.endswith("{")


def lex_line(state, line: str):
    """Where the line after `line` begins, if `line` begins in `state`: "code", ("block",
    depth) in a block comment, "str" in a string literal, or ("raw", hashes) in a raw string
    literal. It knows comments, string and raw string literals, and character literals from
    lifetimes, as lex_line in crypto/fips-build does."""
    def is_ident(c):
        return c in ASCII_IDENT
    c = line
    i = 0
    while i < len(c):
        nxt = c[i + 1] if i + 1 < len(c) else None
        if state == "str":
            if c[i] == "\\":
                i += 2
            else:
                if c[i] == '"':
                    state = "code"
                i += 1
        elif state == "code":
            if c[i] == "/" and nxt == "/":
                return state
            if c[i] == "/" and nxt == "*":
                state = ("block", 1)
                i += 2
            elif c[i] == '"':
                state = "str"
                i += 1
            elif c[i] == "r" and (i == 0 or not is_ident(c[i - 1]) or (
                    c[i - 1] in "bc" and (i == 1 or not is_ident(c[i - 2])))):
                hashes = len(c[i + 1:]) - len(c[i + 1:].lstrip("#"))
                if c[i + 1 + hashes:i + 2 + hashes] == '"':
                    state = ("raw", hashes)
                    i += hashes + 2
                else:
                    i += 1
            elif c[i] == "'" and nxt == "\\":
                i += 3
                while i < len(c) and c[i] != "'":
                    i += 1
                i += 1
            elif c[i] == "'" and c[i + 2:i + 3] == "'":
                i += 3
            else:
                i += 1
        elif state[0] == "block":
            if c[i] == "/" and nxt == "*":
                state = ("block", state[1] + 1)
                i += 2
            elif c[i] == "*" and nxt == "/":
                state = "code" if state[1] == 1 else ("block", state[1] - 1)
                i += 2
            else:
                i += 1
        else:
            end = i + 1 + state[1]
            if c[i] == '"' and end <= len(c) and c[i + 1:end] == "#" * state[1]:
                state = "code"
                i = end
            else:
                i += 1
    return state


def unhashed_input(line: str, in_use: bool):
    """What `line` names that is refused: `name!` for a macro of UNHASHED_MACROS, `use name`
    for one named in a `use` (`in_use`: the line is part of one), or `path =`; else None."""
    def after(name):
        """The index after each whole identifier `name` of the line, and after any space and
        block comments behind it."""
        for m in re.finditer(rf"(?<![A-Za-z0-9_]){name}(?![A-Za-z0-9_])", line):
            yield skip_trivia(line, m.end())
    for name in UNHASHED_MACROS:
        # `name != x` is a comparison: no macro is invoked with `=` for its delimiter.
        if any(line.startswith("!", i) and not line.startswith("=", i + 1) for i in after(name)):
            return f"{name}!"
    # `= "`, or a raw string: `= r"`, `= r#"`.
    for i in after("path"):
        if line.startswith("=", i) and re.match(r'(?:r#*)?"', line[skip_trivia(line, i + 1):]):
            return "path ="
    if in_use:
        for name in UNHASHED_MACROS:
            if next(after(name), None) is not None:
                return f"use {name}"
    return None


def skip_trivia(line: str, i: int) -> int:
    """The index after the white space and the whole block comments of `line` at `i`. A
    comment that does not end on the line is not passed."""
    while True:
        while i < len(line) and line[i] in RUST_SPACE:
            i += 1
        if not line.startswith("/*", i):
            return i
        depth, at = 1, i + 2
        while depth > 0:
            if line.startswith("/*", at):
                depth, at = depth + 1, at + 2
            elif line.startswith("*/", at):
                depth, at = depth - 1, at + 2
            elif at < len(line):
                at += 1
            else:
                return i
        i = at


def after_leading_block_comments(text: str) -> str:
    """`text` without the white space and block comments it begins with; nothing, if a
    comment does not end on the line."""
    text = text.lstrip(RUST_SPACE)
    while text.startswith("/*"):
        depth, at = 1, 2
        while depth > 0:
            if text.startswith("/*", at):
                depth, at = depth + 1, at + 2
            elif text.startswith("*/", at):
                depth, at = depth - 1, at + 2
            elif at >= len(text):
                return ""
            else:
                at += 1
        text = text[at:].lstrip(RUST_SPACE)
    return text


def after_keyword(text: str, word: str):
    """`text` after the keyword `word` it begins with, or None."""
    rest = text[len(word):]
    return rest if text.startswith(word) and rest[:1] not in ASCII_IDENT else None


def is_use_opening(text: str) -> bool:
    """Whether `text`, a line, begins a `use` declaration, with or without a visibility,
    whatever white space and block comments are before and between its words."""
    text = after_leading_block_comments(text)
    rest = after_keyword(text, "pub")
    if rest is not None:
        text = after_leading_block_comments(rest)
        if text.startswith("("):
            # To the `)` that is not in a comment.
            inside = after_leading_block_comments(text[1:])
            while inside[:1] not in ("", ")"):
                inside = after_leading_block_comments(inside[1:])
            if not inside:
                return False
            text = after_leading_block_comments(inside[1:])
    return after_keyword(text, "use") is not None


def unhashed_inputs(name: str, rel: str, data: bytes):
    """The lines of the hashed file `rel` of the package `name` that name, outside test-only
    code, something that compiles in what is not hashed (unhashed_input), as (line number,
    what it names). A test-only region is the body of a module whose `#[cfg(test)]` line is
    directly followed by its `mod name {` line, up to the `}` at that indentation, and a
    `#[path` line directly after a `#[cfg(test)]` line; a line that begins inside a block
    comment or a string literal neither opens nor closes one. A `//` comment line is not
    code."""
    excepted = None
    if name == UNHASHED_MODULE_FILE_CRATE and rel == UNHASHED_MODULE_INCLUDE_SOURCE:
        excepted = UNHASHED_MODULE_INCLUDE
    elif name == MODULE_CRATE and rel == GENERATED_TABLE_SOURCE:
        excepted = GENERATED_TABLE_INCLUDE
    found = []
    after_cfg_test = None
    test_module = None
    lex = "code"
    in_use = False
    lines = data.decode("utf-8", "replace").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for n, line in enumerate(lines, 1):
        line = line.rstrip("\r")
        in_code = lex == "code"
        lex = lex_line(lex, line)
        text = line.lstrip(RUST_SPACE)
        indent = line[:len(line) - len(text)]
        cfg_test = after_cfg_test == indent
        after_cfg_test = None
        if test_module is not None:
            if in_code and indent == test_module and text.rstrip(RUST_SPACE) == "}":
                test_module = None
            continue
        if in_code and text.rstrip(RUST_SPACE) == "#[cfg(test)]":
            after_cfg_test = indent
            continue
        if in_code and text.startswith("//"):
            continue
        if cfg_test:
            if is_module_opening(text):
                test_module = indent
                continue
            if text.startswith("#[path"):
                continue
        line = line.replace(CARGO_ENV, "")
        if excepted is not None:
            line = line.replace(excepted, "")
        in_use = in_use or is_use_opening(text)
        m = unhashed_input(line, in_use)
        in_use = in_use and ";" not in line
        if m is not None:
            found.append((n, m))
    return found


def crate_hmac(crate_dir: str, name: str) -> bytes:
    mac = hmac.new(KEY, digestmod=hashlib.sha512)
    refused = []
    for rel in source_files(crate_dir, name):
        with open(os.path.join(crate_dir, rel), "rb") as fh:
            data = fh.read().replace(b"\r\n", b"\n")
        if rel.startswith("src/") or rel == "build.rs":
            refused += [f"{crate_dir}: {rel}:{n}: `{m}` compiles in a file or a value that is "
                        f"not hashed" for n, m in unhashed_inputs(name, rel, data)]
        mac.update(rel.encode("utf-8") + b"\x00" + len(data).to_bytes(8, "big") + data)
    if refused:
        raise SystemExit("\n".join(refused))
    return mac.digest()


def read_lock(path: str):
    """The [[package]] entries of a Cargo.lock (format version 3 or 4), as dicts with `name`,
    `version`, optional `source` and `checksum`, and `dependencies` (a list of strings). Not a TOML
    parser: it reads the subset Cargo writes, without tomllib (which needs Python 3.11)."""
    packages = []
    current = None
    in_deps = False
    lock_version = None
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if in_deps:
                if line == "]":
                    in_deps = False
                elif line:
                    m = re.fullmatch(r'"([^"]*)",?', line)
                    if not m:
                        raise SystemExit(f"{path}:{n}: unexpected dependency line")
                    current["dependencies"].append(m.group(1))
                continue
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                current = None
                if line == "[[package]]":
                    current = {"dependencies": []}
                    packages.append(current)
                continue
            m = re.fullmatch(r'([A-Za-z_-]+)\s*=\s*(.*)', line)
            if not m:
                raise SystemExit(f"{path}:{n}: unexpected line")
            key, value = m.group(1), m.group(2)
            if current is None:
                if key == "version":
                    lock_version = value
                continue
            if key == "dependencies":
                if value == "[":
                    in_deps = True
                elif value == "[]":
                    pass
                else:
                    raise SystemExit(f"{path}:{n}: unexpected dependencies value")
                continue
            m = re.fullmatch(r'"([^"]*)"', value)
            if not m:
                raise SystemExit(f"{path}:{n}: unexpected value")
            current[key] = m.group(1)
    if lock_version not in ("3", "4"):
        raise SystemExit(f"{path}: lock file format version {lock_version} is not 3 or 4")
    for p in packages:
        if "name" not in p or "version" not in p:
            raise SystemExit(f"{path}: a [[package]] has no name or version")
    return packages


def lookup(packages, dep: str, path: str):
    """The one package a `dependencies` entry ("name", "name version" or
    "name version (source)") names."""
    m = re.fullmatch(r'(\S+)(?: (\S+))?(?: \((.*)\))?', dep)
    if not m:
        raise SystemExit(f"{path}: cannot read the dependency {dep!r}")
    name, version, source = m.groups()
    found = [p for p in packages
             if p["name"] == name
             and (version is None or p["version"] == version)
             and (source is None or p.get("source") == source)]
    if len(found) != 1:
        raise SystemExit(f"{path}: the dependency {dep!r} names {len(found)} packages, not one")
    return found[0]


def external_crates(lock_path: str, boundary):
    """The (name, version, checksum bytes) of every crate outside the boundary in its closure:
    `boundary` maps each boundary crate's name to the names of its normal dependencies. Sorted
    bytewise by name."""
    packages = read_lock(lock_path)
    todo = []
    for name, normal in boundary.items():
        # From a path in a checkout, or from a registry for a program that takes the module from
        # one; the sources are pinned by the per-crate HMACs either way.
        found = [p for p in packages if p["name"] == name]
        if len(found) != 1:
            raise SystemExit(f"{lock_path}: {len(found)} packages named {name}, not one")
        # The lock's entry names the version of each dependency where there are several, but it
        # also lists a workspace member's dev- and build-dependencies, so the kind comes from the
        # manifest.
        for dep in found[0]["dependencies"]:
            target = lookup(packages, dep, lock_path)
            if target["name"] in normal and target["name"] not in boundary:
                todo.append((name, target))
        resolved = {lookup(packages, d, lock_path)["name"] for d in found[0]["dependencies"]}
        for dep in normal - resolved:
            raise SystemExit(f"{lock_path}: {name}'s dependency {dep} is not in the lock")
    seen = set()
    external = {}
    while todo:
        parent, target = todo.pop()
        name = target["name"]
        if name in boundary:
            raise SystemExit(
                f"{lock_path}: {parent}, outside the boundary, depends on the boundary crate "
                f"{name}")
        if target.get("source") != CRATES_IO:
            raise SystemExit(
                f"{lock_path}: {name} {target['version']}, a dependency of {parent}, is not a "
                f"crates.io package (source {target.get('source', 'a path')}): it is outside "
                f"the module boundary")
        checksum = target.get("checksum", "")
        if not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise SystemExit(f"{lock_path}: {name} {target['version']} has no checksum")
        pin = (target["version"], bytes.fromhex(checksum))
        if external.setdefault(name, pin) != pin:
            raise SystemExit(f"{lock_path}: two versions of {name} in the module boundary")
        key = (name, target["version"])
        if key in seen:
            continue
        seen.add(key)
        # A crates.io package's lock entry lists its normal and build dependencies; a build
        # dependency would be an extra row, which fails the comparison rather than hiding a crate.
        for dep in target["dependencies"]:
            todo.append((name, lookup(packages, dep, lock_path)))
    return [(n, *external[n]) for n in sorted(external, key=lambda n: n.encode("utf-8"))]


def external_hmac(name: str, version: str, checksum: bytes) -> bytes:
    return hmac.new(KEY, name.encode("utf-8") + b"\x00" + version.encode("utf-8") + b"\x00"
                    + checksum, hashlib.sha512).digest()


def write_expected(path: str, module: bytes):
    """Writes `module` to the file at `path` as the whole of it: 128 lowercase hex digits and a
    line feed, the form of UNHASHED_MODULE_FILE."""
    with open(path, "w", encoding="ascii", newline="\n") as fh:
        fh.write(module.hex() + "\n")


def main(argv):
    write_to = None
    if len(argv) >= 2 and argv[0] == "--write-expected":
        write_to = argv[1]
        argv = argv[2:]
    if len(argv) < 2 or argv[0] != "--lock":
        sys.stderr.write(__doc__)
        return 2
    lock = argv[1]
    argv = argv[2:]
    if len(argv) >= 2 and argv[0] == "--list":
        base = os.path.dirname(os.path.abspath(argv[1]))
        dirs = []
        with open(argv[1], encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if line:
                    dirs.append(os.path.join(base, line))
    else:
        dirs = argv
    if not dirs or any(d.startswith("-") for d in dirs):
        sys.stderr.write(__doc__)
        return 2

    table = {}
    normal = {}
    for d in dirs:
        with open(os.path.join(d, "Cargo.toml"), "rb") as fh:
            manifest = fh.read()
        name = package_name(manifest)
        if name in table:
            raise SystemExit(f"duplicate package {name}")
        normal[name] = normal_dependencies(manifest, os.path.join(d, "Cargo.toml"))
        table[name] = crate_hmac(d, name)

    external = external_crates(lock, normal)
    for name, version, checksum in external:
        if name in table:
            raise SystemExit(f"{name} is both a boundary crate and an external crate")
        table[name] = external_hmac(name, version, checksum)

    module = hmac.new(KEY, digestmod=hashlib.sha512)
    for name in sorted(table, key=lambda n: n.encode("utf-8")):
        print(f"{name} {table[name].hex()}")
        module.update(name.encode("utf-8") + b"\x00" + table[name])
    print(f"module-hmac {module.hexdigest()}")
    for name, version, checksum in external:
        print(f"external {name} {version} {checksum.hex()}")
    if write_to is not None:
        write_expected(write_to, module.digest())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
