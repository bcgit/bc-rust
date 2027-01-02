# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Required reading

This file is a *map*, not a rulebook. It records repo mechanics — commands, layout, where things live, how to work
here. The project's binding standards live in their own documents, which are authoritative and are updated
independently of this file. Read them; do not infer their contents from this file, and do not work from memory of a
previous session's reading of them.

- **[QUALITY_AND_STYLE.md](QUALITY_AND_STYLE.md) — read before writing or changing code, and before reviewing a
  diff.** The authority on architecture, crate and API shape, naming conventions, fallibility, macros, what tests and
  benchmarks a crate owes, which sections crate docs must have, and how much they should say. Its own opening line
  invites an AI to review a PR against it, so treat it as exactly that checklist.
- **[CONTRIBUTING.md](CONTRIBUTING.md) — read before writing a commit message, opening a PR, or advising on how a
  change gets merged.** The authority on coding philosophy, PR hygiene and self-review, the quality bar a submission
  must clear to be accepted, how merges actually happen in this project, and the AI policy. That policy covers
  anything written here: a commit message carries no `Assisted-by` trailer and no other AI attribution line, and the
  description of a pull request an AI agent was used for carries `Assisted-by: {agent}:{model}`. Never compose a
  commit message or PR description for this repo without checking it first. It links onward to
  [SECURITY.md](SECURITY.md) for anything security-sensitive and [ISSUES_STYLE_GUIDE.md](ISSUES_STYLE_GUIDE.md) for
  issue and sub-issue structure.
- **[.claude/guides/testing.md](.claude/guides/testing.md) — read before writing or running a test that reads
  bc-test-data or Wycheproof.** A test whose data is missing, or found and empty, fails; it says where the data is
  found, that Wycheproof comes only from the Wycheproof checkout, and that a suite asserts its vector count.
- **[INTRODUCTION.md](INTRODUCTION.md) — read for design intent**, when a change touches public API shape or you need
  the reasoning behind a convention rather than the convention itself.

Where this file and one of those documents disagree, the document wins — and say so, so the stale line here gets
fixed.

## Project status: BETA

The library is pre-1.0 beta (workspace version `0.1.x`; the releases up to 0.1.4 were alphas, on branches named
`release/<ver>alpha`) and has no users to protect yet. Until the first stable release:

- **Breaking changes are fine.** Public API shape, trait signatures, crate layout and encodings may change in any
  PR without deprecation cycles, compatibility shims, or migration notes. Prefer the right design over continuity.
- **Security bugs are ordinary bugs.** Fix them on a normal branch and PR, with a regression test and a plain
  description of the defect and its impact. No security advisory, CVE, embargo, or coordinated release is needed.
  SECURITY.md's reporting address still applies to reports from outside the project.

Revisit this section at the first stable release.

## Toolchain

- Builds on Rust **stable**: no crate enables a `#![feature(...)]` gate, so nightly-only tooling (`-Z` flags and the
  like) is not available to the library. CI builds, tests and docs on stable; the clippy job runs on a pinned
  toolchain (`CLIPPY_TOOLCHAIN`, 1.100.0, in both `rust-clippy.yml` files) and the `msrv` job on the root
  `Cargo.toml`'s `rust-version`. Six workflows install nightly, the same six under `.github` and `.gitea`: the
  `rustfmt` job, the AES, OAEP and `Condition` assembly checks, FrodoKEM's assembly check in `frodokem-checks.yml`
  and the bare-metal `no-std` check (`-Zbuild-std=core` for targets without a shipped `core`).
- 2024 edition (set workspace-wide in the root `Cargo.toml`).
- Minimum Rust is 1.88: `rust-version` in the root `Cargo.toml`, inherited by `bouncycastle-utils` (the crate that
  needs it, for `slice::as_chunks`) and so enforced for every crate that depends on it.
  The `msrv` job in `rust-build.yml` checks it, reading the version from that line; locally,
  `rustup run 1.88.0 cargo check --workspace --all-targets --all-features`. An inferred const
  argument (`f::<T, _>()`) is the one that slipped through before the job existed: it needs
  1.89, so name the length. On 1.88 that check also warns that SLH-DSA's `check_params` is unused, which it is not
  (its callers are `const _` items); later compilers do not.

## Common commands

Build / test / bench / docs run against the cargo workspace from the repo root. `--workspace` is
not optional: the root manifest is both the workspace and the umbrella `bouncycastle` package, so a
bare `cargo build` builds only that package (no `cli`, no benches) and a bare `cargo test` runs
**zero** tests and still exits 0, because the umbrella crate has none of its own.

```
cargo build --workspace         # whole workspace incl. `bc-rust` CLI binary
cargo build -p bouncycastle-digest # one sub-crate
cargo test --workspace          # all tests
cargo test -p bouncycastle-pqc     # tests for one crate
cargo test --release -p bouncycastle-pqc   # also release: only with debug assertions off are all 100 cases of FrodoKEM's vector files run
cargo test -p bouncycastle-pqc --test mlkem_mlkem_tests   # one integration test file
dev_scripts/test_workspace.sh <commit>   # every test, optimised, in parts over a kept build; prints CLEAN or NOT CLEAN
cargo bench --all               # all criterion benches
cargo bench -p bouncycastle-pqc --bench mlkem_mlkem_benches   # one bench file of one crate
cargo doc                       # rustdoc (published to gh-pages by CI on main)
cargo run -p cli -- --help      # run the `bc-rust` CLI
```

Quality / mutation testing:

```
./dev_scripts/quality_stats.sh ./crypto    # lines-of-code, docstring & fallibility metrics; CI publishes this
cargo mutants -p bouncycastle-digest       # config in .cargo/mutants.toml (output: custom_mutants_output/)
rustup run 1.100.0 cargo clippy --workspace --all-targets --all-features -- -D warnings   # as CI runs it
```

`-p` is as non-optional here as `--workspace` is for build and test, and for the same reason: a bare
`cargo mutants` examines only the root `bouncycastle` package, whose single `src/lib.rs` yields no
mutants, so it prints "No mutants found under the active filters" and exits **0**. See
[the mutation-testing mechanics](#notes-on-testing) for scoping a run to one file, for crates whose
tests live elsewhere, and for pointing the run at the test data.

Clippy is kept at zero warnings, and CI denies them. Things to know about it here:

- **The toolchain is pinned** (`CLIPPY_TOOLCHAIN` in the two `rust-clippy.yml` workflows), because
  each release adds lints. Run the pinned one before a commit: an older clippy misses lints the
  pin has, and warns that it does not know a lint the table names. Moving the pin is a change
  of its own, with whatever the newer clippy reports dealt with in it.
- **The exceptions are the `[workspace.lints.clippy]` table in the root `Cargo.toml`**, each with
  its reason, and every member inherits it through `[lints] workspace = true`. A new crate needs
  that line, and cannot then have a `[lints]` table of its own: a crate-specific setting, such as
  modexp's `check-cfg` entry, goes in the workspace table. An exception for one function or file
  is an `#[allow(clippy::..)]` there, with the reason beside it.
- **`cargo clippy --fix` is a starting point.** It fails on a target where a fix does not compile
  and leaves that target alone, and it rewrites around comments (a `match` arm collapsed into a
  guard kept its comment between the pattern and the `if`): read the diff. Removing a type
  parameter it calls unused makes the callers' parameters unused in turn.
- **An empty `///` is not documentation.** It satisfies `missing_docs` and fails
  `clippy::empty_docs`; write the sentence.
- **A doc line that starts with `-`, `*` or `>` after a wrap is a list item or a quote**, which
  is what `doc_lazy_continuation` is reporting when the text was never a list: rewrap so that the
  operator is not first on its line. A link such a fault had broken becomes a link again, so run
  `cargo doc --workspace --no-deps` afterwards.
- **A doc link to an item behind a feature is a warning in every build without the feature**, and
  the workspace build, where every feature is on, does not show it. In docs that are compiled
  without the feature, name such an item as code (`` `name` ``, not ``[`name`]``) and say which
  feature has it. After adding a feature, a gated item or a link to one, check as the docs job
  does: `RUSTDOCFLAGS="-D warnings" cargo doc -p <crate> --no-deps`, again with
  `--no-default-features`, with `--features alloc` added, and with the feature alone.

Stack-memory benches are separate binaries under `mem_usage_benches/src/`, each declared as a
`[[bin]]` in that crate's `Cargo.toml`:

```
cargo run --release -p mem_usage_benches --bin bench_mlkem_mem_usage
cargo run --release -p mem_usage_benches --bin bench_mldsa_mem_usage
```

A massif figure is the difference of two runs, the second with the argument `baseline`:
`mem_usage_benches/src/measure.rs` has the method and why a peak less `bench_do_nothing`'s is not
it, and the memory-hygiene skill's `massif_peak.sh` does both runs.

`mem_usage_benches/src/lib.rs` makes those sources modules of a lib target as well, so their `//!`
headers are rustdoc'd and any indented or fenced block in them is compiled as a Rust doctest. The
valgrind and `ms_print` recipes there are fenced as ```` ```text ```` for that reason — keep it that
way when adding a harness, or `cargo test --workspace` fails to compile them.

## Workspace architecture

The workspace has five top-level kinds of member:

1. `crypto/*` — the library's sub-crates, plus the spine crates `core`, `core-test-framework` and `cipher-test-framework` described below. Most are one primitive each; `pqc`, `digest`, `symmetric`, `ec`, `modexp` and `hybrid` are family crates, holding their primitives as modules (see [the layout below](#sub-crate-layout-convention)); `fips`, `fips-image` and `fips-build` are the FIPS 140-3 module's (crypto/fips/README.md). The set changes over time, so take it from `ls crypto/` or the root `Cargo.toml` rather than from a list here. Each crate is named `bouncycastle-<name>` and depended on internally via the `workspace.dependencies` table in the root `Cargo.toml`; the two test frameworks, `cli`, `cli-fips` and its `facade`, `mem_usage_benches` and `pkix/no-alloc-check` are `publish = false`, which works because every dev-dependency is path-only and so is dropped from a packaged crate.
2. `src/` — the umbrella `bouncycastle` crate, which is just one `pub use` re-export per library crate (`bouncycastle::core`, `::digest`, `::rng`, `::symmetric`, `::ec`, `::pqc`, `::modexp`, `::hybrid`), so a primitive has one path, through its family (`bouncycastle::pqc::mlkem` is `bouncycastle_pqc::mlkem`); there are no flat aliases such as `bouncycastle::mlkem`. It exists so downstream users can pull the whole library with one dependency; it has no code of its own.
3. `cli/` — the `bc-rust` binary built on top of `bouncycastle`, exposing every primitive as a streaming stdin→stdout subcommand using `clap`. `cli-fips/` builds the approved-mode `bc-rust-fips` from the same sources, over the `bouncycastle-approved-facade` crate in `cli-fips/facade` (cli-fips/APPROVED_MODE.md).
4. `mem_usage_benches/` — stand-alone binary crates that measure peak stack usage of algorithms (cannot be done via criterion).
5. `pkix/` — `bouncycastle-pkix`, with its derive macros (`pkix/derive`) and `pkix/no-alloc-check`; see below.

`crypto/fips` (`bouncycastle-fips`, the FIPS 140-3 self-tests) turns on the algorithm crates' `fips` features, and as a
workspace member it does so for every `--workspace` / `--all` build and test, which therefore run with the self-test
gates on. That is fine: each gate runs its algorithm's self-test on first use, so the `fips` features are additive and
every test passes with them on. The crates without `fips`, as most users build them, are tested only by a
`-p <crate>` run, which leaves the features off. `crypto/fips-tests` (`bouncycastle-fips-tests`, `publish = false`)
holds the tests that need both `bouncycastle-fips` and `bouncycastle-fips-build`: a dev-dependency of the second on
the first would turn `fips` on in the digest the build script links. It also holds the tests of an
X25519MLKEM768 and of a Composite ML-DSA key's `Debug`, public and private, of Composite
ML-DSA's errors and of a TLS server's ML-KEM key share, in the error state, and of an HPKE setup whose
KDF fails its self-test, and of `pkix`'s PBES2 and PBMAC1 operators under the 14-byte password
minimum (the decryptor, the unwrapper and the MAC verifier take a shorter one; the encryptors,
the key wrappers and `PBMAC1Calculator` refuse it), and of `PasswordBasedMACCalculator` and
`PKCS12_MAC`, which are not PBKDF2's and ask `pbkdf2::admit_password` for the same, and of CMC's
`SharedSecret`, which asks it of the secret without the identifier:
`tls` and `pkix` have no `fips` feature to dev-depend on themselves with (`bouncycastle-hybrid` has one, and
the tests of its module-wide gate, `module_gate_fips_*`, are its own). A `pkix` or CLI test that
protects under a password uses one of 14 bytes or more, or asks PBKDF2 or `admit_password` first
whether a shorter one is refused, since a workspace run builds it over the digest crate with `fips` on.

`pkix`'s `sm2` feature is the same the other way about: it is not a default, `tls` turns it on, and so `pkix`'s SM2
tests (`pkix/tests/algorithms/sm2.rs`, and the SM2 sizes in `certpath_sizes.rs`) run in a workspace run and not under
`cargo test -p bouncycastle-pkix`, which wants `--features sm2` for them.

### The `core` / `core-test-framework` spine

- `crypto/core` defines the abstract traits (`Hash`, `KDF`, `MACGenerator` / `MACVerifier`, `KEM`, `Signature`, `RNG`, `Algorithm`, `HashAlgParams`, …), error enums (`HashError`, `KDFError`, `KEMError`, `MACError`, `RNGError`, `SignatureError`), and the `KeyMaterial` / `KeyType` wrapper that all sensitive byte buffers are required to use (see `Secret` super-trait requirement in QUALITY_AND_STYLE.md).
- `crypto/core-test-framework` contains the shared per-trait test suite (`hash.rs`, `kdf.rs`, `kem.rs`, `mac.rs`, `signature.rs`). New implementations of a core trait must be exercised through this framework — it's how trait conformance and error-condition coverage stay consistent across implementations.
- `crypto/cipher-test-framework` holds the suites every block cipher crate runs over `BlockCipherKey<P, M>`: the keys under every mode through the core suites, the padded and stream-mode wiring checks, and the Wycheproof runners, each generic over the permutation and run at one key length per call. It is a sibling of `core-test-framework` rather than part of it because it names `bouncycastle-symmetric`'s types (`BlockCipherKey`, `modes`, `padding`), and that crate's own tests depend on the core framework. A new block cipher's `mode_key_tests.rs`, `padded_alias_tests.rs`, `stream_mode_alias_tests.rs` and `*_wycheproof.rs` are calls into it; what stays in the crate is the cipher's own known answers, aliases and sizes.
- There is no factory crate: `bouncycastle-factory` (string-name enums such as `HashFactory` and `MACFactory`) was removed in November 2026, unused inside the workspace. Algorithms are named by type.

`pkix` is where encodings and protocols live, and QUALITY_AND_STYLE.md's Architecture section has the rule: a key in
`crypto/*` encodes as raw bytes, and every ASN.1 structure and protocol binding is `pkix`'s. The patterns to follow are
`pkix/src/pkcs/algorithms.rs` (a key type's `PrivateKeyInfo`, read by `PKCS8PrivateKey` and written by
`ExportablePrivateKey`) and `pkix/src/operator/slhdsa.rs` (an algorithm's signing and verifying in CMS and X.509,
behind a feature). `pkix` depends on the `crypto/*` crates and none of them can depend on it, so code under `crypto/`
that finds itself needing a DER reader is in the wrong crate.

`tls` (`bouncycastle-tls`) is TLS 1.3 (RFC 9846), clients and servers, over `pkix` and the `crypto/*` crates; it is
`#![no_std]` with the same `std` and `alloc` features, and nothing below it depends on it.

Trait/CLI is the standard layering: a new algorithm typically requires (a) the primitive crate, (b) implementing the relevant `core` trait, (c) a CLI subcommand in `cli/src/*_cmd.rs` registered in `cli/src/main.rs`.

### Sub-crate layout convention

A typical primitive crate looks like:

```
crypto/<name>/
  Cargo.toml          # depends on bouncycastle-core; dev-deps on core-test-framework, rng, criterion
  src/lib.rs          # must contain #![no_std], #![forbid(unsafe_code)], #![forbid(missing_docs)]
  src/*.rs            # implementation
  tests/*.rs          # integration tests, usually driven via core-test-framework
  benches/*.rs        # criterion benches (declared as [[bench]] with harness=false)
```

`bouncycastle-utils`, `bouncycastle-fips-image` and `bouncycastle-symmetric` have `#![deny(unsafe_code)]` in place of the
`forbid`, and `#[allow(unsafe_code)]` where they hold `unsafe`: `utils` on two modules, its others forbidding it;
`fips-image` on items of `program.rs`; `symmetric` in its private `asm` module, the hardware AES kernels, in each back
end's `intrinsics` and `cpu` modules and the `ffi` modules under `cpu/os`, with every module outside `asm` and `asm`'s
other leaf modules forbidding it and the files that declare them under the deny alone (`crypto/symmetric/UNSAFE.md`).

A family crate holds its primitives as modules, each with the layout it had as a crate:
`bouncycastle-hybrid` (`crypto/hybrid`: `hpke`, and `mldsa_composite`, RFC 10073's composites,
which reach into `bouncycastle-pqc`, `bouncycastle-ec` and `bouncycastle-modexp` for their
components), `bouncycastle-modexp` (`crypto/modexp`: `rsa`),
`bouncycastle-digest` (`crypto/digest`: `argon2`, `blake2`,
`blake3`, `concatkdf`, `hkdf`, `hmac`, `pbkdf2`, `ripemd`, `scrypt`, `sha1`, `sha2`, `sha3`, `sm3`,
`x963kdf`), `bouncycastle-ec` (`crypto/ec`: `dhkem`, `eccdh`, `ecdsa`, `ed25519`, `ed448`, `sm2`, `x25519`, `x448`, beside the
curve arithmetic at the crate root; the two EdDSA modules are under the private `src/ed/` and re-exported), `bouncycastle-symmetric`
(`crypto/symmetric`: `aes`, `aria`, `ascon`, `camellia`, `chacha20`, `chacha20_poly1305_aead`,
`kbkdf`, `poly1305`, `sm4`, `tdes`, `tss1`, under the block cipher modes, padding, stream helpers and
`BlockCipherKey` at its root, which live in the private module `src/framework/` and are
re-exported from `lib.rs`, so their paths are `bouncycastle_symmetric::modes` and the like; their
tests are `tests/modes/`, `tests/padding/` and `tests/framework/`) and `bouncycastle-pqc`
(`crypto/pqc`: `mldsa`,
`mldsa_lowmemory`, `mlkem`, `mlkem_lowmemory`, `frodokem`, `frodokem_lowmemory`, `lms`, and the
`mldsa_common` / `mlkem_common` modules and the crate-private `frodokem_common` that the two
forms of each share).

```
crypto/<family>/
  Cargo.toml              # one [[bench]] per bench file; dev-deps are the union of the modules'
  src/lib.rs              # the crate attributes, short crate docs, one `pub mod` per primitive
  src/<module>/mod.rs     # the primitive's docs, with its own Usage / Memory / Security sections
  src/<module>/*.rs       # implementation; module-private items are `pub(in crate::<module>)`
  tests/<module>_*.rs     # that module's integration tests (crypto/symmetric: and tests/<module>/, below)
  benches/<module>_*.rs   # that module's criterion benches
  examples/<module>_*.rs
```

`crypto/symmetric`'s integration tests are one program per primitive, `tests/<module>/main.rs` with a
`mod` line per file (`aes`, `aria`, `ascon`, `camellia`, `chacha20` with Poly1305 and the AEAD,
`kbkdf`, `sm4`, `tdes`, `tss1`, `modes`, `padding`, `framework`), because a program compiles every
cipher and mode it uses again. **A file added there needs its `mod` line, or it is not compiled**;
`core_test_framework::test_files`, called from a test of `framework`, fails and names it. Shared
helpers are declared once, in `main.rs`. One file is run with `--test aes aes_ctr_vector_tests::`.
What needs a process or a build of its own stays a file directly under `tests/`;
`crypto/symmetric/Cargo.toml` has the rule.

`pkix`'s are arranged the same way, a program to a module or to part of one (`asn1`, `bcfks`,
`certpath`, `cmc`, `cmc_signed_messages`, `cmp` with `crmf`, `cms_content`, `cms_recipients`,
`cms_signed`, `operator`, `pkcs`, `pkcs12`, `tsp` with `ers`, `x509`, `x509_signed`, `algorithms`,
`general`), each file with the `#![cfg]` of the features it uses at its head; `pkix/Cargo.toml` has
the rule.

Inside a family crate `pub(crate)` reaches every primitive in it, so an item private to one
primitive is `pub(in crate::<module>)`, and one private to the symmetric framework is
`pub(in crate::framework)` (`pub(in crate::framework::modes)` within the modes: a restriction
names the defining path, not the re-export). A module prefix is also a prefix of its siblings'
(`mldsa_`
of `mldsa_lowmemory_` and `mldsa_common_`), so select one module's test files by name rather than
by a `--test 'mldsa_*'` glob. In `crypto/ec` the `sm2_` prefix is shared by the SM2 curve's
arithmetic tests at the root (`sm2_field_tests.rs`) and the `sm2` module's (`sm2_sm2_tests.rs`).

`curve::Curve` is what ECC CDH is generic over, and it has eight implementors: the seven ECDSA
curves and `CurveSM2` (RFC 8998's curveSM2, for agreement only). ECDSA and `pkix`'s ECDSA
bindings are bound on the sealed `ecdsa::ECDSACurve`, which `CurveSM2` does not implement, so a
curve added for agreement does not become an ECDSA curve by being a `Curve`; a new ECDSA curve
owes both impls. `CurveSM2` has only the raw shared-secret role, the KDF pairings (`MatchedHash`)
being over SHA-2.

Every library crate is `#![no_std]` (the two test frameworks, the `pkix/derive` proc-macro crate and `bouncycastle-fips-build`, which runs only in `bouncycastle-fips`'s build script, are not), and the workspace dependency table takes every
one that has features with `default-features = false`, so a `--no-default-features` build of a library crate, or of the
umbrella, has no `std` and no allocator. Each of `core`, `digest`, `symmetric`, `ec`, `pqc`, `modexp`, `hybrid`, `rng`
and the umbrella has `default = ["std"]`, `std` implying `alloc`, and both forwarding to the crates below, except that
`rng`'s forward to nothing (see the third point). `symmetric`, `pkix`, `tls`, `bouncycastle-fips` and the umbrella also have `asm` in their defaults, the
hardware AES engine, forwarded like `std` (`cli` and `cli-fips` turn it on); a crate that sizes anything by the engine
reads `bouncycastle_symmetric::aes::HARDWARE_ENGINE`, not a feature of its own. `alloc` gates everything that needs a heap (the `Vec`-, `String`- and
`SecretVec`-returning one-shots and the `_boxed` finals in `core`, scrypt's and Argon2id's `derive_key_out` and the `Vec` one-shots in `digest` and
`symmetric`, TSS1's `split` / `recombine` in `symmetric`, SM2's `encrypt` / `decrypt` in `ec`,
HPKE's `seal` / `open` in `hybrid`,
`SP800_90A_DRBG::generate` in `rng`). Nothing is gated on `std` alone except `bouncycastle-rng`'s
constructors that seed from the operating system (`new_from_os`, `Default`), the `OsEntropy` they draw from
and its optional `getrandom` dependency, and `bouncycastle-symmetric`'s reading of the `BC_AES_ENGINE`
environment variable and Argon2id's threads (`Argon2id::with_max_threads`), so without `std` a DRBG is a `ReseedingDRBG` over the caller's `EntropySource`, or is
seeded by hand (`hazmat::NewUninitialized`, then `instantiate`), and there is no fallback seed. The umbrella,
`cli`, `mem_usage_benches` and the two test frameworks turn `std` on. What follows from that:

- A crate whose tests, benches or doc examples use a gated API names the feature under `[dev-dependencies]`
  (`bouncycastle-core = { workspace = true, features = ["std"] }`), never on its normal dependency; a test that needs a
  feature of its own crate carries `required-features = ["alloc"]`.
- A crate that depends on another library crate forwards its `std` and `alloc` to it, and never names a feature on
  the dependency itself.
- Nothing a crate dev-depends on may turn that crate's own features back on, or its `--no-default-features` test
  build stops being one: check with `cargo tree -p <crate> --no-default-features -e features -i <crate>`, which
  lists the features the crate is built with (the uninverted tree does not show them). `bouncycastle-rng`'s `std`
  and `alloc` forward to no other crate for that reason: `core`, `digest` and `symmetric` dev-depend on it (with `std`, for the
  OS-seeded DRBG their tests draw from), and it uses nothing that is gated in any of them.
- New code gets no `Vec` where a const-sized array would do; what allocates goes behind `alloc` and imports from
  `alloc::`, not `std::`.
- A new library crate goes in two lists that are kept alike: the `--no-default-features` checks of
  `rust-build.yml` and the docs builds of `rust-docs.yml`, in `.github` and `.gitea` both. A crate in
  neither has its docs and its `no_std` build checked by nothing.

## Project-specific conventions

The house rules are deliberately **not** reproduced here — see [Required reading](#required-reading) above.
QUALITY_AND_STYLE.md governs API shape, naming, fallibility, macro use, and the tests, benches and doc sections a
crate owes; CONTRIBUTING.md governs what a submission must satisfy to be accepted. Both cover ground that is easy to
violate without noticing, so read them at the start of a session that will touch code rather than guessing which
conventions apply.

Repo mechanics behind those rules, which the documents don't spell out:

- `./dev_scripts/quality_stats.sh` produces the fallibility metrics both documents ask you to check. Run it before
  and after a change and compare, rather than eyeballing the diff.
- **CLI commands stream.** The `cli/` binary is stdin→stdout with ~1 KB buffers so commands compose in shell
  pipelines; preserve that when adding subcommands. The exception is a construction that is not
  itself streamable, such as CCM (SP 800-38C Sec 3: "CCM is not designed to support partial
  processing or stream processing", because the payload length is inside the first block the MAC
  covers) -- there, read the whole input once and process it in place, rather than adding a second
  buffer the size of the input on top of it; see `ccm_cmd.rs`.
- Trait → CLI is the wiring path for a new primitive; see [the workspace architecture](#the-core--core-test-framework-spine) above for the crates involved.
- **A new subcommand that is not an approved FIPS service needs `#[cfg(not(bc_approved_only))]`** on its variant
  and dispatch arm in `cli/src/commands.rs` (and on imports only it uses). `cli-fips/` compiles `cli/src` into the
  approved-mode `bc-rust-fips` with that cfg set, so without it the subcommand is offered there; see
  cli-fips/APPROVED_MODE.md, "The approved-mode CLI". `cargo test -p cli-fips` checks the offered set, and
  `cargo test -p cli --features fips` the full CLI's startup self-tests and `fips-*` subcommands.
- AI-drafted docs and comments run long. Before committing, check them against QUALITY_AND_STYLE.md's "Proportion"
  rule: cut duplicated material, long rationale and restated spec text rather than adding more.
- **Comments describe the code that is there, not the road that led to it.** Do not add a comment
  explaining a transient design decision — an approach that was tried and abandoned, what an earlier
  version did, why one formulation was chosen over another that is no longer present — or describing
  a design the code does not use. Such comments are noise: they age badly, and a reader has to work
  out that they describe nothing in front of them. A comment that explains why the present code is
  the way it is, and that a naive edit would break it (a spec step, an invariant, a constraint), is
  wanted; a comment narrating how it got that way is not.

## Scope of changes

Implement what was asked and stop. Unrequested refactors — extracting a trait, renaming for
readability, restructuring impls — are not free even when they are correct: bundled into a feature
commit they make the diff unreviewable, because a reviewer cannot separate the new behaviour from
the restructuring, and the review time that costs is the reason not to do it.

- If a refactor genuinely unblocks the task, give it **its own commit ahead of** the feature, so it
  can be reviewed or dropped on its own.
- If it unblocks nothing, propose it and wait rather than doing it.
- The same goes for drive-by comment rewrites, reformatting and file moves in code you are only
  passing through.

## KDF descriptions must stay readable by hardware (November 2026)

`core::kdf_params::KDFParams` borrows a `KDFDescription`, not a KDF instance, so that a key
held in a token or an HSM can read the KDF's identity and every parameter it was made from and
hand the device the same derivation (a PKCS#11 HKDF or ECDH1 derive mechanism, say), where a
software key builds the engine from it. If the description trait or a description type is
modified, that property is the one to preserve: every constructor parameter of the KDF
(HKDF's salt, and whatever a later KDF takes) stays a readable field of the description, never
only inside the engine it builds, and a parameter with no readable form is a design error, not
an implementation detail. `crypto/ec/tests/eccdh_token_key_tests.rs` is the check: a key holding no
material agrees through the same parameters as the software key by reading them.

## Lessons from earlier work

Each file under [docs/claude/lessons/](docs/claude/lessons/) records the mechanics one piece of work
taught: what to reuse, and what went wrong the first time. They are not loaded with this file. **Read
the one that matches before starting the kind of work it names**, and add a file (and its line here)
when a piece of work teaches something the next one will need.

- [ascon-aead128-refactors](docs/claude/lessons/ascon-aead128-refactors.md): before shaping or
  reshaping a cipher type: the direction in the type, the trait pair as the whole API, no inherent
  twin, workers that neither clone nor suspend.
- [key-object-rework](docs/claude/lessons/key-object-rework.md): before moving construction or a
  one-shot off a worker trait and onto a key object, adding a block cipher mode or its marker
  traits, or writing a worker that borrows its key.
- [signature-key-rework](docs/claude/lessons/signature-key-rework.md): before touching the signature
  traits or a signature key type: lengths the parameter set fixes, per-length sealed traits,
  algorithm markers, a test RNG whose draws must differ.
- [kem-rework](docs/claude/lessons/kem-rework.md): before touching the KEM or key agreement traits:
  parameters as the role trait's type parameter, `create_*` taking them, fixed-length inputs as
  arrays; also the scratch trees a `--jobs N` mutants run owns.
- [mac-rework](docs/claude/lessons/mac-rework.md): before touching `MACGenerator` / `MACVerifier` or
  a MAC key: direction markers on workers, a const reached through an associated-type equality,
  run-time tag lengths.
- [in-place-finals](docs/claude/lessons/in-place-finals.md): before adding a worker type or a
  finishing method: the required `finish_` methods, `FinishToken`, the compile-time not-`Clone`
  assertions; also `git stash create` with an intent-to-add file.
- [api-consistency-pass](docs/claude/lessons/api-consistency-pass.md): before a rename or signature
  change across crates, a per-algorithm argument type, or a visibility change: what a scripted
  rename also hits, and the checks that find it (`--keep-going`, rustdoc, the `dev_scripts` crates,
  `local/bc-rust-examples`).
- [api-consistency-pass-2](docs/claude/lessons/api-consistency-pass-2.md): before splitting a role
  method by mode, moving a length into a type, making a panic an error, changing what a call
  returns, or giving a private key its `Debug`: also `compile_fail` doctests that go vacuous and
  what `cargo check` does not compile.
- [cms-recipients](docs/claude/lessons/cms-recipients.md): before adding a CMS recipient type or
  content type in `pkix`, or a private-key trait a device must be able to implement; what the
  interop tools can and cannot check.
- [cms-streaming](docs/claude/lessons/cms-streaming.md): before working on `pkix::cms`'s streaming
  readers and writers, or on GCM with its AAD supplied late.
- [credential-store-and-labelled-kdf](docs/claude/lessons/credential-store-and-labelled-kdf.md):
  before building a protocol's KDF steps on HKDF, designing a trait to be used as `dyn`, moving
  impls between traits in `pkix`, or squashing stacked branches.
- [key-strength](docs/claude/lessons/key-strength.md): before adding a cipher, MAC or key type,
  deriving a key in a protocol, or reviewing any `set_security_strength`, `do_hazardous_operations`
  or `from_bytes_as_type` near a key.
- [key-encodings-in-pkix](docs/claude/lessons/key-encodings-in-pkix.md): before giving a key type
  a `PrivateKeyInfo` form, adding a key made of other keys, or reviewing a change that puts DER or
  a protocol layer under `crypto/`.
- [any-private-key-stack](docs/claude/lessons/any-private-key-stack.md): before shrinking an
  enum of keys or a constructor's frame, boxing a large value, or measuring an operation that
  follows a larger one in the same massif run.
- [mlkem-stack-wipes](docs/claude/lessons/mlkem-stack-wipes.md): before sizing or measuring a
  stack wipe, building a measuring variant of a library, changing a wipe that runs under
  another, or returning a key by value from under one: the measuring build must be the checked
  build, a size counts on the wipes below it, and a returned key is staged once.
- [by-value-secret-returns](docs/claude/lessons/by-value-secret-returns.md): before returning a
  key or a pair holding one by value, or adding a by-value row to a stack harness: copy out
  and drop, the two never-inlined functions a pair needs, what only the caller can avoid.
- [tls](docs/claude/lessons/tls.md): before working on `tls/`, its commands, interoperation tests
  or stack check, citing TLS 1.3, or running mutants over a state machine: RFC 9846 as the text,
  what the mutants run and the reviews found, and where a verifier option or a wipe belongs.

Two rules from that work hold everywhere and are stated in QUALITY_AND_STYLE.md: a key is as strong as
the material it was made from (never raise a strength label to pass a check; a weaker key goes through
`from_key_material_allow_weak` and reports its strength), and a service that will be certified (HKDF
and the like) is called, not recomposed from its parts.

## Working from specifications

QUALITY_AND_STYLE.md is where the requirement for spec-corresponding comments and justified deviations lives. This
section is only about *how* to satisfy it without introducing errors.

**Never cite, paraphrase, or implement a specification from recall.** Model recall of RFC text, FIPS algorithm steps, NIST parameter tables, and section numbering is unreliable — plausible-looking but wrong step numbers and subtly wrong constants are the failure mode. Before writing or reviewing any code, comment, or doc that references a spec, download a fresh copy and read the relevant part of it.

Where to get them:

```
# RFCs — plain text is easiest to grep and quote
curl -sL https://www.rfc-editor.org/rfc/rfc8446.txt -o "$SCRATCH/rfc8446.txt"

# NIST FIPS (e.g. FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 202 SHA-3, FIPS 180-4 SHA-2)
curl -sL https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf -o "$SCRATCH/FIPS-203.pdf"

# NIST SP 800-series (note the revision suffix, e.g. r2)
curl -sL https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Cr2.pdf -o "$SCRATCH/SP-800-56Cr2.pdf"
```

Download into the session scratchpad directory, not into the repo — spec PDFs must never be committed. Read PDFs with the `Read` tool's `pages` parameter (max 20 pages per call); if a download fails or the URL 404s, say so and ask rather than falling back on recall.

Rules when working from the downloaded copy:

- **Quote exactly, and locate precisely.** Comments and commit messages should name the document with its revision (e.g. "FIPS 203, Algorithm 13 (ML-KEM.Encaps_internal), step 2", "RFC 5869 §2.2"), and quote the spec verbatim where a quote is clearer than a paraphrase. Verify every section/algorithm/step number against the file you just downloaded — including numbers already present in the code, which may predate a spec revision.
- **The specification is the source of truth for correct behaviour** — not the C/Java/Go implementation you have seen, not the BC Java or BC C# port, and not another crate. When an existing implementation appears to disagree with the spec, re-read the spec, and if the disagreement is real, follow the spec and note the discrepancy in the PR description rather than silently copying the other implementation.
- **Optimizations are allowed, provided externally-visible behaviour is identical.** Restructuring loops, fusing steps, precomputing tables, constant-time rewrites, and in-place buffer reuse are all fine — the spec constrains observable outputs (and, for this library, timing behaviour on secret data), not the shape of the code. Any such deviation from the spec's literal steps gets a comment saying which spec steps it implements and why it is equivalent.
- **Test vectors come from the spec or its official companion files** (NIST CAVP / ACVP vectors, RFC test-vector appendices), downloaded the same way. Never hand-write an "expected" value from recall.

## Notes on testing

What a crate must be tested against — including the mutation-testing expectation, the trait test framework, and the
external vector suites — is specified in QUALITY_AND_STYLE.md and CONTRIBUTING.md. Repo-specific mechanics:

- `cargo mutants` is expected to be run on each crate; surviving mutants must be investigated but not all need to die (e.g. XOR/OR equivalences in crypto code are acceptable). Config lives in `.cargo/mutants.toml` (output dir `custom_mutants_output/`). Things to know about running it here:
  - **Always pass `-p <crate>`.** Without it only the root package is examined, which has no mutants, and the run "passes" vacuously — see [Common commands](#common-commands).
  - **`-f`/`--file` does nothing while the checked-in config is in play**, because its `examine_globs` wins over the CLI filter: `cargo mutants -p bouncycastle-digest -f '**/kmac.rs'` still examines every mutant in the crate. To scope a run to the files you changed, copy `.cargo/mutants.toml` somewhere outside the repo, delete its `examine_globs` block, and pass `--config <copy>`; `-f` then filters as documented. (`--config /dev/null` also works but throws away `skip_calls`, `error_values`, `cap_lints` and the timeout multipliers with it.)
  - **Add `--test-workspace true` when a crate's mutants are killed by another crate's tests.** The `core` traits are the case that matters: their default method bodies are exercised from the primitive crates (`digest`, `rng` and others), so a `-p bouncycastle-core` run alone reports them all as missed.
  - **Point the run at the test data**, as [the testing guide](.claude/guides/testing.md) says: the copy under `$TMPDIR` is away from the clones, and every vector test fails in the baseline run without them. Use `--jobs 3` and an explicit `--timeout`; note that a mutant which makes a squeeze return no bytes hangs a fill loop for real, so some timeouts are kills rather than false alarms.
  - **A family crate is one package.** `-p bouncycastle-pqc` examines every primitive module in it, so a change to one primitive is scoped by file, with the `--config` copy and `-f` described above.
  - **A large run goes in two phases.** First with the fast test binaries only, named after `--` (`-- --test a_tests --test b_tests`), leaving out the vector suites and cross-checks; then the same command with `--iterate` and the full list, which re-tests only what the first left missed or timed out. The second run's figures are the result: the first's missed count includes everything only the vectors kill. On FrodoKEM in `bouncycastle-pqc` (1188 mutants, apollo, `--jobs 3`) that was 2 h 35 min and then 19 min, against 5 h in one pass, with the same survivors. What did not help there: capping `RUST_TEST_THREADS` and `CARGO_BUILD_JOBS` per job changed nothing, and one job was only a third slower than three, apollo having six cores. Most of a caught mutant's time is the build, which is of every test binary in the package whatever is selected. In `bouncycastle-symmetric` a primitive's tests are one binary with its vector suites, so the first phase names that binary and leaves the suites out by module: `-- --lib --test aes -- --skip wycheproof --skip bc_test_data`.
  - **Builds use the `mutants` cargo profile** (`profile = "mutants"` in the config, defined in the root `Cargo.toml`): release optimisation without LTO, with incremental codegen. Measured on the low-memory ML-DSA code when it was a crate of its own (now `pqc::mldsa_lowmemory`), a mutant rebuilds in under a second and the suite runs in about 4 s, against 160 s per run unoptimised and an 80 s thin-LTO rebuild per mutant under `release`. Do not pass `--profile dev` or `--profile release` to "speed things up"; both are slower here. `cli` and `cli-fips` are built in it without optimisation: with it, each takes minutes to compile.
- Integration tests in `tests/` are preferred over in-file `#[cfg(test)] mod tests` blocks — see "Unit tests vs integration tests" in QUALITY_AND_STYLE.md for the reasoning and the exceptions. A unit test is justified for high-risk code that has known-answer values and cannot be reached through the public API; when you write one, all of its helpers go inside that `mod tests`.
- A property that can be asserted at compile time (`const _: () = assert!(...)`) stays a compile-time assertion even when a test also covers it: `cargo mutants` cannot see a const assertion fail, so pair the two rather than trading the guarantee for the coverage.
- For traits in `core`, the canonical tests live in `core-test-framework` and are invoked from each implementor's integration tests — don't duplicate them per-implementation. The same goes for a block cipher's key, mode-wiring and Wycheproof suites, which live in `cipher-test-framework`, for the CLI block cipher command tests' harness and shared checks in `cli/tests/common/mod.rs`, and for the stack-usage harness in `mem_usage_benches/src/block_cipher_mem_usage.rs`.
- The per-width `impl Condition<W>` blocks in `crypto/utils/src/ct.rs` (and their test modules) are deliberately duplicated rather than macro-generated: `cargo mutants` cannot see into `macro_rules!` bodies, so a macro would hide the mask identities from mutation testing. Do not fold them back into a macro. Any change to one width in a group (i64/i32, u64/u32) must be applied to every width in that group.

## CI

Eighteen workflows under `.github/workflows/`, all triggered by pull requests:

- `rust-build.yml`: `cargo build --workspace --all-targets --all-features` on stable, then, since
  `--all-features` never builds a crate with a default feature off: `cargo check -p <crate>
  --no-default-features`, and again with `--features alloc`, for each `#![no_std]` library crate
  under `crypto/` (`bouncycastle-fips` among them, and `bouncycastle-fips-image`, which has no `alloc`
  feature, in the first) and for `pkix` and `tls` (host target, so it catches a use of `std`, or of `alloc` outside
  the feature, but not a bare-metal link), `pkix` again with each of its features alone, `pkix`'s and `tls`'s unit and integration tests with no
  feature and with `alloc` alone, and `pkix`'s with `pbe` alone and with `bcfks` alone (each test file and example names the features it uses, in its
  `#![cfg]` or `required-features`, `alloc` rather than `std` where that is enough),
  `bouncycastle-core`'s and `bouncycastle-rng`'s tests with neither feature and
  with `alloc` alone, and `cargo test -p bouncycastle-digest --no-default-features` on the crate's unit tests and scrypt's
  and Argon2id's caller-memory tests; then
  `cargo test -p` on `bouncycastle-digest`, `-symmetric`, `-rng`, `-ec` and `-modexp` without `fips` (the workspace runs have
  it on), and on `bouncycastle-pkix` and `cli`'s `approved_mode_refusals_cli_tests` over them (where a PKCS #12 file is written under a password of less than
  14 bytes and RFC 7914's vectors go through `pbkdf2` and `scrypt`), and `bouncycastle-core` with `fips` and `bouncycastle-fips` without std, and `bouncycastle-fips`'s
  `approved_tests` and doctests with `approved-only`; `cargo test -p cli --features
  fips`, and again with `fips-failure-hook` for the tests of a module that has failed before a command starts, and the `#[ignore]`d tests of `cli` and `cli-fips` that build a CLI again with a FIPS `cfg` (`--test fips_cli_tests -- --ignored`), which no workspace run makes; and the builds the three FIPS `cfg`s gate (the `#[ignore]`d CLI tests also build `bc-rust` with the first and `bc-rust-fips` with the first two; nothing else compiles the third): with `--cfg
  bouncycastle_fips_integrity`, `bouncycastle-fips-image`'s tests, the unwritten-slot tests of
  `bouncycastle-digest` and `bouncycastle-fips`, `bouncycastle-digest`'s test of the SHA-1 gate's
  wait and the module-wide gate tests of `bouncycastle-digest`, `-symmetric` and `-ec` and
  `-symmetric`'s test of the modes over a foreign cipher, `-ec`'s of a private key's encoding,
  `-modexp`'s two of RSA's gate, `-hybrid`'s two of its three constructions', `-rng`'s of HMAC_DRBG's and CTR_DRBG's gates and
  `-pqc`'s of SLH-DSA's, LMS's, ML-KEM's, ML-DSA's and FrodoKEM's gates (the commands are in those tests' headers; each
  of these and of the next runs through
  `dev_scripts/test_nonempty.sh`, which fails on a test binary that held no test, as one is when its `cfg` is misspelt), with `--cfg
  'bouncycastle_fips_corrupt_kat="<algorithm>"'` for each of `sha256`, `sha512`, `aes`, `pbkdf2`, `kbkdf`, `hash_drbg`, `hmac_drbg`, `ctr_drbg`, `ecdsa`,
  `ed25519`, `ed448`, `rsa`, `slhdsa`, `lms`, `mlkem`, `mlkem_lowmemory`, `mldsa` and `mldsa_lowmemory`, that algorithm
  crate's `*_fips_corrupt_kat_tests` and `bouncycastle-fips`'s `corrupt_kat_tests` (for `sha256` also `bouncycastle-ec`'s
  `dhkem_fips_corrupt_kat_tests` and `bouncycastle-fips-tests`'s `hpke_fips_corrupt_kat_tests`; for `mlkem` also
  `bouncycastle-hybrid`'s `x25519mlkem768_fips_corrupt_kat_tests`; for `lms` also the unit test that each of its two
  known answers fails by itself, and for `sha256` `bouncycastle-pqc`'s `lms_fips_sha256_corrupt_kat_tests` and `bouncycastle-rng`'s
  `hash_drbg_fips_sha256_corrupt_kat_tests` and `hmac_drbg_fips_sha256_corrupt_kat_tests`; for `sha512` the
  crate's test is `bouncycastle-digest`'s `integrity_fips_corrupt_kat_tests`, built with `--cfg bouncycastle_fips_integrity`
  as well; for `aes` also the unit test
  that every check of the AES self-test fails on the corrupted answers at every tier and
  `bouncycastle-rng`'s `ctr_drbg_fips_aes_corrupt_kat_tests`, CTR_DRBG's self-test running AES's first, for each of the
  three DRBGs the unit test that every record of its self-test fails on them, and for `ed25519` and
  `ed448` the unit test that each of the self-test's three checks fails on them), and with both `--cfg
  bouncycastle_fips_integrity` and `--cfg bouncycastle_fips_validated`, which needs the first, `bouncycastle-fips`'s unit tests and
  `integrity_unwritten_slot_tests` and the program that its
  `#[ignore]`d `validated_build_tests` build, install and run, after writing the module HMAC of the checkout,
  which `dev_scripts/fips_module_hmac.py --write-expected` computes and prints, over the job's copy of
  `crypto/digest/expected_module_hmac.hex`: until a version is frozen, the checked-in file holds 128 zeros, a
  placeholder, and a change to a module crate does not touch it. To run the validated build locally, write the
  value of the checkout over it the same way and do not commit it. The same step first checks that the build fails with a wrong value in that file, and with the
  `cfg` given where the build script does not see it (`cargo rustc -- --cfg`). Before that step, `bouncycastle-symmetric`'s tests under the AES engine cap
  (`BC_AES_ENGINE=portable` without and with `fips`, `x86-aesni` with it: a CPU with the
  instructions otherwise never runs the portable AES under `fips`, where the comparisons with
  `Bitsliced` are not built; the three are built with `--profile mutants`, the portable engine
  taking many times as long unoptimised, and with `CARGO_PROFILE_MUTANTS_DEBUG_ASSERTIONS` and
  `CARGO_PROFILE_MUTANTS_OVERFLOW_CHECKS` set, which keep an unoptimised build's checks), and `aes_fips_self_test_kernels_tests` and `aes_fips_ghash_gate_tests` with `--cfg
  bouncycastle_asm_trace`, which counts the x86-64 kernel calls of `bouncycastle-symmetric`'s `asm` module by tier, on the
  process's own tier and under each cap below it, and a check that `bouncycastle-symmetric` does not
  build with that `cfg` and `bouncycastle_fips_validated`, nor `bouncycastle-modexp` with `bouncycastle_rsa_ct_harness` and it. bc-test-data and Wycheproof are checked out as in `rust-test.yml`,
  since those test runs include vector suites. A second job, `msrv`, runs `cargo check --workspace --all-targets
  --all-features` on the `rust-version` of the root `Cargo.toml`, and again with `--cfg bouncycastle_fips_integrity`,
  then `cargo test -p bouncycastle-fips`, whose `two_consumers_tests` builds, installs and runs two programs with
  the integrity test under that compiler (rustc 1.88's `#[used]` does not reach the linker, so a static is kept by
  what reads it) and whose `release_known_answer_tests` builds one without it and checks that a known-answer vector
  changed in the release binary fails its self-test (under stable it runs in the build job's `cargo test -p
  bouncycastle-fips --no-default-features` and in `rust-test.yml`'s workspace run), and `validated_build_tests -- --ignored` against the module HMAC of the checkout, written as the
  build job writes it.
- `rust-test.yml`: `cargo test --all` on stable, with `bcgit/bc-test-data` and `C2SP/wycheproof`
  checked out under `.ci-data/` and named to the loaders by `BC_TEST_DATA_DIR` and
  `BC_WYCHEPROOF_DIR`, in a `TMPDIR` of the step's own, which the tests must leave empty
  (a test that writes a scratch file removes it: `cli/tests/common`, `pkix/tests/scratch_common`), and the stack wipe harness's list checked against the programs that built
  (see `stack-wipe.yml`); then `cargo test --profile mutants -p bouncycastle-pqc`, and again with `--features fips`, and `-p bouncycastle-modexp` and `-p bouncycastle-hybrid` without it, the optimised runs:
  FrodoKEM's known-answer suites run three cases of each file with debug assertions on and all 100
  without (`kat_cases_run` in `crypto/pqc/tests/common/mod.rs`); and, under the same profile, the
  `#[ignore]`d tests nothing else runs: `bouncycastle-modexp`'s RSA-4096 and RSA-8192 key
  generation and RSA-8192 public key validation (`--test rsa_keygen_tests --test rsa_rsasve_tests
  --test rsa_public_key_validation_tests -- --ignored`),
  `bouncycastle-hybrid`'s RSA-4096 composites (`--test mldsa_composite_suite_tests`), the rest
  of SLH-DSA's vectors (`--test slhdsa_slhdsa_bc-test-data --test slhdsa_hash_slhdsa_acvp_tests`)
  and `pkix`'s decryption of RFC 7914's private key, scrypt in 1 GiB (`--test operator_pbes2`).
  Each of the two checkouts is pinned to a commit (its `ref:` in the workflow), so
  that a change upstream does not fail an unrelated PR: a vector suite that is strict about the
  flags and result classes it knows, and asserts the number of vectors a file holds, needs the
  clone it was written against. Keep the local checkouts at the same commits, and move a pin on
  purpose, with the counts it changes. The TLS interoperation tests' post-quantum cases need
  OpenSSL 3.5 and the runner has 3.0, so the job builds the release `OPENSSL_VERSION` names from
  its tarball, checked against `OPENSSL_SHA256`, caches the build by version and names it to the
  tests as `BC_OPENSSL`.
- `rust-style.yml`: `cargo fmt --all --check` on **nightly** rustfmt, so format before every commit.
- `rust-clippy.yml`: `cargo clippy --workspace --all-targets --all-features -- -D warnings` on a
  pinned stable toolchain, and again with `RUSTFLAGS="--cfg bouncycastle_fips_integrity"`, for the code only
  that `cfg` compiles; see [Common commands](#common-commands).
- `rust-docs.yml`: `cargo doc --all` on stable, then, with rustdoc's warnings denied, since a link to an item
  behind a feature resolves in the workspace build, where every feature is on: `cargo doc -p <crate> --no-deps`
  for each library crate `rust-build.yml` checks without std, with its default features, with
  `--no-default-features` and with `--features alloc` added where the crate has it, a bare `cargo doc` at the
  root (what a dependent project builds) and `cargo doc --workspace --no-deps`. A doc comment compiled
  without a feature names an item behind that feature as code, not as a link.
- `aes-ct-asm.yml`: `dev_scripts/check_aes_ct_asm.sh` on **nightly** with `rust-src`: builds
  `dev_scripts/aes_ct_harness` for thumbv6m and riscv32i and greps the assembly of the AES round-key
  widening for a multiply, call or branch (see the comment on `PlaneWord::splat` in `crypto/symmetric/src/aes/bitslice.rs`),
  and of TSS1's GF(2^8) multiply and inverse likewise (see the comment on `mul` in `crypto/symmetric/src/tss1/field.rs`).
- `ct-asm.yml`: `dev_scripts/check_ct_asm.sh` on **nightly** with `rust-src`: builds
  `dev_scripts/ct_harness` (an out-of-line probe per straight-line `ct::Condition` constructor,
  operator and consumer, and per `nat` function) for thumbv6m and riscv32i at `-O3`, `-Os` and
  `-Oz`, and fails on a conditional branch in a probe or anything it calls; the `plain_`
  controls must show one. The helpers that loop (`is_in_list`, the byte-slice and array
  helpers) are not probed, and a `nat` function built for size is allowed its loop's branches
  by count. A new straight-line `Condition` method or `nat` function owes a probe there.
- `no-std.yml`: the bare-metal build check on **nightly** with `rust-src`: `cargo check -Zbuild-std=core
  --target thumbv6m-none-eabi --no-default-features` on the nine library crates, `bouncycastle-fips-image`, `pkix`, `tls` and the umbrella, which
  fails on a use of `std` or of an allocator, since `-Zbuild-std=core` builds no `alloc`, and on a path to
  `getrandom`, which has no backend for that target; then `pkix` again with its algorithm features on, which the
  first build leaves out, and `bouncycastle-fips` for `thumbv7em-none-eabihf`: the `fips` features need
  compare-and-swap on bytes, and `bouncycastle-core` stops at a `compile_error!` on thumbv6m, which has none.
- `oaep-ct.yml`: `dev_scripts/check_oaep_ct.sh` with valgrind and **nightly** `rust-src`: runs
  `dev_scripts/oaep_ct_harness` (the EME-OAEP decode, included by path) under memcheck with the encoded
  message undefined, with a variable-time control, and greps its thumbv6m and riscv32i assembly for a
  multiply, divide or unexpected call.
- `rsa-ct-stack.yml`: two checks of `crypto/modexp`'s `rsa` module, on the runner's stable toolchain, each over a build without the crate's `fips`
  feature and one with it. `dev_scripts/check_rsa_ct.sh`
  with valgrind runs `dev_scripts/rsa_ct_harness` (the Montgomery setup over a secret modulus, the checked
  CRT, a key constructor's congruences and the check of a private exponent `d` against the key; the last three
  through the module's `ct_harness`, which exists only under `--cfg bouncycastle_rsa_ct_harness`) under
  memcheck with the key undefined, with controls that must
  be reported. `dev_scripts/check_rsa_stack.sh` runs `dev_scripts/rsa_stack_harness`, which paints the stack, runs
  each private-key operation, key generation with the validation of the new pair among them, and the KEMs' by-value forms, and searches what it used for the key and what was derived from it,
  building and running it twice, without and with its `fips` feature (the gates, key generation's pair-wise
  consistency test under its wipe, whose size is that build's own, and the two `generate_approved` of
  `bouncycastle_fips::approved`, that build depending on `bouncycastle-fips`). The stack check is
  sized by measurement for an x86-64 release build, so a new compiler that lays frames out deeper fails it: that
  is the check working, and the fix is to re-measure the wipe sizes, not to drop the step.
- `sm2-stack.yml`: `dev_scripts/check_sm2_stack.sh` on stable, as a matrix over an x86-64 and an arm64 runner
  (`ubuntu-latest`, `ubuntu-24.04-arm`), since the two lay their frames out differently, over
  `dev_scripts/sm2_stack_harness`, which paints the stack, runs each form of SM2 encryption and decryption and each
  handling of the private key, and checks what it used two ways: a search for the key, `k`, the shared point, the
  key stream and the message, and a comparison of two runs over different secrets, which must leave the same bytes.
  Sized by measurement like the RSA one, and failing for the same reason: re-measure `WIPED_STACK_WORDS` and
  `KEY_WIPED_STACK_WORDS` in `crypto/ec/src/sm2/encryption_core.rs`, or `WIPED_STACK_WORDS` in `keys.rs` and
  `sm2.rs` for the signing key and signing (the harness reports the depth with the wipe's body taken out).
- `ecdsa-stack.yml`: `dev_scripts/check_ecdsa_stack.sh`, the same shape and matrix over
  `dev_scripts/ecdsa_stack_harness`, which runs ECDSA's and ECC CDH's key decoding, encoding, generation and
  `pub_key`, the drawing of `k`, the one-shots and the signers' finals, on all seven ECDSA curves, ECC CDH's
  agreement (raw and through its KDFs, and raw over the SM2 curve, `CurveSM2`, with that curve's key
  handling), DHKEM over the NIST curves and X448 with its labeled HKDF steps, the by-value forms
  of the raw agreements and of DHKEM's four operations (through the keys and `DHKEM`'s own), and, in its `ed`
  module, Ed25519's and Ed448's key generation, decoding, copies, encodings and every form of signing and X25519's
  and X448's keys and agreement, searching for the keys, `k` or EdDSA's `r` and prefix, the RNG's output, the DH
  products and the derived secrets and comparing two runs over different keys. The script builds and runs the
  harness twice, without and with its `fips` feature (the gates, and key generation's pair-wise consistency
  tests), the second with every self-test passed first. Its wipes scale with the curve's limb
  count:
  re-measure `DECODE_STACK_*`, `ENCODE_STACK_*`, `DERIVE_STACK_*`, `AGREE_STACK_*` and `KEYGEN_STACK_*` in
  `crypto/ec/src/curve.rs`, `SIGN_STACK_*` and, for the pair-wise consistency test of the `fips` build,
  `PCT_STACK_*` in `crypto/ec/src/ecdsa/ecdsa.rs`, and the fixed
  `EXTRACT_STACK_WORDS`, `EXPAND_STACK_WORDS` and `DERIVE_KEY_PAIR_STACK_WORDS` in `crypto/ec/src/dhkem/`, `WIPED_STACK_WORDS` in
  `crypto/ec/src/ed/{ed25519,ed448}/{point,scalar}.rs`, `crypto/ec/src/x25519.rs` and `x448.rs`, `BY_VALUE_STACK_WORDS` in
  `crypto/ec/src/ed/{ed25519,ed448}/keys.rs`, `crypto/ec/src/x25519.rs` and `x448.rs`, `KEYGEN_STACK_WORDS` in the two
  `keys.rs`, and `PCT_STACK_WORDS` in `crypto/ec/src/ed/{ed25519,ed448}/self_test.rs` (the `fips` build's).
- `symmetric-stack.yml`: `dev_scripts/check_symmetric_stack.sh`, the same shape and matrix over
  `dev_scripts/symmetric_stack_harness`, which runs HMAC's key construction, one-shots and streaming
  workers (SHA-256, SHA-512, SHA3-256, SM3, RIPEMD-160, and SHA-256 and SHA3-256 in
  `WithoutCollisionResistance`), HKDF's extract, expand and `KDF` derivation,
  BLAKE3's three modes with its squeezer, Argon2id on one thread and on four, the stacks of the
  threads it starts included, AES-GCM-SIV's encryption and decryption, TSS1's split
  and recombination, GCM's, GMAC's, CCM's and ChaCha20-Poly1305's one-shots and workers, the
  first three over each block cipher, every way of making a cipher key and its copy (a block
  cipher key over every cipher and key length under a mode of each kind of key state, a
  Triple-DES, an XTS, the Ascon-AEAD128, a ChaCha20 and a ChaCha20-Poly1305 key), HMAC_DRBG's
  and Hash_DRBG's instantiate, reseed and generate over SHA-256 and SHA-512, and CTR_DRBG's over
  each AES key length with its derivation function and over AES-256 without it, each of them
  again in a `ReseedingDRBG`, and what hands
  a secret over by value in a struct with
  padding (cSHAKE, KMAC, KMACXOF and TupleHashXOF with their squeezers, HKDF's streaming
  extract and by-value forms, `KeyMaterial`), the bytes of each value so returned compared over
  the two runs as well,
  searching for
  the keys, pad states, PRK and OKM, chaining values, derived keys, POLYVAL state, message, shared
  secret, coefficients and shares, and a DRBG's seed material, working state (Key and V, or V and C),
  the chaining values and key of CTR_DRBG's derivation function
  and output blocks, and
  comparing two runs over different secrets (an HMAC or AEAD worker's by-value final, PBKDF2,
  the calls of a ChaCha20-Poly1305 worker before its final or drop, which
  wipes for them, CMAC and Poly1305, which wipe nothing, the address of the block TSS1's
  `recombine` allocates, left in its frame, and each AEAD row's second line, `..., its
  nonce`, which searches for the nonce and the counter blocks made from it, public to the mode and
  most of the `left` lines, are reported, not failed). Re-measure `KEY_WIPED_STACK_WORDS`,
  `LOAD_WIPED_STACK_WORDS` and `FINISH_WIPED_STACK_WORDS` in `crypto/digest/src/hmac/mod.rs`,
  `HKDF_WIPED_STACK_WORDS` and `HKDF_LARGE_STATE_WIPED_STACK_WORDS` in `crypto/digest/src/hkdf/mod.rs`,
  `WIPED_STACK_WORDS`, `BLOCK_WIPED_STACK_WORDS` and `KEY_WIPED_STACK_WORDS` in
  `crypto/digest/src/blake3/blake3.rs`, `SEGMENT_WIPED_STACK_WORDS` and `HASH_WIPED_STACK_WORDS` in
  `crypto/digest/src/argon2/mod.rs`, the hashes' `COMPRESS_WIPED_STACK_WORDS` and Keccak's
  `WIPED_STACK_WORDS`, `WIPED_STACK_WORDS` in `crypto/symmetric/src/framework/modes/gcm_siv.rs`
  and `crypto/symmetric/src/tss1/scheme.rs`, and `WIPED_STACK_WORDS` and
  `WORKER_WIPED_STACK_WORDS` in `modes/gcm.rs`, `modes/ccm.rs` and
  `crypto/symmetric/src/chacha20_poly1305_aead/mod.rs`, and `KEY_WIPED_STACK_WORDS` in
  `crypto/symmetric/src/chacha20/mod.rs`, `framework/key.rs` (every block cipher key and
  Triple-DES's: one size, the deepest cipher's and mode's) and `modes/xts.rs`, and
  `SEED_WIPED_STACK_WORDS` in `crypto/rng/src/hash_drbg80090a.rs` and `WIPED_STACK_WORDS` in
  `crypto/rng/src/ctr_drbg80090a.rs`; the Ascon-AEAD128
  key is made with no wipe, and its rows say whether it still leaves nothing
  (`STACK_DETAIL=1` prints how far below the call each finding lies). The script builds
  the harness twice, without and with its `fips` feature, the second with every self-test run
  before the first row, and runs each build on the CPU's AES engine and under
  `BC_AES_ENGINE=portable`, so each wipe is checked in both builds and over both engines.
- `mlkem-stack.yml`: `dev_scripts/check_mlkem_stack.sh`, the same shape and matrix over
  `dev_scripts/mlkem_stack_harness`, which runs, for the three parameter sets of `pqc::mlkem` and of
  `pqc::mlkem_lowmemory`, key generation, the decoding, encoding, copying, comparing and expanding
  of a private key, encapsulation and decapsulation in every form and through the HKDF pairing, and
  `hybrid::x25519mlkem768`'s key generation, copy, encapsulation and decapsulation, searching for
  the seed, the noise seed, s-hat, m, K, r, the implicit-rejection value, the derived key and the
  hybrid's X25519 keys and secrets, and comparing two runs over different secrets. The script
  builds and runs the harness twice, without and with its `fips` feature, the second with every
  self-test passed first and key generation's pair-wise consistency test under its wipe, whose
  `KEYGEN*` and `NEW` sizes are that build's own (`#[cfg(feature = "fips")]`). Each runner
  runs it under the root `Cargo.toml`'s `rust-version` as well as stable: rustc 1.88 on arm64 is
  the one build in which X25519MLKEM768's `encaps_out` leaves a byte without its wipe. A line
  whose operation has a wipe fails when no wipe of its own is seen to end it, and the script
  then reads the frames under the hybrid's three `_out` wipes from the binary with `objdump`
  and fails when one outgrows its size less the quarter: the hybrid's generation, encapsulation
  and decapsulation sizes are a quarter over the frames under each wipe, not over a least, which
  is 0 for the `_out` forms on x86-64. Re-measure the
  `*_WIPE_VECS` and `*_WIPE_WORDS` constants in the `wipe` modules of `crypto/pqc/src/mlkem/mlkem.rs`
  and `crypto/pqc/src/mlkem_lowmemory/mlkem.rs`, `ENCAPS_PAIR_WIPE_CTS` and `DECAPS_PAIR_WIPE_WORDS`
  in `crypto/pqc/src/mlkem_common/kdf.rs` and `CLONE_WIPE_WORDS` in
  `crypto/hybrid/src/x25519mlkem768/mod.rs` with `./dev_scripts/check_mlkem_stack.sh measure
  [toolchain]`, which prints the least each must reach: one set for x86-64 and arm64, the deeper of
  the two with 25% over; and, when a hybrid line fails over two X25519 keys alone,
  `WIPED_STACK_WORDS` in `crypto/ec/src/x25519.rs`, which the ECDSA stack check sizes.
- `tls-stack.yml`: `dev_scripts/check_tls_stack.sh`, the same shape and matrix over
  `dev_scripts/tls_stack_harness`, which runs the TLS key exchange of each group (the classical ones,
  the three ML-KEM sets and X25519MLKEM768): a client's share generated, written and agreed with, the
  server's half, and a client connection made and given a ServerHello under each kind of suite,
  searching for the private shares, the RNG's output, the shared secrets and the handshake traffic keys
  and comparing two runs; then whole connections of a client and a server under each suite (full,
  resumed, resumed after a HelloRetryRequest and with a device's secrets, each with tickets, a key
  update and an exported key), every call searched for every secret of the key schedule, and one
  that seals or opens a record for the record's nonce and its key's limbs: the AEAD wipes its own
  frames, the record layer its nonce, and a connection what its own frames leave under each
  `process`, where a compiler can save a register the AEAD left a value in (rustc 1.88 on arm64
  did), under a Finished and under a flight it starts. Each connection goes on to a key update by
  the server, a request for the client's certificate, application data and closure each way, and
  one handshake fails. Any difference between the two runs fails. The memory of each connection is searched as well,
  as it is made, after each call from the end of its handshake on, once it has failed or closed and
  after its drop, for a secret it no longer holds or holds twice, and the two runs' images are
  compared outside what the connection holds and what is public (an address of the harness's heap
  is reported on a `left` line, not failed). Not looked at: a connection
  between its making and the end of its handshake, and the buffers it was lent. On x86-64 the job
  runs under the root `Cargo.toml`'s `rust-version` as well as stable, since what an assignment of
  `None` writes is the compiler's (`suite::forget`); arm64 runs under stable alone, and the check
  as it is now has not been run there under either compiler.
  The x25519, X25519MLKEM768 and ML-KEM groups' wipes are of `tls`'s own frames, X25519 and ML-KEM
  wiping their own. Re-measure
  the `*_STACK_WORDS` of `tls/src/group.rs` and `tls/src/suite.rs`, `PROCESS_STACK_WORDS` and
  `START_FLIGHT_STACK_WORDS` in `tls/src/connection.rs` (the wipes under `process` with it at 0), `NEW_STACK_WORDS`, `PSK_STACK_WORDS` and
  `SESSION_OUT_STACK_WORDS` in `tls/src/client.rs`, `CLIENT_HELLO_STACK_WORDS`, `RESUMPTION_STACK_WORDS` and `TICKET_STACK_WORDS` in
  `tls/src/server.rs`,
  `SESSION_STACK_WORDS` in `tls/src/resumption.rs` and `WITH_PSK_STACK_WORDS` in
  `tls/src/hazmat/key_schedule.rs`.
- `stack-wipe.yml`: `dev_scripts/check_stack_wipe.sh`, on an x86-64 and an arm64 runner, each
  under the root `Cargo.toml`'s `rust-version` as well as stable (the word it found left below a
  frame of whole pages was left by rustc 1.88 and 1.100 and not by nightly), over
  `dev_scripts/stack_wipe_harness`, which checks `bouncycastle_utils::stack_wipe` itself: for
  each instance (no size, one word, the sizes around a 4 KiB page, a sweep across 16-byte
  multiples, and the instances in its list) it paints the stack, writes a marker below
  the caller's stack pointer under the wipe's guard, and checks that the zeros run unbroken from
  the caller's stack pointer past the size, that no word of the marker is left, and that below the
  zeros lies the paint or, on x86-64, the one return-address word `dev_scripts/stack_wipe_slot.rs`
  allows. The list is the harness's `src/instances.rs`, which
  `dev_scripts/list_stack_wipe_instances.py` writes from the symbols of built programs, each
  instance with a row of `u64` as long as a type the harness cannot name: the workspace's test
  programs and CLIs and the stack harnesses under `dev_scripts/` (its header has the builds). An
  instance only another program holds is not in it. `--check` fails on an instance the programs
  it is given hold and the list lacks: `rust-test.yml` runs it over what `cargo test --all`
  built, and each `check_*_stack.sh` over the harness it built, where the symbols name their
  instances (under rustc 1.88 they do not, and the script says it did not check). A caller that
  adds a wipe size writes the list again.
- `publish_doc_benches_to_ghpages.yaml`: builds rustdoc and runs `quality_stats.sh`; on `main` it also
  publishes docs and code stats to GitHub Pages (`https://bcgit.github.io/bc-rust/`). Its bench step is
  commented out because the benches are too slow on the hosted runner, so benchmark figures come from a
  developer's machine, not CI.

A stack check's pass on x86-64 does not carry to another target: how deep the frames a wipe must
reach go is the target's. That is why the SM2, ECDSA, symmetric, TLS and ML-KEM stack checks run on arm64 as
well, and why a target they do not run on is not covered by them. The wipe itself
(`bouncycastle_utils::stack_wipe`) writes every byte from its caller's stack pointer down to the
depth asked for and `MARGIN_WORDS` (256 bytes) past it, so a wipe size is measured and stated
without the margin (re-measure with `MARGIN_WORDS` at 0 in a scratch copy, in which the frames a word longer are the sizes that are themselves multiples of 4096 bytes, so that such a size passes at 8 bytes over); checked on x86-64, aarch64, thumbv6m and riscv32i: one frame holds an array of
that size (a word longer where that is a multiple of 4096 bytes: see `wipe_frame`), and a leaf that saves no callee-saved register then writes the 128 bytes directly
below the caller, where that frame keeps its return address, saved registers and padding. That
holds while the leaf stays one and the first frame keeps under 128 bytes above its array (at
most 40 measured). The SM2 and ECDSA harnesses run each operation with the callee-saved
registers zeroed (`dev_scripts/stack_scrubbed_call.rs`): arm64 has ten, and the harness's own
copies of a key otherwise reached the stack through a library frame's register saves. Their
`STACK_DETAIL=1` prints how far below the call each finding lies.

`frodokem-checks.yml` runs FrodoKEM's two stack checks with `check_frodokem_ct.sh` (and, on nightly,
`check_frodokem_ct_asm.sh`) on pull requests that touch `crypto/`, `dev_scripts/` or the Cargo
files, weekly, and by hand: on x86-64 and arm64 (gitea's copy x86-64 only), each under the root
`Cargo.toml`'s `rust-version` and under stable. `dev_scripts/check_frodokem_stack.sh` runs
`dev_scripts/frodokem_stack_harness` over every FrodoKEM operation of both forms that handles a
secret, with the callee-saved registers zeroed as above, and compares two runs over different
secrets, building and running it twice, without and with its `fips` feature (the module-wide
gate asked below each wipe, the SHA-3 and AES self-tests passed first), one set of sizes holding
for both; its wipes are sized by measurement for release builds and checked on macOS aarch64, arm64
Linux and native x86-64 Linux, rustc 1.88 and 1.100.1. When the code under a wiped entry point, a
dependency it calls, or the compiler changes and the check fails or its margin (reach at least the
unwiped residue plus 25%) is no longer met, re-measure the `*_WIPE_ROWS` and `*_WIPE_WORDS`
constants in `crypto/pqc/src/frodokem/frodokem.rs` and
`crypto/pqc/src/frodokem_lowmemory/frodokem.rs`. `dev_scripts/check_frodokem_slot.sh` searches the
result slot a by-value refusal hands back for the key and the other secrets it was given.

`cargo test --all` is the workspace run, so a failing test does block a PR; what CI does not run is
`cargo mutants`, the CLI shell tests under `cli/tests/`, or rustdoc with warnings denied under the feature
sets `rust-docs.yml` does not build (`fips` alone, `pkix` with one feature).

The gitea origin has its own copies of the seventeen pull-request checks under `.gitea/workflows/`
(there is no Pages job). They differ from the GitHub ones in four ways: the toolchain is installed
with `rustup` in a shell step; valgrind is installed with or without `sudo`, whichever the
runner's container allows; `sm2-stack.yml`, `ecdsa-stack.yml`, `symmetric-stack.yml`,
`tls-stack.yml`, `mlkem-stack.yml` and `stack-wipe.yml` run on
x86-64 only, there being no arm64 runner (`tls-stack.yml`, `mlkem-stack.yml` and `stack-wipe.yml` under both toolchains there too); and the test job takes its vectors from the runner's read-only
`/bc-test-data` and `/wycheproof` mounts, failing if either is missing, and the build job takes
both the same way, each naming them by the two variables. The test job builds no OpenSSL, and
fails before the tests unless `BC_OPENSSL` in the runner's environment, or `openssl` on its path,
is 3.5 or later. The vectors are read out
of each mounted clone at its pinned commit (`git archive`), wherever the clone's `HEAD` is, so a
runner's clone needs a fetch only when a pin moves past what it holds; of bc-test-data's `pqc`
only the `composite`, `frodo`, `lms`, `mldsa`, `mlkem` and `slhdsa` sets are read out, so a suite over another set adds it
there. Wycheproof's pin is
therefore written four times, as `ref:` in `.github/workflows/rust-test.yml` and `rust-build.yml`
and as `WYCHEPROOF_COMMIT` in the two `.gitea/workflows` copies, and bc-test-data's six, the same
four places (as `BC_TEST_DATA_COMMIT` on gitea) and both copies of `frodokem-checks.yml`: change
each set together. A change to one platform's workflow usually wants the same change in the other's.
