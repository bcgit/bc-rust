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

- Builds on Rust **stable**: there is no toolchain pin, and no crate enables a `#![feature(...)]` gate, so
  nightly-only tooling (`-Z` flags and the like) is not available. CI builds, tests and docs on stable; only the
  `rustfmt` job and the AES and OAEP assembly checks (`-Zbuild-std=core` for targets without a shipped `core`) install
  nightly.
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
cargo test -p bouncycastle-pqc --test mlkem_mlkem_tests   # one integration test file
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
tests live elsewhere, and for the test-data symlink.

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

Stack-memory benches are separate binaries under `mem_usage_benches/src/`, each declared as a
`[[bin]]` in that crate's `Cargo.toml`:

```
cargo run --release -p mem_usage_benches --bin bench_mlkem_mem_usage
cargo run --release -p mem_usage_benches --bin bench_mldsa_mem_usage
```

`mem_usage_benches/src/lib.rs` makes those sources modules of a lib target as well, so their `//!`
headers are rustdoc'd and any indented or fenced block in them is compiled as a Rust doctest. The
valgrind and `ms_print` recipes there are fenced as ```` ```text ```` for that reason — keep it that
way when adding a harness, or `cargo test --workspace` fails to compile them.

## Workspace architecture

The workspace has four top-level kinds of member:

1. `crypto/*` — the library's sub-crates, plus the spine crates `core`, `core-test-framework` and `cipher-test-framework` described below. Most are one primitive each; `pqc`, `digest`, `symmetric`, `ec`, `modexp` and `hybrid` are family crates, holding their primitives as modules (see [the layout below](#sub-crate-layout-convention)). The set changes over time, so take it from `ls crypto/` or the root `Cargo.toml` rather than from a list here. Each crate is named `bouncycastle-<name>` and depended on internally via the `workspace.dependencies` table in the root `Cargo.toml`; the two test frameworks, `cli` and `mem_usage_benches` are `publish = false`, which works because every dev-dependency is path-only and so is dropped from a packaged crate.
2. `src/` — the umbrella `bouncycastle` crate, which is just one `pub use` re-export per library crate (`bouncycastle::core`, `::digest`, `::rng`, `::symmetric`, `::ec`, `::pqc`, `::modexp`, `::hybrid`), so a primitive has one path, through its family (`bouncycastle::pqc::mlkem` is `bouncycastle_pqc::mlkem`); there are no flat aliases such as `bouncycastle::mlkem`. It exists so downstream users can pull the whole library with one dependency; it has no code of its own.
3. `cli/` — the `bc-rust` binary built on top of `bouncycastle`, exposing every primitive as a streaming stdin→stdout subcommand using `clap`.
4. `mem_usage_benches/` — stand-alone binary crates that measure peak stack usage of algorithms (cannot be done via criterion).

`crypto/fips` (`bouncycastle-fips`, the FIPS 140-3 self-tests) turns on the algorithm crates' `fips` features, and as a
workspace member it does so for every `--workspace` / `--all` build and test, which therefore run with the self-test
gates on. That is fine: each gate runs its algorithm's self-test on first use, so the `fips` features are additive and
every test passes with them on. The crates without `fips`, as most users build them, are tested only by a
`-p <crate>` run, which leaves the features off.

### The `core` / `core-test-framework` spine

- `crypto/core` defines the abstract traits (`Hash`, `KDF`, `MACGenerator` / `MACVerifier`, `KEM`, `Signature`, `RNG`, `Algorithm`, `HashAlgParams`, …), error enums (`HashError`, `KDFError`, `KEMError`, `MACError`, `RNGError`, `SignatureError`), and the `KeyMaterial` / `KeyType` wrapper that all sensitive byte buffers are required to use (see `Secret` super-trait requirement in QUALITY_AND_STYLE.md).
- `crypto/core-test-framework` contains the shared per-trait test suite (`hash.rs`, `kdf.rs`, `kem.rs`, `mac.rs`, `signature.rs`). New implementations of a core trait must be exercised through this framework — it's how trait conformance and error-condition coverage stay consistent across implementations.
- `crypto/cipher-test-framework` holds the suites every block cipher crate runs over `BlockCipherKey<P, M>`: the keys under every mode through the core suites, the padded and stream-mode wiring checks, and the Wycheproof runners, each generic over the permutation and run at one key length per call. It is a sibling of `core-test-framework` rather than part of it because it names `bouncycastle-symmetric`'s types (`BlockCipherKey`, `modes`, `padding`), and that crate's own tests depend on the core framework. A new block cipher's `mode_key_tests.rs`, `padded_alias_tests.rs`, `stream_mode_alias_tests.rs` and `*_wycheproof.rs` are calls into it; what stays in the crate is the cipher's own known answers, aliases and sizes.
- There is no factory crate: `bouncycastle-factory` (string-name enums such as `HashFactory` and `MACFactory`) was removed in November 2026, unused inside the workspace. Algorithms are named by type.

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

A family crate holds its primitives as modules, each with the layout it had as a crate:
`bouncycastle-hybrid` (`crypto/hybrid`: `hpke`), `bouncycastle-modexp` (`crypto/modexp`: `rsa`),
`bouncycastle-digest` (`crypto/digest`: `blake2`,
`blake3`, `concatkdf`, `hkdf`, `hmac`, `pbkdf2`, `ripemd`, `scrypt`, `sha1`, `sha2`, `sha3`, `sm3`,
`x963kdf`), `bouncycastle-ec` (`crypto/ec`: `dhkem`, `eccdh`, `ecdsa`, `ed25519`, `ed448`, `sm2`, `x25519`, `x448`, beside the
curve arithmetic at the crate root; the two EdDSA modules are under the private `src/ed/` and re-exported), `bouncycastle-symmetric`
(`crypto/symmetric`: `aes`, `aria`, `ascon`, `camellia`, `chacha20`, `chacha20_poly1305_aead`,
`kbkdf`, `poly1305`, `sm4`, `tdes`, `tss1`, under the block cipher modes, padding, stream helpers and
`BlockCipherKey` at its root, which live in the private module `src/framework/` and are
re-exported from `lib.rs`, so their paths are `bouncycastle_symmetric::modes` and the like; their
tests are `tests/modes/`, `tests/padding/` and the unprefixed files) and `bouncycastle-pqc`
(`crypto/pqc`: `mldsa`,
`mldsa_lowmemory`, `mlkem`, `mlkem_lowmemory`, and the `mldsa_common` / `mlkem_common` modules the
two forms of each share).

```
crypto/<family>/
  Cargo.toml              # one [[bench]] per bench file; dev-deps are the union of the modules'
  src/lib.rs              # the crate attributes, short crate docs, one `pub mod` per primitive
  src/<module>/mod.rs     # the primitive's docs, with its own Usage / Memory / Security sections
  src/<module>/*.rs       # implementation; module-private items are `pub(in crate::<module>)`
  tests/<module>_*.rs     # that module's integration tests
  benches/<module>_*.rs   # that module's criterion benches
  examples/<module>_*.rs
```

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

Every library crate is `#![no_std]` (the two test frameworks are not), and the workspace dependency table takes every
one that has features with `default-features = false`, so a `--no-default-features` build of a library crate, or of the
umbrella, has no `std` and no allocator. Each of `core`, `digest`, `symmetric`, `ec`, `pqc`, `modexp`, `hybrid`, `rng`
and the umbrella has `default = ["std"]`, `std` implying `alloc`, and both forwarding to the crates below, except that
`rng`'s forward to nothing (see the third point). `alloc` gates everything that needs a heap (the `Vec`-, `String`- and
`SecretVec`-returning one-shots and the `_boxed` finals in `core`, scrypt's `derive_key_out` and the `Vec` one-shots in `digest` and
`symmetric`, TSS1's `split` / `recombine` in `symmetric`, SM2's `encrypt` / `decrypt` in `ec`,
HPKE's `seal` / `open` in `hybrid`,
`SP800_90A_DRBG::generate` in `rng`). Nothing is gated on `std` alone except `bouncycastle-rng`'s
constructors that seed from the operating system (`new_from_os`, `Default`) and its optional `getrandom`
dependency, so without `std` a DRBG is seeded by the caller (`hazmat::NewUninitialized`, then `instantiate`) and there
is no fallback seed. The umbrella, `cli`, `mem_usage_benches` and the two test frameworks turn `std` on. What follows
from that:

- A crate whose tests, benches or doc examples use a gated API names the feature under `[dev-dependencies]`
  (`bouncycastle-core = { workspace = true, features = ["std"] }`), never on its normal dependency; a test that needs a
  feature of its own crate carries `required-features = ["alloc"]`.
- A crate that depends on another library crate forwards its `std` and `alloc` to it, and never names a feature on
  the dependency itself.
- Nothing a crate dev-depends on may turn that crate's own features back on, or its `--no-default-features` test
  build stops being one: check with `cargo tree -p <crate> --no-default-features -e features -i <crate>`, which
  lists the features the crate is built with (the uninverted tree does not show them). `bouncycastle-rng`'s `std`
  and `alloc` forward to no other crate for that reason: `core` and `digest` dev-depend on it (with `std`, for the
  OS-seeded DRBG their tests draw from), and it uses nothing that is gated in either.
- New code gets no `Vec` where a const-sized array would do; what allocates goes behind `alloc` and imports from
  `alloc::`, not `std::`.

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
  buffer the size of the input on top of it; see `aes_ccm_cmd.rs`.
- Trait → CLI is the wiring path for a new primitive; see [the workspace architecture](#the-core--core-test-framework-spine) above for the crates involved.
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

## Lessons from the Ascon-AEAD128 refactors (October 2026)

A series of PRs took `AsconAead128` from one struct serving both directions through a runtime
flag, with a parallel inherent API and two newtype wrappers, to `Ascon_AEAD128<Dir>`. What that
taught, as mechanics to apply next time a cipher type is shaped or reshaped:

- **The direction goes in the type.** `Cipher<Dir>` with `Encrypting` / `Decrypting` and one
  `impl` block per direction turns wrong-direction calls into compile errors and shrinks the
  call-order state machine to the phases alone. Reach for `Direction::Select` only when the two
  directions really are different types (padded CBC); when they share their state, one generic
  struct under the spec-spelled name (`Ascon_AEAD128<Dir>`, `#[allow(non_camel_case_types)]`)
  is the whole public type, with no CamelCase twin and no alias to it.
- **The trait pair is the API.** Do not keep an inherent streaming or one-shot API beside the
  `AEADCipher*` / `SymmetricCipher*` impls; everything a caller needs is on the traits, and
  everything that takes a key or draws a nonce, including a supplied nonce
  (`create_encryptor_nonce`, `encrypt_nonce_out`), is on the key object. The only
  inherent methods a cipher adds are for what the traits lack, in-place streaming
  (`do_*_inplace`), and their decrypt form keeps the same tag hold-back as `do_decrypt_out` so
  the two interleave.
- **Private helpers must not share a trait method's name.** An inherent `do_encrypt_final` with a
  different signature from the trait's is what forced the wrapper newtypes; name the core
  helpers for what they do (`absorb_aad`, `encrypt_bytes`, `finish_tag`, `verify_tag`).
- **Fold wrapper state into the struct.** A decrypt-only buffer (the held-back tag) is carried on
  both directions, unused when encrypting, as `GCMWorker` already does; that is cheaper than a second
  type.
- **Keyed workers do not suspend, and cipher workers do not clone.** As of #173 no cipher
  worker is `Clone`, and of the MAC workers only KMAC's are (a copied MAC computation repeats
  no nonce or keystream). No cipher or MAC worker implements `SuspendableComponent`, and
  `hazmat::ModeKey` is gone with them; `SuspendableKeyed` itself went with HMAC's and HKDF's
  impls (a worker cannot be rebuilt without its key, and its state is key-derived material
  anyway), and the hashes, XOFs and KMAC keep `Suspendable`. A message in progress is paused by
  holding its worker. A test that needs a worker at a limit the public API cannot reach (GCM at
  `MAX_DATA_LEN`, the last counter block) is a unit test in the mode's file that sets the
  private field, not a resume from a patched state.
- **When public items go, the tests follow the API, and the benches get built.** Integration
  tests move onto the trait methods rather than the inherent ones surviving for their sake.
  `cargo test --workspace` does not compile `benches/` or `mem_usage_benches`, so finish with
  `cargo test --workspace --all-targets --no-run`, and put `compile_fail` doctests on public items
  only: on a private item they pass vacuously once the import they name is gone. After rewriting
  a CLI path, run it against a known-answer vector (`--nonce` on `ascon-aead128` reproduces the
  LWC KAT tag).
- **A rename stays in the crate it was asked for.** `do_*_update` to `do_*_inplace` was done for
  Ascon; the CCM type still has its namesake. Note the follow-up rather than widening the
  change.

## Lessons from the key-object rework (October 2026)

The symmetric cipher and MAC traits lost their constructors and key-taking one-shots; keys took them.
What that taught, as mechanics for the next trait that sheds a constructor:

- **The trait describes a worker that exists.** `SymmetricCipherEncryptor`, `AEADCipherEncryptor`,
  `BlockCipherEncryptor`, `StreamCipherEncryptor`, their decrypting halves and `MACGenerator` / `MACVerifier` carry only
  streaming methods and length helpers. Construction is a key object's (`create_encryptor(rng)`,
  `create_decryptor(init)`, `create_generator()`), and the one-shots are provided on the role
  traits in `core::symmetric_key` over those. `KEY_LEN` is on the role and mode traits, never on
  a worker trait.
- **Mode types carry the role.** A key is `BlockCipherKey<P, M>` (aliased `AES128Key<M>` and the like); which role pairs it implements is
  decided by `M`'s mode-trait impls in `core::hazmat::mode` (`SymmetricEncryptMode`,
  `BlockEncryptMode`, `ECBEncryptMode`, `AEADEncryptMode`, `AEADDeclaredEncryptMode`,
  `AEADInPlaceEncryptMode`, `MACMode`), and which supplied-init forms it has by the mode's marker
  there, `NonceInitMode` or `UnpredictableIVMode`.
  Padding and frame parameters live in the mode type (`CBC<PKCS7>`, `CBC<Blocks>`,
  `ECB<Blocks>`, `CTR<12>`, `CCM_Packet<12, 16, 64, 1024>`), not on a worker alias.
- **The key length stops at the key.** `BlockPermutation<BLOCK_LEN>` carries the block methods
  and `ElectronicCodeBook<KEY_LEN, BLOCK_LEN>` adds only `new`, so a worker and a mode's
  `Mode<P>` impl bound on the former and never name a key length; the GCM, GMAC and CMAC impls
  are generic in `bouncycastle_symmetric::modes` for that reason. `KEY_LEN` stays on the mode traits' worker-producing
  halves as the tie between a key's length and its permutation's, through
  `P: ElectronicCodeBook<KEY_LEN, ..>`, which is what keeps a key object's role impls to the one
  length. A mode that must know the block length (`CMAC<BLOCK_LEN>`, `CTR<N, BLOCK_LEN>`) takes
  it as a parameter, since stable Rust cannot read it off the permutation inside the impl.
- **Test the key, not the worker pair.** The framework runners are `test_key` over a role pair
  and the construction suites in `core_test_framework::from_key_material`; a test of "a key of the
  wrong type is rejected" belongs to the construction suite, once, not to each mode's tests.
  Known-answer suites pin a nonce through `create_encryptor_nonce` and a CBC or CFB IV through
  the `hazmat` `create_encryptor_iv`.
- **Workers borrow the key.** The role and mode traits hand out workers through a generic
  associated type with a lifetime, `type Encryptor<'k>`, and the `bouncycastle_symmetric::modes` workers hold
  `&'k` to the mode's key state, so `create_encryptor` copies no schedule and a worker cannot
  outlive its key. Spell the mode traits' GAT bound `where P: 'k`, not `where Self::KeyState: 'k`:
  rustc rejects a generic impl whose key state is a struct over `P` (E0276) under the latter. A
  function handed `key: &'k K` that names the worker is generic over `'k`; one that builds its
  key locally bounds `for<'k> K::Encryptor<'k>: ..` with `K: 'static`. A test binds the key
  before the worker, since `key_fn().create_encryptor(..)` borrows a temporary.
- **A struct cannot hold a worker that borrows a key it also owns:** HKDF runs its extract-phase HMAC as the
  two halves `HMACKey::inner_state` / `finish_out`, and the MAC factory (since removed) was a
  key enum that handed out a worker enum.
- **What has no key-path twin is dropped, and said so.** `new_allow_weak_key` on a cipher-based
  MAC, a wrong-length `KeyMaterial512` into a fixed-length key, GCM's verify-before-decrypt
  one-shot override: each went with a line in the commit message rather than a shim.
  *Superseded for the weak key, December 2026:* every `FromKeyMaterial` key, the cipher-based
  MAC and key-wrap keys included, has `from_key_material_allow_weak`, and reports the strength
  it was made with; see "A weaker key is allowed, an overclaim is not".

## Lessons from the signature key rework (November 2026)

The signature traits moved construction from the algorithm type onto the key objects, as the
cipher and MAC traits had (`local/signer_verifier_init_removal_plan.md`). Mechanics to reuse:

- **Lengths the parameter set fixes do not go on the key type.** `MLDSAPublicKey<P>` stores
  `P::VecK`, not a byte array, so the encoded lengths are needed only where a `core` trait or a
  method names a `[u8; N]`. Stable Rust cannot write `[u8; P::PK_LEN]` there, so each such impl
  or method is generic over `N` and bound through a sealed per-length trait with one impl per
  parameter set (`P: SignatureLen<SIG_LEN>`); the solver then infers `N` from `P`, and
  `sk.sign(..)` needs no annotation. One trait per length, not one trait for all of them: an
  impl's const parameter must appear in the trait reference or the self type, and
  `PublicKey<PK_LEN>` names only one. Where a whole encoding is needed with no const in
  scope (`compute_tr`, `PartialEq`), the parameter set supplies the buffer type
  (`P::PkEncoded`). The alternative, one concrete impl per parameter set, is a macro's worth of
  copies.
- **Algorithm-level operations on a key go on the key trait, not as statics on the marker.**
  `MLDSA65::verify_mu(&pk, Some(&pk.A_hat()), &mu, &sig)` became `pk.verify_mu(&mu, &sig)`: the
  key trait carries the method, each key type supplies its own cached state (the expanded key's
  matrix), and the workers hold only the key they were made from.
- **Two traits with the same method name on one type are ambiguous at every call.** A key that
  signs both randomized and deterministic variants gets `create_signer` and
  `create_signer_deterministic`, not two `create_signer`s; the arity does not help.
- **The algorithm is a trait parameter, the hash a method parameter.** One key encoding serves
  several algorithms (ML-DSA and HashML-DSA, ECDSA and RFC 6979, PKCS#1 and PSS), so the marker
  goes on the role trait, not the key type; a pre-hash's hash goes on the method
  (`create_ph_signer::<SHA512>`), with the strength rule checked at construction.
  *Superseded, November 2026:* every signature key now names one algorithm. Ed25519ph, Ed448ph
  and HashML-DSA are keys of their own, borrowing views reached by `as_prehash()` /
  `as_prehash::<H>()`, so the hash is on the view (`HashMLDSA<P, H>`) and the pre-hash traits
  keep only the digest-supplied methods, over a marker that names its hash
  (`PreHashAlgorithm::Hash`).
- **A test RNG that repeats its seed defeats a "two signatures differ" check.** `FixedSeedRNG`
  emits its seed cyclically; two 32-byte draws from a 64-byte constant seed are identical, and
  so are two 64-byte draws (a PSS/SHA-512 salt) from a 64-byte counting seed. Seed it with a
  counting pattern longer than one draw when the test relies on consecutive draws differing.

## Lessons from the KEM rework (November 2026)

The KEM traits moved onto key objects on feature/kem-rework, with the algorithm's parameters
(a KDF, for a KEM that derives its secret) as part of the design. Mechanics to reuse, for key
agreement next:

- **The parameters are the role trait's type parameter; the algorithm is an associated type.**
  `EncapsulatingKey<Params, CT_LEN, SS_LEN> { type Algorithm: KEMAlgorithm; .. }`, implemented
  over `()` for ML-KEM and over `core::kdf_params::KDFParams<'p, K>` (a borrowed KDF instance and
  the fixed info) for a KEM that derives its secret. The argument type then selects the impl, the
  way `a + b` selects an `Add` impl,
  so `pk.encaps(&mut rng, ())` and `pk.encaps(&mut rng, hkdf_params)` on one key need no
  turbofish. The first cut put the algorithm marker on the trait and the parameters behind a
  `Params<'p>` GAT on it; that forced `EncapsulatingKey::<A, _, _>::encaps(&pk, ..)` at every
  call on a key serving two algorithms, because an associated-type projection does not select
  an impl. Two algorithms on one key that take the same parameter type need a wrapper key.
- **`create_*` takes the parameters, the worker holds them.** `create_encapsulator(&'k self,
  params: Params)` fixes them as `create_signer(ctx, rng)` fixes a context; a parameter type
  with a lifetime is an impl-level lifetime (`impl<'p> EncapsulatingKey<KDFParams<'p, K>, ..>`),
  and the worker GAT borrows only the key (`type Encapsulator<'k>`).
- **The framework takes the parameters by value with a `Copy` bound.** `test_kem(keygen,
  params, ..)` with `Params: Copy` reuses them across every construction; `()` and `&K` are
  `Copy`, and a parameter struct derives it. A mock that implements a role twice over one
  parameter type puts the variant on its key type.
- **A fixed-length input becomes the type.** `decaps(&[u8; CT_LEN])` replaced the slice and
  its `LengthError`; the test for the wrong length went with it, and a vector runner that
  reads a ciphertext of arbitrary length treats a failed `try_from` as the invalid vector it is.
- **Lengths come off the key types the ML-DSA way, with slice helpers where no const is in
  scope.** `MLKEMPublicKey<P>` encodes into a slice (`encode_into`), hashes itself a polynomial
  at a time and compares field by field, so nothing inside a generic `impl<P>` needs a
  `[u8; PK_LEN]`; the array forms are the `PublicKey<N>` impls, bound `P: PublicKeyLen<N>`.
- **A `--jobs N` mutants run owns N scratch trees.** Every `/tmp/cargo-mutants-bc-rust-*.tmp`
  with a fresh mtime belongs to the live run; deleting any of them kills it.

## Lessons from the MAC rework (November 2026)

`MAC` became `MACGenerator<MAC_LEN>` / `MACVerifier<MAC_LEN>` on feature/mac-rework, with the
direction in the worker types. Mechanics to reuse:

- **Two traits with a `do_update` each need two types.** A type implementing both makes
  `w.do_update(..)` ambiguous wherever both traits are in scope, so every MAC worker carries
  `Dir` (`HMAC<'k, H, Dir>`, `Poly1305<Dir>`) and implements one trait per marker. The
  markers live in `core::direction` so that crates `bouncycastle-symmetric` does not reach can name them.
- **A const the parameters already spell as a type reaches a const parameter through an
  associated-type equality bound.** `HMACKey<H>: MACGenerationKey<N> where
  H: HMACParams<MACKey = KeyMaterial<N>>`: the solver normalizes `MACKey` and unifies `N`, so
  `key.mac(msg)` needs no annotation, and `const { assert!(N == H::OUTPUT_LEN) }` in the worker
  makes a foreign `HMACParams` with the wrong `MACKey` a compile error.
- **A type alias's default const is not applied in a path expression.** `KMAC128Key::<32>` is
  needed at `KMAC128Key::from_key_material_with_customization(..)` in expression position;
  `let key: KMAC128Key = ..`
  takes the default. Code generic over the hash (HKDF, its tests) uses the hazmat halves
  `inner_state` / `finish_out` rather than the role, which wants the length as a const.
- **A run-time-length tag has one home, the CLI.** The `kmac*` CLI commands (which bind
  their length through KMACXOF's final read, SP 800-185 Sec 4.3.1) are where a length chosen
  at run time lives; everywhere else it is the key type's. (`MACFactory` was the library's
  home for one until the factory crate was removed.)

## Lessons from the in-place finals (November 2026)

Issue #173's last steps made workers finishable where they sit, so that a `Box<dyn ..>` worker can
end its message, and took `Clone` off the cipher workers. QUALITY_AND_STYLE.md has the rule (the
`finish_ / _into` naming and the "Architecture" paragraph); the mechanics behind it:

- **A by-value final is not in the vtable.** `do_final(self)` cannot be called on `Box<dyn ..>`,
  and a `self: Box<Self>` twin written as a forward moves the worker out of its box, leaving the
  heap block unwiped. Each worker trait therefore has a required `&mut self` finishing method
  (`finish_into`, `finish_encrypt`, `finish_decrypt_into`, `finish_mac_into`,
  `finish_signature_verify`, ...; `Hash` has a second for a partial last byte); the consuming
  finals and their `_boxed` twins are provided over it, and an implementor writes only the
  `finish_` methods.
- **The token guards against accidents, not against intent.** The `finish_` methods take a
  `&FinishToken` whose constructor is private to `core`, so only a provided final calls them.
  Code that owns a worker without being one (a KDF's block loop, `MuBuilder::do_final`,
  CCM's in-place one-shots, HMAC's hazmat `finish_out`) takes a token from
  `core::hazmat::finish_token()` and with it the duty to finish once and not use the worker
  again. Crate-internal keyed helpers take the token as a parameter rather than minting one.
- **A new worker type owes the `finish_` method, not a final.** A worker that implements only
  `do_*_final` no longer compiles, the `finish_` method being the required one; convert a
  branch's workers before it merges a release tip that has the token (`feature/rsa-sig`'s
  signers and verifiers had to be).
- **Not-`Clone` is asserted at compile time, per crate.** `crypto/symmetric/tests/aes_worker_not_clone_tests.rs`
  lists the `bouncycastle_symmetric::modes` workers over the AES permutation and fails to compile if one becomes
  `Clone`; add a new mode's workers to it. A worker in its own crate is asserted there, by the
  same test (Ascon) or a doctest (ChaCha20, Poly1305). A wrapper over another worker must be
  named over a `Clone` inner type, or a derived `Clone`, being conditional, passes unnoticed.
  Check a new assertion by putting `Clone` back on the type. `TKWWorker` is in that test over TDEA;
  `HMAC`, `HKDF`, the BLAKE MACs and `HPKEContext` carry `compile_fail` doctests.
- **`git stash create` fails with an intent-to-add file in the tree;** stage the file before
  pushing a work-in-progress tree to apollo for a mutants run.

## Lessons from the API consistency pass (November 2026)

A review of the sample programs moved several meanings out of run-time checks and into types, and
settled some names. QUALITY_AND_STYLE.md has the rules ("What an argument may be is its type",
the `new` / `with_` prefixes, the `_inplace` count, the AEAD one-shot names); the mechanics behind
them:

- **A per-algorithm argument type is a GAT on the marker.** `SignatureAlgorithm::Context<'c>` is
  what every signing and verifying method takes as `ctx`. A key impl over a concrete marker writes
  the type out (`_ctx: ()`, `ctx: &[u8]`). An impl generic over a sealed family of markers cannot
  normalise `A::Context<'_>`, so the family's trait carries it as a supertrait bound,
  `RSASignatureAlgorithm: for<'c> SignatureAlgorithm<Context<'c> = ()>`; generic test or CLI code
  that passes a literal context says the same in its own bound
  (`A: PreHashAlgorithm + for<'c> SignatureAlgorithm<Context<'c> = &'c [u8]>`), and code generic
  over every algorithm takes the context as a parameter, `ctx: A::Context<'_>`.
- **The signature framework asks the context type for its test values.**
  `core_test_framework::signature::TestContext` (`none`, `distinct`, `too_long`) is implemented for
  `()` and `&'static [u8]`, and the suites are bound `A::Context<'static>: TestContext`. A new
  context type implements it; there is no `CtxBehaviour` to pick.
- **A test of a refusal goes when the type makes the call unwritable.** The "ECDSA / RSA / Ed25519
  refuse a context" and "SM2 refuses a missing identity" tests were deleted, not adapted, and so
  were the "`None` is `Some(&[])`" checks.
- **A builder step needs the value to be rebuildable.** `HKDF::new().with_salt(..)` and
  `KDF_Counter::new().with_counter(..)` are builder steps; a KMAC key absorbs its customization
  with the key and does not keep the key, so its form is a constructor named for what it takes,
  `from_key_material_with_customization`, and KBKDF feedback mode under the key-control guard,
  which takes no IV, is `new_key_control_guard`.
- **Renaming a role method by script also hits helpers that share its name.** The internal
  `scheme::sign` / `scheme::sign_ph` of the EdDSA modules and the CLI's own `sign_ph` take their
  arguments in another order; check every `path::name(` the script touched that is not a trait
  path. A call nested in another rewritten call's arguments is skipped by a single pass.
- **`cargo check --workspace --all-targets --keep-going`** reports every crate's errors in one
  run; without `--keep-going` the first failing test crate hides the rest.
- **A tree-wide `sed` over `*.md` rewrites the release notes.** `*_release_notes.md` is a
  record of what a release shipped: leave it out of renames.
- **A file module made private takes its `//!` docs out of rustdoc.** Flattening `ecdsa`, `eccdh`,
  `sm2` and `rsa` (items re-exported at the primitive's module, files `pub(crate) mod`) left
  links to `[`rsasve`]`, `[`keys::keygen`]` and the like dangling: `cargo doc --workspace
  --no-deps` went from 0 warnings to 100. Run it after any visibility change and get it back to
  0; what a private file's module docs said (RSASVE's key separation and validation sections)
  has to be moved onto a public item to be read at all. A file module that siblings in the crate
  name by path is `pub(crate) mod`, not `mod`.
- **Moving callers from a by-value function to a provided trait method moves them off its
  stack wipe.** `keygen` in the EC modules and `RSASVE::keygen` run in a frame of their own
  and wipe it; `KeyPairGenerator::generate`, as provided, is `generate_out` then `pub_key`.
  Each key's impl overrides `generate` to call the by-value function, and the stack scripts
  (`check_{sm2,ecdsa,rsa}_stack.sh`) are the check.
- **A rename by identifier reaches clap variants and parameters.** A CLI subcommand's name is
  derived from its enum variant unless `#[command(name = ..)]` pins it, and the CLI's generic
  commands take the key generator as a parameter named `keygen`: look at the diff of `cli/`
  before trusting a tree-wide substitution.
- **`cargo fix --allow-dirty --workspace --all-targets --all-features`** removes the imports a
  rename leaves unused in one pass; it also applies any other machine-applicable lint, so check
  it touched nothing unrelated.
- **A doc example imports for itself.** Changing `keygen(&mut rng)` to `K::generate(&mut rng)`
  in a `//!` block needs the key type and `KeyPairGenerator` imported in that block; `cargo test
  --doc --no-fail-fast` per crate finds what a `cargo check` cannot.
- **The stand-alone crates under `dev_scripts/` are not workspace members** either: check each
  with `cargo check --manifest-path dev_scripts/<harness>/Cargo.toml` after a public API change. The
  RSA constant-time harness needs a `--cfg` that its `.cargo/config.toml` sets, and cargo reads
  that file by working directory: check it with `(cd dev_scripts/rsa_ct_harness && cargo check)`.
- **`local/bc-rust-examples/` is a crate outside the workspace** that depends on the umbrella by path; it
  is rebuilt (`cargo build --examples` there) after any public API change, since nothing in the
  workspace compiles it.

## Lessons from the second API consistency pass (November 2026)

A second review of the sample programs changed what several calls return and where some live.
QUALITY_AND_STYLE.md has the rules (secret returns, `FinalBytes`, `derive_key_out`, the `_nonce`
and `_iv` suffixes, module depth, no panics on caller-chosen lengths); the mechanics behind them:

- **A role method that is safe for some modes and not others is split by a marker on the mode.**
  `create_encryptor_nonce` and its one-shots came off `SymmetricEncryptionKey` and
  `BlockEncryptionKey`: nonce modes have them on `SymmetricNonceEncryptionKey` (prelude), CBC,
  CFB and CFB8 on `core::hazmat::SymmetricIVEncryptionKey` / `BlockIVEncryptionKey` as `_iv`.
  The generic key impls (`BlockCipherKey`, `TDESKey`) pick by `M: NonceInitMode` or
  `M: UnpredictableIVMode`; two blanket impls of one trait would overlap, two traits do not. A
  new unauthenticated mode owes one marker, and with neither has no supplied-init form.
- **Generic code over both kinds names the kind.** The suites in
  `core_test_framework::symmetric_ciphers` take `AsNonce` or `AsIV` as a type argument
  (`test_key::<.., _, AsIV>`), and the CLI's stream helper has its own pair; the block suite
  bounds on `BlockIVEncryptionKey`, the seek suite on the nonce trait. A test helper shared by
  CFB and OFB takes the adapter too.
- **Moving a method can make a `compile_fail` doctest vacuous.** The two-key TDEA doctests called
  `create_encryptor_nonce`, which after the split no longer existed on a CBC key, so they failed
  to compile for the wrong reason and kept passing. After any rename or move, find the
  `compile_fail` blocks that name the item, and prove each still tests its gate by lifting the
  gate (`DECRYPT_ONLY = false`) and seeing the doctest fail.
- **`cargo check --all-targets` does not compile doctests.** Stale doc examples only showed in
  `cargo test`; run `cargo test --doc -p <crate>` on each touched crate before trusting a clean
  check.
- **A script run over `local/bc-rust-examples` is not undone by `git checkout -- .`:** the directory is
  git-ignored. After restoring the tree to rerun a migration script, review the samples by hand.
- **A rewrite of `x[..n]` to `x` is wrong when a later binding reuses the name.** The finals
  migration turned `&last[..n]` into `&last` for an array filled by a `_final_out` call further
  down; it compiled and appended trailing zeros. End a scripted rewrite at the next rebinding of
  either name.
- **`cargo fix` fixes what it finds, not what was asked:** it removed an unrelated `mut` in
  another crate's tests, and it left some unused names inside grouped imports, which need
  editing by hand. Diff after it and revert what is out of scope.
- **Do not edit sources while a background `cargo test --workspace` is still compiling:** the run
  then covers a mixture. Build side checks in a second `CARGO_TARGET_DIR`.
- **A public function inherited "the caller sizes it or it panics" hides arithmetic nobody
  walked.** Making `ecdsa::der::encode` fallible exposed that it counted every INTEGER header as
  two bytes, wrong from 128 bytes of content; the independent review found it, not the tests.
  When a panic becomes an error, walk the bounds at each encoding threshold and pin them.
- **A length moved into the type takes its run-time callers with it.** TupleHash and ParallelHash
  became `TupleHash128<L>` / `ParallelHash128<L>`. The CLI's fixed-length commands, which take
  the length as a flag, moved to the XOF types' `do_output_final(n)`, which as the first read is
  the fixed-length function; the vector tests, whose lengths come from the files, dispatch
  through a `match n { 32 => at::<P, 32>(..), .. }` helper that panics on a length with no arm.
  A suspended state still carries its length, and one at another length is now refused; "the
  cap resumes" tests became "another length is refused". The over-long length is a
  `compile_fail` doctest, reported after monomorphization, so `cargo check` does not see it.
  An alias's default const is not applied in a path expression: `<TupleHash128>::ALG_NAME`.
- **A script that rewrites a parameter pair rewrites the alias that defines it.** Replacing
  `CCM<12, 8>` with `CCM_8` tree-wide turned `pub type CCM_8 = CCM<12, 8>` into a cycle.
- **Check a builder's every failure before unifying its error.** `HKDF::with_salt` and
  `HKDFDescription::with_salt` both refuse an `Unknown` salt, but the engine also refuses a
  second salt, so both return `KDFError`, with the same variant for the shared refusal, rather
  than the narrower `KeyMaterialError`. (HKDF's static one-shots still report that refusal as
  `KDFError::MACError`; unifying them is open.)
- **Private keys print a type and a 20-byte public-key identifier (`core::key_id`).**
  `PrivateKey` requires `Debug`. An algorithm with a hash of its own shows the first 20 bytes of
  it through `fmt_private_key_with_id`: Ed25519 SHA-512, Ed448 SHAKE256 and SM2 SM3 over the
  public key, ML-KEM and ML-DSA SHAKE128 over the public-key hash they hold, and SLH-DSA
  SHAKE128 over PK.root (`pqc::key_id`).
  The others XOR-fold through `fmt_private_key`: ECDSA, ECC CDH, X25519 and X448 the public
  key, RSA its modulus. ECDSA, ECC CDH and SM2 encryption keys hold only the scalar and compute
  the public key to print, through the wiped `pub_key()`. The framework check
  (`key_pair::check_private_key_debug`, run from the signature, KEM and key-agreement key
  suites) compares two key pairs' identifiers only when the keys differ, because some suites
  run over one fixed key. A new key type implements `Debug` with one of the two formatters and
  adds a line to its crate's `private_key_debug_tests.rs`.
- **Docs moved from a private module keep their old point of view.** "The types here" in
  TupleHash's docs meant three types in its file and every SHA-3 type in `sha3`'s; doc comments
  moved onto a trait-impl method still named the removed function's parameters. Reread moved
  text in its new place.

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

## Lessons from the CMS recipient work (December 2026)

AuthEnvelopedData, key agreement recipients (ECDH, X25519, X448) and a trait for device-held
keys went into `pkix`. Mechanics to reuse for the next recipient type or content type:

- **The sender names its algorithms in the type; the recipient reads them from the message.**
  `ECDHKeyWrapper<C, H, KEK_LEN>` fixes scheme and key wrap at compile time; the unwrapper
  takes them from the recipient information and narrows them with an optional policy
  (`with_policy`). Unsupported is `PKIXError::AlgorithmMismatch`, refused by policy is
  `NotAcceptedByPolicy`.
- **A recipient's private key is a trait with the derivation as readable data.**
  `operator::key_agree::KeyAgreePrivateKey::derive_kek_out` is handed a `KeyAgreeKDF` whose hash,
  salt and info are plain fields, for the reason given under "KDF descriptions must stay
  readable by hardware". `core`'s `AgreementKey<KDFParams<..>>` has the same shape with the
  hash and length in the type; a message chooses them at run time, hence the enum.
  `tests/cms_key_agree_token_key.rs` is the check. One unwrapper serves every key algorithm,
  deciding what it accepts from `algorithm()`: add a key type, not an unwrapper.
- **An impl-level const is allowed when an associated-type equality constrains it:**
  `impl<C, const Z_LEN: usize> .. where C: Curve<FeBytes = [u8; Z_LEN]>`.
- **A public value used as an HKDF salt is typed `KeyType::CryptographicRandom`.** HKDF
  refuses an `Unknown` salt; a ukm from the message credits no entropy either way.
- **A refusal before decryption still zeroizes the caller's output buffer.**
- **RFC 5083's "MUST NOT release plaintext before the tag verifies" is about the consumer of
  the data,** not about decrypting in chunks: a streaming opener may decrypt as it goes and
  report the tag from its final step.
- **What the interop tools can and cannot check.** OpenSSL 3.0 rejects AuthEnvelopedData with
  authAttrs (ours follows RFC 5083), has no X25519 or X448 key agreement in CMS, and defaults
  ECDH to the `sha1kdf` schemes we refuse. bc-java runs only the HKDF schemes over X25519 and
  X448; `tests/bc_java/CmsXdhInterop.java` is run as a single source file (`java -cp .. File.java`)
  and the reverse direction is opt-in through `BC_JAVA_CLASSPATH`. X9.63 over those curves is
  checked against the Python `cryptography` package's derivation only.
- **Library-only clippy per feature has no `--all-targets`:** `cargo clippy -p
  bouncycastle-pkix --no-default-features --features <f>`; the tests and examples need more
  features than one.
- **Do not undo a temporary edit with `git checkout -- <file>`** in a tree with uncommitted
  work in that file; remove the lines.

## Lessons from the CMS streaming work (December 2026)

`pkix::cms` gained piece-at-a-time writers and readers for signed, enveloped and
authenticated-enveloped data (`cms/stream.rs` and the three `*_stream.rs` files).

- **The readers are sans-io state machines over `asn1::stream::Tokenizer`.** `step(input, eof)`
  returns how much it consumed and an event; the header and trailer TLVs are captured raw
  into caller scratch, wrapped in a SEQUENCE and decoded with a derive struct under
  `Config::BER`. A new content type is a `State` enum and a match over `(state, Seen)` by
  depth; `Scanner`, `Opening` and `Segments` are shared.
- **A worker that borrows its key cannot be handed out with it.** The streaming operator
  traits return an owned stream key (`stream_key`), and the caller makes the worker from
  it: two steps at the call site, read to `Header`, then key and worker, then the content.
- **GCM wants its AAD first; AuthEnvelopedData puts authAttrs last.** The reader gives the
  attributes to the worker at the end: `GCMWorker::do_decrypt_final_detached_late_aad_out`
  folds them into GHASH as `hash(A) * H^(blocks of C)` (`Ghash::prepend`). The reader
  captures `authAttrs` with its `[1]` put back to the SET tag, so the scratch holds the AAD
  as one slice, and refuses a length not in DER form. bc-java is the cross-check for
  messages with attributes (`CmsAuthEnvelopedStreamInterop.java`).
- **Signed content is digested by the caller.** The writer and reader pass content through;
  `SignerInfo::verify_digest` and `signer_out` take the digest, so a signer without signed
  attributes, which signs the content itself, has no streaming form.
- **OpenSSL is the BER cross-check:** `openssl cms -stream` writes indefinite lengths and
  `-noindef` DER, and it reads ours. It does not read authenticated attributes it did not
  write.

## Lessons from the credential store and the labelled KDF steps (December 2026)

`pkix` gained `CredentialStore` over `dyn PrivateKeyHandle`, and DHKEM's and HPKE's labelled
KDF steps moved off a composition over HMAC and onto `digest::hkdf`.

- **A service that will be certified is called, not recomposed.** The library is to be FIPS
  validated and ACVP tests HKDF as a whole, so a protocol's KDF steps (RFC 9180's
  `LabeledExtract` / `LabeledExpand`, the TLS 1.3 key schedule) run `HKDF`, and never HMAC's
  hazmat halves with a private copy of the expand loop, even though the bytes are the same.
  When the service lacks the shape a protocol needs, extend the service's module
  (`hkdf::hazmat::expand_bytes_out`: the info in parts, the output as bytes) so that the one
  implementation does the work. The same goes for any other ACVP-tested service.
- **What HKDF accepts, for a protocol built on it.** A salt of any type but `Unknown`; an IKM
  and a PRK of any type; an output typed `Unknown` when no key was credited, which the caller
  types by the protocol's rule. `do_extract_update_key` must come before any
  `do_extract_update_bytes`, so a labelled IKM (label first, then the key) goes in as bytes
  and credits nothing. Expand refuses an `L` of zero and an all-zero PRK.
- **HKDF's own wipes do not cover its caller's frames.** With the wiped frames taken off the
  labelled steps, `check_ecdsa_stack.sh` found the salt's pad states and the IKM: the copy of
  the salt made as a key, and the moves of the `HKDF` instance, are the caller's.
- **A trait to be used as `dyn` has no GAT and no `impl Trait` return.** `PrivateKeyHandle`
  signs a whole message (`sign_out`); the borrowed signer is on a second trait,
  `StreamingPrivateKeyHandle`, and a store lists its aliases to a visitor
  (`for_each_alias(&mut dyn FnMut(&str))`), which also gives a device store an error to return.
  The concrete store keeps the typed forms as inherent methods.
- **Moving an impl loses its `#[cfg]`.** A trait split dropped the feature gates from four
  impls and only the single-feature builds showed it: run the library-only clippy for every
  single feature of `pkix`, not only `--all-features`.
- **An RSA signature's AlgorithmIdentifier does not carry the key size,** so "a key of one size
  does not sign under another size's identifier" is not a test that can be written; the size
  is read from the modulus.
- **A hybrid's claimed strength is what holds whichever half stands:** X25519MLKEM768 is 128
  bits, X25519's, not ML-KEM-768's category.
- **Stacked branches squash in order with `git restore --source=<tip> --staged --worktree -- .`**
  and one commit per branch tip; `git diff --stat HEAD <last tip>` is then empty.

## A weaker key is allowed, an overclaim is not (December 2026)

QUALITY_AND_STYLE.md has the rule ("A key is as strong as the material it was made from"). It came
from a protocol that derives a 256-bit cipher key from a 128-bit key exchange, which a cipher key's
constructor refused. The first fix copied the material, relabelled the copy at full strength and
called the ordinary constructor: the label never left the function, and it was still the overclaim
the rule forbids. What replaced it, as mechanics:

- **The strength comparison is in each cipher's own validation** (`validate`, `validate_wrapper`,
  `checked_key`), so the weak path is plumbed per cipher: `KeyExpansion::new_allow_weak` on a
  permutation and `FromKeyMaterial::from_key_material_allow_weak` on the key. A new cipher owes
  both, and a line in the construction suite.
- **A key struct carries a `SecurityStrength` field**, set once at construction, and implements
  `KeyStrength`. A new key type owes the field and the impl;
  `core_test_framework::from_key_material` checks the reported strength at every label a key of the
  length can carry. Strength takes no part in key equality. The field costs a key struct 4 to 16
  bytes with its padding, so the `size_of` tests and the key-size figures in the modules' docs move
  with it.
- **`do_hazardous_operations` is not a way past a strength check.** It exists to type material a
  protocol has just derived (a KDF's output, by the KDF's own crediting rule); raising a label so
  that a constructor accepts the key is the thing not to do. In review, a `set_security_strength`
  that raises is read against where the strength came from.
- **The same relabelling was already in the tree,** often with a comment saying so: KBKDF's `K_IN`,
  GCM-SIV's per-nonce key, HPKE's AEAD key, the derived key-encryption keys of `pkix`'s KEM and key
  agreement recipients, and the CLI's all-zero keys. A comment of the form "the constructor wants X,
  so the key is given X" is the thing to search for.
- **Bytes typed as a key are credited their whole length.** `from_bytes_as_type` and
  `set_bytes_as_type` give a full-entropy type the strength its length carries. A password is not a
  key of its length: PBKDF2's PRF key, PKCS#12's password and whatever is derived from one are
  lowered to `SecurityStrength::None` before a key object is made of them, or the object reports a
  strength no password has.
- **A mode's key state is built with the key's strength.** `Mode::key_state(perm, strength)` is the
  one constructor of a mode's state, and a key object passes what its material carried; most modes
  ignore it. GCM-SIV keeps it, so that the per-nonce key is labelled as the key it came from and
  expanded through `new_allow_weak`.
- **`from_key_material_allow_weak` is a required method,** so that a new key type cannot inherit a
  body that refuses, and `KeyStrength` is a supertrait of `FromKeyMaterial` and
  `FromAnyKeyMaterial`. `KeyExpansion::new_allow_weak` is provided as `new`, which refuses; a
  permutation that checks strength overrides it, and `core_test_framework::electronic_code_book`
  fails if it does not.
- **A fix of this kind needs a test that reads the label.** The output bytes do not change when a
  relabel comes back, so the vector suites pass either way: each fixed site has a test of the
  strength the key or the key object reports, a unit test beside the code where the key is private
  to it (`pkix`'s operators, HPKE's context, KBKDF).
- **The FIPS gate on a constructor is tested as the first use in a process.** The strict constructor
  runs the self-test before it refuses a weak key, so a test that tries the strict form first has
  already passed the gate; `crypto/fips/tests/first_use_gate_tests.rs` re-runs its own binary once
  per constructor.
- **A password-based KDF credits nothing.** PBKDF2 and scrypt type their output `Unknown` with no
  strength whatever the password was typed as: iterations slow a guess and add no entropy. A caller
  holding a real key wants HKDF or KBKDF.
- **Still open:** `pkix`'s operator traits pass content-encryption keys as bytes, so a key's
  strength is lost at that boundary and the key object claims its length; HKDF's expand types the
  PRK it is handed as bytes at its length, for an HMAC key that does not leave the call; and the CLI
  raises an all-zero seed to 256 bits for asymmetric key generation, which has no weak form.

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
  - **Symlink the test data into `/tmp`.** `cargo mutants` copies the tree to `$TMPDIR/cargo-mutants-<dir>-XXXX.tmp/`, `/tmp` on Linux, so the `../../../bc-test-data/...` paths the vector suites use resolve to `/tmp/bc-test-data`. Without `ln -s <path-to>/bc-test-data /tmp/bc-test-data` those tests print their "not found" warning, pass vacuously, and every mutant they would have killed is reported as missed. On macOS `$TMPDIR` is `/var/folders/…/T/`, which the symlink does not reach: run `TMPDIR=/tmp cargo mutants ..`. Use `--jobs 3` and an explicit `--timeout`; note that a mutant which makes a squeeze return no bytes hangs a fill loop for real, so some timeouts are kills rather than false alarms.
  - **A family crate is one package.** `-p bouncycastle-pqc` examines every primitive module in it, so a change to one primitive is scoped by file, with the `--config` copy and `-f` described above.
  - **Builds use the `mutants` cargo profile** (`profile = "mutants"` in the config, defined in the root `Cargo.toml`): release optimisation without LTO, with incremental codegen. Measured on the low-memory ML-DSA code when it was a crate of its own (now `pqc::mldsa_lowmemory`), a mutant rebuilds in under a second and the suite runs in about 4 s, against 160 s per run unoptimised and an 80 s thin-LTO rebuild per mutant under `release`. Do not pass `--profile dev` or `--profile release` to "speed things up"; both are slower here.
- Integration tests in `tests/` are preferred over in-file `#[cfg(test)] mod tests` blocks — see "Unit tests vs integration tests" in QUALITY_AND_STYLE.md for the reasoning and the exceptions. A unit test is justified for high-risk code that has known-answer values and cannot be reached through the public API; when you write one, all of its helpers go inside that `mod tests`.
- A property that can be asserted at compile time (`const _: () = assert!(...)`) stays a compile-time assertion even when a test also covers it: `cargo mutants` cannot see a const assertion fail, so pair the two rather than trading the guarantee for the coverage.
- For traits in `core`, the canonical tests live in `core-test-framework` and are invoked from each implementor's integration tests — don't duplicate them per-implementation. The same goes for a block cipher's key, mode-wiring and Wycheproof suites, which live in `cipher-test-framework`, for the CLI block cipher command tests' harness and shared checks in `cli/tests/common/mod.rs`, and for the stack-usage harness in `mem_usage_benches/src/block_cipher_mem_usage.rs`.
- The per-width `impl Condition<W>` blocks in `crypto/utils/src/ct.rs` (and their test modules) are deliberately duplicated rather than macro-generated: `cargo mutants` cannot see into `macro_rules!` bodies, so a macro would hide the mask identities from mutation testing. Do not fold them back into a macro. Any change to one width in a group (i64/i32, u64/u32) must be applied to every width in that group.

## CI

Fourteen workflows under `.github/workflows/`, all triggered by pull requests:

- `rust-build.yml`: `cargo build --workspace --all-targets --all-features` on stable, then, since
  `--all-features` never builds a crate with a default feature off: `cargo check -p <crate>
  --no-default-features`, and again with `--features alloc`, for each `#![no_std]` library crate
  (host target, so it catches a use of `std`, or of `alloc` outside the feature, but not a
  bare-metal link), `bouncycastle-core`'s and `bouncycastle-rng`'s tests with neither feature and
  with `alloc` alone, and `cargo test -p bouncycastle-digest --no-default-features` on the crate's unit tests and scrypt's
  caller-memory tests (the vector suites need bc-test-data, which that job does not check out); then
  `cargo test -p bouncycastle-symmetric` without `fips` (the workspace runs have it on), and `bouncycastle-core` with
  `fips` and `bouncycastle-fips` without std. A second job, `msrv`, runs `cargo check --workspace --all-targets
  --all-features` on the `rust-version` of the root `Cargo.toml`.
- `rust-test.yml`: `cargo test --all` on stable, with `bcgit/bc-test-data` and `C2SP/wycheproof`
  checked out beside the repository. Wycheproof is pinned to a commit (`ref:` in the workflow), so
  that a change upstream does not fail an unrelated PR: a vector suite that is strict about the
  flags and result classes it knows needs the clone it was written against. Keep the local
  `../wycheproof` at the same commit, and move the pin on purpose.
- `rust-style.yml`: `cargo fmt --all --check` on **nightly** rustfmt, so format before every commit.
- `rust-clippy.yml`: `cargo clippy --workspace --all-targets --all-features -- -D warnings` on a
  pinned stable toolchain; see [Common commands](#common-commands).
- `rust-docs.yml`: `cargo doc --all` on stable.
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
  --target thumbv6m-none-eabi --no-default-features` on the nine library crates and the umbrella, which
  fails on a use of `std` or of an allocator, since `-Zbuild-std=core` builds no `alloc`, and on a path to
  `getrandom`, which has no backend for that target.
- `oaep-ct.yml`: `dev_scripts/check_oaep_ct.sh` with valgrind and **nightly** `rust-src`: runs
  `dev_scripts/oaep_ct_harness` (the EME-OAEP decode, included by path) under memcheck with the encoded
  message undefined, with a variable-time control, and greps its thumbv6m and riscv32i assembly for a
  multiply, divide or unexpected call.
- `rsa-ct-stack.yml`: two checks of `crypto/modexp`'s `rsa` module, on the runner's stable toolchain. `dev_scripts/check_rsa_ct.sh`
  with valgrind runs `dev_scripts/rsa_ct_harness` (the Montgomery setup over a secret modulus, the checked
  CRT and a key constructor's congruences; the last two through the module's `ct_harness`, which exists
  only under `--cfg bouncycastle_rsa_ct_harness`) under memcheck with the key undefined, with controls that must
  be reported. `dev_scripts/check_rsa_stack.sh` runs `dev_scripts/rsa_stack_harness`, which paints the stack, runs
  each private-key operation and searches what it used for the key and what was derived from it. The second is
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
  handling), DHKEM over the NIST curves and X448 with its labeled HKDF steps, and, in its `ed`
  module, Ed25519's and Ed448's key generation, decoding, copies, encodings and every form of signing and X25519's
  and X448's keys and agreement (X25519's DHKEM, and the comparison of its scalar multiplications, are reported,
  not failed), searching for the keys, `k` or EdDSA's `r` and prefix, the RNG's output, the DH products and the
  derived secrets and comparing two runs over different keys. Its wipes scale with the curve's limb count:
  re-measure `DECODE_STACK_*`, `ENCODE_STACK_*`, `DERIVE_STACK_*`, `AGREE_STACK_*` and `KEYGEN_STACK_*` in
  `crypto/ec/src/curve.rs`, `SIGN_STACK_*` in `crypto/ec/src/ecdsa/ecdsa.rs`, and the fixed
  `EXTRACT_STACK_WORDS`, `EXPAND_STACK_WORDS` and `DERIVE_KEY_PAIR_STACK_WORDS` in `crypto/ec/src/dhkem/`, `WIPED_STACK_WORDS` in
  `crypto/ec/src/ed/{ed25519,ed448}/{point,scalar}.rs` and `crypto/ec/src/x448.rs`, `BY_VALUE_STACK_WORDS` in
  `crypto/ec/src/ed/{ed25519,ed448}/keys.rs`, `crypto/ec/src/x25519.rs` and `x448.rs`, and `KEYGEN_STACK_WORDS` in the two
  `keys.rs`.
- `symmetric-stack.yml`: `dev_scripts/check_symmetric_stack.sh`, the same shape and matrix over
  `dev_scripts/symmetric_stack_harness`, which runs HMAC's key construction, one-shots and streaming
  workers (SHA-256, SHA-512, SHA3-256, SM3, RIPEMD-160), HKDF's extract, expand and `KDF` derivation,
  BLAKE3's three modes with its squeezer, AES-GCM-SIV's encryption and decryption, and TSS1's split
  and recombination, searching for
  the keys, pad states, PRK and OKM, chaining values, derived keys, POLYVAL state, message, shared
  secret, coefficients and shares, and
  comparing two runs over different secrets (an HMAC worker's by-value final, PBKDF2 and an AES
  key's construction are reported, not failed). Re-measure `KEY_WIPED_STACK_WORDS`,
  `LOAD_WIPED_STACK_WORDS` and `FINISH_WIPED_STACK_WORDS` in `crypto/digest/src/hmac/mod.rs`,
  `HKDF_WIPED_STACK_WORDS` and `HKDF_LARGE_STATE_WIPED_STACK_WORDS` in `crypto/digest/src/hkdf/mod.rs`,
  `WIPED_STACK_WORDS`, `BLOCK_WIPED_STACK_WORDS` and `KEY_WIPED_STACK_WORDS` in
  `crypto/digest/src/blake3/blake3.rs`, the hashes' `COMPRESS_WIPED_STACK_WORDS` and Keccak's
  `WIPED_STACK_WORDS`, and `WIPED_STACK_WORDS` in `crypto/symmetric/src/framework/modes/gcm_siv.rs`
  and `crypto/symmetric/src/tss1/scheme.rs`
  (`STACK_DETAIL=1` prints how far below the call each finding lies).
- `publish_doc_benches_to_ghpages.yaml`: builds rustdoc and runs `quality_stats.sh`; on `main` it also
  publishes docs and code stats to GitHub Pages (`https://bcgit.github.io/bc-rust/`). Its bench step is
  commented out because the benches are too slow on the hosted runner, so benchmark figures come from a
  developer's machine, not CI.

A stack check's pass on x86-64 does not carry to another target: how deep the frames a wipe must
reach go is the target's. That is why the SM2, ECDSA and symmetric stack checks run on arm64 as
well, and why a target they do not run on is not covered by them. The wipe itself
(`bouncycastle_utils::stack_wipe`) writes every byte from its caller's stack pointer down to the
depth asked for and `MARGIN_WORDS` (256 bytes) past it, so a wipe size is measured and stated
without the margin (re-measure with `MARGIN_WORDS` at 0 in a scratch copy); checked on x86-64, aarch64, thumbv6m and riscv32i: one frame holds an array of
that size, and a leaf that saves no callee-saved register then writes the 128 bytes directly
below the caller, where that frame keeps its return address, saved registers and padding. That
holds while the leaf stays one and the first frame keeps under 128 bytes above its array (at
most 40 measured). The SM2 and ECDSA harnesses run each operation with the callee-saved
registers zeroed (`dev_scripts/stack_scrubbed_call.rs`): arm64 has ten, and the harness's own
copies of a key otherwise reached the stack through a library frame's register saves. Their
`STACK_DETAIL=1` prints how far below the call each finding lies.

`cargo test --all` is the workspace run, so a failing test does block a PR; what CI does not run is
`cargo mutants`, the CLI shell tests under `cli/tests/`, or rustdoc with warnings denied.

The gitea origin has its own copies of the thirteen pull-request checks under `.gitea/workflows/`
(there is no Pages job). They differ from the GitHub ones in four ways: the toolchain is installed
with `rustup` in a shell step; valgrind is installed with or without `sudo`, whichever the
runner's container allows; `sm2-stack.yml`, `ecdsa-stack.yml` and `symmetric-stack.yml` run on
x86-64 only, there being no arm64 runner; and the test job takes its vectors from the runner's read-only
`/bc-test-data` and `/wycheproof` mounts, failing if either is missing, and the build job takes
bc-test-data the same way. Wycheproof's are read out
of the mounted clone at the pinned commit (`git archive`), wherever the clone's `HEAD` is, so the
runner's clone needs a fetch only when the pin moves past what it holds. The pin is therefore
written twice, as `ref:` in `.github/workflows/rust-test.yml` and as `WYCHEPROOF_COMMIT` in
`.gitea/workflows/rust-test.yml`: change both together. A change to one platform's workflow
usually wants the same change in the other's.
