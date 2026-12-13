# Lessons from the API consistency pass (November 2026)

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
