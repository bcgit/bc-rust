# Lessons from the second API consistency pass (November 2026)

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
  public key, ML-KEM, ML-DSA and FrodoKEM SHAKE128 over the public-key hash they hold (FrodoKEM's
  `pkh`), and SLH-DSA SHAKE128 over PK.root (`pqc::key_id`).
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
