# bouncycastle-fips: design note

The requirements, with the FIPS 140-3 IG quotes, and the vector sources are in the crate docs
(`src/lib.rs`); this page says why the code is laid out as it is. **This is not a validated
module.** It is the start of a FIPS 140-3 Security Level 1 module: the cryptographic algorithm
self-tests (CASTs) of SHA-1, SHA-256, SHA-512, HMAC, SHA-3, AES, three-key Triple-DES, the Ascon
hashes, Ascon-AEAD128, HKDF, the one-step and ANSI X9.63 KDFs, PBKDF2, the SP 800-108 KDFs, Hash_DRBG, HMAC_DRBG, CTR_DRBG, ECDSA, Ed25519,
Ed448, ECC CDH, RSA (signatures, which RSAES-OAEP and RSASVE rest on), SLH-DSA, LMS and HSS verification and the two implementations of ML-KEM and of ML-DSA, which run on
first use or at power-on, the gates that hold those algorithms back until the self-tests have passed, the
pair-wise consistency test on every ECDSA, Ed25519, Ed448, ECC CDH, RSA, SLH-DSA, ML-KEM and ML-DSA key
pair the module generates, the software integrity test over the program's own file, and the module
source pin (the module table and module HMAC).

## Design decisions

1. **Each algorithm crate owns its self-test.** The KAT, its vectors and a private status
   `static` live beside the algorithm (`bouncycastle_digest::sha1::self_test`,
   `::sha2::self_test`, `::hmac::self_test`, `::sha3::self_test`, `::hkdf::self_test`, `::concatkdf::self_test`,
   `::x963kdf::self_test`, `::pbkdf2::self_test`, `bouncycastle_symmetric::aes::self_test`, `::tdes::self_test`,
   `::ascon::self_test`, `::kbkdf::self_test`, `bouncycastle_rng::hash_drbg_self_test`, `::hmac_drbg_self_test`, `::ctr_drbg_self_test`, `bouncycastle_ec::ecdsa::self_test`,
   `::ed25519::self_test`, `::ed448::self_test`, `::eccdh::self_test`, `bouncycastle_modexp::rsa::self_test`,
   `bouncycastle_pqc::slhdsa::self_test`, `::lms::self_test`, `::mlkem::self_test`,
   `::mlkem_lowmemory::self_test`, `::mldsa::self_test`, `::mldsa_lowmemory::self_test`), so
   nothing outside that crate
   can record a pass. With the KATs here and the statuses in a table in `bouncycastle-core`,
   whichever crate wrote to the table first could record `Passed` for an algorithm that was
   never tested.
2. **The KAT bypasses the gate through a crate-private path**: the same key API and algorithm
   code an application uses, over a private type without the gate. AES and TDES use a private
   permutation (`KatAES128`, `KatTDES`); SHA-2 a private parameter set (`KatSHA256Params`,
   `KatSHA512Params`) whose sealed-trait flag `FIPS_GATED` is false; HMAC a key over that
   ungated SHA-512 (`KatSHA512`), whose `HMACParams::FIPS_GATED` keeps its default, false.
   SHA-3 and the Ascon hashes run every function on one sponge type that is not generic over
   its parameters, so there the sponge carries a `gated` flag, false only in the sponges the KAT
   makes through an ungated constructor (`new_ungated`, `from_state_ungated`); the flag takes
   one of the zero bytes that fill the struct out and costs no space. `SHA1`, not generic either, and the
   Ascon-AEAD128 KAT's workers carry the same flag (`new_ungated`, `from_key_words_ungated`). HKDF's KAT runs over `KatSHA256`, the SHA-2 self-test's
   ungated SHA-256, whose `HMACParams::FIPS_GATED` keeps its default, false, which is the flag
   HKDF's gate reads too, and PBKDF2's KAT and gate do the same; the one-step and X9.63 KDFs' both over `KatSHA512`, whose
   `ConcatKDFParams::FIPS_GATED` and `X963KDFParams::FIPS_GATED` do the same. Hash_DRBG's KAT
   makes its DRBG through a crate-private constructor (`new_uninitialized_ungated`), but it
   cannot reach an ungated hash: `bouncycastle-rng` sees only
   `bouncycastle-digest`'s public, gated SHA-256. So it runs the SHA-256 self-test first, and a
   module entering the error state while it runs panics out of it rather than failing its
   answer; the status is `Failed` either way. HMAC_DRBG's KAT is made
   the same way, and runs the SHA-256 and HMAC self-tests first; CTR_DRBG's, over the public,
   gated AES of `bouncycastle-symmetric`, runs the AES self-test first. The KBKDF KAT, over a private PRF marker that is
   HMAC-SHA-256 without the KBKDF gate, runs the SHA-256 and HMAC self-tests first for the same
   reason. The ECDSA KAT is in the same position for its
   SHA-256 and RFC 6979's HMAC-SHA-256, and runs the SHA-256 and HMAC self-tests first; its
   signers and verifiers come from crate-private ungated constructors (`with_k_ungated`,
   `new_ungated`). The Ed25519 KAT likewise runs the SHA-512 self-test first, and decodes, signs
   and verifies through the key types' functions below the gates (`fill_from_bytes`,
   `sign_ungated`, `verify_ungated`), and the Ed448 KAT does the same
   after the SHA-3 self-test. The ECC CDH KAT calls the crate-private primitive every agreement worker
   calls, with no worker. The RSA KAT runs the SHA-256 self-test first, and signs and verifies
   with the workers the keys hand out, made by crate-private ungated constructors
   (`new_ungated`). The SLH-DSA KAT likewise calls the crate-private functions every
   key generation, signature and verification goes through, below the gates, and, their hashes
   being `bouncycastle-digest`'s public, gated ones, runs the SHA-256, SHA-512, HMAC and SHA-3
   self-tests first. The LMS KAT calls the two functions every LMS and HSS verification goes
   through (`hss_signed_keys`, `lms_verify`), and runs the SHA-256 and SHA-3 self-tests first.
   Each ML-KEM KAT calls its implementation's `keygen`, `encaps` and `decaps`
   internals (FIPS 203, Algorithms 16 to 18), which every public entry point reaches after its
   gate, and runs the SHA-3 self-test first. Each ML-DSA KAT likewise calls its implementation's
   key generation, `sign_internal` and `verify_internal` (FIPS 204, Algorithms 6 to 8) through
   the key types' functions below the gates, after the SHA-3 self-test. The KAT needs no
   internals made public.
3. **The gate admits `Passed` only.** Not `NotRun`, not `Running` (so no thread can use an
   algorithm while its first KAT is running), not `Failed`.
4. **The self-test runs on first use, or at power-on.** A gate that finds its algorithm's
   self-test `NotRun` runs it there and then; one that finds it `Running` waits for that run
   (`SelfTestStatusCell::run` already makes a concurrent caller wait and take the result). Either
   then admits or refuses on the result, so decision 3 still holds. An application that wants
   every self-test run up front, and a failure seen before anything else happens, calls
   `power_on_self_tests()` first thing in `main`. One that starts often and uses few algorithms
   each time calls `pre_operational_self_tests()` there instead, which runs only what must pass
   before the module offers any service: the software integrity test and the module integrity
   check, where the build has them, behind the SHA-512 and HMAC CASTs their HMAC-SHA-512 needs
   (ISO/IEC 19790 7.10.1 [10.20]). Every other CAST is a conditional self-test, due "prior to
   the first operational use of the cryptographic algorithm" (7.10.3.2 [10.27], quoted in IG
   10.3.A), which is where its gate runs it. The two CLIs do this: a `bc-rust` or `bc-rust-fips`
   built without either `cfg` runs no self-test at startup, and one that fails a CAST at the
   first use of its algorithm stops there, with the exit status of a failed self-test. No
   pre-`main` constructor (it would need `unsafe` or an external crate). In a validated build
   one of the two calls is not optional: see decision 11. The lazy run is what keeps the `fips` feature additive: a
   build with it on, such as `--all-features` or a `cargo mutants` run, needs nothing to have
   run the self-tests first. The KAT keys (`KatAES128`, `KatTDES`) do not pass through the gate,
   so the run a gate starts cannot re-enter it.
5. **A failure stops every service of the module, keys that already exist included, for the
   life of the process.** The self-tested services stop at their own gates, scrypt at
   PBKDF2's. Those with no self-test (in `bouncycastle-digest`: SM3, RIPEMD, BLAKE2, BLAKE3, Argon2id, HMAC
   and the KDFs over them or over a foreign hash; in `bouncycastle-symmetric`: SM4, ARIA, Camellia,
   two-key Triple-DES, ChaCha20, Poly1305, ChaCha20-Poly1305, TSS1, the SP 800-108 KDFs over
   an HMAC of those, and the
   block cipher modes and the stream cipher over a foreign permutation or keystream; in
   `bouncycastle-ec`: X25519, X448, SM2, ECDSA over SM3 or RIPEMD-160, ECC CDH on
   secp256k1 and the SM2 curve, the DHKEM, and the key generation and scalar multiplications of
   `Curve` and `hazmat`) pass a module-wide gate, `bouncycastle_digest::integrity::module_gate`,
   which refuses in the error state and, in a program built with the integrity `cfg`, until the
   software integrity test has passed (AS03.07 has no exception for a non-approved service). A
   mode over a foreign permutation is the module's code, so it stops as one over AES does,
   though that permutation has no check: each mode asks `BlockPermutation::assert_operational`
   where it makes a worker and at each step that takes in or gives out data, and the provided
   body of that hook (and of `KeyStream::assert_operational`) is the error-state check. The
   caller's permutation itself is not a service of the module and runs as before.
   `bouncycastle-pqc`'s
   FrodoKEM, and `bouncycastle-modexp`'s RSA but for its signatures, key generation, key
   validation, OAEP and RSASVE, pass the module-wide gate (Scope), and so does everything
   `bouncycastle-hybrid` offers, ahead of the gates of what it is built from; its X25519MLKEM768 waits
   for ML-KEM's self-test besides. What else has no gate produces no
   cryptographic output; the crate docs list it.
6. **A `fips` cargo feature** for the self-tests and gates, not a build-wide `--cfg`, because
   it is additive. The two switches that are not additive, the integrity test and the validated-HMAC
   check, are `cfg`s (decision 8).
7. **The software integrity test is one more lazy self-test, in `bouncycastle-digest`**
   (`integrity`), so that it runs before the first service whether or not the application
   powers on. It needs HMAC-SHA-512, which must pass its own CAST first
   (ISO/IEC 19790 7.10.1 [10.20], quoted in IG 10.2.A), and every other self-test is gated on it,
   so it has to sit below every crate but above SHA-2 and HMAC: that is `bouncycastle-digest`.
   Its HMAC runs over the ungated `KatSHA512`. The SHA-1, SHA-2 and HMAC gates check it after
   their own status; every other `self_test()` checks it first, except in the error state, so
   that the error state names the algorithm that failed. The power-on order is SHA-1, SHA-256,
   SHA-512, HMAC, software integrity, then the rest: the SHA-1 CAST needs nothing of the
   integrity test and the integrity test nothing of SHA-1, so the CAST can run first, and it is
   the SHA-1 gate, not the CAST, that waits for the integrity test. The ELF reader, which needs `unsafe` to read the
   program's own loaded segments, is a crate of its own below `bouncycastle-digest`,
   `bouncycastle-fips-image`, with `#![deny(unsafe_code)]` and the `unsafe` allowed item by item
   in its `program` module. It is one of three boundary crates with `unsafe` code; the others are
   `bouncycastle-utils`, in its `ct` and `secret` modules, and `bouncycastle-symmetric`, in the
   `intrinsics` and `cpu` modules of each back end of its private `asm` module
   (crypto/symmetric/UNSAFE.md has its rules); every other module of those two forbids it.
8. **The integrity test is switched on by `--cfg bouncycastle_fips_integrity`, not a feature.**
   A program built with it refuses every gated service, self-tested or not, until the
   post-link step (`examples/install_integrity_hmac.rs`) has written its value into the slot; a feature would be turned on by
   `--all-features`, `cargo test --workspace` and `cargo mutants`, whose test binaries are never
   installed. `--cfg bouncycastle_fips_validated` (the module HMAC must equal the published
   constant) is a `cfg` for the same reason. It needs the first one too, and does not compile
   without it: a validated module must verify its software before it offers a service (10.17),
   and the module HMAC is of the table of source HMACs, not of the code that runs.
9. **The module boundary is the family crates, whole**: the
   normal-dependency closure of this crate, `bouncycastle-core`, `-digest`, `-ec`,
   `-fips-image`, `-hybrid`, `-modexp`, `-pqc`, `-rng`, `-symmetric` and `-utils`, plus the crates.io crates they pull in
   (`getrandom` and what it needs), pinned with `=`, and this crate itself. `bouncycastle-pqc`
   is in it for SLH-DSA, LMS and HSS verification, ML-KEM and ML-DSA, `bouncycastle-modexp` for RSA, and
   `bouncycastle-hybrid` for X25519MLKEM768 (Scope). The AES and GHASH kernels on the CPU's
   instructions are `bouncycastle-symmetric`'s private `asm` module, under its `asm` feature:
   that crate's row hashes them in every build, and they are in the program when the feature is
   on, which the toolchain record's `crate_features` show. A crate comes in whole or not at
   all, so `bouncycastle-hybrid` brings Composite ML-DSA and HPKE with X25519MLKEM768, and needs
   `bouncycastle-modexp`, for the composites' RSA components, in the boundary before it. None
   of the three is an approved algorithm; X25519MLKEM768 is allowed (Scope). To keep two of them outside, X25519MLKEM768 would have
   to be in a crate of its own. Each family crate's `links` key and
   `build.rs` hand its source directory and enabled features to this crate's `build.rs`, which
   builds the module table from them and from this crate's own directory
   (`bouncycastle-fips-build`). This crate's row covers `Cargo.toml`, `build.rs` and every
   `.rs` file under `src/`: its self-test list, `approved.rs` and `module_table.rs`. The one
   file compiled into the module that no row covers is `expected_module_hmac.hex`, beside
   `bouncycastle-digest`'s `Cargo.toml`, the published value the table gives (decision 11 says
   why it is there). It is 128 hex digits, not Rust, read as text by that crate's
   `src/integrity.rs` and by this crate's `build.rs`, so nothing in it can be code, and a
   changed value can only make the comparison fail. Both implementations of the pin name that
   file, and both refuse any file under this crate's `src/` that they would not hash, where in
   the other crates such a file (an editor's swap file, say) is ignored. The table is compiled
   in too, from the file
   `build.rs` writes in `OUT_DIR` (`module_table.rs` includes it), and
   `bouncycastle-fips-build`, which makes it, has no row: a row a crate computes for itself
   shows nothing, and a build-dependency hands the build script no directory to hash. It is
   build tooling outside the pin, trusted as rustc and cargo are. The algorithms share family crates, and
   splitting the approved code out of them would be a refactor of the whole library.
10. **The goal is a FIPS 140-3 validation at Security Level 1**, so a restart or
    `run_self_tests()` is an acceptable periodic self-test (IG 10.3.E) and no error log is needed.
11. **A validated build needs a start-up call.** The module integrity check is a pre-operational
    self-test, so no service may come before it (AS03.07). It cannot be one more lazy self-test
    as the software integrity test is (decision 7): the table is this crate's, since it holds a
    row for every crate of the module, and the gates are in the crates below. So with `--cfg
    bouncycastle_fips_validated` every gate refuses until `power_on_self_tests()`,
    `pre_operational_self_tests()` or `run_self_tests()` has run the check: an error with
    `NotRun`, or a panic that names the call. Refusing is not failing: the error state is not
    entered, and the call still starts the module. The check's status and its comparison are in
    `bouncycastle_digest::integrity`, inside `require_passed`, which every gate already calls
    for the software integrity test, so no gate can wait for one and miss the other. The price
    is one public function there (`module_integrity_self_test`) that takes the table from its
    caller. It takes nothing else: the published constant is compiled into `bouncycastle-digest`
    (`expected_module_hmac.hex` is beside its `Cargo.toml`), so the only rows that pass are
    those that give the published module HMAC. They need not be the program's own table: other
    code that passes the check with such rows has the services from then until the start-up
    call, which runs the check over the embedded table whatever has passed, and stops the
    module if that table gives another value. With any other rows the call stops the module.
    The alternatives were to keep first use
    working and call the check an extra one, which leaves a self-test the module claims that a
    program can skip, and to have a gate reach the check through a symbol resolved at link time,
    which needs `unsafe` here.

**What the design costs.**

* Each family crate has a `links` key (decision 9), whether or not `fips` is on, so a build
  graph can hold only one copy of each: not two semver-incompatible versions, and not one
  version from two sources (crates.io and a path or git dependency). Every user compiles a
  small build script for each. Neither can be made to depend on the `fips` feature: `links`
  and `build` are keys of `[package]`, for which Cargo has no conditional form, and a feature
  enables only "other features or optional dependencies" (the Cargo reference, "The
  `[features]` section"). It is the one cost to a user who never turns `fips` on.
* A graph that contains `bouncycastle-fips`, even as an optional dependency that is off, holds
  `libc`, `cfg-if`, `getrandom` and `r-efi` at one exact version each (the `=` requirements in
  `Cargo.toml`; `EXTERNAL_CRATES.md`). Once another crate in it needs a newer one, typically a
  later `libc` 0.2.x, the graph stops resolving, and Cargo names `bouncycastle-fips`'s
  requirement. The application then holds that crate at a version that accepts the pin, or
  waits for a module release that moves the pin, which is a new module HMAC.
* A program built with `--cfg bouncycastle_fips_integrity` reads and HMACs its whole file at
  the first use of the module, debug information included, so its start costs HMAC-SHA-512
  over the file's length. An unoptimised `bc-rust-fips` with debug information is 50 MB, five
  times the bytes of its read-only segments, and takes about 1.5 s to start on the development
  machine. Such a program also links `std` and needs `/proc` (Scope, the software integrity
  test). Without the cfg nothing changes.

## The gate and the error state

* `bouncycastle_core::fips::SelfTestStatusCell` is the one state machine: `NotRun`, `Running`,
  `Passed`, `Failed`. Only `run(kat)` can store `Passed`, and only when the KAT returns `true`. A
  KAT that panics is recorded as a failure. Concurrent runs wait for the one in progress and
  report its result. A re-run of a CAST reads `Passed` while it runs, so services stay available
  (IG 10.3.E Resolution 5). A re-run of the software integrity test
  (`bouncycastle_digest::integrity::self_test`, a cell made with `new_pre_operational`) reads
  `Running`, and every gate waits for it (AS03.07): the gate of a self-tested algorithm passes
  the module-wide gate once its own self-test has passed. An object made before the re-run began
  carries on.
* The module error state is a one-way latch in `bouncycastle-core`: `enter_error_state(cause)`
  sets it, nothing clears it, and every cell reads `Failed` once it is set. One algorithm's
  failure therefore stops every self-tested algorithm at once, and those with no self-test at
  the module-wide gate (decision 5), which reads the same latch.
* **New keys** go through the gate in the key expansion (`KeyExpansion::new` of the AES and
  three-key TDEA permutations), which every key of every mode goes through. It runs the self-test
  if it has not run, and refuses with `SymmetricCipherError::SelfTestNotPassed(status)` unless it
  has passed. HMAC's gate is in `HMACKey::checked_in_own_frame`, behind every key constructor,
  HKDF's extract and PBKDF2, and refuses with `MACError::SelfTestNotPassed(status)`; `generate`
  and `HMACKey::keygen_from_rng` (`RNGError::SelfTestNotPassed`) ask it before they draw. The
  KMAC and KMACXOF key constructors refuse with `MACError::SelfTestNotPassed` on the SHA-3
  self-test, and `AsconAEAD128Key::from_key_material` with
  `SymmetricCipherError::SelfTestNotPassed` on the Ascon-AEAD128 one.
* **New EC key pairs, signers, verifiers and agreements** go through the gate in
  `bouncycastle-ec`: key generation (`generate`, `generate_out`), `pub_key`, ECDSA's
  `create_signer`, `create_signer_deterministic` and `create_verifier`, and ECC CDH's
  `create_agreement`s, refusing with `SignatureError::SelfTestNotPassed(status)` or
  `KeyAgreementError::SelfTestNotPassed(status)`. ECDSA's signer and verifier gates are keyed on
  the curve and the hash (`Curve::FIPS_ECDSA` with `HMACParams::FIPS_GATED`), so signing and
  verifying over SM3 or RIPEMD-160 pass the module-wide gate instead; its key generation and `pub_key` on the curve
  alone, since neither uses the hash and `with_hash` can re-pair the key with an approved one.
  ECC CDH's are keyed on `Curve::FIPS_ECC_CDH`, and on secp256k1 and the SM2
  curve it passes the module-wide gate. The DHKEM over P-256, P-384 and P-521 runs ECC CDH and goes through its gate too:
  `create_encapsulator`, `create_decapsulator`, the `DHKEM` functions and `DHKEMParams::dh_into`
  refuse (`KEMError::SelfTestNotPassed`, or `KeyAgreementError` for `dh_into`), the `DHKEM` functions
  with the KDF's refusal too, and
  `DHKEMParams::pk`, which returns no `Result`, panics. Decoding keys is not gated. Encoding a
  private key (`encode`, `encode_out`) passes the module-wide gate, on every curve and whatever
  the hash, and panics if it refuses: in the error state, and, in a program built with
  `--cfg bouncycastle_fips_integrity`, unless the software integrity test has passed (it runs
  the test if nothing has). It does not wait for the ECDSA or ECC CDH self-test, as decoding
  the key did not. A plaintext private key is data output (AS03.07, quoted in the crate docs).
* **Ed25519 and Ed25519ph** go through one gate, on Ed25519's self-test, in `ed25519/keys.rs`,
  and **Ed448 and Ed448ph** through one on Ed448's, in `ed448/keys.rs`: key generation,
  `pub_key`, `keypair_consistency_check`, the one-shots, `create_verifier_for`,
  `create_signer_deterministic` and `create_verifier` refuse with
  `SignatureError::SelfTestNotPassed(status)`, and the decoding of a private key, which hashes
  it and computes the public key, with a `KeyDecodingError`. A private key's `encode` passes the
  module-wide gate, as ECDSA's does.
* **The rest of `bouncycastle-ec`** passes the module-wide gate in the same shape, through the
  crate's `service_gate`: what makes a key, a worker or an output and returns a `Result`
  refuses first (`SignatureError`, `KeyAgreementError`, `KEMError`, `PublicKeyEncryptionError`
  or `RNGError::SelfTestNotPassed`; decoding an X25519, X448 or SM2 signing
  private key, which computes the public key, with a `KeyDecodingError`); `pub_key`, a step of an existing worker
  and the `hazmat` and `Curve` multipliers, which return no such `Result`, panic. A private
  key's `encode` and `encode_out`, on every key type of the crate, pass the whole module-wide
  gate, the integrity test included, and not the error-state check alone, and panic if it
  refuses. `Debug` of a
  private key runs in the error state: it shows a fold of the public key the key holds or
  derives by an ungated route, and no hash.
* **Every generated EC key pair passes a pair-wise consistency test** (IG 10.3.A Additional
  Comment 1) in `keygen_out`, under both `generate` and `generate_out`, before it is returned:
  ECDSA signs deterministically and verifies, Ed25519 and Ed448 sign and verify, ECC CDH
  recomputes `dG` with the variable-base multiplier (SP 800-56A Rev. 3 Section 5.6.2.1.4, method b). A failure zeroizes the pair,
  returns `ConsistencyCheckFailed` and enters the error state, as a failed CAST does. The public
  key `generate` returns is the one tested. ECDSA's test is keyed on the curve alone, so a pair
  generated over SM3 or RIPEMD-160, which `with_hash` can re-pair with an approved hash, passes
  it too; and the DHKEM's key pairs on P-256, P-384 and P-521, the ephemeral pair of each
  encapsulation and a pair from `derive_key_pair`, pass ECC CDH's, since they are ECC CDH key
  pairs.
* **Every generated RSA key pair passes one too**, in `keygen_from_rng`, which every route and both
  key types go through: an RSASSA-PKCS1-v1_5 signature with SHA-256, at the size of the key, that
  must verify. One test serves a signature pair and a key-establishment pair (Additional Comment 1,
  footnote 1; SP 800-56B Rev. 2 Section 6.4.1.1 step 2; the crate docs quote both), so the
  generator need not know what the pair is for. A failure zeroizes the private key, returns
  `ConsistencyCheckFailed` and enters the error state, naming RSA. It costs one private-key operation
  and two public ones, little beside the search for the primes. A key made from its numbers
  or decoded is not tested: AS10.35 asks for no PCT of an imported key (Additional Comment 1).
* **New derivations** of the KDFs go through the gate first: the one-step and X9.63 KDFs' in
  `derive_keys_out`, under every `KDF` method, and HKDF's in every entry point (`with_salt`, the
  `KDF` derivations, `extract_and_expand_out`, `expand_out`, and the extract, whose error is a
  `MACError`), and PBKDF2's in each (`derive_key_out`, `hazmat::pbkdf2_into` and
  `hazmat::derive_key_allow_weak_out`). They refuse with `KDFError::SelfTestNotPassed(status)`, the extract with
  `MACError::SelfTestNotPassed(status)`, and leave the output buffer zeroized. Each gate is
  keyed on a trait flag (`HMACParams::FIPS_GATED` for HKDF and PBKDF2), so HKDF or PBKDF2 over SM3
  or RIPEMD-160 passes the module-wide gate instead. scrypt asks PBKDF2's gate before it
  allocates or derives. The SP 800-108 KDFs ask theirs in `check_request`, which every iterated
  mode calls before anything else, keyed on a constant of the sealed PRF trait
  (`PRFInternal::FIPS_GATED`, HMAC's flag for an HMAC); the PRF's gate follows when it is keyed.
* **New hashes** go through the gate in `SHA1::new`, `SHA256Internal::new` and
  `SHA512Internal::new` (so
  `Default`, the one-shots and every construction over a hash) and `from_suspended`; SHA-3's in
  `KeccakInternal::new` and `deserialize_sha3_family_state`, where every SHA-3, SHAKE and SP
  800-185 object is made or resumed; the Ascon hashes' and XOFs' in `Sponge::from_state` and
  `Sponge::admit_resumed`; Hash_DRBG's, HMAC_DRBG's and CTR_DRBG's in `new_uninitialized`, which
  `new_from_os`, `Default` and `ReseedingDRBG::new` call. Those return no `Result` that can carry a
  self-test error, so the gate **panics** where a key constructor would return an error. A later
  CAST whose service has an infallible constructor does the same.
* **Existing keys and workers** panic: every block call checks the error state, and the modes
  call `BlockPermutation::assert_operational` before releasing output that takes no new block
  (buffered CTR, OFB, CFB or CCM keystream, a GCM or GMAC tag). A SHA-1 or SHA-2 hash checks it on every
  update, final and suspend; an HMAC worker before it takes data and before it finishes a tag;
  a SHA-3 or Ascon sponge before every absorb, squeeze and suspend; an Ascon-AEAD128 worker
  before it takes associated data or message data and before it computes a tag; a Hash_DRBG,
  HMAC_DRBG or CTR_DRBG in `instantiate`, `reseed` and `generate_out`, the last under every
  output method, before it hashes or encrypts anything; an ECDSA,
  Ed25519 or Ed448 signer or verifier on every update and final, and an ECC CDH
  agreement before it computes `Z`, leaving the output buffer zeroized. A
  panic is the only refusal those calls can give, since they return no `Result`. An LMS or HSS
  verifier panics on an update and returns the error from its final, which has one. A KDF holds no
  key or worker between calls, so every derivation goes through its gate; a streaming HKDF
  extract in progress stops at its next update or final, over any hash.
* The feature is build-wide (Cargo unifies features), so `cargo test --workspace`, which builds
  this crate, runs every SHA-1, SHA-2, HMAC, SHA-3, KDF, AES, TDES, Ascon, Hash_DRBG, HMAC_DRBG, CTR_DRBG, ECDSA,
  Ed25519, Ed448, ECC CDH, SLH-DSA, LMS, ML-KEM and ML-DSA test -- and every test of a crate built on
  them, every test that draws from a Hash_DRBG included -- with the gates on. That
  works because
  the first use runs the self-test. The build job of `rust-build.yml`, in `.github/workflows/` and `.gitea/workflows/` alike, also runs
  `cargo test -p bouncycastle-digest`, `-p bouncycastle-symmetric`, `-p bouncycastle-rng` and
  `-p bouncycastle-ec` to test those crates without the feature (`bouncycastle-pqc`,
  `bouncycastle-modexp` and `bouncycastle-hybrid` are, by `rust-test.yml`'s optimised `-p` runs), `approved_tests` and the doctests with
  `approved-only`, `cargo test -p cli --features fips` and again with `fips-failure-hook`, the
  tests that pass with `--cfg bouncycastle_fips_integrity` (`bouncycastle-fips-image`'s, the two
  `integrity_*unwritten_slot_tests`, `bouncycastle-digest`'s `integrity_fips_sha1_gate_tests`,
  `integrity_fips_sha3_gate_tests` and `integrity_fips_concatkdf_gate_tests`, and
  the `integrity_fips_module_gate_tests` of `bouncycastle-digest`, `bouncycastle-symmetric` and
  `bouncycastle-ec`, `bouncycastle-symmetric`'s `integrity_fips_foreign_cipher_tests`,
  `bouncycastle-ec`'s `integrity_fips_encode_gate_tests`, `bouncycastle-modexp`'s
  `rsa_integrity_fips_module_gate_tests` and `rsa_integrity_fips_encode_gate_tests`,
  `bouncycastle-hybrid`'s two of those names without the `rsa_`,
  `bouncycastle-rng`'s `hmac_drbg_integrity_fips_gate_tests` and
  `ctr_drbg_integrity_fips_gate_tests`, and `bouncycastle-pqc`'s
  `slhdsa_`, `lms_`, `mlkem_`, `mlkem_lowmemory_`, `mldsa_`, `mldsa_lowmemory_` and
  `frodokem_integrity_fips_gate_tests`), the
  `*corrupt_kat_tests` with each value of
  `--cfg bouncycastle_fips_corrupt_kat`, and a build with `--cfg bouncycastle_fips_integrity` and
  `--cfg bouncycastle_fips_validated`. Until a version is frozen, the
  checked-in `expected_module_hmac.hex` holds 128 zeros and not a module HMAC: that step
  computes the module HMAC of its checkout with `dev_scripts/fips_module_hmac.py`, prints it, writes it over its own copy of
  that file (`--write-expected`), and then runs `validated_build_tests -- --ignored`, which
  builds a program with both `cfg`s (`tests/consumers/validated`), installs its value, and runs
  it: first use without a start-up call, each start-up call, several threads, an empty slot, a
  wrong module HMAC and a changed table, and the check called by the program itself over wrong
  rows, no rows and its own. It also checks that the second `cfg` alone does not build. The
  same step runs this crate's unit tests and `integrity_unwritten_slot_tests` with both `cfg`s,
  and the `msrv` job runs `validated_build_tests` under the `rust-version`.

## Porting a CAST

The pattern every CAST follows:

1. **Core.** Add the algorithm to `SelfTestedAlgorithm` (its variant, its place in `ALL`, which
   is the run order, `index` and `name`), and a `SelfTestNotPassed(SelfTestStatus)` variant,
   behind `#[cfg(feature = "fips")]`, to the error its service's constructor returns, if that
   error lacks one. An algorithm built on another self-tested one goes after it in `ALL`.
2. **The algorithm crate.** A `fips` feature (`["bouncycastle-core/fips"]`) if the crate has
   none, and a private `self_test.rs` beside the algorithm holding the `static`
   `SelfTestStatusCell`, the vectors as constants with their source in the module docs, a
   `kat_matches(&Kat) -> bool`, the public `self_test()` and `self_test_status()`, and a
   `pub(crate)` gate. `self_test()` passes the vectors through `bouncycastle_core::fips::opaque`,
   and `kat_matches` reads them from its argument alone, so that the compiler cannot evaluate the
   test (the docs of `core::fips` say why). Copy `aes/self_test.rs` for a fallible constructor and `sha2/self_test.rs`
   for an infallible one; `ascon/self_test.rs` has both, for one crate module with two
   statuses.
3. **The gate** goes in the one place every service object is built, and an
   `assert_operational` in every call that produces output; the KAT reaches the algorithm
   through a private type, or an ungated constructor of a shared sponge, that skips both
   (decision 2). The gate of a generic construction (HMAC over any hash) is keyed on a trait
   flag, so non-approved instantiations stay ungated.
4. **This crate.** A `SELF_TESTS` entry, in `ALL` order, and the dependency with its `fips`
   feature; the crate docs' Requirements (IG quote) and Known-answer vectors table.
5. **Tests.** Unit tests in `self_test.rs` that never touch the status: the KAT passes, and a
   flipped bit in every vector byte fails it. Three integration binaries, `<alg>_fips_*`, one
   process each: first use and re-runs (`power_on`), the error state entered after a pass
   (`failure`), and before one (`failure_before_power_on`). The file of vectors goes in `SOURCES`
   of this crate's `release_known_answer_tests`, with how many it holds and which fields are
   expected answers, and the self-test in the program it builds
   (`tests/consumers/known-answers`): it looks for each vector in a release binary, inputs
   included, and changes it there. It reads a vector written as a list of bytes, a repeated byte
   or a byte string, a field of a constant, and stops on a constant written another way, and on a `0x` outside the vectors it read that is not the mask of a flipped bit. Then `cargo test -p <crate>
   --all-features`, and `cargo mutants` as below.
6. **Key pairs.** An algorithm that generates key pairs also runs a pair-wise consistency test
   in the one function every key generation goes through, and its last step (accept the pair,
   or zeroize it and enter the error state) is a crate-private function a unit test can hand a
   mismatched pair. That test enters the error state, so it re-runs the unit-test binary for an
   `#[ignore]`d child test (`ecdsa/self_test.rs`, `ed25519/self_test.rs`, `ed448/self_test.rs`, `eccdh/self_test.rs`,
   `rsa/self_test.rs`, `slhdsa/self_test.rs`, `mlkem/self_test.rs`, `mlkem_lowmemory/self_test.rs`,
   `mldsa/self_test.rs`, `mldsa_lowmemory/self_test.rs`).

## Mutation testing

How to run `cargo mutants` in this repository, and why `-f` needs a copy of the config without
`examine_globs`, is in CLAUDE.md, "Notes on testing". What is particular to the FIPS code:
`.cargo/mutants.toml` sets `all_features = true`, so the self-test code is built with `fips` on,
and since the gates run their self-tests on first use, every test passes in that build. The runs
that cover it:

```sh
C=$(mktemp -d)/mutants.toml
sed '/^examine_globs = \[/,/^\]/d' .cargo/mutants.toml > "$C"
M="cargo mutants --config $C"
# the AES and Triple-DES CASTs and gates: their unit tests and the fips integration binaries
$M -p bouncycastle-symmetric -f crypto/symmetric/src/aes/self_test.rs \
   -f crypto/symmetric/src/tdes/self_test.rs -- --lib --test 'aes_fips_*' --test 'tdes_fips_*'
# the SHA-1, SHA-2 and HMAC CASTs, and the gates in the hashes and the HMAC key and worker
$M -p bouncycastle-digest -f crypto/digest/src/sha1/self_test.rs \
   -f crypto/digest/src/sha2/self_test.rs -f crypto/digest/src/hmac/self_test.rs \
   -- --lib --test 'sha1_fips_*' --test 'sha2_fips_*' --test 'hmac_fips_*'
$M -p bouncycastle-digest -f crypto/digest/src/sha1/sha1.rs -f crypto/digest/src/sha2/sha256.rs \
   -f crypto/digest/src/sha2/sha512.rs -f crypto/digest/src/hmac/mod.rs \
   -F 'require_self_test_passed|assert_operational|checked_in_own_frame|new_ungated' \
   -- --lib --test 'sha1_fips_*' --test 'sha2_fips_*' --test 'hmac_*'
# the SHA-3 CAST, and the gates in the Keccak sponge, its constructors and the KMAC keys
$M -p bouncycastle-digest -f crypto/digest/src/sha3/self_test.rs -- --lib --test 'sha3_fips_*'
$M -p bouncycastle-digest -f crypto/digest/src/sha3/keccak.rs -f crypto/digest/src/sha3/kmac.rs \
   -f crypto/digest/src/sha3/sha3.rs -f crypto/digest/src/sha3/shake.rs \
   -F 'new_ungated|assert_operational|deserialize_sha3_family_state|from_key_material_with_customization|KMACXOFInternal<PARAMS>::new -> ' \
   -- --lib --test 'sha3_*'
# the Ascon CASTs, and the gates in the Ascon sponge, its constructors and the AEAD key and worker
$M -p bouncycastle-symmetric -f crypto/symmetric/src/ascon/self_test.rs -- --lib --test 'ascon_fips_*'
$M -p bouncycastle-symmetric -f crypto/symmetric/src/ascon/sponge.rs \
   -f crypto/symmetric/src/ascon/ascon_aead128.rs -f crypto/symmetric/src/ascon/ascon_hash256.rs \
   -f crypto/symmetric/src/ascon/ascon_cxof128.rs \
   -F 'from_state|from_parts|assert_operational|new_with|customized_with|from_key_words_ungated|from_key_material|new_ungated|with_customization|state_words' \
   -- --lib --test ascon --test 'ascon_*'
# the HKDF, one-step, X9.63 KDF and PBKDF2 CASTs, and HKDF's and PBKDF2's gates (the other two KDFs' gates are an
# inline `if` on a trait constant, which cargo-mutants does not mutate)
$M -p bouncycastle-digest -f crypto/digest/src/hkdf/self_test.rs \
   -f crypto/digest/src/concatkdf/self_test.rs -f crypto/digest/src/x963kdf/self_test.rs \
   -f crypto/digest/src/pbkdf2/self_test.rs \
   -- --lib --test 'hkdf_fips_*' --test 'concatkdf_fips_*' --test 'x963kdf_fips_*' --test 'pbkdf2_fips_*'
$M -p bouncycastle-digest -f crypto/digest/src/hkdf/mod.rs -F 'require_self_test_passed' \
   -- --lib --test 'hkdf_fips_*'
$M -p bouncycastle-digest -f crypto/digest/src/pbkdf2/mod.rs -F 'require_self_test_passed' \
   -- --lib --test 'pbkdf2_fips_*'
# the KBKDF CAST, and what a refusal by the PRF's gate becomes (the KDFs' gate is an inline `if` on a
# trait constant)
$M -p bouncycastle-symmetric -f crypto/symmetric/src/kbkdf/self_test.rs \
   -- --lib --test 'kbkdf_fips_*'
$M -p bouncycastle-symmetric -f crypto/symmetric/src/kbkdf/prf.rs \
   -F 'mac_key_refused|cipher_key_refused' \
   -- --lib --test 'kbkdf_fips_*'
# the Hash_DRBG CAST, and its constructor's gate
$M -p bouncycastle-rng -f crypto/rng/src/hash_drbg_self_test.rs -- --lib --test 'hash_drbg_fips_*'
$M -p bouncycastle-rng -f crypto/rng/src/hash_drbg80090a.rs -F 'new_uninitialized' \
   -- --lib --test 'hash_drbg_fips_*'
# the HMAC_DRBG CAST, and its constructor's gate
$M -p bouncycastle-rng -f crypto/rng/src/hmac_drbg_self_test.rs -- --lib --test 'hmac_drbg_fips_*'
$M -p bouncycastle-rng -f crypto/rng/src/hmac_drbg80090a.rs -F 'new_uninitialized' \
   -- --lib --test 'hmac_drbg_fips_*'
# the CTR_DRBG CAST, and its constructor's gate
$M -p bouncycastle-rng -f crypto/rng/src/ctr_drbg_self_test.rs -- --lib --test 'ctr_drbg_fips_*'
$M -p bouncycastle-rng -f crypto/rng/src/ctr_drbg80090a.rs -F 'new_uninitialized' \
   -- --lib --test 'ctr_drbg_fips_*'
# the ECDSA and ECC CDH CASTs and PCTs, and their gates in the keys, signers, verifiers and
# agreements
$M -p bouncycastle-ec -f crypto/ec/src/ecdsa/self_test.rs -f crypto/ec/src/eccdh/self_test.rs \
   -- --lib --test 'ecdsa_fips_*' --test 'eccdh_fips_*'
$M -p bouncycastle-ec -f crypto/ec/src/ecdsa/ecdsa.rs -f crypto/ec/src/ecdsa/keys.rs \
   -f crypto/ec/src/eccdh/eccdh.rs -f crypto/ec/src/eccdh/keys.rs \
   -F 'require_self_test_passed|assert_operational|accept_generated|keygen_out|pub_key|_ungated|signs_and_verifies|draw_out|agree_out' \
   -- --lib --test 'ecdsa_fips_*' --test 'eccdh_fips_*'
# the Ed25519 CAST and PCT, and its gates in the keys, signers and verifiers
$M -p bouncycastle-ec -f crypto/ec/src/ed/ed25519/self_test.rs -f crypto/ec/src/ed/ed25519/keys.rs \
   -- --lib --test 'ed25519_fips_*' --test ed_ed25519_tests --test ed_ed25519_key_tests
# the same of Ed448
$M -p bouncycastle-ec -f crypto/ec/src/ed/ed448/self_test.rs -f crypto/ec/src/ed/ed448/keys.rs \
   -- --lib --test 'ed448_fips_*' --test ed_ed448_tests --test ed_ed448_key_tests
# the SLH-DSA CAST and PCT, and its gates in key generation, the keys, signers and verifiers
$M -p bouncycastle-pqc -f crypto/pqc/src/slhdsa/self_test.rs -- --lib --test 'slhdsa_fips_*'
$M -p bouncycastle-pqc -f crypto/pqc/src/slhdsa/slhdsa.rs -f crypto/pqc/src/slhdsa/hash_slhdsa.rs \
   -f crypto/pqc/src/slhdsa/hazmat.rs -f crypto/pqc/src/slhdsa/slhdsa_keys.rs \
   -- --lib --test 'slhdsa_fips_*' --test slhdsa_slhdsa_tests --test slhdsa_hash_slhdsa_tests
# the LMS CAST, and its gate in the verification of LMS and HSS
$M -p bouncycastle-pqc -f crypto/pqc/src/lms/self_test.rs -f crypto/pqc/src/lms/lms.rs \
   -f crypto/pqc/src/lms/hss.rs -- --lib --test 'lms_*'
# the ML-KEM CASTs and PCTs, and the gates of the two implementations
$M -p bouncycastle-pqc -f crypto/pqc/src/mlkem/self_test.rs \
   -f crypto/pqc/src/mlkem_lowmemory/self_test.rs -f crypto/pqc/src/mlkem_common/self_test_gate.rs \
   -- --lib --test 'mlkem_fips_*' --test 'mlkem_lowmemory_fips_*'
$M -p bouncycastle-pqc -f crypto/pqc/src/mlkem/mlkem.rs -f crypto/pqc/src/mlkem/mlkem_keys.rs \
   -f crypto/pqc/src/mlkem/mlkem_kdf.rs -f crypto/pqc/src/mlkem_lowmemory/mlkem.rs \
   -f crypto/pqc/src/mlkem_lowmemory/mlkem_keys.rs -f crypto/pqc/src/mlkem_lowmemory/mlkem_kdf.rs \
   -- --lib --test 'mlkem_fips_*' --test 'mlkem_lowmemory_fips_*' --test mlkem_mlkem_tests \
   --test mlkem_lowmemory_mlkem_tests
# the ML-DSA CASTs and PCTs, and the gates of the two implementations
$M -p bouncycastle-pqc -f crypto/pqc/src/mldsa/self_test.rs \
   -f crypto/pqc/src/mldsa_lowmemory/self_test.rs -f crypto/pqc/src/mldsa_common/self_test_gate.rs \
   -- --lib --test 'mldsa_fips_*' --test 'mldsa_lowmemory_fips_*'
$M -p bouncycastle-pqc -f crypto/pqc/src/mldsa/mldsa.rs -f crypto/pqc/src/mldsa/mldsa_keys.rs \
   -f crypto/pqc/src/mldsa/hash_mldsa.rs -f crypto/pqc/src/mldsa/external_mu.rs \
   -f crypto/pqc/src/mldsa_lowmemory/mldsa.rs -f crypto/pqc/src/mldsa_lowmemory/mldsa_keys.rs \
   -f crypto/pqc/src/mldsa_lowmemory/hash_mldsa.rs \
   -- --lib --test 'mldsa_fips_*' --test 'mldsa_lowmemory_fips_*' --test mldsa_mldsa_tests \
   --test mldsa_lowmemory_mldsa_tests --test mldsa_hash_mldsa_tests \
   --test mldsa_lowmemory_hash_mldsa_tests --test mldsa_external_mu_tests
# FrodoKEM's module-wide gate, as both forms ask it
$M -p bouncycastle-pqc -f crypto/pqc/src/frodokem_common/service_gate.rs \
   -- --lib --test 'frodokem_fips_*'
# the RSA signature CAST, the PCT of RSA key generation, and RSA's gates, OAEP's and RSASVE's among them; the services that ask them are in the crate's other files
$M -p bouncycastle-modexp -f crypto/modexp/src/rsa/self_test.rs \
   -f crypto/modexp/src/rsa/service_gate.rs \
   -- --lib --test 'rsa_signature_fips_*' --test 'rsa_keygen_fips_*' \
   --test 'rsa_oaep_fips_*' --test 'rsa_rsasve_fips_*' --test 'rsa_module_gate_fips_*'
# the module-wide gate of X25519MLKEM768, Composite ML-DSA and HPKE, and the first's wait for
# ML-KEM's self-test; the services that ask them are in the crate's other files
$M -p bouncycastle-hybrid -f crypto/hybrid/src/service_gate.rs \
   -- --test 'module_gate_fips_*' --test 'x25519mlkem768_fips_*'
# the status cell and error state, under core's tests and this crate's
$M -p bouncycastle-core -f crypto/core/src/fips.rs \
   --test-package bouncycastle-core --test-package bouncycastle-fips
# this crate and its build-time helper; mutants of the manifest reader's loops make the build
# script loop forever, which only a build timeout reports (as a timeout: a kill)
$M -p bouncycastle-fips --build-timeout 300
$M -p bouncycastle-fips-build --build-timeout 300 \
   --test-package bouncycastle-fips --test-package bouncycastle-fips-build \
   --test-package bouncycastle-fips-tests
# the software integrity test, also with its cfg, where only the test that passes in a program
# whose slot is not written can run
$M -p bouncycastle-digest -f crypto/digest/src/integrity.rs \
   -- --lib --test 'integrity_*' --test 'sha2_fips_*' --test 'hmac_fips_*' --test 'module_gate_fips_*'
RUSTFLAGS='--cfg bouncycastle_fips_integrity' $M -p bouncycastle-digest \
   -f crypto/digest/src/integrity.rs \
   -- --test integrity_fips_unwritten_slot_tests --test integrity_fips_module_gate_tests \
   --test integrity_fips_sha1_gate_tests --test integrity_fips_sha3_gate_tests \
   --test integrity_fips_concatkdf_gate_tests
```

The unit tests in `self_test.rs` never touch the process-global status. They check the KAT
through `kat_matches` (`hash_kat_matches` and `aead_kat_matches` for Ascon) with a wrong answer
in every check, which kills the `&&`-to-`||` mutants. The status, gate and error-state scenarios
are in the `*_fips_*` integration binaries of each crate and in `crypto/fips/tests`, one process
each.

Reading the results:

* A timed-out mutant that replaces an ungated constructor with `Default::default()`, the gated
  one, makes a self-test wait on its own run: a kill.
* Code compiled only under `--cfg bouncycastle_fips_integrity` or
  `--cfg bouncycastle_fips_validated` shows as missed in a run without that `cfg`.
* A `!= Passed` turned into `== Passed`, where a KAT runs another algorithm's self-test before
  its own, changes only the order: the KAT's first use of that algorithm runs it through the
  gate anyway. Equivalent.

## Scope

* **SHA-1**: its own CAST (IG 10.3.A Resolution 2; the crate docs quote it). Every SHA-1 hash
  is gated on it, and so is whatever hashes with SHA-1, in the module or not: an ECDSA or RSA
  signature over it, MGF1 and the label hash of RSA-OAEP, PBKDF2 and the PKCS #12 KDF. SHA-1 is
  still a non-approved service; see below.
* **SHA-2**: a SHA-256 CAST, covering SHA-224, and a SHA-512 CAST, covering SHA-384, SHA-512 and
  every SHA-512/t (IG 10.3.A Resolution 2). Every SHA-2 hash is gated on its family's status.
* **HMAC**: one CAST, HMAC-SHA-512 (Resolution 4: over any one SHA-1, SHA-2 or SHA-3 hash). The
  HMAC over SHA-1 and over every SHA-2 and SHA-3 hash is gated on it. HMAC over SM3, RIPEMD-160
  or a hash from another crate is in the boundary as a non-approved service, behind the
  module-wide gate (decision 5). The hash under a gated HMAC is gated on its own CAST as well.
* **SHA-3**: one CAST, SHA3-256 and SHAKE128 (Resolution 3: one CAST of any FIPS 202 or SP
  800-185 function, where they share one Keccak-p implementation, as every user of SHA-3 in
  bc-rust does). It gates every SHA-3, SHAKE, cSHAKE, KMAC, TupleHash and ParallelHash object.
* **Ascon**: two CASTs (Resolution 17). Ascon-CXOF128 and Ascon-Hash256 under one status, which
  gates Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 (Note31: they share one sponge); and
  Ascon-AEAD128 encryption and decryption under another, which gates every Ascon-AEAD128 key. The
  AEAD vector is the Ascon designers' KAT with the full 128-bit tag (the ACVP sample file has none
  with byte-aligned data); encryption is compared on C and T, and decryption decrypts that C under
  the tag the encryption produced.
* **HKDF**: one CAST, HKDF-SHA-256 extract and expand (Resolution 8, the SP 800-56C two-step
  KDF; the auxiliary HMAC and hash need no CAST of their own for it). It gates the HKDF over
  every SHA-2 and SHA-3 hash, and lives beside HKDF in `bouncycastle-digest`. HKDF over SHA-1
  follows the SHA-1 and HMAC gates, and HKDF over SM3, RIPEMD-160 or a foreign hash the
  module-wide gate.
* **The one-step KDF**: one CAST, the concatenation KDF over SHA-512 (Resolution 8, the SP
  800-56C one-step KDF). It gates the KDF over every SHA-2 and SHA-3 hash.
* **The ANSI X9.63 KDF**: one CAST, over SHA-512 of a P-521-sized shared secret. It is a CVL, exempt from a CAST by Resolution
  9 except where the IG says otherwise; IG D.F Additional Comment 11 asks for one for a CVL KDF
  of an approved key agreement, which ECC CDH is. It gates the KDF over every SHA-2 hash.
* **PBKDF2**: one CAST, a Master Key derived with PBKDF2-HMAC-SHA256 (Resolution 8). It gates PBKDF2
  over every SHA-2 and SHA-3 hash, which the `approved` module names, and over SHA-1, which stays a
  non-approved service; over SM3, RIPEMD-160 or a foreign hash it is one too, behind the module-wide
  gate. The approved use is for storage only (IG D.N), under SP 800-132 Section 5.4, Option 1a: the
  Master Key is the caller's Data Protection Key. The salt, the iteration count and the key length
  are the caller's, and nothing enforces SP 800-132's figures for them. The password is the
  caller's too, and PBKDF2 and scrypt refuse one under 14 bytes, the module's own figure
  (`KeyMaterialError::SecurityStrength`), except through the `_allow_weak` functions of their
  `hazmat` modules, which derive the key of what exists, to decrypt or verify it, and are not
  approved for a key that protects
  (`bouncycastle_digest::pbkdf2`, "Using PBKDF2 in approved mode"). `pbkdf2::admit_password` is
  that rule alone, for a derivation outside the module: `bouncycastle-pkix` asks it before it
  computes either of its two password-based MACs that are not PBKDF2's, the iterated-hash MAC of
  RFC 4211 (`id-PasswordBasedMac`) and the MAC of a PKCS #12 file keyed by RFC 7292 Appendix B's
  KDF. Neither is an approved algorithm; under `fips` computing one asks the same 14 bytes, and
  verifying one, like decrypting under Appendix B's KDF, takes a password of any length. scrypt,
  whose first and last steps are PBKDF2-HMAC-SHA256, is approved as an augmentation of PBKDF2, not as an algorithm of its
  own: it waits for this CAST at the same gate, has no other, and is named by the `approved` module
  under PBKDF2's conditions, except that its PBKDF2 steps have an iteration count of 1 and its cost
  is `N`, `r` and `p` (`bouncycastle_digest::scrypt`, "Using scrypt in approved mode").
* **KBKDF** (SP 800-108r1): one CAST, Counter Mode over HMAC-SHA-256. Resolution 8 asks for one mode
  with one PRF, so it gates all three modes over HMAC with every SHA-2 and SHA-3 hash and over CMAC
  with AES, each of which then passes its PRF's own gate. Over HMAC-SHA-1 it is a non-approved
  service behind the same gate; over HMAC with SM3, RIPEMD-160 or a foreign hash, one behind the
  module-wide gate. The KDF Using KMAC waits for it too (GeneralNote4, quoted in the crate docs),
  and then for the SHA-3 CAST at KMAC's gate, which meets the KMAC requirements GeneralNote3 asks
  for "under the SP 800-185 section", Resolution 3. The `approved` module names the instantiations
  `bouncycastle-symmetric` has an alias for. The key-derivation key is the caller's, and nothing
  enforces that it is an approved key (IG D.M) of at least 112 bits
  (`bouncycastle_symmetric::kbkdf`, "Using these KDFs in approved mode").
* **Hash_DRBG**: one CAST, over SHA-256 (Resolution 6): instantiate, reseed and generate in one
  sweep, from a CAVP record; and a CAVP record with prediction resistance, through a
  `ReseedingDRBG`, which provides it by a reseed before each request (SP 800-90A Rev. 1 Sections
  11.3.2 to 11.3.4). It gates every Hash_DRBG, over SHA-256 and SHA-512.
* **HMAC_DRBG**: one CAST of its own, since Resolution 6 asks for "separate CASTs for each
  implemented DRBG algorithm": the same two over SHA-256, from CAVP records likewise. It gates
  every HMAC_DRBG, over SHA-256 and SHA-512. The `approved` module's `ApprovedDRBG` takes either
  mechanism, over either hash (SP 800-90A Rev. 1 Sections 10.1.1 and 10.1.2).
* **CTR_DRBG** (SP 800-90A Rev. 1 Section 10.2.1): one CAST of its own, for the same reason, of
  four CAVP records over AES-128: the same two with the derivation function and without.
  Resolution 6 does not name the two, but SP 800-90A Rev. 1 specifies them as separate processes,
  and Section 11.3.1 has testing "performed on all implemented DRBG mechanism functions". It
  gates every CTR_DRBG, over AES-128, AES-192 and AES-256. In a process whose `BC_AES_ENGINE`
  names no engine it can run, the constructors panic with that reason and run no self-test, as an
  AES key is refused without one. The `approved` module's `ApprovedDRBG` takes the types with the
  derivation function, over each key length. The types without it (`_NoDF`) are self-tested and
  gated as the others, but are not approved, and cannot be while the module is as it is:
  IG D.L Additional Requirement 2 has "An entropy source seeding the CTR_DRBG without a
  derivation function shall be located inside the TOEPP of the module" and "provide full entropy
  as evaluated by the CMVP and as reflected on the module's referenced ESV certificate(s)", and
  the module has no entropy source (Deferred).
* **ECDSA**: three CASTs on P-256 with SHA-256 (Resolution 10, Notes 9, 10, 16 and 17):
  signature generation with a fixed `k`, deterministic generation, and verification. The
  verification CAST also checks that a signature with a changed `s` is rejected, which
  Resolution 10 does not ask for: a verifier that accepted everything would otherwise pass. It
  gates ECDSA with SHA-1 or a SHA-2 or SHA-3 hash on all seven curves of `bouncycastle-ec`:
  P-256, P-384, P-521, and brainpoolP256r1/384r1/512r1 and secp256k1, which IG C.A and SP 800-186
  Appendix H allow for stated purposes (the `approved` module docs give them). With SHA-1 only
  verification is approved, as legacy use (SP 800-131A Rev. 2 Section 9). ECDSA over SM3 or
  RIPEMD-160 is in the boundary as a non-approved service, behind the module-wide gate.
* **Ed25519 and Ed448**: one status each over two CASTs, signature generation and verification
  (Resolution 10), on both curves (Note12); the verification CAST also checks that a signature
  over a changed message is rejected, beyond the IG, as ECDSA's does. Each gates the pure form
  and the pre-hash form, Ed25519ph or Ed448ph (Note11: one CAST covers both forms). The rejected
  signature is ACVP's "modify message" case and not its "modify s" one, whose `S` is not below
  the group order, so that it is refused before the verification equation is reached. FIPS 186-5
  approves EdDSA, and the `approved` module names all four forms and generates their keys from an
  approved DRBG; signing draws nothing. `bc-rust-fips` does not offer them yet
  (cli-fips/APPROVED_MODE.md).
* **ECC CDH**: one CAST, the primitive on P-256 (Resolution 11 and IG D.F: any one NIST curve).
  It gates ECC CDH on P-256, P-384, P-521 and the three Brainpool curves. **ECC CDH on
  secp256k1 is in the boundary as a non-approved service, behind the module-wide gate**: IG C.A 1.b allows that
  curve within ECDSA only. So is ECC CDH on the SM2 curve (`CurveSM2`), which SP 800-186 does
  not have.
* **RSA signatures**: one status over two CASTs, signature generation and verification (Resolution
  10), RSASSA-PKCS1-v1_5 at 2048 bits with SHA-256: one scheme covers both, and one size and hash
  the others (Note14), and this scheme has no salt to fix. The signature made is also verified under
  the public key of the key that made it, so `d` and the `e` that corresponds to it are both run
  (Note13). The verification CAST also checks that a signature over another message is rejected,
  beyond the IG. It gates **every** RSA signature: signers, verifiers, one-shots, the `*_from_hash`
  functions and PSS's encodings, of both schemes, every size and every hash, SM3, RIPEMD-160 and
  SHA-1 included. ECDSA sends the hashes that are not approved to the module-wide gate instead; here
  they wait for the self-test as well, which refuses no less and needs no list of exceptions that an
  approved pairing could fall into. **Passing the gate does not make a signature an approved one.**
  The approved ones are RSASSA-PKCS1-v1_5 and RSASSA-PSS over SHA-2 and SHA-3, and RSASSA-PSS over
  SHAKE128 and SHAKE256, at 2048, 3072, 4096 and 8192 bits (FIPS 186-5 Section 5; IG C.F: any size
  from 2048 bits); with SHA-1, and at 1024 and 1536 bits, only verification, as legacy use, and the
  library signs with neither. The `approved` module names the sizes, the RSASSA-PSS salt drawn from
  an approved DRBG, and leaves SHA-1 out. **A verifier's public key is validated** (FIPS 186-5
  Section 3.3, by SP 800-89 Section 5.3.3's plausibility tests, which `RSAPublicComponents`'s
  docs list): every constructor of a signature public key, at all six sizes, refuses a modulus
  with a prime factor below 1024, with no gate, and `validate` makes that test again and the
  Miller-Rabin one behind this self-test. **In the `approved` module verification is of an
  `ApprovedRSAPublicKey`**, which a received key becomes by that validation with an approved
  DRBG and which key generation returns; outside it the Miller-Rabin test is the caller's, as
  for a key-establishment key below. The exponent's range, the second of those tests, is not
  made (the Security Policy items below). After the gate, whatever makes a signer or a signature refuses
  a private key whose public exponent is not above 2^16 (FIPS 186-5 Section 5.4 (e)), with
  `KeyMaterialError::WeakKey`; the key is still made, decoded and encoded, and `e` is a `u64`, so
  below 2^256. **CAVP has no signature test at 8192 bits** (see the Security Policy items below).
  `bc-rust-fips` does not offer RSA yet (cli-fips/APPROVED_MODE.md).
* **RSA key generation** (FIPS 186-5 Appendix A.1.3) has no CAST, since IG 10.3.A asks for none. It
  waits for the RSA signature self-test, whose signing and verifying its pair-wise consistency test
  runs on every new pair. It is an approved service at 2048, 3072, 4096 and 8192 bits: the
  `approved` module draws it from an approved DRBG, for the signature keys (`ApprovedRSAKey`). The
  key-establishment keys come from the same generator under the same gate and test, and are named
  there with OAEP, below. It runs 25 Miller-Rabin rounds on each
  prime at every size, the second of the two choices IG C.F strongly recommends.
* **RSAES-OAEP** (SP 800-56B Rev. 2) has no CAST of its own: it waits for the RSA signature
  self-test. IG D.G allows that where the module uses the same code for the RSA primitive
  computations (the crate docs quote it), and it does: decryption and signing are both the size's `crt_exp`, encryption and
  verification both its `public_exp`. The gate is asked where an encapsulator or a decapsulator is
  made, and so by their one-shots, and by the transport and recovery of a key; the hash of the label
  and the one under MGF1 pass their own gates (IG 10.3.A GeneralNote3). It gates OAEP over SHA-1 too,
  which is not offered as approved; no hash from outside the module can be used (`OAEPHash` is
  sealed). It is an approved service over the SHA-2 hashes at 2048, 3072, 4096 and 8192 bits: the
  `approved` module draws the key and the seed from an approved DRBG (`rsa_oaep_encaps`,
  `rsa_oaep_transport`). SP 800-56B Section 6.4.1.1 has the owner of a pair obtain assurance of its
  validity before its first use, in three steps: generation, a pair-wise consistency test and a
  validation. The generator does two of them, so `RSAKEMPrivateKey::generate_validated`, which
  `ApprovedRSAKEMKey::generate_approved` is with an approved DRBG, also validates the new pair (Section
  6.4.1.4.3), with bases from the same RNG and under key generation's stack wipe; it is that
  key type's and not in the generator, which signature keys share and which FIPS 186-5 asks no such
  thing of.
  `validate_approved` is the same for a key from elsewhere, which nothing runs unasked. Validation
  waits for the RSA self-test too: IG D.F counts it in the shared secret computation of an approved
  key agreement scheme (the crate docs quote it), so it is not one of the non-approved services below.
  A received public key has its own partial validation (Section 6.4.2.2, by the plausibility tests
  of SP 800-89 Section 5.3.3, which `RSAKEMPublicKey`'s docs list). Every constructor of such a key
  makes the tests that take no RNG, with no gate; `validate` makes the small-factor test again and
  the Miller-Rabin one, and waits for the same self-test. **In the `approved` module the
  encapsulations take only an `ApprovedRSAKEMPublicKey`**, which a received key becomes by that
  validation with an approved DRBG. **Outside `approved` it is the caller's**:
  `bouncycastle-pkix`'s decoding of a `SubjectPublicKeyInfo` and its `RSA_OAEPKeyWrapper` use a key
  as the plain constructors make it, without the Miller-Rabin test. The `bc-rust` CLI's `rsa-oaep`
  and `rsasve` commands validate the public key they load, and its `rsa-*` commands the key
  they verify with. `bouncycastle-pkix`'s verifier providers use an RSA signature key as its
  decoding makes it, in the same way.
* **RSASVE**, raw and with HKDF (SP 800-56B Rev. 2 Section 7.2.1), has no CAST of its own either, and
  waits for the RSA signature self-test: IG D.F, Scenario 1, allows that for both parties of
  KAS1-basic where the module uses the same code for the RSA primitive computations, which are the
  `crt_exp` and `public_exp` above. The gate is asked where an encapsulator or a decapsulator is made,
  and so by their one-shots; HKDF passes its own at each derivation. **What is claimed is the shared
  secret computation**, KAS-IFC-SSC (path (1) of that scenario), and HKDF as a key-derivation
  method. It is not claimed as a key encapsulation mechanism, whatever its interface: IG D.S
  Additional Comment 7 keeps constructions from SP 800-56B schemes under key agreement. Nor is KAS1
  as a whole, whose key derivation takes a nonce from the party that decapsulates (Section 8.2.2):
  the module neither makes it nor asks for it, and an application that runs KAS1 puts it in HKDF's
  `info`. It is an approved service at 2048, 3072, 4096 and 8192 bits, raw and with HKDF over SHA-256,
  SHA-384 and SHA-512: the `approved` module draws the secret value from an approved DRBG
  (`rsasve_encaps`), for the key pairs of `ApprovedRSAKEMKey`. HKDF over SM3 or RIPEMD-160 with it
  passes the same RSA gate and is not named.
* **SLH-DSA**: one status over the three CASTs of Resolution 16, each on SLH-DSA-SHA2-128f and
  on SLH-DSA-SHAKE-128f (Note29: a SHA2 and a SHAKE set; Note30: the smallest set; the crate
  docs quote both), through FIPS 205's internal functions: key
  generation (Algorithm 18) compared on the whole private key, deterministic signature
  generation (Algorithm 19) compared on the SHA-256 of the signature (GeneralNote7), and
  verification (Algorithm 20) of that signature, which must be accepted, and, beyond the IG, of
  the same signature with one bit changed, which must not. It gates SLH-DSA and HashSLH-DSA
  (Notes 27 and 28: one implementation under both) on all twelve parameter sets, whatever the
  pre-hash: key generation, the key-pair check, every signer, verifier, signature and
  verification, and the `hazmat` internal functions. The 128f sets are a reading of Note30:
  the `f` sets have the lower XMSS trees (ℎ′ = 3 against 9) and the `s` sets the lower
  hypertree (𝑑 = 7 against 22); Note29's recommendation, not a requirement, of one `s` and one
  `f` self-test is not followed. Measured, the self-test is 0.1 s on the 128f pair and would be
  2 s on the 128s pair. Every generated pair passes the pair-wise consistency test Additional
  Comment 1 allows for FIPS 205, that the public and the private key share PK.seed, PK.root
  with it; a failure enters the
  error state and zeroizes both keys. Decoding a key computes nothing and is not gated; a
  private key's encoding passes the module-wide gate.
* **LMS and HSS signature verification (SP 800-208)**: one status over both, on two known
  answers of HSS (IG 10.3.A Resolution 5: "the HSS CASTs would cover the related LMS CAST
  requirements"; the crate docs quote the rest): two levels over SHA-256 and one over
  SHAKE256/256, of the lowest trees (Note5), each also rejected over a changed message, beyond
  the IG. With one level, the SHAKE256 answer verifies no signed key: the SHA-256 one is the test
  of HSS over LMS, and Note5 has a single parameter set suffice. The two are the CASTs the
  Resolution asks of SHA-256 and SHAKE256/256 as well, and SHA-256/192 and SHAKE256/192 need none
  beside them. The status gates the one-shot verification and the
  making of a verifier under an `LMSPublicKey` and an `HSSPublicKey`, on every parameter set. A
  verifier made before a failure stops at its next call. Decoding a key computes no hash and is
  not gated, nor is a key's encoding, copy, comparison or `Debug`. What a validation needs:
  * *LMS* has CAVP testing (ACVP `LMS / sigVer`). It needs a certificate: a vendor "shall
    rely on the CAVP tests to claim compliance to SP 800-208" (IG C.N, Additional Comment 5).
  * *HSS* has no CAVP testing, and can be vendor-affirmed over an LMS with its certificate (IG
    C.O), which is for the Security Policy and the laboratory to do (Deferred).
  * The module makes no key and no signature, which SP 800-208 Section 8.1 keeps for hardware
    modules, and has no private key type, so of Section 8 only 8.2 applies (IG C.N Resolution
    1). That asks for at least one LM-OTS parameter set of Section 4 and, for each one
    supported, at least one LMS set of Section 4 over the same hash function. The module takes
    every set of Section 4 and no other, and so meets it.
  The `approved` module names the two key types, `bc-rust-fips` verifies under them (`hss`, `lms`),
  and `bouncycastle-pkix` verifies HSS signatures in certificates and CMS.
* **ML-KEM**: two statuses, `pqc::mlkem`'s and `pqc::mlkem_lowmemory`'s, IG 10.3.A GeneralNote1
  asking that "different implementations ... of a single algorithm" be "self-tested separately":
  the two share the known answers and the gate's logic (`mlkem_common::self_test_kat`,
  `::self_test_gate`), and of the arithmetic under test the polynomial's
  (`mlkem_common::polynomial`: the NTT and its inverse, the base multiplication, the reductions,
  a polynomial's compression) and the codec's and samplers' (`mlkem_common::aux_functions`:
  ByteEncode and ByteDecode, `sample_ntt`, the centred binomial sampler). Each form's own are
  its keys, how it holds or regenerates the matrix and the vectors, the compression of 𝐮 and the
  order of the K-PKE steps. Each runs the three CASTs of Resolution 14 on ML-KEM-512, the
  smallest set and the quickest. Note22 asks for "at least one" set, and that is the reason one
  is tested, not that the others run the same code: ML-KEM-1024 has arms of its own, the
  compression to 𝑑ᵤ = 11 and 𝑑ᵥ = 5 bits, and ML-KEM-768 and -1024 sample with 𝜂₁ = 2, which the
  ML-KEM-512 answers do not reach. They run through FIPS 203's internal algorithms: key
  generation (Algorithm 16) compared on the whole decapsulation key, encapsulation (Algorithm
  17) on the ciphertext and the shared secret, and decapsulation (Algorithm 18) of a ciphertext
  made to the key and of one that is implicitly rejected (Note21). The values are compared
  whole, 7.4 kB of them in one `static` the two share, not by a hash (GeneralNote7 permits it;
  SHA-3 is the only hash ML-KEM needs tested, and a digest of the key would bring in SHA-256's
  CAST). The low-memory form holds a private key as its seed, so its decapsulation KAT reads
  s-hat out of the ACVP decapsulation key through a private key type of the self-test's own,
  over the same `decaps` internal a seed key uses, and then runs the seed key itself: the key
  made of the key-generation record's 𝑑 and 𝑧 decapsulates a ciphertext made to it and the
  rejected one, the ciphertext and the two answers computed with OpenSSL 3.5 (`self_test_kat`
  has the commands). Each form's encapsulation and decapsulation answers are
  checked through its expanded keys as well. Each gates its key generation, key-pair check,
  private-key decoding and encoding (a seed read out with them), the expanding of a private key,
  every encapsulator and decapsulator, encapsulation and decapsulation, with the HKDF pairing
  and `hazmat`; the standard form also the decoding of an expanded public key and the expanding
  of a public key into one, which run SampleNTT; the low-memory form also where a public key
  (`pk()`) or a FIPS 203 encoding is derived from a seed key. Decoding a public key computes
  the H(ek) the key then holds, so it passes the module-wide gate, after the SHA-3 self-test
  where that has not run and not ML-KEM's, and is refused by `from_bytes` with a
  `KeyDecodingError` and by `pk_decode` with `KEMError::SelfTestNotPassed(status)`. A public
  key's encoding, a key's copy, comparison and `Debug` (a fold of that hash, the identifier
  the private key shows; none is run), and a stored public key read back are not gated. Every
  key generation, from an RNG or from a seed, passes the
  pair-wise consistency test of Additional Comment 1 before the pair is returned: an
  encapsulation to the new key with a fixed public `m`, decapsulated and compared; a failure
  enters the error state and zeroizes both keys. It runs under key generation's stack wipe,
  which a `fips` build sizes for it. Decoding a private key, the checked import
  `keygen_from_seed_and_encoded` and `decaps_from_seed` run none: the first two take a key from
  outside the boundary, and the third is the "reconstitution" the comment exempts. `from_seed`
  and the low-memory `new` and `from_keymaterial` cannot tell a seed the module generated from
  one it was given, and test every time. A low-memory private key is its seed, so its
  `from_bytes` and `sk_decode` take the same 64 bytes: they are that form's import route, and
  run no test.
* **ML-DSA**: two statuses, `pqc::mldsa`'s and `pqc::mldsa_lowmemory`'s, under GeneralNote1 as
  ML-KEM's are. The two share the known answers and the gate's logic
  (`mldsa_common::self_test_kat`, `::self_test_gate`), and of the arithmetic under test the
  polynomial's (`mldsa_common::polynomial`), the samplers', the rounding's and the codec's
  (`mldsa_common::aux_functions`) and the message representative's (`::mu_builder`). Each
  form's own are its keys, its `sign_internal` and `verify_internal`, and how it holds or
  regenerates 𝐀̂ and the secret vectors. Each runs the three CASTs of Resolution 15 on
  ML-DSA-44 through FIPS 204's internal algorithms: key generation (Algorithm 6) compared on
  the whole private key and the public key, deterministic signature generation (Algorithm 7)
  on the signature, and verification (Algorithm 8) of that signature and of two that must be
  refused: it with one bit of 𝑐̃ changed, and one whose only fault is a 𝐳 out of range. The
  vector is the second ML-DSA-44 case of the list Note23 names: its signature takes five
  rounds of the rejection loop, one rejected by each of the checks on 𝐳, 𝐫0, 𝑐𝐭0 and the hint,
  which a unit test of each form counts in that form's own loop. The second and not the
  first, because its first round is rejected on 𝐳 alone: a signer without that check returns
  another signature, where on the first case it returns the same one. That
  round's candidate, encoded, is the signature with 𝐳 out of range, which no published vector
  supplies: a unit test of each form makes it again with the check on 𝐳 off and compares it,
  and OpenSSL 3.5 refuses it. ML-DSA-44 is the set whose loop has all four to take (on the
  other two the check on 𝑐𝐭0 cannot fail), and Note26 asks for "at least one" set; that is why one is tested, not that
  the others run the same code: ML-DSA-65 samples with 𝜂 = 4, and it and ML-DSA-87 have
  𝛾1 = 2^19, 𝛾2 = (𝑞 − 1)/32 and their own 𝜔 and vector lengths, which the ML-DSA-44 answers
  do not reach. The values are compared whole, 8.8 kB of them in one `static` the two share,
  not by a hash (GeneralNote7 permits it; SHA-3 is the only hash ML-DSA needs tested, and a
  digest of the signature would bring in SHA-256's CAST). The library's Algorithms 7 and 8
  take 𝜇 in place of 𝑀′ (the "modified version ... per the PQC FAQ" the Resolution names), so
  the KAT computes 𝜇 = H(𝑡𝑟 ‖ 𝑀′) itself; what builds 𝑀′ and 𝜇 for a caller (the context
  string and domain separator of Algorithms 2 to 5, `MuBuilder`, the pre-hash and its OID, the
  drawing of 𝑟𝑛𝑑) is therefore not in the CAST. The pair-wise consistency test runs
  `MuBuilder` with an empty context on every generated pair, and nothing else of those. The
  standard form's KAT signs and
  verifies twice, with keys decoded from the vector's encodings and with the expanded keys of
  the pair it generated; the low-memory form's generates the pair twice, by the constructor
  and into keys that exist. The standard form's decoded private key is also encoded again and
  compared, since 𝐬2 hardly enters a signature: the vector's is the same under most other
  values of it, and the same with 𝑐𝐬2 left out of line 21. What covers 𝐬2 is the
  key-generation comparison. Nor does the CAST reach the refusal of a signature
  that does not decode (a malformed hint, line 3 of Algorithm 8): neither refused signature
  is one. Each
  gates its key generation, key-pair check, private-key decoding and encoding (a seed read out
  with them), the deriving of a public key, every signer, verifier and message representative
  builder, every signature and verification, pure, pre-hash and over a 𝜇 from outside, and the
  drawing of 𝑟𝑛𝑑; the standard form also the expanding of a key and the signer over a key in a
  device, the low-memory form also the encoding of FIPS 204, Algorithm 24. Decoding a public
  key computes the `tr` the key then holds, so it passes the module-wide gate, after the SHA-3
  self-test where that has not run and not ML-DSA's, and is refused with a `KeyDecodingError`.
  A public key's encoding, a key's copy, comparison and `Debug` (a fold of that hash, the
  identifier the private key shows; none is run), the HashML-DSA views and `tr` read back, from
  either key, are not gated; `compute_tr` and a `MuBuilder` in progress are SHA-3's to stop.
  Decoding a private key is gated though it signs nothing: the standard form's runs the NTT on
  the secret vectors, and the low-memory form's is a key generation.
  Every key generation, from an RNG or from a seed, passes the pair-wise consistency test of
  Additional Comment 1 before the pair is returned: a deterministic signature of a fixed
  message by the new private key, verified by the new public key; a failure enters the error
  state and zeroizes both keys. Decoding a private key and the checked import
  `keygen_from_seed_and_encoded` run none: both take a key from outside the boundary.
  `from_seed` and the low-memory `new` and `from_keymaterial` cannot tell a seed the module
  generated from one it was given, and test every time, so a caller that reconstitutes a key
  from a stored seed through them pays a signature and a verification each time; the
  low-memory form's `from_bytes` takes the same 32 bytes as an import, with no test. ML-DSA
  has no stack wipes, with the feature or without it, so what the self-test and the pair-wise
  consistency test leave on the stack is what a signature already leaves there.
* **FrodoKEM is in the boundary as a non-approved service, behind the module-wide gate.**
  `bouncycastle-pqc` holds it beside SLH-DSA, LMS, ML-KEM and ML-DSA, so the source pin covers it.
  It is not a NIST algorithm and gets no CAST and no pair-wise consistency test. Both forms
  (`frodokem`, `frodokem_lowmemory`) ask the gate in key generation, the making of a worker,
  encapsulation, decapsulation, the decoding and expanding of a key, the seed key's `pk` and
  `pub_key`, which regenerate the public key, and a private key's `encode`, `encode_out`,
  `seed` and `encode_full_sk`. An operation that runs under a stack wipe asks below it; the
  one that asks above a wipe is `FrodoKEMPrivateKeyExpanded::from`, in `from` itself, before
  the copy of the key that has the wipe. Decoding
  a public key computes the 𝑝𝑘ℎ the key then holds, and asks the gate after the SHA-3
  self-test where that has not run. A public key's encoding, the standard key's `pk` and
  `pub_key`, which copy what it holds, and a key's copy, comparison and `Debug` (a fold of
  that hash, the identifier the private key shows) have no gate. It is not offered in approved mode.
* **The rest of RSA is in the boundary as non-approved services, behind the module-wide gate**:
  all that `bouncycastle-modexp` holds but the signatures, key generation, key validation, OAEP
  and RSASVE above. The gate
  is asked by the primality test called alone; by a private key's construction from its
  components or primes and its decoding, which compute the modulus, and by
  its private exponent's computation and check; by a private key's `encode` and `encode_out`; and by the two
  modular exponentiations of `rsa::modexp`. A signer, verifier or KEM worker made before a
  failure asks for the error state at each later step. Every RSA service, signatures included, that
  returns a `Result` refuses through it, with `SelfTestNotPassed` (a decoding with a `KeyDecodingError`),
  a worker's final step included; `encode`, `do_update`, `set_salt`, PSS's `emsa_verify` and the
  exponentiations panic. A hash or HKDF under RSA waits for its own self-test besides. A
  public key's construction and codec, a key's copy, comparison and `Debug` (a fold of the
  modulus), EMSA-PKCS1-v1_5's encoding of a hash and the arithmetic below an exponentiation
  have no gate. `--cfg bouncycastle_rsa_ct_harness`, the constant-time check's, exports the
  private-key engine below the gates, and a validated build refuses it.
* **X25519MLKEM768 is allowed, and not an approved algorithm: it rests on ML-KEM** (IG D.S,
  Scenario 2, quoted in the crate docs). ML-KEM-768 is approved, and X25519 is a "non-approved but
  allowed algorithm with no security claimed" inside the hybrid only; alone it stays a non-approved
  service. The IG's conditions, and how each is met:

  | IG D.S, Scenario 2 | here |
  |---|---|
  | "An approved ML-KEM" | `pqc::mlkem`'s ML-KEM-768, with its CASTs, its gates and its encapsulation key check (FIPS 203 Section 7.2) when a public key is decoded. A private key is generated and never decoded |
  | "One (or more) non-ML-KEM" | X25519, non-approved, "no security claimed" |
  | "An approved key combiner" | HKDF (SP 800-56C), gated on its own CAST. In TLS 1.3 the protocol's key schedule, which `bouncycastle-tls`, outside the boundary, builds over that HKDF |
  | "does not offer arbitrary hybrid scheme combinations" | one pair, with no type or value of the caller's to change it |
  | "controls ... the shared secret sequencing logic" | ML-KEM's secret then X25519's, concatenated before the caller sees either |
  | the non-approved half "NOT used for other purposes in the approved mode or offered as an independent approved service" | the `approved` module does not name X25519, and the hybrid's private key gives out neither half. `bouncycastle-ec`'s X25519 is there as a non-approved service, which nothing refuses at run time (Deferred) |

  Every service of it but the decoding of a public key waits for the self-test of `pqc::mlkem`, asked
  by the hybrid itself (`service_gate::admit_x25519mlkem768`) ahead of anything drawn and whichever
  half runs first, and run by the first use. ML-KEM's key generation runs its pair-wise consistency
  test. **The X25519 half has no CAST and no pair-wise consistency test, and the combination none of
  its own**: IG D.S requires neither. The `approved` module offers it from an approved DRBG
  (`AllowedHybridKEMKey`, `x25519mlkem768_encaps`); `bc-rust-fips` does not offer it. The secret is
  typed at 128 bits, X25519's strength, where the IG says "The claimed security strength of the
  hybrid scheme comes from the ML-KEM" (192 bits): the type says what holds if either half fails.
* **Composite ML-DSA and HPKE are in the boundary as non-approved services,
  behind the module-wide gate**: the rest of what `bouncycastle-hybrid` holds. Neither has a CAST of
  its own or is offered in the `approved` module or in `bc-rust-fips`, whatever its components.
  Nothing refuses either at run time: a build with `approved-only` still runs both, and refusing
  them in a module that runs approved-only is outstanding (Deferred). The
  gates of the three, X25519MLKEM768's too, are asked in the same places. The gate
  is asked first by key generation, by the decoding of a key, by a private key's `pub_key` and a
  composite one's `encode` and `encode_out`, by the making of an encapsulator, decapsulator,
  signer, verifier or pre-hasher, by every one-shot and the composite's forms over a digest, and
  by the four HPKE setups. The gates of ML-KEM, ML-DSA, Ed25519, Ed448, ECDSA, ECC CDH, RSA, HKDF
  and AES come after it, so each component still waits for its own CAST, and a component's key
  generation runs its pair-wise consistency test. A worker, and an HPKE context at each seal, open
  and export, asks for the error state at each later step. What returns a `Result` refuses with
  `SelfTestNotPassed` (a decoding with a `KeyDecodingError`, an HPKE setup inside its `KEMError` and
  a context inside its `AEADError`); a composite key's `encode`, the composites' `do_update`, a
  pre-hasher's `new` and HPKE's export panic. X25519MLKEM768 asks below its stack wipes, for its
  one-shots as for its workers. A public key's encoding, a key's copy, comparison and `Debug`,
  and HPKE's parameters and PSK have no gate.
* **The rest of `bouncycastle-ec` is in the boundary as non-approved services, behind the
  module-wide gate**: X25519 and X448 (not in SP 800-56A Rev. 3), SM2 (signature and encryption), the DHKEM
  (RFC 9180; on P-256, P-384 and P-521 it runs ECC CDH, through ECC CDH's gate and pair-wise
  consistency test, as above), and the key generation, `public_point` and scalar
  multiplications of the `Curve` trait and `hazmat`. The field, scalar and point arithmetic
  and the codecs under them have no gate: they are the parts those services are made of, and
  none is a key, a signature or a shared secret. That crate's docs list both.
* **SHA-1 and HMAC-SHA-1 are in the boundary as non-approved services, with a CAST and a
  gate.** Resolution 2 lists a SHA-1 CAST among the minimal requirements of any module that
  implements an SHS function, with no "if implemented" on it, so one runs, and SHA-1 is gated on
  it and HMAC-SHA-1 on it and on the HMAC CAST. That does not make them approved services:
  bc-rust offers SHA-1 for existing protocols only, the `approved` module and `bc-rust-fips` do
  not have it, and GeneralNote8 allows a CAST before an algorithm's first execution in the
  non-approved mode. The crate docs quote both.
* **The rest of `bouncycastle-digest` is in the boundary as non-approved services behind the
  module-wide gate**, with no CAST (decision 5 lists them).
* **AES**: AES-128-GCM encryption and decryption, AES-128-CBC decryption for the inverse
  cipher, AES-128-CTR, and the cipher on each number of blocks it takes in one call. Every AES
  key, in every mode and size, is gated.
* **AES, each implementation** (IG 10.3.A GeneralNote1, quoted in the crate docs: "each
  implementation of this algorithm shall be self-tested separately"; IG 2.3.C is the one on
  processor algorithm accelerators). The x86-64 engine's tiers (AES-NI, VAES, AVX-512) are taken as
  separate implementations: the CAST runs its answers once on each tier from AES-NI up to the
  one the process is on, since a wider tier calls the narrower kernels, under the one AES
  status. A process runs one engine, chosen once and lowered by the engine cap (`aes_engine`
  in the crate docs; `portable` is the configuration without acceleration); under a value of
  `BC_AES_ENGINE` the build cannot honour no AES key is made and a run of the CAST fails. With
  `fips`, a key on an engine named in its type (`AESInternal<P, Bitsliced<P>>`) is refused
  (`EngineNotSelfTested`) unless that is the engine the process runs: no other has been
  self-tested. The kernels (the `asm` module), the CPU proof they take, an engine's own
  methods, its round keys' and the hook that hands GCM and CTR the round keys are all private
  to `bouncycastle-symmetric`, so the compiler lets nothing outside that crate reach a kernel
  but through a key from a gated constructor: on a CPU with the instructions the bit-sliced
  AES is never run, and under the `portable` cap no kernel is. A GCM or GMAC key over another
  cipher (SM4, or one from outside the module) has no AES gate of its own, and its GHASH is the
  AES CAST's to test: it runs on the CPU's instructions only once that CAST has passed, which
  the first such key runs, and on portable code where it has not or the engine was refused
  (`aes_fips_ghash_gate_tests`).
  `aes_fips_self_test_kernels_tests` (symmetric, with `--cfg bouncycastle_asm_trace`, which a
  validated build refuses) counts the kernel calls of the CAST by tier; AArch64 has one tier
  and no such count.
* **Triple-DES: three-key TDEA only.** TDEA-CBC encryption and decryption, and TDEA-CMAC
  generation and verification. Every three-key key (`TDES3Key`, `BlockCipherKey<TDESInternal, _>`,
  CMAC, TKW) is gated. **Two-key TDEA (`TDES2Key`, `TDES2Internal`) is in the boundary as a
  non-approved service, with no self-test and behind the module-wide gate.** bc-rust offers it
  only for decryption, which SP 800-131A Rev 2 allows only as legacy use, and it is not offered
  as an approved service. The `tdes` module docs say so.
* **The software integrity test**: HMAC-SHA-512 over the running program's ELF file, whole,
  read through `/proc/self/exe`, excluding the 64-byte value in the slot (the slot's 16-byte
  magic is hashed),
  compared with the value the installer writes into the slot
  (bc-fips-tools-rust's `cargo bc-fips install <program>`, or this crate's example, `cargo
  run -p bouncycastle-fips --example install_integrity_hmac -- <program>`; both refuse a
  program without the test's marker, `bouncycastle_fips_image::TEST_MARKER`, and
  `cargo bc-fips build` does not set the `cfg`, which whoever builds gives; ISO/IEC 19790 7.10.2.2
  [10.17] and 7.4.3.4 [04.31], both quoted in the crate docs). It covers every byte of the program's file, not only the module's code, since
  inlining and LTO put module code inside the application's: the read-only segments, the
  segments the loader writes to (`.data`, `.got`, `.init_array`, `.dynamic`, and everything
  under RELRO such as `.data.rel.ro`, which holds every `static` with a pointer in it), and
  what is in no loaded segment (section headers, the symbol table, debug info). In the same
  pass each read-only `PT_LOAD` segment as the loader mapped it is compared with its bytes in
  the file, so the code that runs is the code that was hashed. What it does not cover: `.bss`,
  which has no bytes in the file; the writable segments as they are in memory, which the loader
  has relocated and the program written by the time the test runs; and the dynamic loader and
  the shared libraries the program loads, which are not in its file. It needs `std` and a
  mounted `/proc`: where `/proc/self/exe` cannot be opened, or names another file (a program
  started as an argument of the dynamic loader), the test fails and the module offers no
  service. Executables only: in a shared object (a `cdylib`, a JNI library, a Python extension,
  an Android app's library) the test cannot pass, the slot being the object's and the file read
  the host program's (see Deferred). Only with `--cfg bouncycastle_fips_integrity`; Linux and
  Android only.
* **The module source pin**: every build embeds the module table and module HMAC
  (`module_info()`), and with `--cfg bouncycastle_fips_validated` checks the module HMAC against
  the published constant, at build time and in `power_on_self_tests()` and
  `pre_operational_self_tests()` (`ModuleIntegrity`), one of which such a program must call
  before it uses the module (decision 11). A crate's row
  covers its own `Cargo.toml`, `build.rs` and the files under `src/` whose name ends in `.rs`
  and does not start with `.` (`is_hashed_source` in `crypto/fips-build`), only. Any other file
  under `src/`, such as an editor's swap or backup file or a merge's `.orig`, is ignored, and a
  line of `build.rs` or of a boundary source that would compile in a file or an environment
  value from outside the row fails the build, and the script, and so does a manifest that puts
  the build script, the library or a target outside the hashed files (`check_no_include` and
  `parse_manifest` in `crypto/fips-build` have what is refused and what is let through). That
  check is a guard against reading an unhashed file by accident: it reads lines, not Rust, and
  a source written to get past it is an edit to a hashed file, which changes the module HMAC,
  and that is the pin. There are two exceptions: `bouncycastle-digest`'s `src/integrity.rs`
  reads in `expected_module_hmac.hex`, the published value, which no row can cover, and this
  crate's `src/module_table.rs` the table `build.rs` writes; and under this
  crate's `src/` a file that would be ignored fails the build instead (decision 9). **What a crate inherits is outside
  every row**: the values its `Cargo.toml` takes from the workspace's root `Cargo.toml`
  (`edition.workspace`, `*.workspace = true` dependencies and the features set there, and
  the profiles: `opt-level`, `lto`, `overflow-checks`, `panic`), `[patch]`, and
  `.cargo/config.toml`. So are `RUSTFLAGS` and the cfgs they set. The toolchain record shows
  what a build script can see of them (`toolchain.opt-level`; `.profile`, which is `debug` or
  `release` by which of them the profile built inherits from, not its name; the three FIPS cfgs,
  `toolchain.target-features` and `toolchain.rustflags`, which is where a
  `--cfg getrandom_backend` replacing the entropy source would show), but it is not hashed.
  One cfg comes from the compiler alone: `bouncycastle-symmetric`'s build script sets
  `bouncycastle_asm_wide` under rustc 1.89 or later (`toolchain.rustc`), and only then does an
  x86-64 build with `asm` have the VAES and AVX-512 tiers of AES beside AES-NI's;
  `aes_engine::HARDWARE_TIERS` is the list compiled in, and `fips-info` prints it as
  `aes.engine-built`. The
  rest of the root manifest and of `.cargo/config.toml` shows nowhere. Hashing the packaged
  `.crate` form, in which Cargo resolves the inherited values, would bring the first group in
  (see Deferred).
* **One feature per crate.** `bouncycastle-symmetric` has a single `fips` feature that turns on
  the AES, Triple-DES and Ascon gates, `bouncycastle-digest` one for SHA-1, SHA-2, HMAC, SHA-3 and the
  KDFs, `bouncycastle-rng` one for Hash_DRBG, HMAC_DRBG and CTR_DRBG, and `bouncycastle-ec` one for ECDSA, Ed25519, Ed448
  and ECC CDH, `bouncycastle-modexp` one for RSA, and `bouncycastle-hybrid` one for its three constructions, so every build of this crate self-tests all of them. If a module ever needs one without
  another, this can be swapped for per-algorithm features (`fips-aes` and `fips-tdes` in
  `bouncycastle-symmetric`, with `aes` and `tdes` features here). Each gate is in its own algorithm's module, so the split would only
  rename the `cfg` each one uses.

## Inducing a self-test failure

Most failure tests set the error state by hand (`enter_error_state`), which shows that a set
error state refuses, not that a mismatch sets it. These drive a real known-answer mismatch
through a gate.

* **`--cfg 'bouncycastle_fips_corrupt_kat="<algorithm>"'`** flips one bit of that algorithm's
  compiled-in known answer: `sha256`, `sha512`, `aes`, `pbkdf2`, `kbkdf`, `hash_drbg`, `hmac_drbg`, `ctr_drbg`, `ecdsa`, `ed25519`,
  `ed448`, `rsa`, `slhdsa`, `lms`, `mlkem`, `mlkem_lowmemory`, `mldsa` or `mldsa_lowmemory`: one per algorithm crate, three
  in `bouncycastle-digest`, two in `bouncycastle-symmetric`, three in `bouncycastle-rng`, three in `bouncycastle-ec`, and in `bouncycastle-pqc` one per status; `sha512` is there for the self-test
  the software integrity test runs first. For `aes` it is one bit in an answer of each check (the
  GCM tag, a CBC plaintext, the CTR plaintext, a block of the cipher's output), and a unit test of that build shows every check
  failing at every tier. For `ed25519` and `ed448` it is an answer of each of the three checks (one
  bit of the signature to generate, one bit of the message whose signature is to verify, and the
  signature that verifies in place of the one to reject), with a unit test of that build likewise.
  For `lms` it is one bit of each of the two roots, likewise.
  The implementation is untouched, so the self-test fails on its own comparison. The value
  names the algorithm because one switch for all of them would fail SHA-256 first in every crate,
  and ECDSA's own mismatch would never be reached. A `cfg`, set by no feature, recorded as
  `toolchain.cfg.bouncycastle_fips_corrupt_kat`; the bare flag is a `compile_error!` in
  `bouncycastle-core` and an unknown value stops this crate's build script, since either would
  corrupt nothing and its tests would pass empty.
* **It can only stop a module.** A build under it refuses the named algorithm and enters the
  error state at its first use, so nothing is gained by also refusing it in a validated build:
  a lab can induce the fault in the very sources it validates.
* **Tests**, each its own binary and empty without the cfg: `sha2_fips_corrupt_kat_tests`,
  `pbkdf2_fips_corrupt_kat_tests`
  and, for `sha512` with `--cfg bouncycastle_fips_integrity`, `integrity_fips_corrupt_kat_tests`
  (digest), `aes_fips_corrupt_kat_tests` and `kbkdf_fips_corrupt_kat_tests` (symmetric), `hash_drbg_fips_corrupt_kat_tests`, `hmac_drbg_fips_corrupt_kat_tests` and `ctr_drbg_fips_corrupt_kat_tests` (rng, whose unit tests
  `every_*_drbg_check_fails_on_the_corrupted_answers` ask the same of each record),
  `ecdsa_fips_corrupt_kat_tests`, `ed25519_fips_corrupt_kat_tests`, `ed448_fips_corrupt_kat_tests` and, for `sha256`, `dhkem_fips_corrupt_kat_tests` (ec) and
  `hpke_fips_corrupt_kat_tests` (fips-tests), `rsa_signature_fips_corrupt_kat_tests` (modexp),
  `slhdsa_fips_corrupt_kat_tests`, `lms_fips_corrupt_kat_tests`, `lms_fips_sha256_corrupt_kat_tests` (the
  hash's answer wrong under LMS),
  `mlkem_fips_corrupt_kat_tests`, `mlkem_lowmemory_fips_corrupt_kat_tests`,
  `mldsa_fips_corrupt_kat_tests` and `mldsa_lowmemory_fips_corrupt_kat_tests` (pqc), and, for
  `mlkem`, `x25519mlkem768_fips_corrupt_kat_tests` (hybrid), which ask
  for a service and call neither a self-test nor
  `enter_error_state`; `hash_drbg_fips_sha256_corrupt_kat_tests`,
  `hmac_drbg_fips_sha256_corrupt_kat_tests` and `ctr_drbg_fips_aes_corrupt_kat_tests` (rng), which
  call a DRBG's self-test, for the failure of the hash or the cipher under it to be its own;
  `corrupt_kat_tests` here, for `power_on_self_tests()` under each value;
  and `cli-fips`'s `a_known_answer_mismatch_stops_the_first_command_that_uses_the_algorithm`
  and `..._in_a_hash_stops_the_command_with_the_same_status`, which build `bc-rust-fips` with a
  wrong AES answer and a wrong SHA-256 one, and `..._in_a_pqc_algorithm_stops_its_commands`,
  with a wrong ML-KEM, ML-DSA and SLH-DSA one in turn: every command runs but those that use the
  algorithm. The other KATs (SHA-1, HMAC, SHA-3, TDES,
  Ascon, the other KDFs, ECC CDH) take the same four lines each when a lab asks to see each one fail.
* **`enter_error_state` stays `pub`**: the ECDSA, Ed25519, Ed448 and ECC CDH pair-wise consistency tests, in
  `bouncycastle-ec`, and RSA's, in `bouncycastle-modexp`, report their failure through it, and Rust has no visibility between a
  crate and everyone. Its docs say it is not an operator service.
* **The full CLI's `--fips-simulate-failure`** is behind `cli`'s `fips-failure-hook` feature,
  which only its tests turn on; a `fips` build of `bc-rust` does not have the flag.

## Deferred

Not in this crate yet, and needed before a validation:

* The approved service indicator. The boundary is defined (design decision 9), and the
  `approved-only` feature names some approved services (`approved`, cli-fips/APPROVED_MODE.md), but
  nothing tells a caller at run time whether a service it used was an approved one, and the
  non-approved algorithms inside the boundary are not marked as non-approved services. A module
  whose indicator is the global one has to leave them out or refuse them itself (IG 2.4.C,
  example 2: "the module itself explicitly prevents (via configuration defined in the Security
  Policy) an operator from using any non-approved service"): Composite ML-DSA and HPKE in
  `bouncycastle-hybrid`, with the other non-approved services Scope lists. X448, X25519 alone and
  DHKEM over either are among them; for X25519, the hybrid's non-approved half, IG D.S has the
  restriction "enforced by the module" (the security policy's statements on X25519MLKEM768,
  below). That refusal is not written. A build
  check (no module crate with a non-approved feature on) has nothing to check while no family
  crate has such a feature.
* HKDF aliases over SHA-3 in `bouncycastle-digest`, for the `approved` module to name (SP 800-56C
  Rev. 2, Table 4 approves them, and their HKDF is gated).
* Aliases for the SP 800-108 KDFs over the approved PRFs that have none in
  `bouncycastle-symmetric` (Feedback Mode over HMAC-SHA-384 or CMAC-AES-192, say), for the
  `approved` module to name. They are gated as the named ones are.
* `bc-rust-fips` subcommands for three-key Triple-DES decryption (approved for legacy use) and for
  KBKDF, whose subcommands would have to refuse a key-derivation key under 112 bits.
* The software integrity test on targets other than Linux and Android: a build with
  `--cfg bouncycastle_fips_integrity` for any other target, other ELF systems such as FreeBSD
  included, stops at a `compile_error!` in `bouncycastle-fips-image` (`program.rs`). Windows
  (PE) and macOS (Mach-O) would need a reader of their own formats.
* The software integrity test of a shared object (a `cdylib`, a JNI library, a Python extension,
  an Android app's library). It would read the object's own file, found by `dl_iterate_phdr` or
  in `/proc/self/maps`, in place of `/proc/self/exe`, at the cost of more `unsafe` code in
  `bouncycastle-fips-image`. Today the test fails in one.
* The published module HMAC of a released version: `expected_module_hmac.hex` holds 128 zeros,
  a placeholder that no sources give, and gets its value once, when a version is frozen for
  validation. Until then a validated build is made by writing the value of the checkout over
  the file, uncommitted, as CI does for its own
  (`dev_scripts/fips_module_hmac.py --write-expected`; its header has the lock to give it). Whether the HMAC of the published `.crate` files
  (which cargo rewrites `Cargo.toml` in) should replace that of the checkout is open.
* The security policy's statements on RSAES-OAEP (IG D.G, quoted in the crate docs): the tested
  modulus sizes, the method of key generation, that there is no key confirmation, that both
  encapsulation and un-encapsulation are supported, and the assurances of SP 800-56B Rev. 2 Sections
  5 and 6. That the owner of a received public key has its private key (Section 6.4.2.3) is the
  operator's to obtain. The partial validation of a received public key (Section 6.4.2.2) is made
  where the `approved` module constructs the key, and is the operator's to ask for of a key used
  through `bouncycastle-modexp`'s own API or `bouncycastle-pkix`
  (`RSAKEMPublicKey::validate`); the validation of a private key from elsewhere is the operator's
  to ask for, by `validate_approved`.
* The security policy's statements on RSASVE (IG D.F): that it is the shared secret computation of
  KAS1-basic, in both roles, without key confirmation ("which of the following schemes have been
  implemented and tested", Additional Comment 3); that the nonce and the key derivation of the whole
  scheme are the application's; and the same assurances as for RSAES-OAEP.
* **Whether the partial validation of a received RSA public key has to run outside the `approved`
  module too** (SP 800-56B Rev. 2 Section 6.4.2.2). IG D.F Additional Comment 5 has the module
  obtain these assurances if it receives the inputs they need (quoted in the crate docs). In the
  `approved` module it does: a received key is validated where it is constructed and the
  encapsulations take no other. The module's plain API still encapsulates to a key that
  `RSAKEMPublicKey::new`, `from_be` or `PublicKey::from_bytes` made with every plausibility test but
  the Miller-Rabin one, which needs an RNG that those signatures do not have, and
  `bouncycastle-pkix` uses a recipient's key from a certificate as that leaves it. Either the lab
  agrees that the `approved` module's keys and a statement in the Security Policy meet the "shall",
  or the plain constructors and `bouncycastle-pkix` have to validate as well. For a key from a
  certificate there is also Section 6.4.2.1's second method, "TTP Partial Public-Key Validation", by
  "a trusted third party (trusted by the recipient)": whether a CA's issuing of the certificate is
  that assurance is part of the question.
* **Whether a module has to validate the public key it verifies an RSA signature with.** FIPS
  186-5 Section 3.3 puts the assurance on the verifier, by the methods of SP 800-89, whose
  Section 5.2 has the verifier know which was used (`RSAPublicComponents`'s `# Key validation`
  in `bouncycastle-modexp` quotes both). The IG has nothing on it: IG D.F Additional Comment 5 names the
  assurances of SP 800-56A and SP 800-56B alone, IG C.E has only that a verifier's "RSA public key
  parameters might be entered into the module or loaded at the time of manufacturing", and
  SP 800-89 is cited once, for elliptic curve domain parameters (IG C.A). The `approved` module
  validates all the same, where an `ApprovedRSAPublicKey` is constructed; the module's plain API
  and `bouncycastle-pkix` verify with a key that has had every test but the Miller-Rabin one
  and, of any key, the exponent's range. Whether the Security Policy may leave the assurance
  to the operator there, and whether a certificate's issuer is Section 5.2's trusted third
  party, are the questions.
* **How many Miller-Rabin rounds the validation of a received RSA modulus runs.** No document
  gives a count for testing a received modulus; the module runs 25, IG C.F's count for key
  generation, and a prime sent as a modulus costs all 25.
* The security policy's statement on RSA modulus sizes (IG C.F, quoted in the crate docs: "the
  untested status of these modulus sizes shall be documented in the Security Policy"). ACVP tests
  RSA signature generation and verification of FIPS 186-5 at 2048, 3072 and 4096 bits, and only key
  generation at 8192, so **RSA-8192 signatures and verification are approved and untested**.
  Verification at 1024 and 1536 bits is legacy use; ACVP tests 1536 under FIPS 186-2 only, so a
  validation needs that mode or the same statement for that size.
* RSA's public exponent in verification. FIPS 186-5 Section 5.4 (e) has `e` above 2^16. With `fips`,
  signing refuses a private key whose `e` is not and key generation uses 65537 (the RSA signatures
  item above), but a public key takes any odd `e` from 3 and verifies under it, and its
  validation, an `ApprovedRSAPublicKey`'s included, leaves out SP 800-89 Section 5.3.3's test of
  the exponent's range: whether verifying a
  signature that exists under a smaller exponent is legacy use is a question for the laboratory, and
  until it is answered the policy has to put the condition on the operator.
* The security policy's statements on LMS and HSS (IG C.O, resolution 7): "HSS shall be listed in
  the “Vendor-Affirmed Algorithms” table of the Security Policy", which "shall state that the LMS
  operations used by the HSS implementation were tested in accordance with this IG. This
  statement shall reference the associated CAVP certificates and the LMS algorithm shall be
  listed in the “Approved Algorithms” table." Before that, the LMS certificate itself, which
  nobody has sought; the laboratory's review of the source of HSS verification against RFC 8554
  Section 6.3 (resolution 6); and, once the CAVP tests HSS, the move from affirmation to testing
  (Additional Comment 2). For the laboratory: resolution 5 has "All parameter sets implemented
  by the cryptographic module within the HSS tree" covered by CAVP certificates, and the module
  takes every pairing of an LMS and an LM-OTS set over one hash function, 80 of them. Whether a
  registration of the sets, from whose pairings the ACVP server "MAY select", covers all 80, or
  each has to be registered by itself (`specificCapabilities`), is open. If neither will do, the
  sets have to be cut to those with a certificate.
* The security policy's statements on X25519MLKEM768 (IG D.S, Scenario 2; Scope has how each
  condition is met): that X25519 is a non-approved algorithm allowed with no security claimed, inside
  the hybrid only; that the operator gives the secret to the module's HKDF, or in TLS 1.3 to that
  protocol's key schedule, and uses it for nothing else; and that a key pair is for one exchange.
  For the laboratory: whether X25519's being compiled in as a separate non-approved service meets
  "This shall be enforced by the module" and "It cannot be enforced by operator guidance", with no
  service indicator yet; whether the TLS 1.3 KDF outside the boundary, over the module's HKDF, can be
  the combiner, for which the IG asks CVL testing; and the name of the service, since the IG has "the
  hybrid scheme service(s) is considered an approved security service (i.e., Group 1 in IG 2.4.C)"
  where this crate says allowed.
* The security policy's statements on PBKDF2 and scrypt (IG D.N): that their keys may be used in
  storage applications only; that Option 1a of SP 800-132 Section 5.4 is the one used; the minimum
  length of a password, 14 bytes, with an upper bound on the probability of guessing it and an
  informal justification, which nobody has derived yet; and the justification of the iteration
  count, which for scrypt, whose PBKDF2 steps have a count of 1, is that of `N`, `r` and `p`. The
  module enforces the password's length and none of the others, nor the 128 random bits of salt and
  the 112-bit key SP 800-132 asks for, so the policy has to put them on the operator;
  `bc-rust-fips`'s `pbkdf2` and `scrypt` also refuse a salt under 128 bits and a key under 112,
  and cli-fips/APPROVED_MODE.md has the statement for the rest. Whether deriving the key of
  existing data under a shorter password (the `hazmat` `_allow_weak` functions, which `pkix`'s
  decryptors and MAC verifiers use) is legacy use or a non-approved service is a question for the
  laboratory. IG D.N and SP 800-132 do not name
  scrypt: that `N`, `r` and `p` stand for the count, that its two PBKDF2 steps run with a count of
  1, and that the second step's salt is the mixed blocks and not random bits, are to be confirmed
  with the laboratory. So is PBKDF2's iteration count having no enforced minimum (`pbkdf2
  --iterations` defaults to 1000 and takes any count from 1), its justification being the policy's
  under IG D.N. The CAVP validation IG D.N requires of PBKDF is `bc-acvp`'s, in bc-fips-tools-rust.
* The security policy's statements on the SP 800-108 KDFs (IG D.M): that the key-derivation key is
  one generated, entered or established by a method approved or allowed for keys in the approved
  mode, and not a shared secret, and that it is at least 112 bits long (SP 800-131A Rev. 2 Section
  8). The module enforces neither, so the policy has to put them on the operator
  (`bouncycastle_symmetric::kbkdf`, "Using these KDFs in approved mode").
* The self-test of Hash_DRBG, of HMAC_DRBG and of CTR_DRBG on demand, reseed included, is `run_self_tests()`; SP 800-90A Rev. 1
  Section 11.3 also asks for documentation "that addresses the continued integrity of the health
  tests" (11.3.1), which belongs with the module's security policy.
* The security policy's statement on what secp256k1 may be used for (IG C.A 1.b.3, quoted in
  the `approved` module docs); the module cannot tell the application's purpose, so nothing
  enforces it.
* The security policy's statement on `Debug` of a private key, which is status output and not
  a service. It shows the key's type and an identifier of its public key (the public key's
  encoding folded to 20 bytes by XOR, `bouncycastle_core::key_id::public_key_id`), never the
  private value, so it outputs no CSP. The Ed25519, Ed448, X25519, X448 and SM2 signing private
  keys hold their public key; the ECDSA, ECC CDH and SM2 encryption private keys hold the scalar
  alone, and curve arithmetic derives the public point from it each time. It is not an approved
  service, and it is available in every state of the module, the error state included.
* The security policy's statement that a validated module needs a start-up call, and refuses
  every service until it has passed (decision 11); and the lab's view of the module integrity
  check as a pre-operational self-test beside the software integrity test.
* The security policy's statement on a re-run of the software integrity test on demand
  (`bouncycastle_digest::integrity::self_test`): while it runs, a new key, worker, hash or
  derivation waits for its result, and is refused if it fails; a key or worker made before it
  began keeps working through it, and stops with every other service if it fails.
* The security policy's statement on decoding a public key. An ML-KEM, ML-DSA or FrodoKEM
  public key holds the hash of its encoding (H(ek), `tr`, 𝑝𝑘ℎ), computed when it is decoded:
  that is a use of SHA-3, so it passes the module-wide gate and is refused once the module is
  not operational, and the hybrid and composite keys made of one with it, by their own gate. An SLH-DSA, LMS or HSS public
  key holds no hash. Decoding any other public key passes no gate and runs in
  every state of the module: for the ECDSA, ECC CDH, SM2 signing, SM2 encryption, Ed25519,
  Ed448, X25519, X448 and RSA public keys it parses the encoding and, where the key type has such a
  check, checks the range and that the point is on its curve (for RSA, the modulus's length and
  parity, that no prime below 1024 divides it, and the exponent): arithmetic on public values,
  with no CSP in or out, and not a service. Decoding a private key is not the same: the
  X25519, X448, SM2 signing and RSA private keys, whose decoding computes the public key, pass
  the module-wide gate, an Ed25519 or Ed448 one that algorithm's own, and the ECDSA, ECC CDH and SM2
  encryption private keys are range-checked and loaded without one.
* How a module leaves the error state other than by a restart (AS10.08 to AS10.11, which no
  freely available document quotes).
* The entropy source. The module contains none, and so runs none of the health tests IG 10.3.A
  Resolution 7 asks of one ("if the module implements an approved ENT or ESV (SP 800-90B), then
  the health-tests are required"). It calls one: `bouncycastle_rng::EntropySource` is the
  interface, `OsEntropy` the operating system behind it, and a `ReseedingDRBG` seeds and reseeds
  itself from whichever the application gives, in approved mode too. This library leaves the
  source, the entropy it claims and its own health tests to the operator; no guidance quoted here
  assigns them so. Open, for the lab:
  * which scenario of IG 9.3.A a validation claims, and the source and certificate it names:
    Comment 11 allows that it "may be a configurable item", with the sources listed on the
    certificate and in the security policy, and 1(c) a source outside the TOEPP under the caveat
    "No assurance of the minimum strength of generated SSPs (e.g., keys)";
  * what keeps an application's source out of scenario 3(a), a source inside the TOEPP but outside
    the module's boundary, whose data a component outside the boundary collects and hands over:
    "This module cannot be validated." For such a source "the module shall have direct access" to
    its GetEntropy() interface, and "The module shall not rely on a component outside of the
    cryptographic boundary of the module, or on an operator of the module, to access" it;
  * whether an application's implementation of the trait is the "direct path" Comment 10 asks of
    a callback, "with no entity or code outside of the cryptographic boundary potentially
    manipulating the entropy data";
  * whether the prediction-resistance records are what SP 800-90A Rev. 1 Sections 11.3.2 to
    11.3.4 ask. The mechanisms' own `instantiate` refuses the prediction_resistance_flag and their
    `generate_out` has no such request: the flag is a `ReseedingDRBG`'s policy, and the self-tests
    test it there, over one hash or key length a mechanism;
  * SP 800-90C, which new submissions must meet after May 20, 2028 (IG D.U, TRNS.1). IG 9.3.A is
    then withdrawn, the randomness source having to be "known and well-defined with a finite
    security strength claimed" (IG D.U, Additional Comment 1): "No more allowance for unknown or
    unvalidated entropy sources" outside the TOEPP (1(c) and 2(b)), or inside it but outside the
    boundary (3(a), which "has been disallowed since 2026"), and no more caveat of "No assurance
    of the minimum strength". As this library reads it, a source of the application's choosing
    then serves only if it is a validated one that the certificate names;
  * what of SP 800-90C is built, no construction of it being claimed. The instantiation draws 3/2
    of the strength, as it asks; the RBG2 limit of 2^17 bits of output between reseeds (IG D.T,
    RBG.2), and the error state for "Termination of RBG operation due to entropy source failures"
    (IG D.U, GenRBG.5), are not built;
  * whether a failed source may leave the module operational. SP 800-90A Rev. 1 Section 11.4.1:
    "Catastrophic errors (i.e., errors indicated by the CATASTROPHIC_ERROR_FLAG in the pseudocode)
    detected during normal operation shall be treated in the same manner as an error detected
    during health testing (see Section 11.4.2)", and 11.4.2: "the DRBG shall enter an error state
    and output an error indicator. The DRBG shall not perform any instantiate, generate or reseed
    operations while in the error state", and "user intervention (e.g., power cycling of the DRBG)
    shall be required to exit the error state, and the DRBG shall be re-instantiated". A
    `ReseedingDRBG` whose source fails, or gives an answer it refuses, does that for itself: it
    zeroizes its state, and returns the error to every later call. The module's own error state is
    not entered, the text being of "the DRBG": what failed is outside the module, no algorithm of
    the module has, and no other DRBG is touched. Once SP 800-90C is claimed it may have to be:
    IG D.U, GenRBG.5 b, has the "Termination of RBG operation due to entropy source failures"
    treated as a module self-test failure.
  * `bouncycastle_rng::entropy_health_tests`, the continuous and start-up tests of SP 800-90B
    Section 4 as components for the author of an application's source. The code is inside the
    boundary with the rest of the crate, and is not a service of the module: nothing in the module
    runs it, no gate or self-test covers it, and a failure it finds does not enter the module's
    error state. No validation claim rests on it, and a source that uses it is not thereby one that
    meets SP 800-90B. Whether code in the boundary that only an application's source calls has to
    be named in the security policy is for the lab.
* The AES-GCM IV rules of IG C.H (Key/IV Pair Uniqueness Requirements from SP 800-38D) for the
  `_nonce` forms, which take the IV from the caller.
* Three-key TDEA encryption and CMAC generation are gated and run as module services, but SP
  800-131A Rev. 2 allows three-key TDEA only for decryption (legacy use), so they are
  non-approved services: a matter for the service indicator above.
* Likewise an ECDSA signature generated over SHA-1: gated, and run as a module service, but SP
  800-131A Rev. 2 Section 9 allows SHA-1 in signatures only for verification (legacy use).
* The Memory Usage figures in the crate docs: the peak stack of `power_on_self_tests()` and of
  each CAST are still to be measured.
* The validation documents: the security policy (SP 800-140B Rev. 1), with the roles and services, the
  zeroisation indicator (IG 9.7.B) and the CAVP certificates.
