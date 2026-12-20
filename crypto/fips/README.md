# bouncycastle-fips: design note

The requirements, with the FIPS 140-3 IG quotes, and the vector sources are in the crate docs
(`src/lib.rs`); this page says why the code is laid out as it is. **This is not a validated
module.** It is the start of a FIPS 140-3 Security Level 1 module: the cryptographic algorithm self-tests (CASTs) of SHA-1, SHA-256, SHA-512, HMAC, SHA-3,
AES, three-key Triple-DES, the Ascon hashes, Ascon-AEAD128, HKDF, the one-step and ANSI X9.63
KDFs, Hash_DRBG, ECDSA and ECC CDH, which run on first use or at power-on, the gates that hold
those algorithms back until the self-tests have passed, and the pair-wise consistency test on
every ECDSA and ECC CDH key pair the module generates.

## Design decisions

1. **Each algorithm crate owns its self-test.** The KAT, its vectors and a private status
   `static` live beside the algorithm (`bouncycastle_digest::sha1::self_test`,
   `::sha2::self_test`, `::hmac::self_test`, `::sha3::self_test`, `::hkdf::self_test`, `::concatkdf::self_test`,
   `::x963kdf::self_test`, `bouncycastle_symmetric::aes::self_test`, `::tdes::self_test`,
   `::ascon::self_test`, `bouncycastle_rng::self_test`, `bouncycastle_ec::ecdsa::self_test`,
   `::eccdh::self_test`), so nothing outside that crate can record a pass. With the KATs here and
   the statuses in a table in `bouncycastle-core`, whichever crate wrote to the table first could
   record `Passed` for an algorithm that was never tested.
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
   HKDF's gate reads too; the one-step and X9.63 KDFs' over `KatSHA512` and `KatSHA256`, whose
   `ConcatKDFParams::FIPS_GATED` and `X963KDFParams::FIPS_GATED` do the same. Hash_DRBG's KAT
   makes its DRBG through a crate-private constructor (`new_uninitialized_ungated`), but it is
   the one KAT that cannot reach an ungated hash: `bouncycastle-rng` sees only
   `bouncycastle-digest`'s public, gated SHA-256. So it runs the SHA-256 self-test first, and a
   module entering the error state while it runs panics out of it rather than failing its
   answer; the status is `Failed` either way. The ECDSA KAT is in the same position for its
   SHA-256 and RFC 6979's HMAC-SHA-256, and runs the SHA-256 and HMAC self-tests first; its
   signers and verifiers come from crate-private ungated constructors (`with_k_ungated`,
   `new_ungated`). The ECC CDH KAT calls the crate-private primitive every agreement worker
   calls, with no worker. The KAT needs no internals made public.
3. **The gate admits `Passed` only.** Not `NotRun`, not `Running` (so no thread can use an
   algorithm while its first KAT is running), not `Failed`.
4. **The self-test runs on first use, or at power-on.** A gate that finds its algorithm's
   self-test `NotRun` runs it there and then; one that finds it `Running` waits for that run
   (`SelfTestStatusCell::run` already makes a concurrent caller wait and take the result). Either
   then admits or refuses on the result, so decision 3 still holds. An application that wants
   every self-test run up front, and a failure seen before anything else happens, calls
   `power_on_self_tests()` first thing in `main`. No pre-`main` constructor (it would need
   `unsafe` or an external crate). The lazy run is what keeps the `fips` feature additive: a
   build with it on, such as `--all-features` or a `cargo mutants` run, needs nothing to have
   run the self-tests first. The KAT keys (`KatAES128`, `KatTDES`) do not pass through the gate,
   so the run a gate starts cannot re-enter it.
5. **A failure stops every self-tested service, keys that already exist included, for the life
   of the process.** The services with no self-test have no gate and keep running in the error
   state (SM3, SM4, ChaCha20, two-key Triple-DES and the rest; the crate docs list them).
   Whether to gate them is open.
6. **A `fips` cargo feature**, not a build-wide `--cfg`, for now; revisit with the module
   boundary.
7. **The goal is a FIPS 140-3 validation at Security Level 1**, so a restart or
   `run_self_tests()` is an acceptable periodic self-test (IG 10.3.E) and no error log is needed.

## The gate and the error state

* `bouncycastle_core::fips::SelfTestStatusCell` is the one state machine: `NotRun`, `Running`,
  `Passed`, `Failed`. Only `run(kat)` can store `Passed`, and only when the KAT returns `true`. A
  KAT that panics is recorded as a failure. Concurrent runs wait for the one in progress and
  report its result. A re-run reads `Passed` while it runs, so services stay available (IG 10.3.E
  Resolution 5).
* The module error state is a one-way latch in `bouncycastle-core`: `enter_error_state(cause)`
  sets it, nothing clears it, and every cell reads `Failed` once it is set. One algorithm's
  failure therefore stops every self-tested algorithm at once; those with no self-test
  (decision 5) are not stopped.
* **New keys** go through the gate in the key expansion (`KeyExpansion::new` of the AES and
  three-key TDEA permutations), which every key of every mode goes through. It runs the self-test
  if it has not run, and refuses with `SymmetricCipherError::SelfTestNotPassed(status)` unless it
  has passed. HMAC's gate is in `HMACKey::checked_in_own_frame`, behind every key constructor,
  HKDF's extract and PBKDF2, and refuses with `MACError::SelfTestNotPassed(status)`. The KMAC and
  KMACXOF key constructors refuse with `MACError::SelfTestNotPassed` on the SHA-3 self-test, and
  `AsconAEAD128Key::from_key_material` with `SymmetricCipherError::SelfTestNotPassed` on the
  Ascon-AEAD128 one.
* **New EC key pairs, signers, verifiers and agreements** go through the gate in
  `bouncycastle-ec`: key generation (`generate`, `generate_out`), `pub_key`, ECDSA's
  `create_signer`, `create_signer_deterministic` and `create_verifier`, and ECC CDH's
  `create_agreement`s, refusing with `SignatureError::SelfTestNotPassed(status)` or
  `KeyAgreementError::SelfTestNotPassed(status)`. Each gate is keyed on curve and hash flags
  (`Curve::FIPS_ECDSA` with `HMACParams::FIPS_GATED`, and `Curve::FIPS_ECC_CDH`), so ECDSA over
  SM3 or RIPEMD-160 and ECC CDH on secp256k1 stay ungated. Decoding keys is not gated.
* **Every generated EC key pair passes a pair-wise consistency test** (IG 10.3.A Additional
  Comment 1) in `keygen_out`, under both `generate` and `generate_out`, before it is returned:
  ECDSA signs deterministically and verifies, ECC CDH recomputes `dG` with the variable-base
  multiplier (SP 800-56A Rev. 3 Section 5.6.2.1.4, method b). A failure zeroizes the pair,
  returns `ConsistencyCheckFailed` and enters the error state, as a failed CAST does. The public
  key `generate` returns is the one tested. ECDSA's test is keyed on the curve alone, so a pair
  generated over SM3 or RIPEMD-160, which `with_hash` can re-pair with an approved hash, passes
  it too; and the DHKEM's `derive_key_pair` runs ECC CDH's on P-256, P-384 and P-521, since ECC
  CDH accepts the private key it returns.
* **New derivations** of the KDFs go through the gate first: the one-step and X9.63 KDFs' in
  `derive_keys_out`, under every `KDF` method, and HKDF's in every entry point (`with_salt`, the
  `KDF` derivations, `extract_and_expand_out`, `expand_out`, and the extract, whose error is a
  `MACError`). They refuse with `KDFError::SelfTestNotPassed(status)`, the extract with
  `MACError::SelfTestNotPassed(status)`, and leave the output buffer zeroized. Each gate is
  keyed on a trait flag (`HMACParams::FIPS_GATED` for HKDF), so HKDF over SM3 or RIPEMD-160
  stays ungated.
* **New hashes** go through the gate in `SHA1::new`, `SHA256Internal::new` and
  `SHA512Internal::new` (so
  `Default`, the one-shots and every construction over a hash) and `from_suspended`; SHA-3's in
  `KeccakInternal::new` and `deserialize_sha3_family_state`, where every SHA-3, SHAKE and SP
  800-185 object is made or resumed; the Ascon hashes' and XOFs' in `Sponge::from_state` and
  `Sponge::from_parts`; Hash_DRBG's in `new_uninitialized`, which `new_from_os` and `Default`
  call. Those return no `Result` that can carry a self-test error, so the gate **panics** where a
  key constructor would return an error. A later CAST whose service has an infallible
  constructor does the same.
* **Existing keys and workers** panic: every block call checks the error state, and the modes
  call `BlockPermutation::assert_operational` before releasing output that takes no new block
  (buffered CTR, OFB, CFB or CCM keystream, a GCM or GMAC tag). A SHA-1 or SHA-2 hash checks it on every
  update, final and suspend; an HMAC worker before it takes data and before it finishes a tag;
  a SHA-3 or Ascon sponge before every absorb, squeeze and suspend; an Ascon-AEAD128 worker
  before it takes associated data or message data and before it computes a tag; a Hash_DRBG in
  `generate_out`, under every output method, before it hashes anything; an ECDSA signer or
  verifier on every update and final, and an ECC CDH agreement before it computes `Z`, leaving
  the output buffer zeroized. A
  panic is the only refusal those calls can give, since they return no `Result`. A KDF holds no
  key or worker between calls, so every derivation goes through its gate; a streaming HKDF
  extract in progress stops through its hash's check.
* The feature is build-wide (Cargo unifies features), so `cargo test --workspace`, which builds
  this crate, runs every SHA-1, SHA-2, HMAC, SHA-3, KDF, AES, TDES, Ascon, Hash_DRBG, ECDSA and
  ECC CDH test -- and every test of a crate built on them, ML-KEM, ML-DSA and Ed448 over SHA-3
  and every test that draws from a Hash_DRBG included -- with the gates on. That works because
  the first use runs the self-test. The build job of `rust-build.yml`, in `.github/workflows/` and `.gitea/workflows/` alike, also runs
  `cargo test -p bouncycastle-digest`, `-p bouncycastle-symmetric`, `-p bouncycastle-rng` and
  `-p bouncycastle-ec` to test those crates without the feature.

## Porting a CAST

The pattern, for the CASTs still to come:

1. **Core.** Add the algorithm to `SelfTestedAlgorithm` (its variant, its place in `ALL`, which
   is the run order, `index` and `name`), and a `SelfTestNotPassed(SelfTestStatus)` variant,
   behind `#[cfg(feature = "fips")]`, to the error its service's constructor returns, if that
   error lacks one. An algorithm built on another self-tested one goes after it in `ALL`.
2. **The algorithm crate.** A `fips` feature (`["bouncycastle-core/fips"]`) if the crate has
   none, and a private `self_test.rs` beside the algorithm holding the `static`
   `SelfTestStatusCell`, the vectors as constants with their source in the module docs, a
   `kat_matches(&Kat) -> bool`, the public `self_test()` and `self_test_status()`, and a
   `pub(crate)` gate. Copy `aes/self_test.rs` for a fallible constructor and `sha2/self_test.rs`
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
   (`failure`), and before one (`failure_before_power_on`). Then `cargo test -p <crate>
   --all-features`, and `cargo mutants` as below.
6. **Key pairs.** An algorithm that generates key pairs also runs a pair-wise consistency test
   in the one function every key generation goes through, and its last step (accept the pair,
   or zeroize it and enter the error state) is a crate-private function a unit test can hand a
   mismatched pair. That test enters the error state, so it re-runs the unit-test binary for an
   `#[ignore]`d child test (`ecdsa/self_test.rs`, `eccdh/self_test.rs`).

## Mutation testing

`.cargo/mutants.toml` sets `all_features = true`, so `cargo mutants` builds the self-test code
with `fips` on. Since the gates run their self-tests on first use, every test passes in that
build, and the self-test code can be mutation-tested like the rest of the crate. The config's
`examine_globs` overrides `--file`, so to scope a run to the self-test files, run with a copy of
it, outside the repo, without `examine_globs` (the copy keeps `all_features`, the profile, the
lint cap, `skip_calls`, `error_values` and the timeouts):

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
   -- --lib --test 'ascon_*'
# the HKDF, one-step and X9.63 KDF CASTs, and HKDF's gate (the other two KDFs' gates are an
# inline `if` on a trait constant, which cargo-mutants does not mutate)
$M -p bouncycastle-digest -f crypto/digest/src/hkdf/self_test.rs \
   -f crypto/digest/src/concatkdf/self_test.rs -f crypto/digest/src/x963kdf/self_test.rs \
   -- --lib --test 'hkdf_fips_*' --test 'concatkdf_fips_*' --test 'x963kdf_fips_*'
$M -p bouncycastle-digest -f crypto/digest/src/hkdf/mod.rs -F 'require_self_test_passed' \
   -- --lib --test 'hkdf_fips_*'
# the Hash_DRBG CAST, and its constructor's gate
$M -p bouncycastle-rng -f crypto/rng/src/self_test.rs -- --lib --test 'hash_drbg_fips_*'
$M -p bouncycastle-rng -f crypto/rng/src/hash_drbg80090a.rs -F 'new_uninitialized' \
   -- --lib --test 'hash_drbg_fips_*'
# the ECDSA and ECC CDH CASTs and PCTs, and their gates in the keys, signers, verifiers and
# agreements
$M -p bouncycastle-ec -f crypto/ec/src/ecdsa/self_test.rs -f crypto/ec/src/eccdh/self_test.rs \
   -- --lib --test 'ecdsa_fips_*' --test 'eccdh_fips_*'
$M -p bouncycastle-ec -f crypto/ec/src/ecdsa/ecdsa.rs -f crypto/ec/src/ecdsa/keys.rs \
   -f crypto/ec/src/eccdh/eccdh.rs -f crypto/ec/src/eccdh/keys.rs \
   -F 'require_self_test_passed|assert_operational|accept_generated|keygen_out|pub_key|_ungated|signs_and_verifies|draw_out|agree_out' \
   -- --lib --test 'ecdsa_fips_*' --test 'eccdh_fips_*'
# the status cell and error state, under core's tests and this crate's
$M -p bouncycastle-core -f crypto/core/src/fips.rs \
   --test-package bouncycastle-core --test-package bouncycastle-fips
# this crate
$M -p bouncycastle-fips
```

The unit tests in `self_test.rs` never touch the process-global status. They check the KAT
through `kat_matches` (`hash_kat_matches` and `aead_kat_matches` for Ascon) with a wrong answer
in every check, which kills the `&&`-to-`||` mutants. The status, gate and error-state scenarios
are in the `*_fips_*` integration binaries of each crate and in `crypto/fips/tests`, one process
each.

Reading the results:

* A timed-out mutant that replaces an ungated constructor with `Default::default()`, the gated
  one, makes a self-test wait on its own run: a kill.
* A `!= Passed` turned into `== Passed`, where a KAT runs another algorithm's self-test before
  its own, changes only the order: the KAT's first use of that algorithm runs it through the
  gate anyway. Equivalent.

## Scope

* **SHA-1**: its own CAST (IG 10.3.A Resolution 2; the crate docs quote it). Every SHA-1 hash
  is gated on it, and so is whatever hashes with SHA-1, in the module or not: an ECDSA or RSA
  signature over it, MGF1 and the label hash of RSA-OAEP, PBKDF2 and the PKCS #12 KDF.
* **SHA-2**: a SHA-256 CAST, covering SHA-224, and a SHA-512 CAST, covering SHA-384, SHA-512 and
  every SHA-512/t (IG 10.3.A Resolution 2). Every SHA-2 hash is gated on its family's status.
* **HMAC**: one CAST, HMAC-SHA-512 (Resolution 4: over any one SHA-1, SHA-2 or SHA-3 hash). The
  HMAC over SHA-1 and every SHA-2 and SHA-3 hash is gated on it. HMAC over SM3, RIPEMD-160 or a
  hash from another crate is not approved and is ungated. The hash under a gated HMAC is gated
  on its own CAST as well.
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
  every SHA-2 and SHA-3 hash, and lives beside HKDF in `bouncycastle-digest`. HKDF over SM3,
  RIPEMD-160 or a foreign hash is ungated.
* **The one-step KDF**: one CAST, the concatenation KDF over SHA-512 (Resolution 8, the SP
  800-56C one-step KDF). It gates the KDF over every SHA-2 and SHA-3 hash.
* **The ANSI X9.63 KDF**: one CAST, over SHA-512 of a P-521-sized shared secret. It is a CVL, exempt from a CAST by Resolution
  9 except where the IG says otherwise; IG D.F Additional Comment 11 asks for one for a CVL KDF
  of an approved key agreement, which ECC CDH is. It gates the KDF over every SHA-2 hash.
* **Hash_DRBG**: one CAST, over SHA-256 (Resolution 6): instantiate, reseed and generate in one
  sweep, from a CAVP record without prediction resistance, which is not implemented. It gates
  every Hash_DRBG, over SHA-256 and SHA-512.
* **ECDSA**: three CASTs on P-256 with SHA-256 (Resolution 10, Notes 9, 10, 16 and 17):
  signature generation with a fixed `k`, deterministic generation, and verification. It gates
  ECDSA with SHA-1 or a SHA-2 or SHA-3 hash on all seven curves of `bouncycastle-ec`: P-256,
  P-384, P-521, and brainpoolP256r1/384r1/512r1 and secp256k1, which IG C.A allows (secp256k1
  "for blockchain-related applications"). With SHA-1 only verification is approved, as legacy
  use (SP 800-131A Rev. 2 Section 9). ECDSA over SM3 or RIPEMD-160 is ungated and outside the
  module.
* **ECC CDH**: one CAST, the primitive on P-256 (Resolution 11 and IG D.F: any one NIST curve).
  It gates ECC CDH on P-256, P-384, P-521 and the three Brainpool curves. **ECC CDH on
  secp256k1 is ungated and outside the module**: IG C.A 1.b allows that curve within ECDSA
  only.
* **The rest of `bouncycastle-ec` is outside the module** and ungated: Ed25519 and Ed448
  (approved by FIPS 186-5, but with no CAST yet), X25519 and X448 (not in SP 800-56A Rev. 3),
  SM2, the DHKEM on every curve (its ephemeral pairs come through an ungated draw and carry no
  PCT; a pair from `derive_key_pair` does, as above),
  and the `Curve` trait and `hazmat` arithmetic. Those that hash with SHA-2 or SHA-3 or derive
  with HKDF (Ed25519, Ed448, the DHKEM) still stop in the error state through those gates. That
  crate's docs list it.
* **AES**: AES-128-GCM encryption and decryption, and AES-128-CBC decryption for the inverse
  cipher. Every AES key, in every mode and size, is gated.
* **Triple-DES: three-key TDEA only.** TDEA-CBC encryption and decryption, and TDEA-CMAC
  generation and verification. Every three-key key (`TDES3Key`, `BlockCipherKey<TDESInternal, _>`,
  CMAC, TKW) is gated. **Two-key TDEA (`TDES2Key`, `TDES2Internal`) is ungated and outside the
  module.** bc-rust offers it only for decryption, which SP 800-131A Rev 2 allows only as legacy
  use, and it is not offered as a FIPS service. The `tdes` module docs say so.
* **One feature per crate.** `bouncycastle-symmetric` has a single `fips` feature that turns on
  the AES, Triple-DES and Ascon gates, `bouncycastle-digest` one for SHA-1, SHA-2, HMAC, SHA-3 and the
  KDFs, `bouncycastle-rng` one for Hash_DRBG, and `bouncycastle-ec` one for ECDSA and ECC CDH,
  so every build of this crate self-tests all of them. If a module ever needs one without
  another, this can be swapped for per-algorithm features (`fips-aes` and `fips-tdes` in
  `bouncycastle-symmetric`, with `aes` and `tdes` features here). Each gate is in its own
  algorithm's module, so the split would only rename the `cfg` each one uses.

## Deferred

Not in this crate yet, and needed before a validation:

* The software integrity test.
* The approved service indicator, and a defined cryptographic boundary.
* CASTs for every other approved algorithm the module will offer: ML-KEM, ML-DSA and SLH-DSA,
  with their pair-wise consistency tests; RSA signatures and RSA-OAEP, with theirs; EdDSA
  (Resolution 10: generation and verification, Note12: covering both Ed25519 and Ed448), which
  is outside the module until it has one; and PBKDF2, should it be offered as a FIPS service (IG
  10.3.A Resolution 8 asks for a CAST of an approved PBKDF, on the derivation of the Master
  Key).
* Hash_DRBG's self-test on demand, reseed included, is `run_self_tests()`; SP 800-90A Rev. 1
  Section 11.3 also asks for documentation "that addresses the continued integrity of the health
  tests" (11.3.1), which belongs with the module's security policy.
* The security policy's statement that secp256k1 "may only be used in blockchain-related
  applications" (IG C.A 1.b.3); the module cannot tell the application's purpose, so nothing
  enforces it.
* How a module leaves the error state other than by a restart (AS10.08 to AS10.11, which no
  freely available document quotes).
* The entropy source. Hash_DRBG is seeded from the operating system through `getrandom`; the
  module has no SP 800-90B entropy source and so none of the health tests IG 10.3.A Resolution 7
  asks of one ("if the module implements an approved ENT or ESV (SP 800-90B), then the
  health-tests are required"). Which entropy source a validation names, and its certificate, is
  open.
* The AES-GCM IV rules of IG C.H (Key/IV Pair Uniqueness Requirements from SP 800-38D) for the
  `_nonce` forms, which take the IV from the caller.
* Three-key TDEA encryption and CMAC generation are gated and run as module services, but SP
  800-131A Rev. 2 allows three-key TDEA only for decryption (legacy use), so they are
  non-approved services: a matter for the service indicator above.
* Likewise an ECDSA signature generated over SHA-1: gated, and run as a module service, but SP
  800-131A Rev. 2 Section 9 allows SHA-1 in signatures only for verification (legacy use).
* The Memory Usage figures in the crate docs: the peak stack of `power_on_self_tests()` and of
  each CAST are still to be measured.
* `Debug` of an Ed25519 or Ed448 private key hashes the public key with the gated SHA-512 or
  SHAKE256, so in the error state it panics, and a `Debug` reached while unwinding aborts the
  process. ECDSA's and ECC CDH's keys use an ungated public key for `Debug`; the EdDSA keys,
  outside the module, have no ungated hash to use.
* The validation documents: the security policy (SP 800-140B Rev. 1), with the roles and services, the
  zeroisation indicator (IG 9.7.B) and the CAVP certificates.
