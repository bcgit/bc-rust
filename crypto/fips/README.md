# bouncycastle-fips: design note

For reviewers who have not seen the prototype. The requirements, with the FIPS 140-3 IG quotes,
and the vector sources are in the crate docs (`src/lib.rs`); this page says why the code is laid
out as it is. **This is not a validated module.** It is the start of a FIPS 140-3 Security Level 1
module: the cryptographic algorithm self-tests (CASTs) of AES and three-key Triple-DES, which run
on first use or at power-on, and the gates that hold those algorithms back until the self-tests
have passed.

## Where it comes from

A prototype on the 0.1.3 per-algorithm crates (AES and SHA-2 only) was built in two layouts and
compared on 2026-11-10. The decisions taken then, which this code follows (decision 4 was revised
on 2026-12-03, in review):

1. **Layout B: each algorithm crate owns its self-test.** The KAT, its vectors and a private
   status `static` live beside the algorithm (`bouncycastle_symmetric::aes::self_test`,
   `::tdes::self_test`), so nothing outside that crate can record a pass. The rejected layout (all
   KATs here, statuses in a table in `bouncycastle-core`) let whichever crate wrote to the table
   first record `Passed` for an algorithm that was never tested.
2. **The KAT bypasses the gate through a crate-private path** (`KatAES128`, `KatTDES`): the same
   key API, mode code and rounds an application uses, over a private permutation without the
   gate. The KAT needs no internals made public.
3. **The gate admits `Passed` only.** Not `NotRun`, not `Running` (so no thread can use an
   algorithm while its first KAT is running), not `Failed`.
4. **The self-test runs on first use, or at power-on.** A gate that finds its algorithm's
   self-test `NotRun` runs it there and then; one that finds it `Running` waits for that run
   (`SelfTestStatusCell::run` already makes a concurrent caller wait and take the result). Either
   then admits or refuses on the result, so decision 3 still holds. An application that wants
   every self-test run up front, and a failure seen before anything else happens, calls
   `power_on_self_tests()` first thing in `main`. No pre-`main` constructor (it would need
   `unsafe` or an external crate). *Revised 2026-12-03:* the first version had no lazy run, so
   the `fips` feature was not additive. Any build with it on refused every key until something
   ran the self-tests, which broke the ordinary tests under `--all-features` and in
   `cargo mutants`. The KAT keys (`KatAES128`, `KatTDES`) do not pass through the gate, so the
   run a gate starts cannot re-enter it.
5. **A failure stops everything, keys that already exist included, for the life of the process.**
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
  failure therefore stops every algorithm at once.
* **New keys** go through the gate in the key expansion (`KeyExpansion::new` of the AES and
  three-key TDEA permutations), which every key of every mode goes through. It runs the self-test
  if it has not run, and refuses with `SymmetricCipherError::SelfTestNotPassed(status)` unless it
  has passed.
* **Existing keys and workers** panic: every block call checks the error state, and the modes
  call `BlockPermutation::assert_operational` before releasing output that takes no new block
  (buffered CTR, OFB, CFB or CCM keystream, a GCM or GMAC tag). A panic is the only refusal those
  calls can give, since they return no `Result`.
* The feature is build-wide (Cargo unifies features), so `cargo test --workspace`, which builds
  this crate, runs every AES and TDES test with the gates on. That works because the first key
  runs the self-test. CI also runs `cargo test -p bouncycastle-symmetric` to test the crate
  without the feature.

## Mutation testing

`.cargo/mutants.toml` sets `all_features = true`, so `cargo mutants` builds the self-test code
with `fips` on. Since the gates run their self-tests on first use, every test passes in that
build, and the self-test code can be mutation-tested like the rest of the crate. Its config
`examine_globs` overrides `--file`, so to scope a run to the self-test files, use `--no-config`
and give the settings again:

```sh
M="cargo mutants --no-config --all-features --profile mutants --cap-lints true"
# the AES and Triple-DES CASTs and gates: their unit tests and the fips integration binaries
$M -p bouncycastle-symmetric -f crypto/symmetric/src/aes/self_test.rs \
   -f crypto/symmetric/src/tdes/self_test.rs -- --lib --test 'aes_fips_*' --test 'tdes_fips_*'
# the status cell and error state, under core's tests and this crate's
$M -p bouncycastle-core -f crypto/core/src/fips.rs \
   --test-package bouncycastle-core --test-package bouncycastle-fips
# this crate
$M -p bouncycastle-fips
```

The unit tests in `self_test.rs` never touch the process-global status. They check the KAT
through `kat_matches` with a wrong answer in every check, which kills the `&&`-to-`||` mutants.
The status, gate and error-state scenarios are in the `aes_fips_*`, `tdes_fips_*` and
`crypto/fips/tests` binaries, one process each.

Result on 2026-12-03 (cargo-mutants 27.1.0, at the commit that added this section):

* `bouncycastle-fips`: 7 mutants, 6 caught, 1 unviable.
* `crypto/core/src/fips.rs`: 28 mutants, 25 caught, 3 unviable.
* the two `self_test.rs` files: 70 mutants, 54 caught, 7 unviable, 9 missed. Eight of the missed
  are block methods of `KatAES128` / `KatTDES` that the KAT's modes never call (AES
  `decrypt_block`, `encrypt_2blocks`, `decrypt_2blocks`, `encrypt_4blocks`; TDES `*_2blocks`
  and `*_4blocks`), so gutting them changes no answer. The ninth is `^=` to `&=` in TDES
  `cmac_verify_matches`, where both corrupt the tag that must be rejected, so it is an
  equivalent mutant. No missed mutant is in the gate, the status or the checks' comparisons.

## Scope

* **AES**: AES-128-GCM encryption and decryption, and AES-128-CBC decryption for the inverse
  cipher. Every AES key, in every mode and size, is gated.
* **Triple-DES: three-key TDEA only.** TDEA-CBC encryption and decryption, and TDEA-CMAC
  generation and verification. Every three-key key (`TDES3Key`, `BlockCipherKey<TDESInternal, _>`,
  CMAC, TKW) is gated. **Two-key TDEA (`TDES2Key`, `TDES2Internal`) is ungated and outside the
  module.** bc-rust offers it only for decryption, which SP 800-131A Rev 2 allows only as legacy
  use, and it is not offered as a FIPS service (decided 2026-12-02). The `tdes` module docs say so.
* **One feature for both.** `bouncycastle-symmetric` has a single `fips` feature that turns on
  both gates, so every build of this crate self-tests AES then Triple-DES (decided 2026-12-02).
  If a module ever needs one without the other, this can be swapped for per-algorithm features
  (`fips-aes` and `fips-tdes` in `bouncycastle-symmetric`, with `aes` and `tdes` features here,
  as the prototype had). Each gate is in its own algorithm's module, so the split would only
  rename the `cfg` each one uses.

## Deferred

Not in this crate yet, and needed before a validation:

* The software integrity test (prototyped separately).
* The approved service indicator, and a defined cryptographic boundary.
* CASTs for every other approved algorithm the module will offer: SHA-2, SHA-3, HMAC, the DRBG,
  the KDFs, ECDSA, ML-KEM and ML-DSA. The prototype's SHA-2 CAST is not ported.
* Pairwise consistency tests on generated key pairs.
* How a module leaves the error state other than by a restart (AS10.08 to AS10.11, which no
  freely available document quotes).
