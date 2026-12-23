//! FIPS 140-3 self-tests (cryptographic algorithm self-tests, CASTs) for bc-rust.
//!
//! **Not a validated module.** This crate runs the self-tests and reports their status; it is the
//! start of a FIPS 140-3 Security Level 1 module, not one. A validation also needs an approved
//! service indicator, self-tests for every approved algorithm the module offers, a software
//! integrity test on non-ELF targets, and a CMVP certificate.
//!
//! Each self-tested algorithm crate carries its own known-answer test and a private status cell
//! (`bouncycastle_core::fips::SelfTestStatusCell`) behind its `fips` cargo feature, so that only
//! a run of its own test can record a pass, and its gate admits a service only once that status
//! is [`SelfTestStatus::Passed`]. A gate that finds the self-test not yet run runs it there and
//! then, so each CAST runs before the first use of its algorithm whether or not the application
//! asked for it. This crate turns those features on and runs the self-tests in order. A failure
//! of any of them puts the whole module in the error state
//! (`bouncycastle_core::fips::error_state`), which every gate reads: every self-tested service
//! stops, keys that already exist included, until the program restarts. The services with no
//! self-test stop with them, behind a module-wide gate; the list follows the table below.
//!
//! An application that needs the self-tests depends on this crate. It may leave each self-test to
//! the first use of its algorithm, or call [`power_on_self_tests`] once at startup to run them all
//! up front and learn of a failure before doing anything else, or call
//! [`pre_operational_self_tests`] there to run only the integrity tests up front; in each case it
//! may call [`run_self_tests`] again at any time. No self-test runs before `main`.
//!
//! [`SELF_TESTED`] lists the algorithms this build self-tests, in the order they run:
//!
//! | Algorithm | CAST | Gates |
//! |---|---|---|
//! | SHA-1 | `bouncycastle_digest::sha1::self_test` | every SHA-1 hash |
//! | SHA-256 | `bouncycastle_digest::sha2::sha256_self_test` | every SHA-224 and SHA-256 hash |
//! | SHA-512 | `bouncycastle_digest::sha2::sha512_self_test` | every SHA-384, SHA-512 and SHA-512/t hash |
//! | HMAC | `bouncycastle_digest::hmac::self_test` | every key of an HMAC over SHA-1, SHA-2 or SHA-3 |
//! | SHA-3 | `bouncycastle_digest::sha3::self_test` | every SHA-3, SHAKE, cSHAKE, KMAC, TupleHash and ParallelHash object |
//! | AES | `bouncycastle_symmetric::aes::self_test` | every AES key |
//! | Triple-DES | `bouncycastle_symmetric::tdes::self_test` | every three-key TDEA key |
//! | Ascon-Hash256 | `bouncycastle_symmetric::ascon::hash_self_test` | every Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 object |
//! | Ascon-AEAD128 | `bouncycastle_symmetric::ascon::aead_self_test` | every Ascon-AEAD128 key |
//! | HKDF | `bouncycastle_digest::hkdf::self_test` | every derivation of an HKDF over SHA-2 or SHA-3 |
//! | one-step KDF | `bouncycastle_digest::concatkdf::self_test` | every derivation of the concatenation KDF over SHA-2 or SHA-3 |
//! | ANSI X9.63 KDF | `bouncycastle_digest::x963kdf::self_test` | every derivation of the X9.63 KDF over SHA-2 |
//! | Hash_DRBG | `bouncycastle_rng::self_test` | every Hash_DRBG, over SHA-256 or SHA-512 |
//! | ECDSA | `bouncycastle_ec::ecdsa::self_test` | every ECDSA key generation, public key, signer and verifier with SHA-1 or a SHA-2 or SHA-3 hash, on the NIST and Brainpool curves and secp256k1 |
//! | ECC CDH | `bouncycastle_ec::eccdh::self_test` | every ECC CDH key generation, public key and agreement on the NIST and Brainpool curves |
//!
//! SHA-1 and the SHA-2 hashes come first, so that HMAC, and any later self-test built on a hash,
//! runs over a hash that has passed; the KDFs and Hash_DRBG, built on the hashes and HMAC, come
//! after them, and ECDSA, whose KAT hashes with SHA-256 and keys RFC 6979's HMAC, and ECC CDH
//! last. Every generated ECDSA and ECC CDH key pair also passes a pair-wise consistency test
//! before it is returned. Each algorithm crate has one `fips` feature for all of its CASTs, so
//! every build of this crate runs all fifteen.
//!
//! The services that have no self-test
//! pass a module-wide gate instead (`bouncycastle_digest::integrity::module_gate`): SM3, RIPEMD,
//! BLAKE2 and BLAKE3, HMAC and the KDFs over them or over a hash from another crate, PBKDF2 and
//! scrypt; SM4, ARIA, Camellia, and two-key Triple-DES, offered for legacy decryption only;
//! ChaCha20, Poly1305 and ChaCha20-Poly1305; the SP 800-108 KDFs, ahead of their PRF's gate;
//! TSS1 secret sharing; the block cipher modes over a permutation from another crate, and the
//! stream cipher over a keystream from one; and in `bouncycastle-ec`, ECDSA over SM3 or
//! RIPEMD-160, ECC CDH on secp256k1 or the SM2 curve, Ed25519 and Ed448, X25519 and X448, SM2, the
//! DHKEM (which over P-256, P-384 and P-521 runs ECC CDH, and goes through its gate and pair-wise
//! consistency test), and the key generation and scalar multiplications of its `Curve` trait and
//! `hazmat` module. None of them is made in the error state, nor, in a program built with
//! `--cfg bouncycastle_fips_integrity`, before the software integrity test has passed, and what
//! was made before a failure stops at its next step. For a mode over a permutation from another
//! crate that means its key, its workers and each of their steps, through the hazmat `Mode`
//! traits too: the mode is this module's, so it asks `BlockPermutation::assert_operational` where
//! it makes a worker and at each step, and the provided body of that hook is the error-state
//! check. The other crate's permutation is not a service of this module, and its own block
//! methods run as before. `bouncycastle-rng` has no such service: Hash_DRBG is all it offers.
//!
//! In the error state every entry point that performs or begins a cryptographic operation, makes
//! a worker, draws from an RNG, or writes output asks the gate before it can return, so its
//! answer comes ahead of any error the arguments or the object's state would get. A key's
//! `wrap_out_len` and `unwrap_out_max_len` are among them, since each makes a wrapper to ask.
//! What still runs produces no cryptographic output:
//!
//! * a length computed by a worker or a type, KBKDF's `fixed_input_out` and the padding helpers;
//!   a status or a description read, or a description built (`HKDFDescription::with_salt`);
//!   a stream cipher's `keystream()`, `position()` and `remaining_blocks()`;
//!   `Debug`; a key or a worker's state cloned, compared or given another type parameter;
//! * a public value decoded or encoded, `ecdsa::der` included, and a private key decoded (the
//!   Ed25519, Ed448, X25519, X448 and SM2 signing private keys excepted, which compute the
//!   public key); `KeyMaterial`, hex and base64 in `bouncycastle-core` and `bouncycastle-utils`;
//! * a KDF engine made with no key (`new`, a description's `engine` and the builder steps
//!   `with_counter` and `with_key_control_guard`; its every step that takes data asks),
//!   scrypt's parameters, and a hazmat `Mode::key_state` that only stores its permutation;
//! * a Poly1305 key moved into its worker (`into_generator`, `into_verifier`), whose every step
//!   asks: a check there has the caller keep a copy of the key on its stack;
//! * `integrity::image_hmac`'s search of an image for its slot, which comes before its HMAC;
//! * `bouncycastle-ec`'s arithmetic and codecs over values that are not key objects: `curve`,
//!   `barrett`, `inverse_vartime`, `sm2::extra_bits`, and the field, scalar and point arithmetic
//!   of `hazmat`;
//! * `core::hazmat::FixedSeedRNG`, which is for tests.
//!
//! The crates outside the boundary (`bouncycastle-pqc`, `-modexp`, `-hybrid`) are not held to
//! this: their own argument checks, key codecs and arithmetic answer, and every operation of
//! theirs that hashes, enciphers or uses one of this module's keys stops at this module's gate.
//!
//! # Usage Examples
//!
//! Power on once, first thing in `main`, and stop if it fails (without it, the first use of each
//! algorithm -- a SHA-1, SHA-2 or SHA-3 hash, an HMAC key, an AES or three-key Triple-DES key, an
//! Ascon hash or key, a KDF derivation, a Hash_DRBG, an ECDSA or ECC CDH key pair, signer,
//! verifier or agreement -- runs its self-test, and a failure there refuses that use and every
//! later one):
//!
//! ```
//! use bouncycastle_fips::power_on_self_tests;
//!
//! if let Err(e) = power_on_self_tests() {
//!     eprintln!("FIPS 140-3 self-tests failed: {e:?}");
//!     std::process::exit(1);
//! }
//! ```
//!
//! Re-run the CASTs on demand -- the periodic self-test of IG 10.3.E -- and report each
//! algorithm's status; services stay usable while it runs:
//!
//! ```
//! use bouncycastle_fips::{SELF_TESTED, power_on_self_tests, run_self_tests, self_test_status};
//!
//! power_on_self_tests().expect("self-tests pass");
//! let result = run_self_tests();
//! for algorithm in SELF_TESTED {
//!     println!("{}: {:?}", algorithm.name(), self_test_status(*algorithm));
//! }
//! result.expect("self-tests pass again");
//! ```
//!
//! Print the module table, the toolchain record and the module HMAC, for comparison with the
//! Security Policy:
//!
//! ```
//! use bouncycastle_fips::{module_info, module_table};
//!
//! // In the format of `dev_scripts/fips_module_hmac.py`; see ModuleInfo.
//! let info = module_info().expect("HMAC-SHA-512 passes its self-test");
//! print!("{info}");
//! assert_eq!(info.table, module_table());
//! ```
//!
//! `examples/crypto_officer.rs` runs the whole flow. `README.md` beside this crate's manifest is
//! a one-page design note: the decisions behind the layout, the gate and error-state model, the
//! scope and what is deferred.
//!
//! # Approved mode
//!
//! The module boundary holds non-approved services as well as approved ones, and the algorithm
//! crates are generic over hashes and RNGs that need not be approved. With the `approved-only`
//! feature, the `approved` module names some approved services: HMAC and the KDFs over the
//! approved hashes as type aliases, and ECDSA and ECC CDH key generation and signing through
//! wrappers that take only a Hash_DRBG. The aliased types keep every method they have, so it
//! narrows nothing for a caller who does not keep to those names; its docs list what stays
//! reachable. The feature is recorded in [`toolchain`]; it adds no gate and removes nothing.
//! cli-fips/APPROVED_MODE.md says why, and describes the approved-mode CLI,
//! which turns the feature on but does not use the module.
//!
//! # The software integrity test
//!
//! A program built with `--cfg bouncycastle_fips_integrity` (in `RUSTFLAGS`) also runs the
//! pre-operational software integrity test, `bouncycastle_digest::integrity`: HMAC-SHA-512 over
//! the program's own file, against a value a post-link step writes into a slot in the finished
//! binary: `cargo run -p bouncycastle-fips --example install_integrity_hmac -- <program>`, from
//! a checkout of this repository (bc-fips-tools-rust's `cargo bc-fips install` does not write
//! this format yet). It covers every
//! byte of the file but the value itself, not only the module's code, because cross-crate inlining and
//! LTO put module code inside the application's functions: the code, the constants, the
//! segments the loader writes to (`.data`, `.got`, `.init_array`, and everything under RELRO
//! such as `.data.rel.ro`, which holds every `static` with a pointer in it, this crate's table
//! of self-tests among them) and what is in no loaded segment (section headers, symbols, debug
//! info). The program reads its file through `/proc/self/exe`, and in the same pass compares
//! each read-only segment it was loaded with to the file's bytes. It needs the SHA-512 and HMAC
//! self-tests, which run before it, and every gate waits on it, the module-wide one included, so
//! it runs before the first service whether or not [`power_on_self_tests`] is called. **Until the tool has run on a binary, its
//! slot is empty and every gated service, self-tested or not, is refused.** It is a `cfg`
//! and not a cargo feature so that
//! `--all-features`, `cargo test --workspace` and `cargo mutants` never turn it on; Linux and
//! Android only (any other target is a `compile_error!`), and executables only: in a shared
//! object (a `cdylib`, a JNI library, a Python extension, an Android app's library) the slot is
//! the object's and the file read is the host program's, so the test cannot pass.
//!
//! # The module source pin
//!
//! Every build embeds the module table ([`module_table`]): each crate inside the module boundary,
//! with the HMAC-SHA-512 of its sources (`src/`, `Cargo.toml`, `build.rs`) under the public key
//! [`MODULE_HMAC_KEY`], and the record of the toolchain that built it ([`toolchain`]). The module
//! HMAC ([`module_hmac`]) is derived from the table. It depends only on the sources, not on the
//! program that links the module or how it was built, so it is the value a validated version
//! publishes in its Security Policy; `dev_scripts/fips_module_hmac.py` recomputes it from a
//! checkout. The boundary is this crate and the normal-dependency closure of the family crates
//! it self-tests, each crate whole: `bouncycastle-core`, `-digest`, `-ec`, `-fips-image`, `-rng`,
//! `-symmetric` and `-utils`. Their non-approved algorithms (SM3, SM4, ARIA, Camellia, SM2, ...)
//! are inside it, as non-approved services. A row covers the crate's `Cargo.toml`, `build.rs`
//! and every `.rs` file under `src/`. One file compiled into this crate is in no row:
//! `expected_module_hmac.hex`, beside its `Cargo.toml`, which holds the published module HMAC
//! that the table gives, as 128 hex digits. It is text, not Rust, so nothing in it can be code;
//! a changed value can only make the comparison fail. The build refuses any other file under
//! this crate's `src/` that a row would not cover. The table itself is compiled in from a file
//! the build script writes, and the build script's crate (`bouncycastle-fips-build`) has no
//! row: it is build tooling, trusted as the compiler is.
//!
//! The table also has a row for each crate from crates.io inside the boundary (`getrandom`,
//! `cfg-if`, `libc`, `r-efi`), made from its pinned name, version and registry checksum
//! ([`external_crates`]). This crate's `Cargo.toml` asks for those versions with `=`, so a
//! program that uses the module resolves to exactly them or does not build; the script checks a
//! program's `Cargo.lock` (`--lock`) for a `[patch]` that keeps the version and changes the
//! contents. See crypto/fips/EXTERNAL_CRATES.md.
//!
//! With `--cfg bouncycastle_fips_validated`, the build fails unless the module HMAC equals the
//! published constant compiled into this crate (the `cfg` must reach this crate's build script,
//! which compares them: `RUSTFLAGS` or `build.rustflags`), and [`power_on_self_tests`] and
//! [`pre_operational_self_tests`] check it again (the module integrity check). **No version is validated yet**: until one is, the constant is the
//! module HMAC of the module crates as last updated, so any change to one fails a validated
//! build until it is updated; the failing build prints the new value. The build fails, whatever the `cfg`, if a
//! module crate gains a dependency outside the module, or if the module's crates are not exactly
//! the dependencies this crate lists.
//!
//! # Inducing a self-test failure
//!
//! For testing what a failure does, a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="<algorithm>"'` (in `RUSTFLAGS`) has one bit of that
//! algorithm's compiled-in known answer wrong: `sha256` (the SHA-256 digest), `aes` (the
//! AES-GCM tag), `hash_drbg` (the returned bits) or `ecdsa` (the fixed-`k` signature). The
//! implementation is untouched, so its self-test runs as in any build, computes the right
//! value, and fails on the comparison: the first use of the algorithm is refused,
//! [`power_on_self_tests`] returns [`SelfTestError::KnownAnswerMismatch`] naming it, and the
//! module is in the error state. The cfg can only make a self-test fail, never pass. It is a
//! `cfg` and not a cargo feature for the reason the integrity test is one, no feature sets it,
//! the toolchain record shows it (`toolchain.cfg.bouncycastle_fips_corrupt_kat`), and the build
//! fails on a value that names no known answer. Each algorithm crate has one test of it
//! (`*_fips_corrupt_kat_tests`), this crate has `corrupt_kat_tests`, and `bc-rust-fips` is run
//! as such a build by its own tests.
//!
//! # Requirements
//!
//! Read from *Implementation Guidance for FIPS 140-3 and the Cryptographic Module Validation
//! Program* (NIST CMVP), last update 2026-12-03, at
//! <https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf>.
//! The self-test section is **IG 10.3.A, "Cryptographic Algorithm Self-Test Requirements"**
//! (last modified 2026-11-20); bracketed numbers are the ISO/IEC 19790:2012 shall-statements the
//! IG quotes.
//!
//! When:
//! * A CAST is performed "prior to the first operational use of the cryptographic algorithm"
//!   (§7.10.3.2 [10.27]), and pass or fail is decided by the module "without external controls,
//!   externally provided input [test] text vectors, expected output results, or operator
//!   intervention" (§7.10.1 [10.01], [10.02]): vectors and answers are compiled in.
//! * The CAST of an algorithm runs before *any* of its services is used, even one with a
//!   different mode or key size (GeneralNote4: an AES GCM CAST covering GCM and ECB "shall be
//!   performed prior to the first use of either of these algorithms").
//! * Re-running is the periodic self-test (IG 10.3.E, whose header gives "Applicable Levels: 3
//!   and 4"; the Level 1 and 2 sentence that follows is from its Background, and this module
//!   follows its Resolutions as permissions). "At security levels 1 and 2, acceptable means for
//!   initiating the periodic self-tests include a provided service, resetting, rebooting or power
//!   cycling." A repeated CAST "may be run in the background without the need
//!   for inhibiting data output" (Resolution 5), so [`run_self_tests`] leaves services available.
//!   That covers CASTs only, "unlike pre-operational self-tests", and "it is acceptable for the
//!   cryptographic module vendor to choose which category of self-tests gets invoked periodically"
//!   (Resolution 4): [`run_self_tests`] repeats the CASTs, and a restart repeats the software
//!   integrity test and the module integrity check, before any service is available. A running
//!   program repeats the software integrity test with `bouncycastle_digest::integrity::self_test`,
//!   and every gate waits while it runs, as AS03.07 (below) asks of a pre-operational self-test:
//!   a new key, worker, hash or derivation waits for the result and is refused if it fails. A
//!   key or worker made before the re-run began keeps working through it, and stops with every
//!   other if it fails.
//!
//! What, for AES and Triple-DES (IG 10.3.A Resolution 1, "for symmetric-key algorithms, such as
//! SKIPJACK, Triple-DES, or AES"):
//! * An encryption and a decryption function are each "separately self-tested" (1.a, 1.b); for
//!   the decryption KAT "the data could be the encrypted value computed during the encryption
//!   test".
//! * AES only: the forward cipher and the inverse cipher are each self-tested at least once
//!   (1.c); "Typically, the following modes support the inverse function within the decryption
//!   mode: ECB, CBC, XTS, KW, KWP." Not Triple-DES, because "every approved Triple-DES mode
//!   involves running both a forward and an inverse application of the underlying DES
//!   algorithm".
//! * At least one authenticated mode "for each underlying algorithm implementation (i.e. AES and
//!   Triple-DES)" (1.d), by its hierarchy: "(i) A CAST for one of the following AES authenticated
//!   encryption modes is required if implemented: GCM, CCM, CMAC or GMAC. A CAST for Triple-DES
//!   CMAC is required if this mode is implemented"; a CAST of (i) covers KW/KWP (ii) and the
//!   unauthenticated modes (iii). bc-rust implements Triple-DES CMAC and TKW.
//! * "Note1: The Triple-DES and SKIPJACK algorithms are approved algorithms only for legacy
//!   decryption so only a CAST for decryption is required." IG C.M lists two- and three-key
//!   TDEA decryption, unwrapping and CMAC verification as legacy use.
//! * The smallest approved key length the module supports (§7.10.3.2 [10.29]), and one an
//!   approved service uses (GeneralNote5).
//!
//! What, for SHA-2 and HMAC:
//! * IG 10.3.A Resolution 2 lists "the minimal requirements for SHS algorithms": "a CAST for
//!   SHA-256 is required", "a CAST for SHA-224 is required if SHA-224 is implemented without
//!   SHA-256", "a CAST for SHA-512 is required", "a CAST for SHA-512/224 or SHA-512/256 is
//!   required if the SHA-512 CAST is not performed" and "a CAST for SHA-384 is required if
//!   SHA-384 is implemented without SHA-512". It also lists "a CAST for SHA-1 is required", and
//!   Note2, under Resolution 3, says why SHA-3 differs: "separate CASTs are needed for SHA-1,
//!   SHA-256 and SHA-512, if the module is designed to use these hash functions". SHA-1 has its
//!   own and is gated on it, and HMAC-SHA-1 on that and on the HMAC CAST. Both stay non-approved
//!   services: the `approved` module does not offer them, and GeneralNote8 allows a CAST there,
//!   "a CAST shall be performed prior to first time algorithm execution in the approved mode; but
//!   CASTs are NOT required (but are certainly permissible) prior to first time algorithm
//!   execution in the non-approved mode."
//! * IG 10.3.A Resolution 4: "if the module implements a HMAC function (FIPS 198-1), a CAST for
//!   HMAC is required and shall be performed with the HMAC function using at least one of the
//!   implemented underlying SHA-1, SHA-2, or SHA-3 algorithms."
//! * GeneralNote3: "All underlying approved algorithms used within a higher-level algorithm shall
//!   be self-tested, either with their own CAST or as part of a CAST for the higher-level
//!   algorithm." The HMAC CAST runs SHA-512 itself, so it needs no other CAST first.
//!
//! What, for SHA-3 and Ascon:
//! * IG 10.3.A Resolution 3: "At the minimum, the cryptographic module shall perform a CAST for
//!   one of the functions defined in FIPS 202 (SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128
//!   and SHAKE256) or SP 800-185 (cSHAKE, KMAC, TupleHash and ParallelHash), no matter how many of
//!   these functions the module may be designed to use." The SHA-3 CAST checks SHA3-256 and
//!   SHAKE128. Every function in the library, ML-KEM's, ML-DSA's and Ed448's included, runs on
//!   the one Keccak-p implementation in `bouncycastle_digest::sha3`, so the bullet that asks for a
//!   CAST per "several Keccak-p permutation implementations" does not apply.
//! * Resolution 3 again, for a higher-level algorithm over SHA-3 such as HMAC: perform "a CAST
//!   for this higher-level algorithm using a different function (if this configuration is
//!   implemented in the module) and have the FIPS 202 or SP 800-185 function implementation
//!   self-tested separately". The HMAC CAST runs over SHA-512, and the SHA-3 CAST tests SHA-3.
//! * IG 10.3.A Resolution 17, for SP 800-232: a CAST of Ascon-AEAD128 encryption, comparing "C
//!   and T", and of decryption, comparing P, where "The initial value for C and T shall be the
//!   results of a valid Ascon-AEAD128 encryption given K, N, A, and P"; and a CAST of each of
//!   Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128. Note31: "If a cryptographic module implements
//!   Ascon-Hash256 and/or Ascon-XOF128 in addition to Ascon-CXOF128, and the "Absorbing" and
//!   "Squeezing" steps are shared among these implementations, then a CAST for Ascon-CXOF128 is
//!   sufficient to meet the CAST requirement for Ascon-Hash256 and/or Ascon-XOF128." They share
//!   one sponge here.
//!
//! What, for the KDFs and Hash_DRBG:
//! * IG 10.3.A Resolution 8: "if the module implements an approved KDA (SP 800-56C rev1 or rev2),
//!   the module shall perform at least one CAST covering a SP 800-56Crev1 Section 4 one-step KDF
//!   (if implemented) and another CAST covering a SP 800-56Crev1 Section 5 two-step KDF (if
//!   implemented), including at least one auxiliary function for each", and "The implementations
//!   of the auxiliary functions used in the KDA CASTs do not require separate CASTs." The
//!   concatenation KDF is the one-step KDF (SP 800-56C Rev. 2 Section 4.1, hash auxiliary
//!   function) and HKDF the two-step one (Section 5.1: "[RFC 5869] specifies a version of the
//!   above extraction-then-expansion key-derivation procedure using HMAC for both the extraction
//!   and expansion steps").
//! * IG 10.3.A Resolution 9: a CVL is "an algorithm “component” ..., and no CAST is required for
//!   the approved CVL. This is a general rule. However, this Implementation Guidance document may
//!   specifically require self-testing CVLs (such as in IGs D.F and D.G)." IG D.F Additional
//!   Comment 11 does: "Self-tests are required for the CVL KDFs used as part of an approved key
//!   agreement scheme". The ANSI X9.63 KDF is the CVL KDF ECC CDH derives through.
//! * IG 10.3.A Resolution 6: CASTs "as specified in SP 800-90A Section 11.3" of each DRBG's
//!   "instantiate (11.3.2), generate (11.3.3), and reseed (11.3.4) functions", which "may be
//!   optimized in one sweep ... Instantiate with known data, Reseed with other known data,
//!   Generate and then compare the result to a pre-computed value." SP 800-90A Rev. 1 Section
//!   11.3.2: the instantiate test "shall use a security strength that will be available during
//!   normal operations"; prediction resistance, which 11.3.2, 11.3.3 and 11.3.4 would also have tested,
//!   is not implemented.
//!
//! What, for ECDSA and ECC CDH:
//! * IG 10.3.A Resolution 10: "for each FIPS 186-4 and FIPS 186-5 public key digital signature
//!   algorithm (RSA, DSA, ECDSA, deterministic ECDSA signature generation, EdDSA, and HashEdDSA), a
//!   CAST shall be performed"; "for deterministic ECDSA signature generation, the module shall
//!   have a deterministic ECDSA digital signature generation CAST"; and "for algorithms whose
//!   output vary for a given set of inputs such as DSA, ECDSA, and RSA PSS, they shall be
//!   self-tested as a CAST for signature generation and verification (as supported by the
//!   module). For a KAT, this requires the randomization parameter be fixed." Note10: "the ECDSA
//!   signature generation and deterministic ECDSA signature generation methods shall each have
//!   their own CAST if both are implemented in the approved mode"; Note9: "The signature
//!   verification CAST for signatures generated using deterministic ECDSA is met with an ECDSA
//!   signature verification CAST". So three checks, all on P-256 with SHA-256: Note17 asks for
//!   "any one of the implemented NIST-recommended curves ... in each of the implemented two types
//!   of fields", and every curve here is over a prime field.
//! * IG 10.3.A Resolution 11 refers key agreement to IG D.F: "For the ECC Diffie-Hellman CAST, it
//!   is sufficient to choose any NIST-recommended curve supported by one the module's ECC-based
//!   key shared secret computation schemes, select any point Q in the subgroup of size n of points
//!   on that curve and verify the correct computation of the x-coordinate of point P = hdQ, with 2
//!   <= d <= n-2". The X9.63 KDF the agreements derive through has its own CAST above.
//! * IG 10.3.A Additional Comment 1: "Though not a CAST, a pairwise consistency test (PCT) shall
//!   be conducted for every generated public and private key pair for the applicable approved
//!   algorithm", at minimum "the PCT that is required by the underlying algorithm standard (e.g.,
//!   SP 800-56Arev3 Section 5.6.2.1.4 option 'b' ...)", and "consistent with the intended use of
//!   the keys" when that is known. An ECDSA pair is a signing pair: a deterministic signature under
//!   the new private key is verified under the new public key. An ECC CDH pair gets option b: `dG`
//!   is recomputed and compared with `Q`. A failed PCT enters the error state like a failed CAST.
//! * EdDSA, which FIPS 186-5 approves, would need a CAST of its own under Resolution 10 (Note12:
//!   covering both Ed25519 and Ed448); it has none yet, so it is in the boundary as a
//!   non-approved service, behind the module-wide gate.
//!
//! On failure:
//! * A known-answer test whose output differs from the known answer "shall fail" (§7.10.3.2
//!   [10.28]).
//! * "If a cryptographic module fails a self-test, the module shall enter an error state"
//!   (AS10.07, as NIST SP 800-140 (March 2020) Section 6.10 gives it): the whole module, not the
//!   failed algorithm alone. Data output "shall be inhibited while performing manual entry,
//!   pre-operational self-tests, software/firmware loading and zeroisation; or when the
//!   cryptographic module is in an error state" (AS03.07, SP 800-140 Section 6.3). bc-rust
//!   inhibits the output of every self-tested service at its gate, and of every service with no
//!   self-test at the module-wide gate; what has no gate, listed under the table at the top,
//!   produces no cryptographic output.
//! * The software integrity test: "All software and firmware components within the cryptographic
//!   boundary shall [10.17] be verified using an approved integrity technique or EDC satisfying
//!   the requirements defined in \[Section\] 7.5. If the verification fails, the pre-operational
//!   software/firmware integrity test shall [10.18] fail" (§7.10.2.2, quoted in IG 5.A); and "A
//!   cryptographic algorithm that is used to perform the approved integrity technique for the
//!   pre-operational software/firmware test shall [10.20] first pass the cryptographic algorithm
//!   self-test specified in 7.10.3.2" (§7.10.1, quoted in IG 10.2.A), so HMAC-SHA-512's CAST runs
//!   first. As a pre-operational self-test it passes before the module offers a service, so every
//!   gate waits on it: the order §7.4.3.4 [04.31] (quoted in IG 10.3.F) states for loaded code,
//!   "withhold execution of any loaded or modified approved security functions until after the
//!   pre-operational self-tests specified in 7.10.2 have been successfully executed". ISO/IEC
//!   19790:2012 §7.10.2's own wording of that rule is not quoted in the IG.
//! * How a module leaves the error state is in AS10.08 to AS10.11, which neither the IG nor SP
//!   800-140 quotes (ISO/IEC 19790:2012 is not freely available). Project decision:
//!   a failure of any self-test stops every gated service, existing keys included, and
//!   only a restart of the program leaves the error state.
//!
//! # Known-answer vectors
//!
//! Each CAST's inputs and expected outputs are constants compiled into the algorithm crate that
//! runs it ([10.01] above); no vector file is read. Each is taken from a NIST source -- a CAVP or
//! ACVP vector set, or a specification's worked example -- or, for HMAC, an RFC's test vectors,
//! named with the file, group and case (or section) it was copied from, and checked against that
//! source. ACVP cases are cited with the ACVP-Server release whose sample files they come from,
//! since a case's `tcId` changes between releases. The CASTs of this build, in the order they
//! run, with the requirement each check meets:
//!
//! | CAST | Checks | Requirement | Vector source |
//! |---|---|---|---|
//! | SHA-1 | SHA-1 of a 3-byte message | 2 | CAVP `SHA1ShortMsg.rsp`, `[L = 20]`, `Len = 24` |
//! | SHA-256 | SHA-256 of a 3-byte message | 2 | CAVP `SHA256ShortMsg.rsp`, `[L = 32]`, `Len = 24` |
//! | SHA-512 | SHA-512 of a 3-byte message | 2 | CAVP `SHA512ShortMsg.rsp`, `[L = 64]`, `Len = 24` |
//! | HMAC | HMAC-SHA-512, 20-byte key, 8-byte message | 4 | RFC 4231 Section 4.2, "Test Case 1" |
//! | SHA-3 | SHA3-256 of a 3-byte message | 3 | ACVP-Server v1.1.0.43 `SHA3-256-2.0`, `tgId = 1`, `tcId = 843` |
//! | | SHAKE128 of a 3-byte message, 61 bytes out | 3 | ACVP-Server v1.1.0.43 `SHAKE-128-FIPS202`, `tgId = 1`, `tcId = 53` |
//! | AES | AES-128-GCM authenticated encryption | 1.a, 1.c (forward), 1.d(i) | CAVP `gcmEncryptExtIV128.rsp`, `[Keylen = 128] [IVlen = 96] [PTlen = 128] [AADlen = 128] [Taglen = 128]`, `Count = 0` |
//! | | AES-128-GCM authenticated decryption of the same CT and tag | 1.b | the same case |
//! | | AES-128-CBC decryption, four blocks | 1.c (inverse) | SP 800-38A Appendix F.2.2, `CBC-AES128.Decrypt` |
//! | Triple-DES | three-key TDEA-CBC encryption, two blocks | 1.a; not required by Note1 | CAVP `TCBCMMT3.rsp`, `[ENCRYPT]`, `COUNT = 1` |
//! | | three-key TDEA-CBC decryption, two blocks | 1.b, Note1 | CAVP `TCBCMMT3.rsp`, `[DECRYPT]`, `COUNT = 1` |
//! | | three-key TDEA-CMAC generation, 36-byte message | 1.d(i) | ACVP `CMAC-TDES` `vsId = 4014545`, `tgId = 6`, `tcId = 41` |
//! | | three-key TDEA-CMAC verification: the tag is accepted, a changed tag is not | 1.d(i), IG C.M | ACVP `CMAC-TDES` `vsId = 4014545`, `tgId = 15`, `tcId = 173` |
//! | Ascon-Hash256 | Ascon-CXOF128, 8-byte message, 2-byte customization, first 32 bytes out | 17, Note31 | ACVP-Server v1.1.0.43 `Ascon-CXOF128-SP800-232`, `tgId = 1`, `tcId = 10` |
//! | | Ascon-Hash256 of a 16-byte message | 17 | ACVP-Server v1.1.0.43 `Ascon-Hash256-SP800-232`, `tgId = 1`, `tcId = 52` |
//! | Ascon-AEAD128 | encryption, 4-byte message, 16-byte AD: C and the 128-bit tag | 17 | the Ascon designers' `ascon-c` at commit `446347f2`, `crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt`, `Count = 149` |
//! | | decryption of that C under the tag the encryption produced | 17 | the same case |
//! | HKDF | HKDF-SHA-256 extract and expand, 42 bytes out | 8 | RFC 5869 Appendix A.1, "Test Case 1" |
//! | one-step KDF | the concatenation KDF over SHA-512, 128 bytes out | 8 | ACVP-Server v1.1.0.43 `KDA-OneStep-Sp800-56Cr2`, `tgId = 26`, `tcId = 126` |
//! | ANSI X9.63 KDF | the X9.63 KDF over SHA-512 of a P-521 shared secret, 128 bytes out, two hash values | 9, D.F AC11 | ACVP-Server v1.1.0.43 `kdf-components-ansix9.63-1.0`, `tgId = 20` (`fieldSize = 521`), `tcId = 381` |
//! | Hash_DRBG | Hash_DRBG over SHA-256: instantiate, reseed, generate twice | 6 | CAVP `drbgvectors_pr_false/Hash_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0` |
//! | ECDSA | ECDSA P-256 SHA-256 signature generation with a fixed `k` | 10, Note16, Note17 | ACVP-Server v1.1.0.39 `ECDSA-SigGen-FIPS186-5`, `tgId = 14`, `tcId = 131` |
//! | | deterministic ECDSA P-256 SHA-256 signature generation | 10, Note10 | ACVP-Server v1.1.0.39 `DetECDSA-SigGen-FIPS186-5`, `tgId = 12`, `tcId = 111` |
//! | | ECDSA P-256 SHA-256 signature verification: the signature is accepted | 10, Note9 | ACVP-Server v1.1.0.39 `ECDSA-SigVer-FIPS186-5`, `tgId = 8`, `tcId = 54` |
//! | | ECDSA P-256 SHA-256 signature verification: a signature with a changed `s` is rejected | beyond 10 | ACVP-Server v1.1.0.44 `ECDSA-SigVer-FIPS186-5`, `tgId = 8`, `tcId = 53` |
//! | ECC CDH | the ECC CDH primitive on P-256: `Z` from `dIUT` and `QCAVS` | 11, D.F | CAVP `KAS_ECC_CDH_PrimitiveTest.txt` (CAVS 14.1), `[P-256]`, `COUNT = 0` |
//!
//! AES-128 and three-key TDEA are the smallest key lengths ([10.29]); the HMAC key, 160 bits, is
//! not below the 112 bits under which IG C.M lists HMAC as legacy. The `self_test` module docs in
//! `bouncycastle_digest::sha1`, `::sha2`, `::hmac`, `::sha3`, `::hkdf`, `::concatkdf`, `::x963kdf`,
//! `bouncycastle_symmetric::aes`, `::tdes`, `::ascon`, `bouncycastle_rng` and
//! `bouncycastle_ec::ecdsa`, `::eccdh` (private modules;
//! read them in the source) give the download each vector came from.
//!
//! # Feature unification
//!
//! Cargo unifies a package's features across everything built together, so `cargo build
//! --workspace` / `cargo test --workspace`, which build this crate, build every algorithm crate
//! with its `fips` feature on, as does `--all-features`. The features are additive: because a gate
//! runs its self-test on first use, every other test of those crates passes with the gates on.
//! Building one crate on its own (`-p`) leaves them off, unless it asks for them.
//!
//! # Memory Usage
//!
//! The state is a byte per self-tested algorithm and one for the module error state, all in
//! `static`s. The stack the self-tests use is that of the CASTs they run.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **Not a validated module.** See the top of this page.
//! * **The gates are build-wide.** Cargo turns a feature on for the whole build if any one
//!   dependency asks for it, so once anything in a program depends on this crate, every service
//!   of a self-tested algorithm, in every library in that program, goes through its gate. The
//!   first use of each algorithm, wherever it is made, runs that algorithm's self-test, and if it
//!   fails, that library's key constructor, EC key generation or KDF returns the error -- or, for a SHA-1, SHA-2, SHA-3 or
//!   Ascon hash or XOF or a Hash_DRBG, whose constructors return no `Result`, panics -- and the
//!   whole module is in the error state. To find out at startup rather than in whichever library encrypts first, call
//!   [`power_on_self_tests`] first, before starting threads or initialising libraries.
//! * **One module per process, and per copy of `bouncycastle-core`.** The statuses and the error
//!   state are process-global `static`s in `bouncycastle-core`. Its `links` key makes a Cargo
//!   build graph with two versions of it a resolution error, so a program Cargo builds has one
//!   set. Two libraries built apart, each with its own copy of the module (two `cdylib`s loaded
//!   into one process, say), have one set each, and a failure in one does not stop
//!   the other.
//! * **Fork after the self-tests, not during them.** A child forked while another thread runs
//!   a self-test or the software integrity test has the status `Running` and no thread to
//!   finish the run: its first service of that algorithm (of any, for the integrity test) waits
//!   for ever, so it offers none. Fork once [`pre_operational_self_tests`] or
//!   [`power_on_self_tests`] has returned, or `exec` in the child.
//! * **The error state is permanent.** After a failure, an existing key or worker of a
//!   gated service panics on its next operation, including in code that does not expect a
//!   panic. Under `panic = "abort"` that ends the process; under unwinding, code that catches the
//!   panic must not treat the operation as having produced output.
//! * **Anyone can stop the module.** `bouncycastle_core::fips::enter_error_state` is public so
//!   that the algorithm crates can report a failed pair-wise consistency test. It is not an
//!   operator service. Nothing can clear it or record a pass, but any code in the process can
//!   stop every gated service with it.
//! * **The self-tests detect a faulty implementation**, not misuse: they say nothing about how
//!   keys, nonces or IVs are chosen.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

pub use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm};

#[cfg(feature = "approved-only")]
pub mod approved;
mod module_table;

pub use module_table::{
    CHECKSUM_LEN, CrateFeatures, ExternalCrate, MODULE_HMAC_KEY, MODULE_HMAC_LEN, ModuleInfo,
    ModuleTableEntry, ToolchainRecord, external_crates, module_hmac, module_info, module_table,
    toolchain,
};

use bouncycastle_core::fips::error_state;

/// The text of `expected_module_hmac.hex`: the published module HMAC of the validated version of
/// the module, which `--cfg bouncycastle_fips_validated` holds the build and the power-on
/// self-tests to. `build.rs` reads the same file.
///
/// No version of the module is validated yet. Until one is, the file holds the module HMAC of
/// the boundary crates as last updated; any change to a boundary crate makes a validated build
/// fail until it is updated, which is the gate doing its job. The failing build prints the new
/// value. A `cfg`, not a cargo feature, so that `--all-features` does not turn the gate on in
/// every development build.
///
/// The file is outside `src/` and in no row of the module table, since the value depends on this
/// crate's row. The source pin lets non-test code of a hashed file read another file into the
/// program in two places, each only in its own words: here (`UNHASHED_MODULE_INCLUDE` in
/// crypto/fips-build), and where `module_table.rs` includes the table the build script writes
/// (`GENERATED_TABLE_INCLUDE`).
#[cfg(any(bouncycastle_fips_validated, test))]
const EXPECTED_MODULE_HMAC_HEX: &str = include_str!("../expected_module_hmac.hex");

/// The published module HMAC, decoded when this crate is compiled: a file that is not 128
/// lowercase hex digits and a line end does not build.
#[cfg(bouncycastle_fips_validated)]
pub(crate) const EXPECTED_MODULE_HMAC: [u8; MODULE_HMAC_LEN] =
    match decode_module_hmac(EXPECTED_MODULE_HMAC_HEX) {
        Some(hmac) => hmac,
        None => panic!("expected_module_hmac.hex is not 128 lowercase hex digits and a line end"),
    };

/// The module HMAC that `text` holds: 128 lowercase hex digits, followed by nothing, a line
/// feed, or a carriage return and a line feed (a Windows checkout's line end). `None` for
/// anything else. `parse_expected` in crypto/fips-build reads the same form for `build.rs`.
#[cfg(any(bouncycastle_fips_validated, test))]
const fn decode_module_hmac(text: &str) -> Option<[u8; MODULE_HMAC_LEN]> {
    let digits = match text.as_bytes() {
        [digits @ .., b'\r', b'\n'] | [digits @ .., b'\n'] => digits,
        digits => digits,
    };
    if digits.len() != 2 * MODULE_HMAC_LEN {
        return None;
    }
    let mut hmac = [0u8; MODULE_HMAC_LEN];
    let mut i = 0;
    while i < MODULE_HMAC_LEN {
        let (Some(high), Some(low)) = (hex_digit(digits[2 * i]), hex_digit(digits[2 * i + 1]))
        else {
            return None;
        };
        hmac[i] = (high << 4) | low;
        i += 1;
    }
    Some(hmac)
}

/// The value of the lowercase hex digit `c`.
#[cfg(any(bouncycastle_fips_validated, test))]
const fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// The algorithms whose self-tests this build runs, in the order they run.
pub const SELF_TESTED: &[SelfTestedAlgorithm] = &[
    SelfTestedAlgorithm::SHA1,
    SelfTestedAlgorithm::SHA256,
    SelfTestedAlgorithm::SHA512,
    SelfTestedAlgorithm::HMAC,
    #[cfg(bouncycastle_fips_integrity)]
    SelfTestedAlgorithm::SoftwareIntegrity,
    #[cfg(bouncycastle_fips_validated)]
    SelfTestedAlgorithm::ModuleIntegrity,
    SelfTestedAlgorithm::SHA3,
    SelfTestedAlgorithm::AES,
    SelfTestedAlgorithm::TDES,
    SelfTestedAlgorithm::AsconHash,
    SelfTestedAlgorithm::AsconAEAD,
    SelfTestedAlgorithm::HKDF,
    SelfTestedAlgorithm::ConcatKDF,
    SelfTestedAlgorithm::X963KDF,
    SelfTestedAlgorithm::Hash_DRBG,
    SelfTestedAlgorithm::ECDSA,
    SelfTestedAlgorithm::ECC_CDH,
];

/// One algorithm crate's self-test entry point.
struct SelfTest {
    algorithm: SelfTestedAlgorithm,
    /// Runs the algorithm's CAST; a failure enters the module error state.
    run: fn() -> Result<(), SelfTestError>,
    /// The algorithm's current status.
    status: fn() -> SelfTestStatus,
    /// A pre-operational self-test (the software integrity test, the module integrity check)
    /// rather than a CAST: [`run_self_tests`] does not repeat it once it has passed (see
    /// [`skip`]).
    pre_operational: bool,
}

/// The algorithm crates' self-tests, in the order of [`SELF_TESTED`].
const SELF_TESTS: &[SelfTest] = &[
    SelfTest {
        algorithm: SelfTestedAlgorithm::SHA1,
        run: bouncycastle_digest::sha1::self_test,
        status: bouncycastle_digest::sha1::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::SHA256,
        run: bouncycastle_digest::sha2::sha256_self_test,
        status: bouncycastle_digest::sha2::sha256_self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::SHA512,
        run: bouncycastle_digest::sha2::sha512_self_test,
        status: bouncycastle_digest::sha2::sha512_self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::HMAC,
        run: bouncycastle_digest::hmac::self_test,
        status: bouncycastle_digest::hmac::self_test_status,
        pre_operational: false,
    },
    #[cfg(bouncycastle_fips_integrity)]
    SelfTest {
        algorithm: SelfTestedAlgorithm::SoftwareIntegrity,
        run: bouncycastle_digest::integrity::self_test,
        status: bouncycastle_digest::integrity::self_test_status,
        pre_operational: true,
    },
    #[cfg(bouncycastle_fips_validated)]
    SelfTest {
        algorithm: SelfTestedAlgorithm::ModuleIntegrity,
        run: module_table::validated::self_test,
        status: module_table::validated::status,
        pre_operational: true,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::SHA3,
        run: bouncycastle_digest::sha3::self_test,
        status: bouncycastle_digest::sha3::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::AES,
        run: bouncycastle_symmetric::aes::self_test,
        status: bouncycastle_symmetric::aes::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::TDES,
        run: bouncycastle_symmetric::tdes::self_test,
        status: bouncycastle_symmetric::tdes::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::AsconHash,
        run: bouncycastle_symmetric::ascon::hash_self_test,
        status: bouncycastle_symmetric::ascon::hash_self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::AsconAEAD,
        run: bouncycastle_symmetric::ascon::aead_self_test,
        status: bouncycastle_symmetric::ascon::aead_self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::HKDF,
        run: bouncycastle_digest::hkdf::self_test,
        status: bouncycastle_digest::hkdf::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::ConcatKDF,
        run: bouncycastle_digest::concatkdf::self_test,
        status: bouncycastle_digest::concatkdf::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::X963KDF,
        run: bouncycastle_digest::x963kdf::self_test,
        status: bouncycastle_digest::x963kdf::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::Hash_DRBG,
        run: bouncycastle_rng::self_test,
        status: bouncycastle_rng::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::ECDSA,
        run: bouncycastle_ec::ecdsa::self_test,
        status: bouncycastle_ec::ecdsa::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::ECC_CDH,
        run: bouncycastle_ec::eccdh::self_test,
        status: bouncycastle_ec::eccdh::self_test_status,
        pre_operational: false,
    },
];

/// Runs the self-test of every algorithm in [`SELF_TESTED`] that has not passed yet. Optional,
/// since each gate runs its algorithm's self-test on first use; call it once at startup, before
/// creating any service of those algorithms, to run them all up front and stop on a failure.
/// Calling it again after it succeeded, or after first use has run them, does nothing.
///
/// A constructor of a self-tested algorithm that returns no `Result` (a hash's `new` or
/// `Default`, `HashDRBG80090A::new_from_os`) panics where this returns an `Err`; its `# Panics`
/// section points here. Once this has returned `Ok`, such a constructor panics only after a later
/// failure that was itself reported as an `Err`: of [`run_self_tests`], or of a pair-wise
/// consistency test in ECDSA or ECC CDH key generation.
///
/// # Errors
///
/// [`SelfTestError::KnownAnswerMismatch`] for the first algorithm whose self-test fails; the
/// module is then in the error state until the program restarts. In the error state,
/// [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`] for the algorithm whose failure
/// entered it, without running anything. A call made while another thread is running a self-test
/// waits for that run and reports its result, so concurrent calls all succeed or all fail.
///
/// # Without `std`
///
/// **Call this before interrupts are enabled or tasks are started.** A call, or the first use of
/// a service, that finds a self-test running in another context waits for it with no time limit,
/// and without the `std` feature the wait can only spin. On one core, an interrupt handler or a
/// higher-priority task that pre-empts a context in the middle of a self-test, and then calls a
/// service of that algorithm, spins for ever: the context it waits for never runs again. Once
/// this has returned `Ok`, no service waits. With `std` the waiting thread yields instead
/// (`bouncycastle_core::fips`, "Waiting on a running self-test").
///
/// # Panics
///
/// If another thread puts the module in the error state while the Hash_DRBG or ECDSA self-test
/// runs. Those KATs reach SHA-256 (and ECDSA's, HMAC-SHA-256) through their public, gated types,
/// which panic in the error state; the self-test is recorded as failed and the panic propagates
/// from this call.
pub fn power_on_self_tests() -> Result<(), SelfTestError> {
    run(Run::PowerOn)
}

/// Runs the pre-operational self-tests that have not passed yet, and no other: the software
/// integrity test, in a program built with `--cfg bouncycastle_fips_integrity`, and the module
/// integrity check, with `--cfg bouncycastle_fips_validated`. Each first runs the SHA-512 and
/// HMAC self-tests if they have not passed, since both are HMAC-SHA-512 (ISO/IEC 19790:2012
/// Section 7.10.1 [10.20], quoted in the crate docs). Every other CAST is left to the first use of
/// its algorithm, where its gate runs it. In a build with neither `cfg` there is no
/// pre-operational self-test, and this runs nothing.
///
/// For a program that starts often and uses few algorithms each time, such as a command-line
/// tool: called first thing in `main`, it reports a program file that fails its integrity test
/// before anything else runs, at the cost of two CASTs and not all of them. A CAST that fails
/// later, at the first use of its algorithm, is reported there: as an `Err` by a function that
/// returns a `Result`, as a panic by a constructor that returns none.
/// [`power_on_self_tests`] is the call that reports every one of them as an `Err` up front.
/// Calling this again after it succeeded does nothing.
///
/// # Errors
///
/// [`SelfTestError::KnownAnswerMismatch`] for the first of these self-tests that fails: the
/// software integrity test, the module integrity check, or the SHA-512 or HMAC self-test ahead
/// of them; the module is then in the error state until the program restarts. In the error
/// state, [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`] for the algorithm whose
/// failure entered it, without running anything. A call made while another thread is running
/// one of these self-tests waits for that run and reports its result.
///
/// # Without `std`
///
/// As [`power_on_self_tests`], for the self-tests this runs: call it before interrupts are
/// enabled or tasks are started. The first use of any other algorithm still runs that
/// algorithm's self-test, and a context that pre-empts it there and waits on it spins for ever.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_fips::pre_operational_self_tests;
///
/// if let Err(e) = pre_operational_self_tests() {
///     eprintln!("FIPS 140-3 pre-operational self-tests failed: {e:?}");
///     std::process::exit(1);
/// }
/// ```
pub fn pre_operational_self_tests() -> Result<(), SelfTestError> {
    run(Run::PreOperational)
}

/// Runs every CAST in [`SELF_TESTED`] again, whether or not it passed before: the on-demand
/// periodic self-test (FIPS 140-3 IG 10.3.E). Services stay available while it runs (IG 10.3.E
/// Resolution 5). The software integrity test and the module integrity check run only if they
/// have not passed yet; a restart repeats them. It cannot clear a failure; only a restart does.
/// A call made while another context's call is running waits for it, as [`power_on_self_tests`]
/// does: without `std`, do not call this from a context that can pre-empt another one that calls
/// it.
///
/// # Errors
///
/// As [`power_on_self_tests`].
///
/// # Panics
///
/// As [`power_on_self_tests`].
pub fn run_self_tests() -> Result<(), SelfTestError> {
    run(Run::OnDemand)
}

/// The current status of `algorithm`'s self-test. An algorithm this build does not self-test
/// (not in [`SELF_TESTED`]) is always [`SelfTestStatus::NotRun`]. Once any self-test has failed,
/// every algorithm in [`SELF_TESTED`] reports [`SelfTestStatus::Failed`].
pub fn self_test_status(algorithm: SelfTestedAlgorithm) -> SelfTestStatus {
    SELF_TESTS
        .iter()
        .find(|t| t.algorithm == algorithm)
        .map_or(SelfTestStatus::NotRun, |t| (t.status)())
}

/// Which self-tests a call runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Run {
    /// [`power_on_self_tests`]: every one that has not passed.
    PowerOn,
    /// [`pre_operational_self_tests`]: the pre-operational ones that have not passed.
    PreOperational,
    /// [`run_self_tests`]: every CAST, and the pre-operational ones that have not passed.
    OnDemand,
}

/// [`power_on_self_tests`], [`pre_operational_self_tests`] and [`run_self_tests`].
fn run(which: Run) -> Result<(), SelfTestError> {
    // The module error state, whoever entered it: report the algorithm that failed first.
    if let Some(failed) = error_state() {
        return Err(SelfTestError::NotPassed(failed, SelfTestStatus::Failed));
    }
    for t in SELF_TESTS {
        if skip(which, t.pre_operational, (t.status)()) {
            continue;
        }
        // A failing self-test enters the module error state itself, which stops every self-tested
        // algorithm.
        (t.run)()?;
    }
    Ok(())
}

/// Whether [`run`] leaves out a self-test whose status is `status`: one that has passed, at
/// power-on, and on demand too if it is pre-operational; and every CAST, whatever its status,
/// when only the pre-operational tests are asked for (the CASTs those are built on are run by the
/// tests themselves). IG 10.3.E Resolutions 4
/// and 5, quoted in the crate docs, let only a repeated CAST run without inhibiting output and
/// let the vendor choose which tests repeat, so the on-demand run repeats the CASTs, and a
/// restart repeats the pre-operational tests before any service is available. One that has not passed
/// still runs, so calling [`run_self_tests`] first is a full power-on.
fn skip(which: Run, pre_operational: bool, status: SelfTestStatus) -> bool {
    let passed = status == SelfTestStatus::Passed;
    match which {
        Run::PowerOn => passed,
        Run::PreOperational => !pre_operational || passed,
        Run::OnDemand => pre_operational && passed,
    }
}

// `SELF_TESTS` is private, and an entry of it missing from `SELF_TESTED`, or the other way round,
// would be skipped by `self_test_status` or by the runs without any public call noticing.
#[cfg(test)]
mod tests {
    use super::*;

    // Which run leaves out what; not observable through the public API, as a passed self-test
    // that runs again passes again, and the integrity tests are only in a `cfg` build.
    #[test]
    fn skip_leaves_out_passed_tests_at_power_on_and_passed_integrity_tests_on_demand() {
        use SelfTestStatus::*;
        for status in [NotRun, Running, Passed, Failed] {
            let passed = status == Passed;
            // Power-on: anything that has passed.
            assert_eq!(skip(Run::PowerOn, false, status), passed, "{status:?}");
            assert_eq!(skip(Run::PowerOn, true, status), passed, "{status:?}");
            // On demand: a CAST always runs; a pre-operational test only if it has not passed.
            assert!(!skip(Run::OnDemand, false, status), "{status:?}");
            assert_eq!(skip(Run::OnDemand, true, status), passed, "{status:?}");
            // Pre-operational only: a CAST never runs; a pre-operational test if it has not
            // passed.
            assert!(skip(Run::PreOperational, false, status), "{status:?}");
            assert_eq!(skip(Run::PreOperational, true, status), passed, "{status:?}");
        }
    }

    #[test]
    fn integrity_tests_are_the_pre_operational_ones() {
        for t in SELF_TESTS {
            let integrity = matches!(
                t.algorithm,
                SelfTestedAlgorithm::SoftwareIntegrity | SelfTestedAlgorithm::ModuleIntegrity
            );
            assert_eq!(t.pre_operational, integrity, "{:?}", t.algorithm);
        }
    }

    /// 64 bytes whose 128 hex digits have every digit in both places of a byte: byte `i` is
    /// `37 * i + 0xa5`.
    const HEX: &str = "a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20\
                       456a8fb4d9fe23486d92b7dc01264b7095badf04294e7398bde2072c51769bc0";

    fn hex_bytes() -> [u8; MODULE_HMAC_LEN] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(0xa5))
    }

    /// `HEX` with `tail` after it, decoded.
    fn decoded_with(tail: &[u8]) -> Option<[u8; MODULE_HMAC_LEN]> {
        let mut text = [0u8; 2 * MODULE_HMAC_LEN + 4];
        text[..HEX.len()].copy_from_slice(HEX.as_bytes());
        text[HEX.len()..HEX.len() + tail.len()].copy_from_slice(tail);
        decode_module_hmac(core::str::from_utf8(&text[..HEX.len() + tail.len()]).unwrap())
    }

    // The decoder of `expected_module_hmac.hex` runs when the crate is compiled, and only in a
    // validated build, so no public call reaches it; these run it on known values.
    #[test]
    fn the_module_hmac_decodes_from_128_hex_digits_and_one_line_end() {
        assert_eq!(HEX.len(), 2 * MODULE_HMAC_LEN);
        for tail in [&b""[..], b"\n", b"\r\n"] {
            assert_eq!(decoded_with(tail), Some(hex_bytes()), "{tail:?}");
        }
        for tail in [&b"\r"[..], b"\n\n", b"\r\n\n", b"\n\r", b" ", b" \n", b"0", b"00", b"00\n"] {
            assert_eq!(decoded_with(tail), None, "{tail:?}");
        }
        assert_eq!(decode_module_hmac(""), None);
        assert_eq!(decode_module_hmac("\n"), None);
        assert_eq!(decode_module_hmac(&HEX[1..]), None);
        assert_eq!(decode_module_hmac(&HEX[2..]), None);
    }

    // A byte that is not a lowercase hex digit, in either place of any byte, is refused.
    #[test]
    fn a_text_with_anything_but_a_lowercase_hex_digit_is_refused() {
        for at in 0..HEX.len() {
            for bad in *b"AFg`/:G@ \nx" {
                let mut text = [0u8; 2 * MODULE_HMAC_LEN];
                text.copy_from_slice(HEX.as_bytes());
                text[at] = bad;
                let text = core::str::from_utf8(&text).unwrap();
                assert_eq!(decode_module_hmac(text), None, "{bad} at {at}");
            }
        }
    }

    #[test]
    fn the_hex_digits_are_0_to_9_and_a_to_f() {
        for c in 0..=u8::MAX {
            let value = match c {
                b'0'..=b'9' => Some(c - 0x30),
                b'a'..=b'f' => Some(c - 0x61 + 10),
                _ => None,
            };
            assert_eq!(hex_digit(c), value, "{c}");
        }
        assert_eq!(hex_digit(b'0'), Some(0));
        assert_eq!(hex_digit(b'9'), Some(9));
        assert_eq!(hex_digit(b'a'), Some(10));
        assert_eq!(hex_digit(b'f'), Some(15));
    }

    // The compile-time check of a validated build, which other builds do not make: the file in
    // this checkout decodes.
    #[test]
    fn the_checked_in_file_decodes() {
        assert!(decode_module_hmac(EXPECTED_MODULE_HMAC_HEX).is_some());
    }

    #[test]
    fn self_tests_are_the_self_tested_algorithms_in_order() {
        assert!(SELF_TESTS.iter().map(|t| t.algorithm).eq(SELF_TESTED.iter().copied()));
    }
}
