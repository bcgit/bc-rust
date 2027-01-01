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
//! asked for it. (A validated build also needs a start-up call: see
//! [below](#validated-builds-need-a-start-up-call).) This crate turns those features on and runs
//! the self-tests in order. A failure of any of them puts the whole module in the error state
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
//! # Validated builds need a start-up call
//!
//! In a program built with `--cfg bouncycastle_fips_validated`, **the application must call
//! [`power_on_self_tests`] or [`pre_operational_self_tests`] before it uses the module** (or
//! [`run_self_tests`], which does as much on its first call). Until one of them has run the
//! module integrity check, and it has passed, every gate refuses: a function that returns a
//! `Result` gives its own error with [`SelfTestStatus::NotRun`], and a constructor that returns
//! none panics, naming the call to make. That goes for every service of the module, those with no
//! self-test included, wherever in the program it is asked for. A refusal is not a failure: it
//! does not enter the error state, and the services are available once the call has returned
//! `Ok`. Make the call first thing in `main`, before starting threads: a service asked for while
//! the call is at work may be refused in the same way. So is an algorithm's own `self_test()`
//! function, with [`SelfTestError::NotPassed`] for [`SelfTestedAlgorithm::ModuleIntegrity`] and
//! [`SelfTestStatus::NotRun`]; those of SHA-1, SHA-2, HMAC and the software integrity test,
//! which come ahead of the check, run.
//!
//! The check is a pre-operational self-test, so no service may come before it (AS03.07, under
//! [Requirements](#requirements)). A gate cannot run it on first use, as it runs the others: the
//! table it is run over is this crate's, and the gates are in the crates this one depends on.
//! In any other build there is no such check, and first use alone is enough.
//!
//! Such a build needs `--cfg bouncycastle_fips_integrity` as well, and does not compile without
//! it: the module integrity check covers the table of source HMACs, not the code that runs, so
//! it does not replace the software integrity test. That limits it to that test's targets, Linux
//! and Android, and the program needs its value written after it is linked.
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
//! | PBKDF2 | `bouncycastle_digest::pbkdf2::self_test` | every derivation of PBKDF2 over SHA-1, SHA-2 or SHA-3, and of scrypt, whose first and last steps are PBKDF2 |
//! | KBKDF | `bouncycastle_symmetric::kbkdf::self_test` | every derivation of the SP 800-108 counter, feedback and double-pipeline KDFs over HMAC with SHA-1, SHA-2 or SHA-3, or over CMAC with AES, and of the KDF Using KMAC |
//! | Hash_DRBG | `bouncycastle_rng::hash_drbg_self_test` | every Hash_DRBG, over SHA-256 or SHA-512 |
//! | HMAC_DRBG | `bouncycastle_rng::hmac_drbg_self_test` | every HMAC_DRBG, over SHA-256 or SHA-512 |
//! | CTR_DRBG | `bouncycastle_rng::ctr_drbg_self_test` | every CTR_DRBG, over AES-128, AES-192 or AES-256, with the derivation function or without |
//! | ECDSA | `bouncycastle_ec::ecdsa::self_test` | every ECDSA key generation, public key, signer and verifier with SHA-1 or a SHA-2 or SHA-3 hash, on the NIST and Brainpool curves and secp256k1 |
//! | Ed25519 | `bouncycastle_ec::ed25519::self_test` | every Ed25519 and Ed25519ph key generation, key-pair check, private-key decoding, public key, signer, verifier, signature and verification |
//! | Ed448 | `bouncycastle_ec::ed448::self_test` | every Ed448 and Ed448ph key generation, key-pair check, private-key decoding, public key, signer, verifier, signature and verification |
//! | ECC CDH | `bouncycastle_ec::eccdh::self_test` | every ECC CDH key generation, public key and agreement on the NIST and Brainpool curves |
//! | RSA | `bouncycastle_modexp::rsa::self_test` | every RSA key generation, key-pair validation, signer, verifier, signature, verification and EMSA-PSS encoding, RSASSA-PKCS1-v1_5 and RSASSA-PSS, every RSAES-OAEP encapsulator, decapsulator, key transport and recovery, and every RSASVE encapsulator and decapsulator, raw and with HKDF, of every modulus size and hash |
//! | SLH-DSA | `bouncycastle_pqc::slhdsa::self_test` | every SLH-DSA and HashSLH-DSA key generation, key-pair check, signer, verifier, signature and verification, on all twelve parameter sets |
//! | LMS | `bouncycastle_pqc::lms::self_test` | every LMS and HSS verification and verifier, on every parameter set of SP 800-208 Section 4 |
//! | ML-KEM | `bouncycastle_pqc::mlkem::self_test` | every key generation, key-pair check, private-key decoding, key expansion, worker, encapsulation and decapsulation of `pqc::mlkem`, on all three parameter sets |
//! | ML-KEM (low-memory) | `bouncycastle_pqc::mlkem_lowmemory::self_test` | the same of `pqc::mlkem_lowmemory`, with the deriving of a public key or of the FIPS 203 encoding from a private key |
//! | ML-DSA | `bouncycastle_pqc::mldsa::self_test` | every key generation, key-pair check, private-key decoding, key expansion, signer, verifier, message representative builder, signature and verification of `pqc::mldsa`, ML-DSA and HashML-DSA, on all three parameter sets |
//! | ML-DSA (low-memory) | `bouncycastle_pqc::mldsa_lowmemory::self_test` | the same of `pqc::mldsa_lowmemory`, which has no expanded keys, with the encoding of a private key in the form of FIPS 204 |
//!
//! SHA-1 and the SHA-2 hashes come first, so that HMAC, and any later self-test built on a hash,
//! runs over a hash that has passed; the KDFs and the DRBGs, built on the hashes, HMAC and AES,
//! come after them, then ECDSA, whose KAT hashes with SHA-256 and keys RFC 6979's HMAC, Ed25519, which
//! hashes with SHA-512, Ed448, which hashes with SHAKE256, ECC CDH, RSA, whose KAT hashes with
//! SHA-256, and SLH-DSA, which hashes with SHA-256 and SHAKE256 and keys an HMAC, LMS, which
//! hashes with the same two, and the two implementations of ML-KEM and of ML-DSA, which hash with SHA-3 and SHAKE, last. Every generated
//! ECDSA, Ed25519, Ed448, ECC CDH, RSA, SLH-DSA, ML-KEM and ML-DSA key pair also passes a pair-wise
//! consistency test before it is returned. Each algorithm crate has one `fips` feature for all
//! of its CASTs, so every build of this crate runs all twenty-eight.
//!
//! The services that have no self-test
//! pass a module-wide gate instead (`bouncycastle_digest::integrity::module_gate`): SM3, RIPEMD,
//! BLAKE2, BLAKE3 and Argon2id, HMAC and the KDFs over them or over a hash from another crate; SM4, ARIA, Camellia, and two-key Triple-DES, offered for legacy decryption only;
//! ChaCha20, Poly1305 and ChaCha20-Poly1305; the SP 800-108 KDFs over an HMAC with SM3, RIPEMD-160
//! or a hash from another crate;
//! TSS1 secret sharing; the block cipher modes over a permutation from another crate, and the
//! stream cipher over a keystream from one; and in `bouncycastle-ec`, ECDSA over SM3 or
//! RIPEMD-160, ECC CDH on secp256k1 or the SM2 curve, X25519 and X448, SM2, the
//! DHKEM (which over P-256, P-384 and P-521 runs ECC CDH, and goes through its gate and pair-wise
//! consistency test), and the key generation and scalar multiplications of its `Curve` trait and
//! `hazmat` module; and in `bouncycastle-modexp`, all of RSA but its signatures, key generation,
//! key-pair validation, OAEP and RSASVE: the making and encoding of a private key, and the bare
//! modular exponentiation; and all of `bouncycastle-hybrid`: Composite ML-DSA and HPKE, which pass
//! it ahead of the gates of the algorithms they are built from, and X25519MLKEM768, which waits for
//! ML-KEM's self-test besides. None of them is made in the error state, nor, in a program built with
//! `--cfg bouncycastle_fips_integrity`, before the software integrity test has passed (nor, in a
//! validated build, before the module integrity check has), and what
//! was made before a failure stops at its next step. For a mode over a permutation from another
//! crate that means its key, its workers and each of their steps, through the hazmat `Mode`
//! traits too: the mode is this module's, so it asks `BlockPermutation::assert_operational` where
//! it makes a worker and at each step, and the provided body of that hook is the error-state
//! check. The other crate's permutation is not a service of this module, and its own block
//! methods run as before.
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
//! * a public value decoded or encoded, `ecdsa::der` included (the decoding of an ML-KEM, ML-DSA
//!   or FrodoKEM public key, or of a hybrid or composite one that holds one, excepted, which
//!   computes the hash the key holds), and a private key
//!   decoded (the Ed25519, Ed448, X25519, X448, SM2 signing and RSA private keys excepted, which
//!   compute the public key, and a Composite ML-DSA one, which expands a seed); `KeyMaterial`, hex and base64 in `bouncycastle-core` and `bouncycastle-utils`;
//! * a KDF engine made with no key (`new`, a description's `engine` and the builder steps
//!   `with_counter` and `with_key_control_guard`; its every step that takes data asks),
//!   scrypt's parameters, and a hazmat `Mode::key_state` that only stores its permutation;
//! * a Poly1305 key moved into its worker (`into_generator`, `into_verifier`), whose every step
//!   asks: a check there has the caller keep a copy of the key on its stack;
//! * `integrity::image_hmac`'s search of an image for its slot, which comes before its HMAC;
//! * `bouncycastle-ec`'s arithmetic and codecs over values that are not key objects: `curve`,
//!   `barrett`, `inverse_vartime`, `sm2::extra_bits`, and the field, scalar and point arithmetic
//!   of `hazmat`; `bouncycastle-modexp`'s modular arithmetic below an exponentiation, and
//!   EMSA-PKCS1-v1_5's encoding of a hash the caller computed;
//! * `core::hazmat::FixedSeedRNG`, which is for tests.
//!
//! `bouncycastle-pqc` is in the boundary for SLH-DSA, LMS and HSS verification, ML-KEM and ML-DSA. Its FrodoKEM modules
//! have no self-test and are not approved services of this module: their services pass the
//! module-wide gate, as `bouncycastle-ec`'s non-approved ones do. `bouncycastle-modexp` is in it
//! for RSA. Its signatures have a self-test, which its key generation, key-pair validation,
//! RSAES-OAEP and RSASVE wait for too, and the signatures over the approved hashes, the key
//! generation, OAEP over SHA-2 and RSASVE, raw or with HKDF over SHA-2, are approved services;
//! the rest of the handling of a private key and the bare exponentiations are not, and pass the
//! module-wide gate. `bouncycastle-hybrid` is in it for X25519MLKEM768, which is allowed and not
//! an approved algorithm, resting on ML-KEM ([below](#requirements)), and whole, so with Composite
//! ML-DSA and HPKE, neither of which is an approved service, whatever its components.
//!
//! # Usage Examples
//!
//! Power on once, first thing in `main`, and stop if it fails (without it, a validated build
//! refuses every service; in any other, the first use of each
//! algorithm -- a SHA-1, SHA-2 or SHA-3 hash, an HMAC key, an AES or three-key Triple-DES key, an
//! Ascon hash or key, a KDF derivation, a Hash_DRBG, HMAC_DRBG or CTR_DRBG, an ECDSA, Ed25519,
//! Ed448 or ECC CDH key pair, signer, verifier or agreement, an RSA key pair, signer, verifier, signature, verification,
//! OAEP or RSASVE operation, an SLH-DSA key pair, signature or verification, an LMS or HSS verification, an ML-KEM key pair,
//! encapsulation or decapsulation, an ML-DSA key pair, signature or verification -- runs its
//! self-test, and a failure there refuses that use and every later one):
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
//! approved hashes as type aliases, Ed25519, Ed25519ph, Ed448 and Ed448ph with their key
//! generation, RSA key generation, signatures, RSAES-OAEP and RSASVE, the pairs, the PSS salts,
//! OAEP's keys and seeds and RSASVE's secret values drawn through wrappers that take only a
//! Hash_DRBG, an HMAC_DRBG or a CTR_DRBG with its derivation function, and ECDSA and ECC CDH key generation and signing, and ML-KEM, ML-DSA and SLH-DSA key
//! generation, encapsulation and hedged signing, through wrappers of the same kind, and LMS and
//! HSS verification. The aliased
//! types keep every method they have, so it narrows nothing for a caller who does not keep to those
//! names; its docs list what stays reachable. The feature is recorded in [`toolchain`]; it adds no
//! gate and removes nothing. cli-fips/APPROVED_MODE.md says why, and describes the approved-mode
//! CLI, which turns the feature on but does not use the module.
//!
//! # The software integrity test
//!
//! A program built with `--cfg bouncycastle_fips_integrity` (in `RUSTFLAGS`) also runs the
//! pre-operational software integrity test, `bouncycastle_digest::integrity`: HMAC-SHA-512 over
//! the program's own file, against a value a post-link step writes into a slot in the finished
//! binary: bc-fips-tools-rust's `cargo bc-fips install <program>`, or `cargo run -p
//! bouncycastle-fips --example install_integrity_hmac -- <program>` from a checkout of this
//! repository. Both refuse a program built without the test, and `cargo bc-fips build` does
//! not set the `cfg`: whoever builds the program gives it. It covers every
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
//! it self-tests and of `bouncycastle-hybrid`, each crate whole: `bouncycastle-core`, `-digest`,
//! `-ec`, `-fips-image`, `-hybrid`, `-modexp`, `-pqc`, `-rng`, `-symmetric` and `-utils`. Their non-approved algorithms (SM3, SM4, ARIA, Camellia, SM2, ...)
//! are inside it, as non-approved services. A row covers the crate's `Cargo.toml`, `build.rs`
//! and every `.rs` file under `src/`. One file compiled into the module is in no row:
//! `expected_module_hmac.hex`, beside `bouncycastle-digest`'s `Cargo.toml`, which holds the
//! published module HMAC that the table gives, as 128 hex digits. That crate compiles it in,
//! since the gates that wait for the comparison are its own and those above it. It is text, not
//! Rust, so nothing in it can be code; a changed value can only make the comparison fail. The
//! build refuses any file under this crate's `src/` that a row would not cover. The table
//! itself is compiled in from a file the build script writes, and the build script's crate
//! (`bouncycastle-fips-build`) has no row: it is build tooling, trusted as the compiler is.
//!
//! The table also has a row for each crate from crates.io inside the boundary (`getrandom`,
//! `cfg-if`, `libc`, `r-efi`), made from its pinned name, version and registry checksum
//! ([`external_crates`]). This crate's `Cargo.toml` asks for those versions with `=`, so a
//! program that uses the module resolves to exactly them or does not build; the script checks a
//! program's `Cargo.lock` (`--lock`) for a `[patch]` that keeps the version and changes the
//! contents. See crypto/fips/EXTERNAL_CRATES.md.
//!
//! With `--cfg bouncycastle_fips_validated`, the build fails unless the module HMAC equals the
//! published constant (the `cfg` must reach this crate's build script, which compares them:
//! `RUSTFLAGS` or `build.rustflags`), and [`power_on_self_tests`] and
//! [`pre_operational_self_tests`] check it again (the module integrity check), which every gate
//! waits for: see [above](#validated-builds-need-a-start-up-call). **No version is validated
//! yet**: until one is, the constant is the module HMAC of the module crates as last updated, so
//! any change to one fails a validated build until it is updated; the failing build prints the
//! new value. The build fails, whatever the `cfg`, if a module crate gains a dependency outside
//! the module, or if the module's crates are not exactly the dependencies this crate lists.
//!
//! # Inducing a self-test failure
//!
//! For testing what a failure does, a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="<algorithm>"'` (in `RUSTFLAGS`) has that
//! algorithm's compiled-in known answer, or answers, wrong: `sha256` or `sha512` (that hash's digest), `aes` (the
//! AES-GCM tag, and an answer of each other check of that self-test), `pbkdf2` (the Master Key), `kbkdf` (the derived keying material), `hash_drbg` or `hmac_drbg` (the returned bits), `ctr_drbg` (the returned bits of each of its four records), `ecdsa` (the fixed-`k` signature), `ed25519` or `ed448` (the signature to generate, and an
//! answer of each of the other two checks of that self-test: the message of the signature to verify, and the signature to reject), `rsa` (the signature), `slhdsa`
//! (the SHA-256 of the SLH-DSA-SHA2-128f signature), `lms` (the root of each of the two HSS
//! public keys), `mlkem` or `mlkem_lowmemory` (the
//! shared secret of that implementation's encapsulation), or `mldsa` or `mldsa_lowmemory` (the
//! signature that implementation is to make). The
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
//! What, for the KDFs and the DRBGs:
//! * IG 10.3.A Resolution 8: "if the module implements an approved KDA (SP 800-56C rev1 or rev2),
//!   the module shall perform at least one CAST covering a SP 800-56Crev1 Section 4 one-step KDF
//!   (if implemented) and another CAST covering a SP 800-56Crev1 Section 5 two-step KDF (if
//!   implemented), including at least one auxiliary function for each", and "The implementations
//!   of the auxiliary functions used in the KDA CASTs do not require separate CASTs." The
//!   concatenation KDF is the one-step KDF (SP 800-56C Rev. 2 Section 4.1, hash auxiliary
//!   function) and HKDF the two-step one (Section 5.1: "[RFC 5869] specifies a version of the
//!   above extraction-then-expansion key-derivation procedure using HMAC for both the extraction
//!   and expansion steps").
//! * IG 10.3.A Resolution 8: "if the module implements an approved PBKDF (SP 800-132), the module
//!   shall perform a CAST, at minimum, on the derivation of the Master Key (MK) as specified in
//!   Section 5.3 of SP 800-132", and self-test the algorithms "that are used in the derivation or
//!   the protection of the Data Protection Key (DPK)", which for the option claimed (Section 5.4,
//!   Option 1a: the MK is the DPK) are none. "the lengths and the properties of the Password and
//!   Salt parameters, as well as the desired length of the Master Key used in a CAST shall be among
//!   those supported by the module in the approved mode", and the iteration count "shall be at least
//!   two". What IG D.N has the Security Policy say is in `bouncycastle_digest::pbkdf2`'s docs,
//!   "Using PBKDF2 in approved mode".
//! * IG 10.3.A Resolution 8: "if the module implements an approved KBKDF (SP 800-108), the module
//!   shall perform a CAST for this algorithm covering at least one KDF option, even if the module
//!   supports multiple KBKDF options. That is, at least one mode (Counter, Feedback, or Double
//!   Pipeline) with at least one PRF shall be tested to cover a single KDF option." The KDF Using
//!   KMAC (SP 800-108r1 Section 4.4) is a version of KBKDF (GeneralNote3), and GeneralNote4 asks
//!   for "at least the minimum CAST that is required by this IG for that algorithm" before its
//!   first use, "even if the CAST does not use the same key size, mode, modulus, etc.". So every
//!   one of these KDFs is gated on KBKDF's self-test and then on its PRF's, for KMAC the SHA-3
//!   one. When the KDFs may be used, by IG D.M, is in
//!   `bouncycastle_symmetric::kbkdf`'s docs, "Using these KDFs in approved mode".
//! * IG 10.3.A Resolution 9: a CVL is "an algorithm “component” ..., and no CAST is required for
//!   the approved CVL. This is a general rule. However, this Implementation Guidance document may
//!   specifically require self-testing CVLs (such as in IGs D.F and D.G)." IG D.F Additional
//!   Comment 11 does: "Self-tests are required for the CVL KDFs used as part of an approved key
//!   agreement scheme". The ANSI X9.63 KDF is the CVL KDF ECC CDH derives through.
//! * IG 10.3.A Resolution 6: CASTs "as specified in SP 800-90A Section 11.3", which "requires
//!   separate CASTs for each implemented DRBG algorithm (e.g. separate tests for HMAC_DRBG,
//!   CTR_DRBG and HASH_DRBG)", so Hash_DRBG, HMAC_DRBG and CTR_DRBG have one each, of the DRBG's
//!   "instantiate (11.3.2), generate (11.3.3), and reseed (11.3.4) functions", which "may be
//!   optimized in one sweep ... Instantiate with known data, Reseed with other known data,
//!   Generate and then compare the result to a pre-computed value." SP 800-90A Rev. 1 Section
//!   11.3.2: the instantiate test "shall use a security strength that will be available during
//!   normal operations", and "If prediction resistance has been implemented, the
//!   prediction_resistance_flag shall also be used"; 11.3.3 and 11.3.4 have "the use of the
//!   prediction_resistance_request parameter" tested. A `ReseedingDRBG` implements it, over any of
//!   the three, so each CAST runs a second record through one whose policy is prediction
//!   resistance. Section 11.3.1 has testing "performed on all implemented DRBG mechanism
//!   functions": CTR_DRBG's with and without the derivation function are separate processes
//!   (Sections 10.2.1.3 to 10.2.1.5), so its CAST runs both records of each.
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
//!   is recomputed and compared with `Q`. An RSA pair is below. A failed PCT enters the error state
//!   like a failed CAST.
//!
//! What, for EdDSA:
//! * IG 10.3.A Resolution 10: "if the module implements digital signature generation, the module
//!   shall have an EdDSA digital signature generation CAST", and "if the module implements digital
//!   signature verification, the module shall have an EdDSA digital signature verification CAST".
//!   Note11: "If both EdDSA and HashEdDSA are implemented, a CAST on either one of them is
//!   sufficient to meeting the CAST requirements for both", so Ed25519's covers Ed25519ph, and
//!   Ed448's covers Ed448ph.
//! * Note12: "If both curves Ed25519 and Ed448 are supported (i.e., within EdDSA and/or
//!   HashEdDSA), CAST(s) shall cover both curves." Each curve has its own, so both are approved
//!   services, and the `approved` module names Ed25519, Ed25519ph, Ed448 and Ed448ph.
//! * IG 10.3.A Additional Comment 1, quoted above: an Ed25519 or Ed448 pair is a signing pair, so a
//!   signature under every new private key is verified under the new public key.
//!
//! What, for RSA signatures and key generation:
//! * IG 10.3.A Resolution 10, quoted above: a CAST for signature generation and one for
//!   verification. "a CAST shall be performed using at least one of the schemes approved for use in
//!   the approved mode. For example, if an RSA signature algorithm is self-tested using an
//!   RSASSA-PSS-compliant scheme, it is not necessary to perform any additional CAST for the
//!   implementation of the digital signature compliant with RSASSA-PKCS1-v1.5, even if this scheme
//!   is also supported by the module." RSASSA-PKCS1-v1_5 is tested, which has no salt to fix, and
//!   covers RSASSA-PSS.
//! * Note13: "an RSA CAST shall be performed using both the public and private exponents (e and d)
//!   and the two exponents shall correspond", and `e` "shall be chosen from the public exponent
//!   values supported by the module": the signature the generation CAST makes is verified under
//!   the public key of the same key. Note14: it "shall be performed at a minimum on any one
//!   approved modulus size and hash size (if applicable) that is supported by the module": RSA-2048
//!   with SHA-256.
//! * IG C.F: signature generation "may use any modulus size greater than or equal to 2048 bits", of
//!   which at least one "shall be 2048, 3072, or 4096 bits", and "If no CAVP testing is available
//!   for the RSA signature generation with a particular approved RSA modulus size implemented in the
//!   module (e.g., 2304, 2560 or 16384 bits), then the untested status of these modulus sizes shall
//!   be documented in the Security Policy", and the same of verification. ACVP tests RSA signatures
//!   (FIPS 186-5) at 2048, 3072 and 4096 bits, so **RSA-8192 signatures are untested, and the
//!   Security Policy has to say so**. Verification at 1024 and 1536 bits is legacy use; at 1536 it
//!   is testable under FIPS 186-2 only.
//! * IG 10.3.A asks for no known-answer test of RSA key generation, but Additional Comment 1,
//!   quoted above, for a PCT on every pair. Each new pair signs and verifies (TE10.35.02), whatever
//!   it is for. The comment's footnote 1: "a RSA PCT which satisfies TE10.35.02 (for signatures)
//!   also satisfies TE10.35.01 (for key transport), even if the intended usage is known", which
//!   serves a pair made for key transport. For one made for key agreement it is also the PCT the
//!   comment names for SP 800-56B Rev. 2, "Section 6.4.1.1 option '2.'", an exponentiation and its
//!   inverse on some `m`, where the signature is the `m` (the docs of `bouncycastle-modexp`'s
//!   `rsa/self_test.rs` quote the step and have the argument).
//! * IG C.F "strongly recommends, but does not require" one of two choices for the primality of
//!   `p` and `q`, the second to "Perform at least 25 Miller-Rabin tests with the randomly chosen
//!   Miller-Rabin bases": key generation runs 25 at every size.
//!
//! What, for RSAES-OAEP (SP 800-56B Rev. 2 Section 7.2.2):
//! * IG D.G, "The SP 800-56Brev2 Self-Tests", asks for a CAST of RSA encryption and one of
//!   decryption, but: "If an RSA signature generation algorithm and an approved RSA-based key
//!   un-encapsulation scheme are both supported by the module using the same implementation (same
//!   hardware, same code for the RSA primitive computations) and the module is performing the
//!   signature generation self-test then it is not necessary to also perform a self-test for the
//!   key un-encapsulation scheme, as long as the signature generation CAST is performed prior to
//!   the first use of the signature generation or key un-encapsulation functions." It says the same
//!   of signature verification and encapsulation. OAEP decrypts with the exponentiation that signs
//!   and encrypts with the one that verifies (the docs of `bouncycastle-modexp`'s
//!   `rsa/self_test.rs` name them), and waits for the RSA self-test.
//! * GeneralNote3, whose example is RSA-OAEP: another choice of hashes needs no CAST of its own "as
//!   long as hash3 and hash4 are each self-tested by some other acceptable means, i.e., as a
//!   stand-alone hash function". The hash of the label and the one under MGF1 each pass their own
//!   gate.
//! * SP 800-56B Rev. 2 Section 6.4.1.1 has the owner of a key pair obtain assurance of its validity
//!   "prior to the first use of the key pair in a key-establishment transaction": generation, a
//!   pair-wise consistency test and validation. The generator does the first two for every pair;
//!   `approved::ApprovedRSAKEMKey::generate_approved` validates the pair as well
//!   (Section 6.4.1.4.3).
//! * IG D.G: "The Security Policy shall document the tested RSA modulus sizes, the method (from SP
//!   800-56Brev2 Section 6.3) of RSA key generation, the tested key confirmation (if applicable)
//!   and assurances, as defined in Sections 5 and 6 of SP 800-56Brev2, and whether the
//!   encapsulation, un-encapsulation or both methods are supported": both are, with no key
//!   confirmation. Of the assurances a sender needs of the public key (Section 6.4.2), the
//!   `approved` module makes its partial validation where the key is constructed, below, and its
//!   owner's possession of the private key is the operator's to obtain.
//!
//! What, for RSASVE (SP 800-56B Rev. 2 Section 7.2.1), raw and with HKDF:
//! * IG D.S Additional Comment 7: "approved classical key agreement schemes in SP 800-56A/B (per IG
//!   D.F) were not specified as KEMs. Even though section 5.1 of SP 800-227 shows how KEMs can be
//!   constructed from some of these classical schemes, such constructions in a CMVP validation
//!   would still be documented as approved key agreement scheme(s) (KAS) rather than approved KEM."
//!   So IG D.F is the one that applies, whatever the interface.
//! * IG D.F, Scenario 1, path (1): "A CAVP-tested compliance with the derivation of a shared secret
//!   Z in one of the schemes in Sections 8.2 and 8.3 of SP 800-56Brev2. This compliance will be
//!   annotated as KAS-IFC-SSC." That is the claim, for both parties of KAS1-basic, with HKDF an
//!   approved KDF beside it. Path (2), a whole scheme, is not claimed: KAS1's key derivation takes
//!   a nonce from party V, the one that decapsulates, which the module neither makes nor asks for.
//! * The same, "The applicable self-tests": where signature generation and KAS-IFC-SSC with
//!   KAS1-basic use "the same implementation (same hardware, same code for the RSA primitive
//!   computations) and the module is performing the signature generation self-test, then it is not
//!   necessary to also perform a self-test for the party V procedure of the KAS-IFC-SSC, as long as
//!   the signature generation CAST is performed prior to the first use of the RSA signature
//!   generation or the party V procedure"; and signature verification covers party U's in the same
//!   way. RSASVE recovers with the exponentiation that signs and generates with the one that
//!   verifies, and waits for the RSA self-test. HKDF has its own CAST, which each derivation waits
//!   for.
//! * The same, of path (1): "The shared secret computation portion of a key agreement scheme
//!   includes, as applicable, the generation of the domain parameters, key pair generation,
//!   computing the RSA primitive(s) (based either on the RSA exponentiation or the use of the
//!   Chinese Remainder Theorem (CRT)) used by the module, and performing the public key validation
//!   either by the owner of the key pair or by the recipient of the public key." So the owner's
//!   validation of a key pair is a service of the approved module, and waits for the RSA self-test
//!   like the rest of that computation; the CAST the IG asks of path (1) is of the RSA primitive or
//!   of Z, and none of the validation itself.
//! * IG D.F Additional Comment 5, of the assurances of SP 800-56B Rev. 2 Section 6.4: "The module
//!   shall obtain these assurances if it receives the necessary input(s) to perform them." The
//!   owner's are obtained as for RSAES-OAEP above. The recipient's partial validation of a public
//!   key (Section 6.4.2.2) is made where `approved::ApprovedRSAKEMPublicKey` is constructed, once,
//!   and the `approved` encapsulations take only that type. A key used through
//!   `bouncycastle-modexp`'s own API or `bouncycastle-pkix` has passed every test of it that needs
//!   no RNG, and the rest is the caller's to ask for (`RSAKEMPublicKey::validate`, or
//!   `bouncycastle-modexp`'s `ValidatedRSAKEMPublicKey`, which the approved type holds); whether
//!   that meets the "shall" is a question for the laboratory, in the crate's README.
//! * The comment names key establishment alone, and the IG has no statement that a module
//!   obtains FIPS 186-5 Section 3.3's assurance of a signature public key's validity itself (a
//!   question for the laboratory, in the crate's README). The module validates such a key's
//!   modulus all the same, where `approved::ApprovedRSAPublicKey` is constructed, and approved
//!   verification is of that type; `bouncycastle-modexp`'s `RSAPublicComponents` docs have the
//!   tests and the two layers of types.
//!
//! What, for SLH-DSA:
//! * IG 10.3.A Resolution 16: a signature generation CAST, a signature verification CAST and,
//!   "if the module implements" key generation, a key generation CAST "to compare the resulting
//!   output to the pre-computed private key value", each through FIPS 205's external function
//!   or its internal one; the internal ones are tested (Algorithms 18, 19 and 20), signature
//!   generation in its deterministic variant. Note29: "If a module supports both SHA2 and SHAKE
//!   based parameter-sets in the approved mode, then the above CASTs shall be on at least two of
//!   the following parameter-sets for SLH-DSA: one that uses SHA2 and one that uses SHAKE."
//!   Note30: "If the module supports multiple parameter sets it is sufficient that the CASTs
//!   exercise the smallest parameter set (lowest height trees) supported by the module". So
//!   SLH-DSA-SHA2-128f and SLH-DSA-SHAKE-128f: the smallest 𝑛, and the lowest XMSS trees of
//!   FIPS 205, Table 2 (ℎ′ = 3; the `s` sets have the lower hypertree, 𝑑 = 7, of trees of
//!   height 9). The IG also recommends, and does not require, a self-test of an `s` set where
//!   both kinds are implemented; none is run, an `s` signature costing some twenty times an `f`
//!   one. Notes 27 and 28: a pure CAST covers HashSLH-DSA where the two "share the same
//!   underlying cryptographic implementations", as they do here.
//! * IG 10.3.A GeneralNote7: "In a known-answer test, it is permitted to verify equality by
//!   comparing a hash value of the calculated output to a hash value of the known expected
//!   output result. An approved hash function shall be used for this purpose", and it "shall be
//!   separately self-tested prior to being used for this purpose". The 17,088-byte signatures
//!   are compared by their SHA-256, after the SHA-256 CAST.
//! * IG 10.3.A Additional Comment 1: "For key pairs generated for use with approved algorithms
//!   in SP 800-208 and FIPS 205, the PCT (described by the tester in TE10.35.02) may be limited
//!   to confirming the same key identifier (I in the case of LMS, SEED in the case of XMSS and
//!   PK.SEED for SLH-DSA) is shared by the resulting public and private key following
//!   generation". That is the PCT on every generated SLH-DSA pair, PK.root compared with it; a
//!   signature made and verified would cost from seven to twenty-eight key generations.
//!
//! What, for LMS and HSS, whose signatures the module verifies and does not make:
//! * IG 10.3.A Resolution 5: "If the module implements signature verification for LMS, it shall
//!   have a CAST for it", the same of HSS, and "Since HSS builds on LMS, the HSS CASTs would
//!   cover the related LMS CAST requirements". Note5: "it is sufficient that the CASTs exercise
//!   the smallest (or any other single) parameter set (e.g., a single table row with the lowest
//!   height trees) supported by the module", and "It is also not necessary to test both LM-OTS +
//!   LMS modes". Both CASTs here are of HSS, the first of two levels, over trees of height 5.
//! * The same Resolution, of the hash functions under them: "a CAST for SHA-256 is required", "a
//!   CAST for SHAKE256/256 is required", and one for SHA-256/192 or for SHAKE256/192 only where
//!   it is implemented without the other of its pair, which it is not here; "These hash CASTs
//!   can be satisfied as part of higher-level CASTs (e.g., LMS, HSS, XMSS, or XMSSMT)". So one
//!   CAST is over SHA-256 and one over SHAKE256/256.
//! * IG C.N Resolution 12 d has the tester confirm "that the combinations of LMS and LM-OTS
//!   parameter set adhere to SP 800-208, Section 4 including checking n = m", that the two have
//!   one hash function, and that the height is 5, 10, 15, 20 or 25: `bouncycastle_pqc::lms`
//!   refuses every other key, and a signature whose parameter sets are not its key's.
//! * IG C.O: HSS, for which the CAVP has no testing, can be vendor-affirmed over an LMS that has
//!   its certificate. The conditions on the Security Policy are in the crate's README.
//!
//! What, for ML-KEM:
//! * IG 10.3.A Resolution 14: a CAST for encapsulation, "using fixed/predetermined values (i.e.,
//!   ek and m) to compare the resulting outputs to pre-computed values (i.e., c and K)", one for
//!   decapsulation, "using fixed/predetermined values (i.e., dk and c) to compare the resulting
//!   output to pre-computed value (i.e., K')", and one for key generation, "using
//!   fixed/predetermined random values (i.e., z and d) to compare the resulting output to the
//!   pre-computed dk value. It is not necessary to compare the values of ek, as dk contains a
//!   copy of ek", each through FIPS 203's external algorithm or its internal one; the internal
//!   ones are tested (Algorithms 16, 17 and 18). Note21: "The ML-KEM decapsulation CASTs shall
//!   cover both the implicit rejection and (unnamed) non-rejection paths": two ciphertexts are
//!   decapsulated. Note22: "The above CASTs shall be performed on at least one of the following
//!   parameter-sets for ML-KEM that are implemented in the approved mode: ML-KEM-512,
//!   ML-KEM-768, or ML-KEM-1024": ML-KEM-512, the smallest and the quickest.
//! * IG 10.3.A GeneralNote1: "If the module contains different implementations (e.g., separate
//!   libraries, or two instances on the same or different hardware) of a single algorithm in an
//!   approved mode, each implementation of this algorithm shall be self-tested separately."
//!   `pqc::mlkem` and `pqc::mlkem_lowmemory` are two, each with its own status, CAST and gates,
//!   over the same known answers.
//! * IG 10.3.A Additional Comment 1: "For key pairs generated for use with approved KEMs in
//!   FIPS 203, the PCT (described by the tester in TE10.35.01) shall consist of applying the
//!   encapsulation key ek to encapsulate a shared secret K leading to ciphertext c, and then
//!   applying decapsulation key dk to retrieve the same shared secret K. The PCT passes if the
//!   two shared secret K values are equal." And: "For key pairs generated from stored seeds per
//!   FIPS 203 (section 3.3) ... a PCT is only required to be performed on the key pair prior to
//!   the first exportation of the seed or key pair or prior to the first operational use of the
//!   key pair after the seed has been generated within the module. Subsequent generations of
//!   the key pair from the stored seed are considered a reconstitution of the key pair and a
//!   PCT is not required", and "PCT is not required by AS10.35 when importing a key or key pair
//!   from outside of the module's cryptographic boundary". The module cannot tell a seed it
//!   drew and has tested from one it has not, so every key generation runs the test, from an
//!   RNG or from a seed (`generate`, `from_seed`, their `_out` forms, and the low-memory key's
//!   `new` and `from_keymaterial`); decoding a private key from bytes, the checked import
//!   `keygen_from_seed_and_encoded` and `decaps_from_seed` do not.
//!
//! What, for X25519MLKEM768 (RFC 10024), which is allowed:
//! * IG D.S, Scenario 2: a "Hybrid scheme that uses an approved ML-KEM (i.e., Scenario 1 in this IG)
//!   plus one (or more) non-ML-KEM to combine shared secrets via an approved key combiner". "If the
//!   non-ML-KEM is non-approved, it shall be classified as a “non-approved but allowed algorithm
//!   with no security claimed” and meet IG 2.4.A": that is X25519. It "shall only be allowed within
//!   the context of an approved ML-KEM hybrid scheme", and "This shall be enforced by the module in
//!   that it is NOT used for other purposes in the approved mode or offered as an independent
//!   approved service to an operator". X25519 alone is a non-approved service here, and the
//!   `approved` module does not name it.
//! * The five things a module "shall implement, at minimum": an approved ML-KEM (`pqc::mlkem`); a
//!   non-ML-KEM (X25519); an approved key combiner (HKDF, below); that it "does not offer arbitrary
//!   hybrid scheme combinations but instead enforces a pre-defined set(s) of available hybrid
//!   schemes" (this one, with no parameter to change it); and that it "controls, at minimum, the
//!   shared secret sequencing logic (e.g., concatenation ordering)" (ML-KEM's secret, then X25519's,
//!   put together before anything is returned). The module "may pass the concatenated shared secret
//!   to the operator who will then pass it back to the module’s approved key combiner for further
//!   processing", which is what the caller of `decaps` or `encaps` does.
//! * Approved key combiners: the key-derivation methods of SP 800-56C, which "also includes HKDF
//!   (RFC5869)", and "TLS 1.3 KDF (CVL), which relies on HKDF, may also be used as an approved key
//!   combiner in the context of the TLS 1.3 protocol". HKDF is the module's. The TLS 1.3 key
//!   schedule is not: `bouncycastle-tls`, outside the boundary, builds it over the module's HKDF.
//! * "The claimed security strength of the hybrid scheme comes from the ML-KEM." The secret is typed
//!   at 128 bits, X25519's strength, and not at ML-KEM-768's 192: what holds if either half fails.
//! * "All approved schemes of a hybrid ... shall be individually self-tested as specified in IG
//!   10.3.A", with "no separate self-test requirement for the approved key combiner", whose HKDF has
//!   its CAST, and "currently no self-test requirement for the non-approved but allowed with no
//!   security claimed portion". So the hybrid waits for ML-KEM's CASTs, and its ML-KEM key pair
//!   passes the pair-wise consistency test above; its X25519 half has no test of either kind.
//!
//! What, for ML-DSA:
//! * IG 10.3.A Resolution 15: a signature generation CAST "for either the “hedged” or
//!   “deterministic” algorithm", which "shall use the ML-DSA signature generation algorithm
//!   (i.e., Algorithm 2 in FIPS 204) or ML-DSA signature generation internal algorithm (i.e.,
//!   Algorithm 7 in FIPS 204 or a modified version of it per the PQC FAQ), and for a KAT, using
//!   fixed/predetermined values (i.e., for Algorithm 2: sk, M, rnd, and ctx which may be an
//!   empty string; for Algorithm 7: sk, M’, and rnd), to compare the resulting outputs to the
//!   pre-computed value (σ). If the module supports a modified version of Algorithm 7 (per PQC
//!   FAQ) mu may be fixed rather than M’"; a verification CAST over Algorithm 3 or Algorithm 8,
//!   "to verify the signature (i.e., returns true)"; and a key generation CAST "using a
//!   fixed/predetermined random seed (ξ) value, to compare the resulting output to the
//!   pre-computed sk value. It is not necessary to compare the values of pk, as sk contains a
//!   hash value (tr) of pk". The internal algorithms are tested (Algorithms 6, 7 and 8), the
//!   signature deterministic (𝑟𝑛𝑑 of zeros); this library's Algorithms 7 and 8 take 𝜇, which
//!   the test computes from the vector's 𝑀′.
//! * Note23: "The ML-DSA digital signature generation CASTs should cover all applicable
//!   rejection sampling loop paths. For ML-DSA-65 and ML-DSA-87 this includes the checks during
//!   signature generation on z, r0, and the number of 1s in h. For ML-DSA-44, this additionally
//!   includes the check on ct0", with a list of test cases, and "It is recommended to use the
//!   values from the list of test cases provided". The second ML-DSA-44 case of that list is the
//!   vector: its signature takes five rounds of the loop, and each of the four checks rejects
//!   one of the first four, in both implementations (their unit tests count them). The first
//!   round is rejected on 𝐳 alone, so the comparison fails for a signer without that check,
//!   which the first case's does not.
//! * Note26: "The above CASTs shall be performed on at least one of the following
//!   parameter-sets for ML-DSA that are implemented in the approved mode: ML-DSA-44, ML-DSA-65,
//!   ML-DSA-87": ML-DSA-44, the one set whose signing has all four checks to take (the check on
//!   𝑐𝐭0 cannot fail on the other two) and the smallest.
//! * Notes 24 and 25: where pure and pre-hash ML-DSA "share the same underlying cryptographic
//!   implementations, a CAST on either one of them is sufficient to meet the CAST requirements
//!   for both". HashML-DSA here is the same Algorithms 7 and 8 under another 𝑀′, so it has no
//!   CAST of its own, and nor has the signing of a 𝜇 computed outside the module.
//! * IG 10.3.A GeneralNote1, as for ML-KEM: `pqc::mldsa` and `pqc::mldsa_lowmemory` are two
//!   implementations, each with its own status, CAST and gates, over the same known answers.
//!   GeneralNote7's comparison by hash is not used: the 6.4 kB of answers are compared whole.
//! * IG 10.3.A Additional Comment 1: "For approved algorithms from FIPS 186-5, SP 800-56Arev3
//!   or SP 800-56Brev2, or FIPS 204, if at the time a PCT on a key pair is performed it is known
//!   whether the keys will be used in a key agreement scheme, digital signature algorithm or to
//!   perform a key transport, then the PCT shall be performed consistent with the intended use
//!   of the keys (i.e., ... TE10.35.02 for signatures ...), even if the underlying standard does
//!   not require a PCT". The comparison of a key identifier that the comment allows SLH-DSA is
//!   for "SP 800-208 and FIPS 205" only, so every generated ML-DSA pair signs a fixed message
//!   and verifies the signature. For seeds the comment says of "FIPS 204 (section 3.6.3)" what
//!   it says of FIPS 203, quoted above, and the same choice is made: every key generation runs
//!   the test, from an RNG or from a seed (`keygen`, `generate`, `keygen_from_seed`,
//!   `from_seed`, their `_out` forms, and the low-memory key's `new` and `from_keymaterial`);
//!   decoding a private key from bytes and the checked import `keygen_from_seed_and_encoded` do
//!   not.
//! * FrodoKEM has no CAST, and is in the boundary as a non-approved service, behind the
//!   module-wide gate.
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
//!   gate waits on it, and in a validated build on the module integrity check too: the order
//!   §7.4.3.4 [04.31] (quoted in IG 10.3.F) states for loaded code, "withhold execution of any
//!   loaded or modified approved security functions until after the pre-operational self-tests
//!   specified in 7.10.2 have been successfully executed". ISO/IEC 19790:2012 §7.10.2's own
//!   wording of that rule is not quoted in the IG.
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
//! since a case's `tcId` changes between releases. Each CAST reads them through
//! `bouncycastle_core::fips::opaque`, so that the compiler cannot evaluate it when the program is
//! compiled; that module's docs say what this rests on, and `release_known_answer_tests` checks
//! it in a release binary. The CASTs of this build, in the order they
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
//! | | AES-128-GCM both ways on 51 bytes | 1.a, 1.b | the same file and group with `[PTlen = 408]`, `Count = 0` |
//! | | AES-128-GCM both ways on 255, 256 and 513 bytes, and on 20 bytes under 511 of AAD | 1.a, 1.b | Wycheproof `aes_gcm_test.json`, `tcId = 21`, `22`, `26` and `36` |
//! | | AES-128-CBC decryption, four blocks | 1.c (inverse) | SP 800-38A Appendix F.2.2, `CBC-AES128.Decrypt` |
//! | | AES-128-CBC decryption, ten blocks and one | 1.c (inverse) | ACVP-AES-CBC vector set 4014528 (bc-test-data), `tgId = 28`, `tcId = 2118` and `2109` |
//! | | AES-128-CTR, 31 blocks and five bytes | not required | ACVP-AES-CTR vector set 4014537 (bc-test-data), `tgId = 10`, `tcId = 64`, its first 501 bytes |
//! | | the forward and the inverse cipher on 1, 2, 4, 8 and 16 blocks in one call | 1.c | the same CTR case: SP 800-38A Sec 6.5 makes each plaintext block XOR its ciphertext block the forward cipher of its counter block |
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
//! | PBKDF2 | PBKDF2-HMAC-SHA256, 634 iterations: an 87-byte Master Key, three blocks | 8 | ACVP demo server `PBKDF-1.0`, vector set 4241509, `tgId = 2`, `tcId = 20` (bc-test-data `PBKDF-1.0-live`) |
//! | KBKDF | SP 800-108 Counter Mode over HMAC-SHA-256, a 32-bit counter before the fixed input data, 40 bytes out, two iterations | 8 | CAVP `KDFCTR_gen.rsp` (CAVS 14.4), `[PRF=HMAC_SHA256]`, `[CTRLOCATION=BEFORE_FIXED]`, `[RLEN=32_BITS]`, `COUNT=30` |
//! | Hash_DRBG | Hash_DRBG over SHA-256: instantiate, reseed, generate twice | 6 | CAVP `drbgvectors_pr_false/Hash_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0` |
//! | | the same with prediction resistance, in a `ReseedingDRBG`: instantiate, then twice reseed and generate | 6 | CAVP `drbgvectors_pr_true/Hash_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0` of the first such group |
//! | HMAC_DRBG | HMAC_DRBG over SHA-256: instantiate, reseed, generate twice | 6 | CAVP `drbgvectors_pr_false/HMAC_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0` of the first such group |
//! | | the same with prediction resistance, in a `ReseedingDRBG`: instantiate, then twice reseed and generate | 6 | CAVP `drbgvectors_pr_true/HMAC_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0` of the first such group |
//! | CTR_DRBG | CTR_DRBG over AES-128 with the derivation function: instantiate, reseed, generate twice | 6 | CAVP `drbgvectors_pr_false/CTR_DRBG.rsp`, `[AES-128 use df]`, `[PersonalizationStringLen = 128]`, `[AdditionalInputLen = 128]`, `COUNT = 0` of the first such group |
//! | | the same without the derivation function | 6 | the same file, `[AES-128 no df]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0` of the first such group |
//! | | each of the two with prediction resistance, in a `ReseedingDRBG`: instantiate, then twice reseed and generate | 6 | CAVP `drbgvectors_pr_true/CTR_DRBG.rsp`, the groups with the same headers, `COUNT = 0` of the first of each |
//! | ECDSA | ECDSA P-256 SHA-256 signature generation with a fixed `k` | 10, Note16, Note17 | ACVP-Server v1.1.0.39 `ECDSA-SigGen-FIPS186-5`, `tgId = 14`, `tcId = 131` |
//! | | deterministic ECDSA P-256 SHA-256 signature generation | 10, Note10 | ACVP-Server v1.1.0.39 `DetECDSA-SigGen-FIPS186-5`, `tgId = 12`, `tcId = 111` |
//! | | ECDSA P-256 SHA-256 signature verification: the signature is accepted | 10, Note9 | ACVP-Server v1.1.0.39 `ECDSA-SigVer-FIPS186-5`, `tgId = 8`, `tcId = 54` |
//! | | ECDSA P-256 SHA-256 signature verification: a signature with a changed `s` is rejected | beyond 10 | ACVP-Server v1.1.0.44 `ECDSA-SigVer-FIPS186-5`, `tgId = 8`, `tcId = 53` |
//! | Ed25519 | Ed25519 signature generation | 10, Note11, Note12 | ACVP-Server v1.1.0.43 `EDDSA-SigGen-1.0`, `tgId = 1`, `tcId = 1` |
//! | | Ed25519 signature verification: the signature is accepted | 10, Note11, Note12 | ACVP-Server v1.1.0.43 `EDDSA-SigVer-1.0`, `tgId = 1`, `tcId = 1` |
//! | | Ed25519 signature verification: a signature over a changed message is rejected | beyond 10 | the same set, `tgId = 1`, `tcId = 4` |
//! | Ed448 | Ed448 signature generation | 10, Note11, Note12 | ACVP-Server v1.1.0.43 `EDDSA-SigGen-1.0`, `tgId = 3`, `tcId = 25` |
//! | | Ed448 signature verification: the signature is accepted | 10, Note11, Note12 | ACVP-Server v1.1.0.43 `EDDSA-SigVer-1.0`, `tgId = 3`, `tcId = 14` |
//! | | Ed448 signature verification: a signature over a changed message is rejected | beyond 10 | the same set, `tgId = 3`, `tcId = 12` |
//! | ECC CDH | the ECC CDH primitive on P-256: `Z` from `dIUT` and `QCAVS` | 11, D.F | CAVP `KAS_ECC_CDH_PrimitiveTest.txt` (CAVS 14.1), `[P-256]`, `COUNT = 0` |
//! | RSA | RSASSA-PKCS1-v1_5 signature generation, RSA-2048 with SHA-256 | 10, Note13, Note14 | CAVP `SigGen15_186-3.txt` (CAVS 11.4), `[mod = 2048]`, the first `SHAAlg = SHA256` case |
//! | | the same: the signature made verifies under that key's `(n, e)` | 10, Note13 | the same case, and its group's `n` and `e` |
//! | | RSASSA-PKCS1-v1_5 signature verification, RSA-2048 with SHA-256: the signature is accepted | 10, Note14 | CAVP `SigVer15_186-3.rsp` (CAVS 11.0), `[mod = 2048]`, the second group of `SHAAlg = SHA256`, its first case |
//! | | the same: a signature over another message is rejected | beyond 10 | the same group, its sixth case |
//! | SLH-DSA | SLH-DSA-SHA2-128f and SLH-DSA-SHAKE-128f key generation (FIPS 205, Algorithm 18): the whole private key | 16, Note29, Note30 | ACVP sample `SLH-DSA-keyGen`, `vsId` 2622840 and 2622846, `tgId = 1`, `tcId = 1` |
//! | | deterministic signature generation on both (Algorithm 19): the SHA-256 of the signature | 16, Note29, Note30, GeneralNote7 | ACVP sample `SLH-DSA-sigGen`, `vsId` 2622824, `tgId = 1`, `tcId = 6`, and `vsId` 2622830, `tgId = 1`, `tcId = 7` |
//! | | signature verification on both (Algorithm 20): that signature is accepted | 16, Note29, Note30 | the same records |
//! | | signature verification on both: the signature with one bit changed is rejected | beyond 16 | the same records |
//! | LMS | HSS signature verification (RFC 8554, Section 6.3) over SHA-256, two levels of LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8: the signature is accepted | 5, Note5 | RFC 8554, Appendix F, Test Case 1 |
//! | | HSS signature verification over SHAKE256/256, one level of LMS_SHAKE_M32_H5 with LMOTS_SHAKE_N32_W8: the signature is accepted | 5, Note5 | RFC 9858, Appendix A.3 |
//! | | both: the signature over a message with one bit changed is rejected | beyond 5 | the same test cases |
//! | ML-KEM, and again for ML-KEM (low-memory) | ML-KEM-512 key generation (FIPS 203, Algorithm 16): the whole decapsulation key | 14, Note22 | ACVP sample `ML-KEM-keyGen`, `vsId` 2622882, `tgId = 1`, `tcId = 1` |
//! | | ML-KEM-512 encapsulation (Algorithm 17): the ciphertext and the shared secret | 14, Note22 | ACVP sample `ML-KEM-encapDecap`, `vsId` 2622885, `tgId = 1`, `tcId = 1` |
//! | | ML-KEM-512 decapsulation (Algorithm 18) of a ciphertext made to the key | 14, Note21, Note22 | the same set, `tgId = 2`, `tcId = 27` |
//! | | ML-KEM-512 decapsulation of a ciphertext that is implicitly rejected | 14, Note21, Note22 | the same set, `tgId = 2`, `tcId = 26` |
//! | ML-DSA, and again for ML-DSA (low-memory) | ML-DSA-44 key generation (FIPS 204, Algorithm 6): the whole private key, and the public key | 15, Note26 | the ACVP specification's "Known Answer Tests for Rejection Cases" (draft-celi-acvp-ml-dsa-01), second ML-DSA-44 row; the keys and the signature of its seed and message from bc-test-data `dilithium_rejection_vectors_44.h`, second entry, which match the row's two SHA-256 digests |
//! | | deterministic ML-DSA-44 signature generation (Algorithm 7), which takes every check of the rejection loop: the signature | 15, Note23, Note26 | the same row |
//! | | ML-DSA-44 signature verification (Algorithm 8): that signature is accepted | 15, Note26 | the same row |
//! | | ML-DSA-44 signature verification: the signature with one bit changed is rejected, and one whose 𝐳 is out of range | beyond 15 | the same row; the second is that signing's first candidate, which its check on 𝐳 rejected (`mldsa_common::self_test_kat`) |
//!
//! The AES rows run once on each implementation of AES the process has (IG 10.3.A GeneralNote1,
//! quoted above for ML-KEM): each tier of the x86-64 instructions (AES-NI, VAES, AVX-512) from
//! the first up to the one in use is taken as one, and any other engine as one. The engine is
//! fixed once for the process ([`aes_engine`]), and an AES key is made on no other.
//!
//! AES-128 and three-key TDEA are the smallest key lengths ([10.29]); the HMAC key, 160 bits, is
//! not below the 112 bits under which IG C.M lists HMAC as legacy. The `self_test` module docs in
//! `bouncycastle_digest::sha1`, `::sha2`, `::hmac`, `::sha3`, `::hkdf`, `::concatkdf`, `::x963kdf`, `::pbkdf2`,
//! `bouncycastle_symmetric::aes`, `::tdes`, `::ascon`, `::kbkdf`, `bouncycastle_rng`,
//! `bouncycastle_ec::ecdsa`, `::ed25519`, `::ed448`, `::eccdh`, `bouncycastle_modexp::rsa`, `bouncycastle_pqc::slhdsa`, `::lms`,
//! `bouncycastle_pqc::mlkem_common::self_test_kat` and `::mldsa_common::self_test_kat` (private
//! modules; read them in the source) give the download each vector came from.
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
//! * **Any code in a validated program can run the module integrity check.** This crate hands
//!   its table to `bouncycastle_digest::integrity::module_integrity_self_test`, which is public
//!   only because the two are different crates. The published value is compiled into that
//!   crate and is not the caller's to give, so other code can open the gates only with rows
//!   that give the published module HMAC, which need not be this program's table. The services
//!   are then available until a start-up call, which runs the check over this program's table
//!   whatever has passed: its `Ok` always means that the embedded table gives the published
//!   value. With any other table the check fails, and the module stops for good.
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

/// Which implementation of AES the process runs, and the cap on it: `bouncycastle-symmetric`'s
/// `aes::set_engine_cap` and `aes::engine_name`, here for a program that depends on this crate
/// alone. `set_engine_cap(EngineCap::Portable)`, or `BC_AES_ENGINE=portable` in the
/// environment, is the configuration without processor acceleration; the AES self-test runs
/// whichever implementations the cap leaves, and no AES key is made on another.
/// `engine_refusal` says why a process whose `BC_AES_ENGINE` named no engine of the build
/// makes no AES key.
///
/// The hardware engine is in a build with the `asm` cargo feature, on by default, on a target
/// that has one: `HARDWARE_TIERS` lists what was compiled in. A build without it has the
/// portable engine alone: a cap only lowers, so a cap of the target's architecture is accepted
/// there and runs the portable engine, and `engine_name` says `portable`.
pub mod aes_engine {
    pub use bouncycastle_symmetric::aes::{
        EngineCap, EngineCapError, HARDWARE_ENGINE, HARDWARE_TIERS, engine_name, engine_refusal,
        set_engine_cap,
    };
}

pub use module_table::{
    CHECKSUM_LEN, CrateFeatures, ExternalCrate, MODULE_HMAC_KEY, MODULE_HMAC_LEN, ModuleInfo,
    ModuleTableEntry, ToolchainRecord, external_crates, module_hmac, module_info, module_table,
    toolchain,
};

use bouncycastle_core::fips::error_state;
// It has no self-test, and only the `approved` module uses it. It is a dependency in every build for
// its row in the module table.
use bouncycastle_hybrid as _;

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
    SelfTestedAlgorithm::PBKDF2,
    SelfTestedAlgorithm::KBKDF,
    SelfTestedAlgorithm::Hash_DRBG,
    SelfTestedAlgorithm::HMAC_DRBG,
    SelfTestedAlgorithm::CTR_DRBG,
    SelfTestedAlgorithm::ECDSA,
    SelfTestedAlgorithm::Ed25519,
    SelfTestedAlgorithm::Ed448,
    SelfTestedAlgorithm::ECC_CDH,
    SelfTestedAlgorithm::RSA,
    SelfTestedAlgorithm::SLHDSA,
    SelfTestedAlgorithm::LMS,
    SelfTestedAlgorithm::MLKEM,
    SelfTestedAlgorithm::MLKEMLowMemory,
    SelfTestedAlgorithm::MLDSA,
    SelfTestedAlgorithm::MLDSALowMemory,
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
        status: bouncycastle_digest::integrity::module_integrity_status,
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
        algorithm: SelfTestedAlgorithm::PBKDF2,
        run: bouncycastle_digest::pbkdf2::self_test,
        status: bouncycastle_digest::pbkdf2::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::KBKDF,
        run: bouncycastle_symmetric::kbkdf::self_test,
        status: bouncycastle_symmetric::kbkdf::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::Hash_DRBG,
        run: bouncycastle_rng::hash_drbg_self_test,
        status: bouncycastle_rng::hash_drbg_self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::HMAC_DRBG,
        run: bouncycastle_rng::hmac_drbg_self_test,
        status: bouncycastle_rng::hmac_drbg_self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::CTR_DRBG,
        run: bouncycastle_rng::ctr_drbg_self_test,
        status: bouncycastle_rng::ctr_drbg_self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::ECDSA,
        run: bouncycastle_ec::ecdsa::self_test,
        status: bouncycastle_ec::ecdsa::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::Ed25519,
        run: bouncycastle_ec::ed25519::self_test,
        status: bouncycastle_ec::ed25519::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::Ed448,
        run: bouncycastle_ec::ed448::self_test,
        status: bouncycastle_ec::ed448::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::ECC_CDH,
        run: bouncycastle_ec::eccdh::self_test,
        status: bouncycastle_ec::eccdh::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::RSA,
        run: bouncycastle_modexp::rsa::self_test,
        status: bouncycastle_modexp::rsa::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::SLHDSA,
        run: bouncycastle_pqc::slhdsa::self_test,
        status: bouncycastle_pqc::slhdsa::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::LMS,
        run: bouncycastle_pqc::lms::self_test,
        status: bouncycastle_pqc::lms::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::MLKEM,
        run: bouncycastle_pqc::mlkem::self_test,
        status: bouncycastle_pqc::mlkem::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::MLKEMLowMemory,
        run: bouncycastle_pqc::mlkem_lowmemory::self_test,
        status: bouncycastle_pqc::mlkem_lowmemory::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::MLDSA,
        run: bouncycastle_pqc::mldsa::self_test,
        status: bouncycastle_pqc::mldsa::self_test_status,
        pre_operational: false,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::MLDSALowMemory,
        run: bouncycastle_pqc::mldsa_lowmemory::self_test,
        status: bouncycastle_pqc::mldsa_lowmemory::self_test_status,
        pre_operational: false,
    },
];

/// Runs the self-test of every algorithm in [`SELF_TESTED`] that has not passed yet. In a program
/// built with `--cfg bouncycastle_fips_validated`, this or [`pre_operational_self_tests`] is
/// **required** before the first use of the module, which refuses every service until then (see
/// [the crate docs](self#validated-builds-need-a-start-up-call)). In any other it is optional,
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
/// If another thread puts the module in the error state while the Hash_DRBG, HMAC_DRBG,
/// CTR_DRBG or ECDSA self-test runs. Those KATs reach SHA-256 (HMAC_DRBG's and ECDSA's also
/// HMAC-SHA-256; CTR_DRBG's, AES instead) through their public, gated types, which panic in the error state; the self-test is recorded as failed and
/// the panic propagates from this call.
pub fn power_on_self_tests() -> Result<(), SelfTestError> {
    run(Run::PowerOn)
}

/// Runs the pre-operational self-tests that have not passed yet, and no other: the software
/// integrity test, in a program built with `--cfg bouncycastle_fips_integrity`, and the module
/// integrity check, with `--cfg bouncycastle_fips_validated`. Each first runs the SHA-512 and
/// HMAC self-tests if they have not passed, since both are HMAC-SHA-512 (ISO/IEC 19790:2012
/// Section 7.10.1 [10.20], quoted in the crate docs). Every other CAST is left to the first use of
/// its algorithm, where its gate runs it. In a build with neither `cfg` there is no
/// pre-operational self-test, and this runs nothing. In one with the second, this or
/// [`power_on_self_tests`] is **required** before the first use of the module
/// ([the crate docs](self#validated-builds-need-a-start-up-call)).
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
        if skip(which, t.pre_operational, (t.status)()) && !owed(t.algorithm) {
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

/// Whether `algorithm`'s self-test is still this crate's to run although it reads as passed:
/// the module integrity check of a validated build, until it has been run here over this
/// program's table. `bouncycastle_digest::integrity::module_integrity_self_test` is public and
/// passes for any rows that give the published value, whoever calls it.
fn owed(algorithm: SelfTestedAlgorithm) -> bool {
    #[cfg(bouncycastle_fips_validated)]
    return algorithm == SelfTestedAlgorithm::ModuleIntegrity
        && !module_table::validated::checked();
    #[cfg(not(bouncycastle_fips_validated))]
    {
        let _ = algorithm;
        false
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

    #[test]
    fn self_tests_are_the_self_tested_algorithms_in_order() {
        assert!(SELF_TESTS.iter().map(|t| t.algorithm).eq(SELF_TESTED.iter().copied()));
    }
}
