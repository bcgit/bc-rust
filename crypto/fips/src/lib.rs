//! FIPS 140-3 self-tests (cryptographic algorithm self-tests, CASTs) for bc-rust.
//!
//! **Not a validated module.** This crate runs the self-tests and reports their status; it is the
//! start of a FIPS 140-3 Security Level 1 module, not one. A validation also needs a software
//! integrity test, an approved service indicator, a defined cryptographic boundary, self-tests
//! for every approved algorithm the module offers, and a CMVP certificate.
//!
//! Each self-tested algorithm crate carries its own known-answer test and a private status cell
//! (`bouncycastle_core::fips::SelfTestStatusCell`) behind its `fips` cargo feature, so that only
//! a run of its own test can record a pass, and its gate admits a service only once that status
//! is [`SelfTestStatus::Passed`]. A gate that finds the self-test not yet run runs it there and
//! then, so each CAST runs before the first use of its algorithm whether or not the application
//! asked for it. This crate turns those features on and runs the self-tests in order. A failure
//! of any of them puts the whole module in the error state
//! (`bouncycastle_core::fips::error_state`), which every gate reads: every self-tested service
//! stops, keys that already exist included, until the program restarts. The algorithms with no
//! self-test have no gate, and keep running in the error state; the list follows the table below.
//!
//! An application that needs the self-tests depends on this crate. It may leave each self-test to
//! the first use of its algorithm, or call [`power_on_self_tests`] once at startup to run them all
//! up front and learn of a failure before doing anything else; either way it may call
//! [`run_self_tests`] again at any time. No self-test runs before `main`.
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
//! Outside the self-tests and their gates, and so still running in the error state: SM3,
//! RIPEMD-160, BLAKE2 and BLAKE3, and HMAC and the KDFs over them or over a hash from another
//! crate; SM4, ARIA, Camellia, and two-key Triple-DES, offered for legacy decryption only;
//! ChaCha20, Poly1305 and ChaCha20-Poly1305; TSS1 secret sharing; ECDSA over SM3 or RIPEMD-160;
//! ECC CDH on secp256k1; and the rest of `bouncycastle-ec`, which that crate's docs list: SM2,
//! X25519 and X448, the curve arithmetic, and Ed25519, Ed448 and the DHKEM, which stop in the
//! error state only through the SHA-2, SHA-3 and HKDF gates they pass through.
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
//! `examples/crypto_officer.rs` runs the whole flow. `README.md` beside this crate's manifest is
//! a one-page design note: the decisions behind the layout, the gate and error-state model, the
//! scope and what is deferred.
//!
//! # Requirements
//!
//! Read from *Implementation Guidance for FIPS 140-3 and the Cryptographic Module Validation
//! Program* (NIST CMVP), last update 2026-12-03, downloaded 2026-12-10 from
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
//!   own.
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
//!   covering both Ed25519 and Ed448); it has none yet, so it is outside the module.
//!
//! On failure:
//! * A known-answer test whose output differs from the known answer "shall fail" (§7.10.3.2
//!   [10.28]).
//! * "If a cryptographic module fails a self-test, the module shall enter an error state"
//!   (AS10.07, as NIST SP 800-140 (March 2020) Section 6.10 gives it): the whole module, not the
//!   failed algorithm alone. Data output "shall be inhibited while performing manual entry,
//!   pre-operational self-tests, software/firmware loading and zeroisation; or when the
//!   cryptographic module is in an error state" (AS03.07, SP 800-140 Section 6.3). bc-rust
//!   inhibits the output of every self-tested service only: the services with no self-test,
//!   listed under the table at the top, keep producing output in the error state. Whether to
//!   gate them is open.
//! * How a module leaves the error state is in AS10.08 to AS10.11, which neither the IG nor SP
//!   800-140 quotes (ISO/IEC 19790:2012 is not freely available). Project decision:
//!   a failure of any self-test stops every self-tested algorithm, existing keys included, and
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
//! | ANSI X9.63 KDF | the X9.63 KDF over SHA-512 of a P-521 shared secret, 32 bytes out | 9, D.F AC11 | ACVP-Server v1.1.0.43 `kdf-components-ansix9.63-1.0`, `tgId = 18` (`fieldSize = 521`), `tcId = 341` |
//! | Hash_DRBG | Hash_DRBG over SHA-256: instantiate, reseed, generate twice | 6 | CAVP `drbgvectors_pr_false/Hash_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0` |
//! | ECDSA | ECDSA P-256 SHA-256 signature generation with a fixed `k` | 10, Note16, Note17 | ACVP-Server v1.1.0.39 `ECDSA-SigGen-FIPS186-5`, `tgId = 14`, `tcId = 131` |
//! | | deterministic ECDSA P-256 SHA-256 signature generation | 10, Note10 | ACVP-Server v1.1.0.39 `DetECDSA-SigGen-FIPS186-5`, `tgId = 12`, `tcId = 111` |
//! | | ECDSA P-256 SHA-256 signature verification: the signature is accepted | 10, Note9 | ACVP-Server v1.1.0.39 `ECDSA-SigVer-FIPS186-5`, `tgId = 8`, `tcId = 54` |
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
//!   state are process-global `static`s. A program that links two versions of
//!   `bouncycastle-core` has two independent sets, and a failure in one does not stop the other.
//! * **The error state is permanent.** After a failure, an existing key or worker of a
//!   self-tested algorithm panics on its next operation, including in code that does not expect a
//!   panic. Under `panic = "abort"` that ends the process; under unwinding, code that catches the
//!   panic must not treat the operation as having produced output.
//! * **Anyone can stop the module.** `bouncycastle_core::fips::enter_error_state` is public so
//!   that any crate can report a failure. Nothing can clear it or record a pass, but any code in
//!   the process can stop every self-tested algorithm with it.
//! * **The self-tests detect a faulty implementation**, not misuse: they say nothing about how
//!   keys, nonces or IVs are chosen.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

pub use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm};

use bouncycastle_core::fips::error_state;

/// The algorithms whose self-tests this build runs, in the order they run.
pub const SELF_TESTED: &[SelfTestedAlgorithm] = &[
    SelfTestedAlgorithm::SHA1,
    SelfTestedAlgorithm::SHA256,
    SelfTestedAlgorithm::SHA512,
    SelfTestedAlgorithm::HMAC,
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
}

/// The algorithm crates' self-tests, in the order of [`SELF_TESTED`].
const SELF_TESTS: &[SelfTest] = &[
    SelfTest {
        algorithm: SelfTestedAlgorithm::SHA1,
        run: bouncycastle_digest::sha1::self_test,
        status: bouncycastle_digest::sha1::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::SHA256,
        run: bouncycastle_digest::sha2::sha256_self_test,
        status: bouncycastle_digest::sha2::sha256_self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::SHA512,
        run: bouncycastle_digest::sha2::sha512_self_test,
        status: bouncycastle_digest::sha2::sha512_self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::HMAC,
        run: bouncycastle_digest::hmac::self_test,
        status: bouncycastle_digest::hmac::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::SHA3,
        run: bouncycastle_digest::sha3::self_test,
        status: bouncycastle_digest::sha3::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::AES,
        run: bouncycastle_symmetric::aes::self_test,
        status: bouncycastle_symmetric::aes::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::TDES,
        run: bouncycastle_symmetric::tdes::self_test,
        status: bouncycastle_symmetric::tdes::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::AsconHash,
        run: bouncycastle_symmetric::ascon::hash_self_test,
        status: bouncycastle_symmetric::ascon::hash_self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::AsconAEAD,
        run: bouncycastle_symmetric::ascon::aead_self_test,
        status: bouncycastle_symmetric::ascon::aead_self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::HKDF,
        run: bouncycastle_digest::hkdf::self_test,
        status: bouncycastle_digest::hkdf::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::ConcatKDF,
        run: bouncycastle_digest::concatkdf::self_test,
        status: bouncycastle_digest::concatkdf::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::X963KDF,
        run: bouncycastle_digest::x963kdf::self_test,
        status: bouncycastle_digest::x963kdf::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::Hash_DRBG,
        run: bouncycastle_rng::self_test,
        status: bouncycastle_rng::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::ECDSA,
        run: bouncycastle_ec::ecdsa::self_test,
        status: bouncycastle_ec::ecdsa::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::ECC_CDH,
        run: bouncycastle_ec::eccdh::self_test,
        status: bouncycastle_ec::eccdh::self_test_status,
    },
];

/// Runs the self-test of every algorithm in [`SELF_TESTED`] that has not passed yet. Optional,
/// since each gate runs its algorithm's self-test on first use; call it once at startup, before
/// creating any service of those algorithms, to run them all up front and stop on a failure.
/// Calling it again after it succeeded, or after first use has run them, does nothing.
///
/// # Errors
///
/// [`SelfTestError::KnownAnswerMismatch`] for the first algorithm whose self-test fails; the
/// module is then in the error state until the program restarts. In the error state,
/// [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`] for the algorithm whose failure
/// entered it, without running anything. A call made while another thread is running a self-test
/// waits for that run and reports its result, so concurrent calls all succeed or all fail.
///
/// # Panics
///
/// If another thread puts the module in the error state while the Hash_DRBG or ECDSA self-test
/// runs. Those KATs reach SHA-256 (and ECDSA's, HMAC-SHA-256) through their public, gated types,
/// which panic in the error state; the self-test is recorded as failed and the panic propagates
/// from this call.
pub fn power_on_self_tests() -> Result<(), SelfTestError> {
    run(true)
}

/// Runs every CAST in [`SELF_TESTED`] again, whether or not it passed before: the on-demand
/// periodic self-test (FIPS 140-3 IG 10.3.E). Services stay available while it runs (IG 10.3.E
/// Resolution 5). It cannot clear a failure; only a restart does.
///
/// # Errors
///
/// As [`power_on_self_tests`].
///
/// # Panics
///
/// As [`power_on_self_tests`].
pub fn run_self_tests() -> Result<(), SelfTestError> {
    run(false)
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

/// [`power_on_self_tests`] (`skip_passed`) and [`run_self_tests`].
fn run(skip_passed: bool) -> Result<(), SelfTestError> {
    // The module error state, whoever entered it: report the algorithm that failed first.
    if let Some(failed) = error_state() {
        return Err(SelfTestError::NotPassed(failed, SelfTestStatus::Failed));
    }
    for t in SELF_TESTS {
        if skip_passed && (t.status)() == SelfTestStatus::Passed {
            continue;
        }
        // A failing self-test enters the module error state itself, which stops every self-tested
        // algorithm.
        (t.run)()?;
    }
    Ok(())
}

// `SELF_TESTS` is private, and an entry of it missing from `SELF_TESTED`, or the other way round,
// would be skipped by `self_test_status` or by the runs without any public call noticing.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_tests_are_the_self_tested_algorithms_in_order() {
        assert!(SELF_TESTS.iter().map(|t| t.algorithm).eq(SELF_TESTED.iter().copied()));
    }
}
