//! ECC CDH, the Elliptic Curve Cryptography Cofactor Diffie-Hellman primitive of SP 800-56A
//! Rev. 3 Section 5.7.1.2, over eight curves, built on [`bouncycastle_ec`](crate)'s arithmetic, SEC 1
//! encodings and constant-time multipliers, written once over [`crate::curve::Curve`].
//! The algorithm is [`ECCDH<C>`](eccdh::ECCDH) for a curve marker `C` from [`bouncycastle_ec`](crate),
//! with a key pair of its own, generated on the private key type
//! (`ECCDHPrivateKey::<P256>::generate(&mut rng)`); the private key agrees through the `core` role
//! trait [`AgreementKey`](bouncycastle_core::agreement_key::AgreementKey), which hands out a
//! reusable [`KeyAgreement`](bouncycastle_core::traits::KeyAgreement) worker, and the shared
//! secret `Z` comes back as [`KeyMaterial`](bouncycastle_core::key_material::KeyMaterial) typed
//! [`KeyType::SharedSecret`](bouncycastle_core::key_material::KeyType::SharedSecret): keying
//! material for a KDF (Section 5.8), which nothing else accepts as a key. The raw primitive is
//! the role impl over `RawSharedSecret`. The same keys also run a KDF over `Z`, through
//! [`KDFParams`](bouncycastle_core::kdf_params::KDFParams) naming a borrowed description of the
//! KDF (readable, for a key that hands the derivation to a device) and the fixed info: SEC 1 Section 6.1's ECDH scheme, the ANSI X9.63 KDF over the hash matched to
//! the curve ([`ECCDH_X963KDF`], `ECC-CDH-P256-X963KDF-SHA256` and so
//! on), SP 800-56A Rev. 3 Section 5.8's one-step derivation, the NIST concatenation KDF over the
//! same hash ([`ECCDH_ConcatKDF`]), and on P-256 HKDF-SHA256
//! ([`ECCDH_HKDF_SHA256`]); the pairing trait is [`KDFPairing`].
//!
//! # Usage Examples
//!
//! Each party generates a pair, sends its public key, and agrees with the other's. The one-shot
//! `agree` and a worker from `create_agreement` compute the same `Z`; a static key keeps its
//! worker and uses it against every peer:
//!
//! ```
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::kdf_params::RawSharedSecret;
//! use bouncycastle_core::agreement_key::AgreementKey;
//! use bouncycastle_core::key_material::{KeyMaterialTrait, KeyType};
//! use bouncycastle_core::traits::KeyAgreement;
//! use bouncycastle_ec::P256;
//! use bouncycastle_ec::eccdh::ECCDHPrivateKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk_a, sk_a) = ECCDHPrivateKey::<P256>::generate(&mut rng)?;
//! let (pk_b, sk_b) = ECCDHPrivateKey::<P256>::generate(&mut rng)?;
//!
//! let z_a = sk_a.agree(&pk_b, RawSharedSecret)?;
//! let z_b = sk_b.create_agreement(RawSharedSecret)?.agree(&pk_a)?;
//! assert!(z_a.equals(&z_b));
//! assert_eq!(z_a.key_type(), KeyType::SharedSecret);
//! # Ok::<(), bouncycastle_core::errors::KeyAgreementError>(())
//! ```
//!
//! `Z` is not a key. Pass it through a KDF: the P-256 keys do that for you over
//! `KDFParams<HKDFDescription<SHA256>, LEN>`, and any curve's `Z` goes into HKDF by hand:
//!
//! ```
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::kdf_params::RawSharedSecret;
//! use bouncycastle_core::agreement_key::AgreementKey;
//! use bouncycastle_core::kdf_params::{KDFParams, KeyLen};
//! use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
//! use bouncycastle_ec::P256;
//! use bouncycastle_ec::eccdh::ECCDHPrivateKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_digest::hkdf::HKDFDescription;
//! use bouncycastle_digest::sha2::SHA256;
//! use bouncycastle_digest::hkdf::HKDF_SHA256;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk_a, sk_a) = ECCDHPrivateKey::<P256>::generate(&mut rng)?;
//! let (pk_b, sk_b) = ECCDHPrivateKey::<P256>::generate(&mut rng)?;
//!
//! // ECC-CDH-P256-HKDF-SHA256: the KDF type on the parameters selects it, the KeyLen the length.
//! let salt = KeyMaterial::<32>::from_rng(&mut rng)?;
//! let hkdf = HKDFDescription::<SHA256>::new().with_salt(&salt).unwrap();
//! let params = KDFParams::new(&hkdf, b"example protocol v1", KeyLen::<32>);
//! let key_a = sk_a.agree(&pk_b, params)?;
//! let key_b = sk_b.agree(&pk_a, params)?;
//! assert!(key_a.equals(&key_b));
//! assert_eq!(key_a.key_type(), KeyType::CryptographicRandom);
//!
//! // The same derivation by hand from the raw Z.
//! let z = sk_a.agree(&pk_b, RawSharedSecret)?;
//! let mut okm = KeyMaterial::<32>::new();
//! HKDF_SHA256::extract_and_expand_out(&salt, &z, b"example protocol v1", 32, &mut okm).unwrap();
//! assert!(okm.equals(&key_a));
//! # Ok::<(), bouncycastle_core::errors::KeyAgreementError>(())
//! ```
//!
//! A peer key is validated when it is decoded (SP 800-56A Rev. 3 Section 5.6.2.3.3), so a point
//! off the curve never reaches an agreement:
//!
//! ```
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::KeyDecodingError;
//! use bouncycastle_core::traits::PublicKey;
//! use bouncycastle_ec::P256;
//! use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let (pk, _sk) = ECCDHPrivateKey::<P256>::generate(&mut HashDRBG_SHA512::new_from_os())?;
//! let mut off_curve = pk.encode();
//! off_curve[64] ^= 1;
//! assert!(matches!(
//!     ECCDHPublicKey::<P256>::from_bytes(&off_curve),
//!     Err(KeyDecodingError(_))
//! ));
//! # Ok::<(), bouncycastle_core::errors::KeyAgreementError>(())
//! ```
//!
//! Every type is generic over the curve, a marker from [`bouncycastle_ec`](crate) (`P256`, `P384`,
//! `P521`, `Secp256K1`, `Bp256r1`, `Bp384r1`, `Bp512r1`, `CurveSM2`): the algorithm is
//! [`ECCDH<C>`](eccdh::ECCDH), the keys [`ECCDHPublicKey<C>`](keys::ECCDHPublicKey) and
//! [`ECCDHPrivateKey<C>`](keys::ECCDHPrivateKey), and code written once over `C: Curve` serves
//! all eight.
//!
//! The keys over `P256`, `P384` and `P521` also carry the KEM roles, as the DHKEM of RFC 9180
//! Section 4.1 over that curve; see `dhkem`.
//!
//! # Status
//!
//! Eight curves: P-256, P-384, P-521, secp256k1, brainpoolP256r1, brainpoolP384r1,
//! brainpoolP512r1 and the SM2 curve, each with cofactor 1. SP 800-56A Rev. 3 approves the NIST
//! curves for key agreement (Appendix D); secp256k1 and the brainpool curves are not in that list, so its
//! procedures are applied to them by analogy, as SP 800-186 Appendix H allows the brainpool
//! curves and secp256k1 for stated purposes (quoted in the `bouncycastle_fips::approved` module
//! docs).
//! Over the SM2 curve (`CurveSM2`) the primitive is the ECDHE of RFC 8998, raw `Z` only: it
//! has no KDF variant here. Every other curve carries the X9.63 KDF and the
//! concatenation KDF variants over the hash matched to its strength (SHA-256, SHA-384 or
//! SHA-512), and P-256 the HKDF-SHA256 one; the raw
//! `Z` is there for any other KDF. Not here: the
//! key-agreement schemes of SP 800-56A Rev. 3 Section 6 and key confirmation, ECC MQV
//! (Section 5.7.2.3), X25519/X448 (another curve form), and the SM2 key exchange protocol of
//! GB/T 32918.3.
//!
//! # Memory Usage
//!
//! The on-disk encoding and in-memory struct size of each curve's key objects, the latter by
//! `core::mem::size_of` (the key types wrap the same `bouncycastle_ec` scalar and field elements
//! as the ECDSA ones):
//!
//! | Key Object               | PK size on disk | PK size in memory | SK size on disk | SK size in memory |
//! |--------------------------|-----------------|-------------------|-----------------|-------------------|
//! | ECC CDH P-256            | 65              | 72                | 32              | 32                |
//! | ECC CDH P-384            | 97              | 104               | 48              | 48                |
//! | ECC CDH P-521            | 133             | 152               | 66              | 72                |
//! | ECC CDH secp256k1        | 65              | 72                | 32              | 32                |
//! | ECC CDH brainpoolP256r1  | 65              | 72                | 32              | 32                |
//! | ECC CDH brainpoolP384r1  | 97              | 104               | 48              | 48                |
//! | ECC CDH brainpoolP512r1  | 129             | 136               | 64              | 64                |
//! | ECC CDH curveSM2         | 65              | 72                | 32              | 32                |
//!
//! Peak stack usage of each operation, in bytes, as the deepest frame chain from the
//! `mem_usage_benches` harness's `measure` wrapper down (its own frame, which holds what the
//! compiler inlined of the operation, plus the frames on the deepest path through the crate's
//! own symbols and a return address per hop, from the compiler's frame-layout remarks and the
//! release binary's call graph; rustc 1.97.0-nightly, x86-64). Each figure peaks in the stack
//! wipe that follows the key generation or the multiplication (see the Security
//! Considerations); `agree` and the two DHKEM operations (RFC 9180 Section 4.1, `dhkem`) in
//! the one after the variable-base multiplication. The figures for `generate` and `encaps`
//! exclude the caller's RNG, which they reach through `dyn RNG`:
//!
//! | Curve           | generate | agree  | encaps | decaps |
//! |-----------------|--------|--------|--------|--------|
//! | P-256           | 6,200  | 7,176  | 8,072  | 7,656  |
//! | P-384           | 8,008  | 9,256  | 10,376 | 9,896  |
//! | P-521           | 10,664 | 12,376 | 13,976 | 13,320 |
//! | secp256k1       | 6,200  | 7,176  |        |        |
//! | brainpoolP256r1 | 6,200  | 7,176  |        |        |
//! | brainpoolP384r1 | 8,008  | 9,256  |        |        |
//! | brainpoolP512r1 | 9,752  | 11,336 |        |        |
//! | curveSM2        | 6,120  | 7,176  |        |        |
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, the ECC CDH primitive carries its
//! FIPS 140-3 power-on self-test (CAST), `self_test()`, and `self_test_status()`. This is a
//! self-test, not a validated module; the `bouncycastle-fips` crate documents the requirements,
//! and `self_test()` names the CAVP vector it embeds.
//!
//! * ECC CDH is in the module on P-256, P-384, P-521 and the three Brainpool curves (SP 800-186
//!   and FIPS 140-3 IG C.A).
//! * On secp256k1 and the SM2 curve it is not an approved service and has no self-test and no
//!   pair-wise consistency test. It is behind the module-wide gate
//!   (`bouncycastle_digest::integrity::module_gate`) instead: key generation, `pub_key` and both
//!   `create_agreement`s return `KeyAgreementError::SelfTestNotPassed` while the module is in
//!   the error state and, in a program built with `--cfg bouncycastle_fips_integrity`, unless
//!   the software integrity test has passed; an agreement that already exists panics in the
//!   error state on its next use, and a private key's `encode` and `encode_out` panic when that
//!   gate refuses. The ECC CDH self-test is not run for them.
//! * The DHKEM on P-256, P-384 and P-521 (RFC 9180, [`crate::dhkem`]) is not an approved service
//!   of the module, but it runs ECC CDH: its key pairs, the ephemeral ones of an encapsulation and
//!   those from `derive_key_pair`, are ECC CDH key pairs and pass the pair-wise consistency test
//!   below, and its Diffie-Hellman steps are the ECC CDH primitive. So it goes through the same
//!   gate: its KEM roles' `create_encapsulator` and `create_decapsulator`, the `DHKEM` functions
//!   and `DHKEMParams::dh_into` refuse with `KEMError::SelfTestNotPassed` (`KeyAgreementError`
//!   for `dh_into`), and `DHKEMParams::pk`, which returns no `Result`, panics.
//! * In the module, key generation (`generate`, `generate_out`), `pub_key`, and both
//!   `create_agreement`s (raw `Z` and through a KDF) return `KeyAgreementError::SelfTestNotPassed`
//!   until the self-test has passed. If it has not run, the first of them runs it; others called
//!   meanwhile wait for that run. Decoding keys is not gated. A private key's `encode` and
//!   `encode_out` do not wait for the ECC CDH self-test either, but a plaintext private key is
//!   data output, so they pass the module-wide gate, and panic if it refuses: in the error state
//!   or, in a program built with `--cfg bouncycastle_fips_integrity`, unless the software
//!   integrity test, which the first call runs, has passed. A KDF keeps its own self-test and
//!   gate.
//! * Every generated key pair passes a pair-wise consistency test (SP 800-56A Rev. 3 Section
//!   5.6.2.1.4, method b): the public key is recomputed from the private key by a different
//!   scalar multiplication and compared with the one generated. A pair that fails is zeroized,
//!   the call returns `KeyAgreementError::ConsistencyCheckFailed`, and the module enters the
//!   error state. The test adds a variable-base scalar multiplication to key generation, and
//!   that multiplication panics if the module enters the error state on another thread while it
//!   runs, so `generate` and `generate_out` do.
//! * A failure of any self-test, ECC CDH's or another algorithm's, puts the module in the error
//!   state (`bouncycastle_core::fips::error_state()`) for the rest of the process: every service
//!   above is refused, and an agreement that already exists panics on its next use, leaving the
//!   output buffer zeroized. `bouncycastle_fips::power_on_self_tests()` at startup reports a
//!   self-test failure as an `Err` instead; once it has succeeded, the panic follows only a later
//!   failure that was itself reported as an `Err`, of `bouncycastle_fips::run_self_tests()` or of
//!   a pair-wise consistency test.
//! * An application normally enables it through `bouncycastle-fips`. It may leave the self-test
//!   to the first use of ECC CDH, or run every self-test up front with
//!   `bouncycastle_fips::power_on_self_tests()` first thing in `main`.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - **`Z` goes to a KDF and nowhere else** (SP 800-56A Rev. 3 Section 5.8): it is typed
//!   `SharedSecret`, which the library's KDFs credit and its ciphers and MACs refuse. It is the
//!   x-coordinate of a point, not uniformly distributed, and must not be used as a key.
//! - **A key pair is for key agreement only.** Section 5.6.3.2 item 5: one static key pair is not
//!   used for different purposes, so these types are distinct from the ECDSA ones even though the
//!   encodings coincide. Do not load a signing key's bytes as an agreement key.
//! - **An ephemeral private key is used in exactly one transaction** and dropped (Section
//!   5.6.3.3 item 1); the types do not enforce that. A static key's worker may be reused: it
//!   holds nothing but the key.
//! - **The peer key is fully validated at decode** (Section 5.6.2.3.3 steps 1 to 3); step 4 is
//!   not computed because every curve here has cofactor 1, so a point on the curve other than the
//!   identity has order n. Full validation is what static keys require (Section 5.6.2.2.1), and
//!   it is applied to every key, ephemeral or not.
//! - **Everything done with `d` and `Z` is branch-free and does not index memory by its value,
//!   in optimised builds**: the variable-base multiplication `[d]Q`, the affine conversion of
//!   `x_P`, the encoding and the private key's range check (debug builds also run
//!   [`bouncycastle_ec`](crate)'s debug assertions, which can short-circuit on a carry). Four decisions
//!   depend on secret data, each on a condition that is public or that no valid input reaches:
//!   Section 5.7.1.2 step 2's identity test, made after the intermediates are scrubbed and false
//!   for every validated peer key and in-range `d`; the typing of an all-zero `Z` (`x_P = 0`, on
//!   the curve for P-256, P-384, P-521 and the SM2 curve only, and not arrangeable without `d`;
//!   the buffer decides it, and skips the test while the caller's hazardous window is open); the one masked
//!   decision of the private key's range check, which reveals whether the key loaded; and
//!   `to_affine`'s identity branch at key generation and in `pub_key`, false for every valid
//!   `d`. Of Section 5.7.1.2 step 4's destruction of intermediates, this module does its own
//!   part: `P`, `z`, the inverse of `P`'s `Z` coordinate and its square, and the byte string are
//!   zeroized on every path, and `Z` is written into the caller's buffer. The multiplication
//!   `[d]Q` (of an agreement and of a DHKEM), key generation, `from_bytes`, `encode`,
//!   `encode_out` and `pub_key` run in a frame of their own whose stack is overwritten
//!   afterwards (512 bytes after an encoding, 1,536 after decoding, 4,608 to 7,808 after
//!   deriving a public key, 5,120 to 8,960 after generation and 6,656 to 11,776 after a
//!   multiplication, by curve, as [`ecdsa`](crate::ecdsa)'s keys do and checked by the same
//!   `dev_scripts/check_ecdsa_stack.sh`), so neither `d`, `P` nor the arithmetic's
//!   intermediates are left on the dead stack. What is not reached: a value a one-shot returns
//!   (the key `from_bytes` returns, the array `encode` returns) is moved out of the frame that
//!   built it, and a move does not wipe its source, so use the `_out` forms into a buffer you
//!   own where that matters, and moving a key out of the `Result` the caller is returned is the
//!   caller's. `agree` hands over a copy of `Z` or of the derived key and zeroizes the one it
//!   built. Key generation draws at least `len(n) + 64` bits, rounded up to a byte, and
//!   reduces them in constant time (Section 5.6.1.2.1), writing each step into a `Secret`.

pub(crate) mod dhkem;
pub(crate) mod eccdh;
pub(crate) mod kdf;
pub(crate) mod keys;
#[cfg(feature = "fips")]
mod self_test;

pub use eccdh::{
    ECCDH, ECCDH_ConcatKDF, ECCDH_HKDF_SHA256, ECCDH_X963KDF, ECCDHAgreement, ECCDHKDFAgreement,
    MatchedHash,
};
pub use kdf::{KDFPairing, PairedKDF};
pub use keys::{ECCDHPrivateKey, ECCDHPublicKey};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};
