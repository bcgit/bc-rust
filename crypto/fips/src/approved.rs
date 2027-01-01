//! Names for some of the module's approved services, and for one it allows, for an approved-mode application (the
//! `approved-only` feature): type aliases that fix an approved choice, and wrapper functions that
//! take only an approved DRBG.
//!
//! The algorithm crates stay generic: HMAC, HKDF, PBKDF2, the one-step and X9.63 KDFs and the SP
//! 800-108 KDFs over HMAC take any hash
//! that implements the crate's parameter trait, which any crate can implement, and key generation
//! and random-`k` signing take any `&mut dyn RNG`. The module boundary holds non-approved services
//! too (SM2, SM3, SM4, ...). A compile-time switch cannot remove a generic, so this module names
//! approved choices for an application to use:
//!
//! * HMAC over SHA-2 and SHA-3: the key aliases [`HMAC_SHA256_Key`] and siblings, and the worker
//!   aliases [`HMAC_SHA256`] and siblings they hand out.
//! * HKDF over SHA-2 ([`HKDF_SHA256`], [`HKDF_SHA384`], [`HKDF_SHA512`]; SP 800-56C Rev. 2,
//!   Table 4), the one-step KDF over SHA-2 and SHA-3 ([`ConcatKDF_SHA256`] and siblings) and the
//!   ANSI X9.63 KDF over SHA-2 ([`X963KDF_SHA256`] and siblings).
//! * PBKDF2 over HMAC with SHA-2 and SHA-3 ([`PBKDF2_HMAC_SHA256`] and siblings; SP 800-132
//!   Section 5.3: "using HMAC with any approved hash function as the PRF"), for storage
//!   applications only, from a password of at least 14 bytes, which is checked, and with a salt,
//!   an iteration count and a key length that are the application's to choose and are not:
//!   `bouncycastle_digest::pbkdf2`, "Using PBKDF2 in approved mode", has the conditions.
//! * scrypt ([`Scrypt`], with its [`ScryptParams`]; RFC 7914), approved as an augmentation of
//!   PBKDF2, whose self-test it waits for: under PBKDF2's conditions, the password's length
//!   alone checked, and with the cost parameters `N`, `r` and `p`, the application's to choose, where PBKDF2 has its
//!   iteration count (`bouncycastle_digest::scrypt`, "Using scrypt in approved mode").
//! * The SP 800-108r1 KDFs, each mode over the PRFs that `bouncycastle-symmetric` has an alias for:
//!   Counter Mode ([`KDF_Counter_HMAC_SHA256`] and siblings), Feedback Mode
//!   ([`KDF_Feedback_HMAC_SHA256`] and siblings) and Double-Pipeline Mode
//!   ([`KDF_DoublePipeline_HMAC_SHA256`] and siblings) over HMAC with SHA-2 or SHA-3 and over CMAC
//!   with AES, and the KDFs Using KMAC ([`KDF_KMAC128`], [`KDF_KMAC256`]). A mode over another
//!   approved PRF, `KDF_Feedback<PRF_HMAC<SHA384>>` say, is gated alike and only has no name here.
//!   They derive from an approved key of at least 112 bits, not from a shared secret, which is not
//!   checked: `bouncycastle_symmetric::kbkdf`, "Using these KDFs in approved mode".
//! * ECDSA key generation and signing with a random `k`, and ECC CDH key generation, drawing only
//!   from an SP 800-90A Hash_DRBG ([`HashDRBG_SHA256`], [`HashDRBG_SHA512`]), HMAC_DRBG
//!   ([`HMACDRBG_SHA256`], [`HMACDRBG_SHA512`]) or CTR_DRBG with its derivation function
//!   ([`CTRDRBG_AES128`], [`CTRDRBG_AES192`], [`CTRDRBG_AES256`]), or from a [`ReseedingDRBG`]
//!   over one of them, which seeds itself from the application's own [`EntropySource`]:
//!   [`ApprovedDRBG`] is sealed, so the wrappers take no other RNG. [`ApprovedECDSAKey`] and
//!   [`ApprovedECCDHKey`] are sealed too, to the key types of the curves the module offers: for
//!   ECDSA each curve with the SHA-2 hash of its strength ([`ECDSAP256PrivateKey`] is
//!   `ECDSAPrivateKey<P256, SHA256>`, and so on); for ECC CDH the NIST and Brainpool curves.
//!   Deterministic ECDSA, verification and agreement draw nothing, and are used on those key types
//!   through `bouncycastle-ec` directly.
//! * EdDSA (FIPS 186-5 Section 7): [`Ed25519`], [`Ed25519ph`], [`Ed448`] and [`Ed448ph`], with
//!   their key types. Key generation draws only from an [`ApprovedDRBG`], through
//!   [`ApprovedEdDSAKey`]. Signing and verifying draw nothing, and are the keys' own methods, those
//!   of the pre-hash forms on the views `as_prehash()` gives.
//! * RSA key generation (FIPS 186-5 Appendix A.1.3, probable primes) at 2048, 3072, 4096 and 8192
//!   bits, drawing only from an [`ApprovedDRBG`], through [`ApprovedRSAKey`], for the keys of the
//!   signature algorithms below. Each prime passes 25 Miller-Rabin rounds with random bases, the
//!   second of the two choices FIPS 140-3 IG C.F recommends (quoted in
//!   [the crate docs](crate#requirements)).
//! * RSA signatures (FIPS 186-5 Section 5) at 2048, 3072, 4096 and 8192 bits, signing and
//!   verifying: [`RSAPrivateKey`] and [`ApprovedRSAPublicKey`] over
//!   RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or SHA-512 ([`RSA2048_PKCS1_v1_5_SHA256`] and
//!   siblings) and RSASSA-PSS with those or, at the three smaller sizes, the SHAKE the size has
//!   an alias for ([`RSA2048_PSS_SHA256`] and siblings). RSASSA-PKCS1-v1_5 signing draws
//!   nothing, and is the key's own method. RSASSA-PSS draws its salt from an [`ApprovedDRBG`]
//!   through [`rsa_pss_sign`] and its siblings, for the algorithms of the sealed
//!   [`ApprovedRSAPSS`]: over SHA-2, SHA-3 and both SHAKEs at each of the four sizes, 8192 bits
//!   included, with an alias or not. RSASSA-PKCS1-v1_5 with another SHA-2 hash or with SHA-3 is
//!   approved too, and only has no name here. **Verification is of an
//!   [`ApprovedRSAPublicKey`]**, which a public key that was received becomes by the
//!   validation of its modulus where it is made, and which
//!   [`ApprovedRSAKey::generate_approved`] returns, for the algorithms of the sealed
//!   [`ApprovedRSAVerification`]. This module names only validated RSA public keys, that one
//!   and [`ApprovedRSAKEMPublicKey`]: the plain `RSAPublicKey` and `RSAKEMPublicKey` that their
//!   `from_public_key` takes, for a key decoded elsewhere, are imported from
//!   `bouncycastle-modexp`. **CAVP tests no RSA signature at
//!   8192 bits**, so the Security Policy has to say that size is untested (IG C.F).
//! * RSAES-OAEP (SP 800-56B Rev. 2 Section 7.2.2; FIPS 140-3 IG D.G) at 2048, 3072, 4096 and 8192
//!   bits, over the SHA-2 hashes for the label and under MGF1 ([`ApprovedOAEPHash`]), which may
//!   differ: encapsulating a key drawn from an [`ApprovedDRBG`] ([`rsa_oaep_encaps`]) and
//!   transporting one the caller holds ([`rsa_oaep_transport`]), under the parameters
//!   [`OAEPParams`]. Decapsulation and recovery draw nothing, and are the methods of
//!   [`RSAKEMPrivateKey`]. Its key pairs are generated and validated through
//!   [`ApprovedRSAKEMKey`], and a public key that was received is validated where it is made, as
//!   an [`ApprovedRSAKEMPublicKey`], the only key the encapsulations take; what else SP 800-56B
//!   asks of a key is in those items' docs.
//! * RSASVE (SP 800-56B Rev. 2 Section 7.2.1; FIPS 140-3 IG D.F, Scenario 1) at 2048, 3072, 4096
//!   and 8192 bits, raw and with HKDF over SHA-256, SHA-384 or SHA-512 ([`ApprovedRSASVE`]), with
//!   the secret value drawn from an [`ApprovedDRBG`] ([`rsasve_encaps`]). Decapsulation draws
//!   nothing, and is the method of [`RSAKEMPrivateKey`], whose pairs are those of
//!   RSAES-OAEP. **What is claimed is the shared secret computation of a key agreement scheme**,
//!   and not a key encapsulation mechanism or a whole key agreement scheme: that trait's docs say
//!   why, and what is left to the application.
//! * RSA verification at 1024 and 1536 bits, for legacy use only: signatures that already exist
//!   ([`RSA1024_PKCS1_v1_5_SHA256`], [`RSA1536_PKCS1_v1_5_SHA256`] and siblings), under an
//!   [`ApprovedRSAPublicKey`] as at the other sizes. There is no private key of either size,
//!   and RSASSA-PSS verification at them is not an approved service here.
//! * ML-KEM, ML-DSA and SLH-DSA (FIPS 203, 204 and 205), every parameter set, where they draw:
//!   key generation ([`ApprovedMLKEMKey`], [`ApprovedMLDSAKey`], [`ApprovedSLHDSAKey`]),
//!   encapsulation ([`mlkem_encaps`]) and hedged signing ([`pqc_sign`] and its siblings), each
//!   from an [`ApprovedDRBG`]. [`ApprovedKEM`] and [`ApprovedSignature`] are sealed to the
//!   algorithms: ML-KEM and its pairings with HKDF, and ML-DSA and SLH-DSA with their pre-hash
//!   forms over an [`ApprovedPreHash`], which hazmat's `AnyStrength` is not. The four pre-hashes
//!   are the module's choice, the ones FIPS 205 Algorithm 23 names; FIPS 204 Section 5.4.1 and
//!   FIPS 205 Section 10.2.2 allow other approved hash functions. Both forms of ML-KEM
//!   and ML-DSA are named, each having its self-test. Decapsulation, verification and the
//!   deterministic variants (FIPS 204 Section 3.4, FIPS 205 Section 9.2) draw nothing, and are
//!   used through `bouncycastle-pqc` directly.
//! * LMS and HSS signature verification (SP 800-208), on every parameter set of its Section 4:
//!   [`LMSPublicKey`] and [`HSSPublicKey`], whose own methods verify, drawing nothing. The module
//!   makes no such signature and has no private key for one. LMS has CAVP testing, and HSS,
//!   which has none, can be vendor-affirmed over it (FIPS 140-3 IG C.O):
//!   [`ApprovedLMSVerification`] has what a validation needs.
//! * X25519MLKEM768 (RFC 10024), **allowed and not an approved algorithm**, the one name here that
//!   is not: ML-KEM-768 is approved, and X25519 is a "non-approved but allowed algorithm with no
//!   security claimed" inside this hybrid only (FIPS 140-3 IG D.S, Scenario 2). Key generation
//!   ([`AllowedHybridKEMKey`]) and encapsulation ([`x25519mlkem768_encaps`]) draw from an
//!   [`ApprovedDRBG`]; decapsulation draws nothing, and is the method of
//!   [`X25519MLKEM768PrivateKey`]. The secret has to go through an approved key combiner, HKDF
//!   here, before anything is keyed with it: that trait's docs have the conditions. X25519 by
//!   itself is a non-approved service, and is not named.
//!
//! It does not name the other approved services: AES in its modes, SHA-2, SHA-3, SHAKE and the
//! SP 800-185 functions (cSHAKE, KMAC, TupleHash, ParallelHash), and Ascon. An application uses
//! those through their crates. `bc-rust-fips` does not use this module either; its subcommands
//! call the algorithm crates.
//!
//! # 🚨 Security Considerations 🚨
//!
//! The aliases are the algorithm crates' own types, not wrappers, so every method of those types
//! stays one call away, and an application in approved mode must keep to the names here. Among
//! them:
//!
//! * `ECDSAPrivateKey::with_hash` re-pairs an approved key with any hash, SM3 and RIPEMD-160
//!   included, whose signing is a non-approved service (behind the module-wide gate, not ECDSA's).
//! * `KeyPairGenerator::generate` on the ECDSA, EdDSA, ECC CDH and RSA key types, and
//!   `SigningKey::create_signer` and `OneShotSigningKey::sign` on the ECDSA ones, take any
//!   `&mut dyn RNG`. [`ApprovedECDSAKey`], [`ApprovedEdDSAKey`], [`ApprovedECCDHKey`],
//!   [`ApprovedRSAKey`] and [`ApprovedRSAKEMKey`] have
//!   `KeyPairGenerator` as a supertrait, so `generate` sits beside `generate_approved`.
//! * `RSASigningSize::keygen` and `bouncycastle_modexp::rsa::keygen::keygen_from_rng`, which take
//!   any `&mut dyn RNG`, and the second any count of Miller-Rabin rounds and any strength to ask of
//!   the RNG.
//! * `SigningKey::create_signer` and `OneShotSigningKey::sign` on an RSASSA-PSS key, which take any
//!   `&mut dyn RNG`; the signer's `set_salt` and `sign_from_hash_with_salt`, whose salt is the
//!   caller's; and `create_signer_with_algorithm`, `create_signer_deterministic_with_algorithm` and
//!   the components' `key`, which re-pair an RSA key with any algorithm of its size.
//! * [`RSAPrivateKey`] and [`RSAPublicKey`] over an algorithm not named here: over SM3, over
//!   RIPEMD-160 or SHA-1, which only verify, or RSASSA-PSS with `MGF1` parameters of the
//!   caller's, which may have a salt longer than the hash (FIPS 186-5 Section 5.4 allows none) or a
//!   mask over a hash that is not approved. Each waits for the RSA self-test like the approved
//!   ones, and passing it does not make it approved.
//! * `verify` and `create_verifier` on an [`RSAPublicKey`], the one `pub_key` or
//!   [`ApprovedRSAPublicKey::as_public_key`] gives included, and `verify_from_hash`, which
//!   validate nothing; and `validate` on it, which takes any `&mut dyn RNG`.
//! * `bouncycastle-modexp`'s own `ValidatedRSAPublicKey` and `ValidatedRSAKEMPublicKey`, which
//!   are not exported here: they are validated with any `&mut dyn RNG` of the size's strength,
//!   and verify and encapsulate with one. Neither becomes an [`ApprovedRSAPublicKey`] or an
//!   [`ApprovedRSAKEMPublicKey`]: `RSAPublicComponents`'s `# Key validation` there has the two
//!   layers.
//! * An [`RSAPublicKey`], and an [`ApprovedRSAPublicKey`] with it, takes any odd public exponent
//!   from 3, and verifies under it, where FIPS 186-5 Section 5.4 (e) has `e` above 2^16. Signing
//!   refuses a key whose `e` is not, and key generation uses 65537; verification under a smaller
//!   one, 3 or 17 say, is of signatures that exist, and whether it is legacy use is a question for
//!   the laboratory. Until it is answered the exponent ([`RSAPublicKey::e`]) is the application's
//!   to check.
//! * RSASVE with HKDF over a hash that is not approved, SM3 or RIPEMD-160.
//! * RSAES-OAEP over SHA-1, for the label or under MGF1; `encaps`, `transport` and `validate`
//!   on the RSA public key and `generate_validated` and `validate` on the private key, which
//!   take any `&mut dyn RNG`; and `generate` on the private key, which
//!   does not validate the pair. `encaps` and `transport` on an [`RSAKEMPublicKey`], the one
//!   `pub_key` or [`ApprovedRSAKEMPublicKey::as_public_key`] gives included, validate nothing either.
//! * `PBKDF2::derive_key_out` takes any salt, iteration count and output length: a derivation with
//!   a salt under 128 bits or a key under 112 bits, or one for anything but storage, is not an
//!   approved one. The same holds of [`Scrypt`]'s derivations, which also take any `N`, `r` and
//!   `p` that RFC 7914 allows, `N = 2` included. The `_allow_weak` functions of the two `hazmat`
//!   modules, which take a password under 14 bytes, derive the key of what exists and are not
//!   here.
//! * The SP 800-108 KDFs take a key-derivation key of any type, length and strength: a derivation
//!   from one under 112 bits, or from a shared secret, is not an approved one.
//! * `HMACKey::from_key_material_allow_weak` builds an HMAC key under 112 bits.
//! * The `hazmat` modules of the family crates, such as `bouncycastle_digest::hmac::hazmat`'s
//!   `inner_state` and `finish_out`, and the curve arithmetic of `bouncycastle_ec::hazmat`.
//! * In `bouncycastle-pqc`: the `hazmat` modules (`AnyStrength`, which lets a pre-hash weaker
//!   than the parameter set sign, ML-KEM's `EncapsWithRandomness` and SLH-DSA's internal
//!   functions, whose randomness is the caller's), `as_prehash` with a hash that is not an
//!   [`ApprovedPreHash`], FrodoKEM, and the `generate`, `encaps` and signing methods that take
//!   any `&mut dyn RNG`.
//! * `KeyPairFromSeed` on the ML-KEM and ML-DSA key types expands the caller's seed, which FIPS
//!   203 Section 3.3 and FIPS 204 Section 3.6.3 let a key be stored as. The seed must be one
//!   that the key generation of a validated module produced; the module runs its pair-wise
//!   consistency test on the pair and cannot check where the seed came from, so that is the
//!   operator's responsibility.
//! * `generate` and `encaps` on the X25519MLKEM768 keys, which take any `&mut dyn RNG`, and
//!   anything done with the secret other than giving it to an approved key combiner.
//! * [`mlkem_encaps`] and [`pqc_sign`] and its siblings are sealed on the algorithm marker,
//!   not on the key type: a key type of the caller's own that names `Algorithm = MLKEM512`, or
//!   implements the signing traits for `MLDSA44`, passes.
//! * [`ApprovedDRBG`] restricts the type of the DRBG, not how it was seeded: a DRBG the
//!   caller instantiated through `bouncycastle_rng::hazmat::NewUninitialized` from a seed of its
//!   own choosing passes, and so does a [`ReseedingDRBG`] over any [`EntropySource`]. This
//!   library leaves what the source gives, and the evidence for it, to the operator; which
//!   sources a validation allows is IG 9.3.A's, and open (the crate's README, "The entropy
//!   source").
//!
//! The ECDSA curves are P-256, P-384, P-521, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1
//! and secp256k1; ECC CDH's are the same without secp256k1. P-256, P-384 and P-521 are approved
//! curves. The others are what FIPS 140-3 IG C.A calls "Allowed elliptic curves", usable in the
//! approved mode under its conditions: SP 800-186 allows the Brainpool curves "for
//! interoperability reasons" (Appendix H.1) and secp256k1 "for blockchain-related applications"
//! (Appendix H.2), and IG C.A 1.b says secp256k1 "shall not be considered approved unless CAVP
//! testing is available" (1.b.1) and "The module shall support at least one CAVP-testable
//! curve so that the same ECDSA that uses secp256k1 can have an associated CAVP certificate"
//! (1.b.2), which P-256 is, and that the Security Policy "shall state this curve may only be used
//! in blockchain-related applications" (1.b.3). Of every allowed curve it asks that "the
//! algorithm implementation shall use approved underlying algorithms, such as the message
//! digests" (requirement a). The module cannot check the caller's purpose, so meeting those
//! conditions is the application's responsibility.
//!
//! This module adds no gate of its own: every service named here is gated on its algorithm's
//! self-test as it is outside it, X25519MLKEM768 on ML-KEM's, there being none of X25519 or of the
//! combination.
//!
//! # Self-test errors
//!
//! Besides the errors each function lists, every function here returns `SelfTestNotPassed`
//! (of `SignatureError`, `KeyAgreementError`, `KEMError` or `KeyTransportError`) if its
//! algorithm's self-test fails on first use, and once the module is in the error state. Key
//! generation returns `ConsistencyCheckFailed` if the new pair fails its pair-wise consistency
//! test, which puts the module in the error state; the pair is not returned.
//!
//! # Usage Examples
//!
//! ```
//! # // Seeding from the OS needs the `std` feature.
//! # #[cfg(feature = "std")]
//! # fn main() -> Result<(), bouncycastle_core::errors::SignatureError> {
//! use bouncycastle_core::signature_key::OneShotVerifyingKey;
//! use bouncycastle_fips::approved::{
//!     ApprovedECDSAKey, ECDSAP256PrivateKey, HashDRBG_SHA512, ecdsa_sign,
//! };
//!
//! let mut drbg = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = ECDSAP256PrivateKey::generate_approved(&mut drbg)?;
//! let sig = ecdsa_sign(&sk, b"message", &mut drbg)?;
//! pk.verify(b"message", (), &sig)?;
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "std"))]
//! # fn main() {}
//! ```

use bouncycastle_core::errors::{KEMError, KeyAgreementError, KeyTransportError, SignatureError};
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{EncapsulatingKey, KEMAlgorithm};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::key_transport_key::KeyTransportEncryptingKey;
use bouncycastle_core::signature_key::{
    OneShotSigningKey, OneShotVerifyingKey, PreHash, SignatureAlgorithm, SigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{CollisionResistantHash, KeyPairGenerator, RNG};
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256};
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::{
    ECDSA, ECDSACurve, ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey, ECDSASigner,
};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_hybrid::x25519mlkem768;
use bouncycastle_modexp::rsa::{
    OAEPHash, RSAKEMPublicKey, RSAPublicKey, RSARandomizedSignatureAlgorithm, RSASSA_PKCS1_v1_5,
    RSASSA_PSS, RSASVE, RSASVE_HKDF, RSASignatureAlgorithm, RSASigner, RSASigningSize, RSASize,
    RSAVerifier, ValidatedRSAKEMPublicKey, ValidatedRSAPublicKey,
};
use bouncycastle_pqc::{mldsa, mldsa_lowmemory, mlkem, mlkem_lowmemory, slhdsa};
use bouncycastle_rng::SP800_90A_DRBG;
use bouncycastle_rng::hazmat::NewUninitialized;

pub use bouncycastle_digest::concatkdf::{
    ConcatKDF_SHA3_224, ConcatKDF_SHA3_256, ConcatKDF_SHA3_384, ConcatKDF_SHA3_512,
    ConcatKDF_SHA224, ConcatKDF_SHA256, ConcatKDF_SHA384, ConcatKDF_SHA512, ConcatKDF_SHA512_224,
    ConcatKDF_SHA512_256,
};
pub use bouncycastle_digest::hkdf::{HKDF_SHA256, HKDF_SHA384, HKDF_SHA512};
pub use bouncycastle_digest::hmac::{
    HMAC_SHA3_224, HMAC_SHA3_256, HMAC_SHA3_384, HMAC_SHA3_512, HMAC_SHA224, HMAC_SHA256,
    HMAC_SHA384, HMAC_SHA512, HMAC_SHA512_224, HMAC_SHA512_256,
};
pub use bouncycastle_digest::pbkdf2::{
    PBKDF2_HMAC_SHA3_224, PBKDF2_HMAC_SHA3_256, PBKDF2_HMAC_SHA3_384, PBKDF2_HMAC_SHA3_512,
    PBKDF2_HMAC_SHA224, PBKDF2_HMAC_SHA256, PBKDF2_HMAC_SHA384, PBKDF2_HMAC_SHA512,
};
pub use bouncycastle_digest::scrypt::{Scrypt, ScryptParams};
pub use bouncycastle_digest::x963kdf::{
    X963KDF_SHA224, X963KDF_SHA256, X963KDF_SHA384, X963KDF_SHA512,
};
pub use bouncycastle_ec::ed448::{
    Ed448, Ed448PrivateKey, Ed448PublicKey, Ed448ph, Ed448phPrivateKey, Ed448phPublicKey,
};
pub use bouncycastle_ec::ed25519::{
    Ed25519, Ed25519PrivateKey, Ed25519PublicKey, Ed25519ph, Ed25519phPrivateKey,
    Ed25519phPublicKey,
};
pub use bouncycastle_hybrid::x25519mlkem768::{X25519MLKEM768PrivateKey, X25519MLKEM768PublicKey};
pub use bouncycastle_modexp::rsa::rsa_1024::{
    RSA1024_PKCS1_v1_5_SHA256, RSA1024_PKCS1_v1_5_SHA384,
};
pub use bouncycastle_modexp::rsa::rsa_1536::{
    RSA1536_PKCS1_v1_5_SHA256, RSA1536_PKCS1_v1_5_SHA384, RSA1536_PKCS1_v1_5_SHA512,
};
pub use bouncycastle_modexp::rsa::rsa_2048::{
    RSA2048_PKCS1_v1_5_SHA256, RSA2048_PKCS1_v1_5_SHA384, RSA2048_PKCS1_v1_5_SHA512,
    RSA2048_PSS_SHA256, RSA2048_PSS_SHA384, RSA2048_PSS_SHA512, RSA2048_PSS_SHAKE128,
    RSA2048KEMPrivateKey,
};
pub use bouncycastle_modexp::rsa::rsa_3072::{
    RSA3072_PKCS1_v1_5_SHA256, RSA3072_PKCS1_v1_5_SHA384, RSA3072_PKCS1_v1_5_SHA512,
    RSA3072_PSS_SHA256, RSA3072_PSS_SHA384, RSA3072_PSS_SHA512, RSA3072_PSS_SHAKE128,
    RSA3072KEMPrivateKey,
};
pub use bouncycastle_modexp::rsa::rsa_4096::{
    RSA4096_PKCS1_v1_5_SHA256, RSA4096_PKCS1_v1_5_SHA384, RSA4096_PKCS1_v1_5_SHA512,
    RSA4096_PSS_SHA256, RSA4096_PSS_SHA384, RSA4096_PSS_SHA512, RSA4096_PSS_SHAKE256,
    RSA4096KEMPrivateKey,
};
pub use bouncycastle_modexp::rsa::rsa_8192::{
    RSA8192_PKCS1_v1_5_SHA256, RSA8192_PKCS1_v1_5_SHA384, RSA8192_PKCS1_v1_5_SHA512,
    RSA8192_PSS_SHA256, RSA8192_PSS_SHA384, RSA8192_PSS_SHA512, RSA8192KEMPrivateKey,
};
pub use bouncycastle_modexp::rsa::{OAEPParams, RSAKEMPrivateKey, RSAPrivateKey};
pub use bouncycastle_pqc::lms::{HSS, HSSPublicKey, LMS, LMSPublicKey};
#[cfg(feature = "std")]
pub use bouncycastle_rng::OsEntropy;
pub use bouncycastle_rng::{
    CTRDRBG_AES128, CTRDRBG_AES192, CTRDRBG_AES256, EntropySource, EntropySupplied,
    HMACDRBG_SHA256, HMACDRBG_SHA512, HashDRBG_SHA256, HashDRBG_SHA512, ReseedPolicy,
    ReseedingDRBG,
};
pub use bouncycastle_symmetric::kbkdf::{
    KDF_Counter_CMAC_AES128, KDF_Counter_CMAC_AES192, KDF_Counter_CMAC_AES256,
    KDF_Counter_HMAC_SHA3_256, KDF_Counter_HMAC_SHA256, KDF_Counter_HMAC_SHA384,
    KDF_Counter_HMAC_SHA512, KDF_DoublePipeline_CMAC_AES128, KDF_DoublePipeline_HMAC_SHA256,
    KDF_DoublePipeline_HMAC_SHA512, KDF_Feedback_CMAC_AES128, KDF_Feedback_CMAC_AES256,
    KDF_Feedback_HMAC_SHA3_512, KDF_Feedback_HMAC_SHA256, KDF_Feedback_HMAC_SHA512, KDF_KMAC128,
    KDF_KMAC256,
};

/// An HMAC-SHA-224 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA224_Key = HMACKey<SHA224>;
/// An HMAC-SHA-256 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA256_Key = HMACKey<SHA256>;
/// An HMAC-SHA-384 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA384_Key = HMACKey<SHA384>;
/// An HMAC-SHA-512 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA512_Key = HMACKey<SHA512>;
/// An HMAC-SHA-512/224 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA512_224_Key = HMACKey<SHA512_224>;
/// An HMAC-SHA-512/256 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA512_256_Key = HMACKey<SHA512_256>;
/// An HMAC-SHA3-224 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA3_224_Key = HMACKey<SHA3_224>;
/// An HMAC-SHA3-256 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA3_256_Key = HMACKey<SHA3_256>;
/// An HMAC-SHA3-384 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA3_384_Key = HMACKey<SHA3_384>;
/// An HMAC-SHA3-512 key.
#[allow(non_camel_case_types)]
pub type HMAC_SHA3_512_Key = HMACKey<SHA3_512>;

// `bouncycastle-ec`'s ECDSA is generic over the curve and over any `ECDSAHash`. The facade names
// one pairing per curve, the hash of the curve's security strength, which is the pairing the
// crate's own `ECDSAP256` ... `ECDSABp512r1` aliases make.

/// An ECDSA P-256 private key, with SHA-256.
pub type ECDSAP256PrivateKey = ECDSAPrivateKey<P256, SHA256>;
/// An ECDSA P-256 public key, with SHA-256.
pub type ECDSAP256PublicKey = ECDSAPublicKey<P256, SHA256>;
/// An ECDSA P-384 private key, with SHA-384.
pub type ECDSAP384PrivateKey = ECDSAPrivateKey<P384, SHA384>;
/// An ECDSA P-384 public key, with SHA-384.
pub type ECDSAP384PublicKey = ECDSAPublicKey<P384, SHA384>;
/// An ECDSA P-521 private key, with SHA-512.
pub type ECDSAP521PrivateKey = ECDSAPrivateKey<P521, SHA512>;
/// An ECDSA P-521 public key, with SHA-512.
pub type ECDSAP521PublicKey = ECDSAPublicKey<P521, SHA512>;
/// An ECDSA brainpoolP256r1 private key, with SHA-256.
pub type ECDSABp256r1PrivateKey = ECDSAPrivateKey<Bp256r1, SHA256>;
/// An ECDSA brainpoolP256r1 public key, with SHA-256.
pub type ECDSABp256r1PublicKey = ECDSAPublicKey<Bp256r1, SHA256>;
/// An ECDSA brainpoolP384r1 private key, with SHA-384.
pub type ECDSABp384r1PrivateKey = ECDSAPrivateKey<Bp384r1, SHA384>;
/// An ECDSA brainpoolP384r1 public key, with SHA-384.
pub type ECDSABp384r1PublicKey = ECDSAPublicKey<Bp384r1, SHA384>;
/// An ECDSA brainpoolP512r1 private key, with SHA-512.
pub type ECDSABp512r1PrivateKey = ECDSAPrivateKey<Bp512r1, SHA512>;
/// An ECDSA brainpoolP512r1 public key, with SHA-512.
pub type ECDSABp512r1PublicKey = ECDSAPublicKey<Bp512r1, SHA512>;
/// An ECDSA secp256k1 private key, with SHA-256.
pub type ECDSASecp256K1PrivateKey = ECDSAPrivateKey<Secp256K1, SHA256>;
/// An ECDSA secp256k1 public key, with SHA-256.
pub type ECDSASecp256K1PublicKey = ECDSAPublicKey<Secp256K1, SHA256>;

/// The seal: only this module can implement the `Approved` traits.
mod sealed {
    pub trait Sealed {}
}

/// An approved random bit generator: a Hash_DRBG or an HMAC_DRBG of SP 800-90A Rev. 1 (Sections
/// 10.1.1 and 10.1.2), over SHA-256 at 128 bits or SHA-512 at 256, or a CTR_DRBG with its
/// derivation function (Section 10.2.1), over AES-128, AES-192 or AES-256 at the strength of the
/// key. Sealed; implemented only for [`HashDRBG_SHA256`], [`HashDRBG_SHA512`],
/// [`HMACDRBG_SHA256`], [`HMACDRBG_SHA512`], [`CTRDRBG_AES128`], [`CTRDRBG_AES192`],
/// [`CTRDRBG_AES256`] and a [`ReseedingDRBG`] over any of these.
///
/// The CTR_DRBG types without the derivation function (`bouncycastle_rng`'s `_NoDF`) are not
/// approved here and are not re-exported: FIPS 140-3 IG D.L Additional Requirement 2 has "An
/// entropy source seeding the CTR_DRBG without a derivation function shall be located inside the
/// TOEPP of the module", providing full entropy, and the module has no entropy source.
///
/// The wrappers' strength checks read the instance, not its mechanism: where their docs say
/// [`HashDRBG_SHA256`] is refused, [`HMACDRBG_SHA256`] and [`CTRDRBG_AES128`], also of 128 bits,
/// are refused too.
///
/// ```
/// use bouncycastle_fips::approved::{
///     ApprovedDRBG, CTRDRBG_AES256, EntropySource, ReseedingDRBG,
/// };
///
/// fn approved<D: ApprovedDRBG>() {}
/// approved::<CTRDRBG_AES256>();
/// approved::<ReseedingDRBG<CTRDRBG_AES256, &mut dyn EntropySource>>();
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_fips::approved::ApprovedDRBG;
///
/// fn approved<D: ApprovedDRBG>() {}
/// approved::<bouncycastle_rng::CTRDRBG_AES256_NoDF>();
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_fips::approved::{ApprovedDRBG, EntropySource, ReseedingDRBG};
///
/// fn approved<D: ApprovedDRBG>() {}
/// approved::<ReseedingDRBG<bouncycastle_rng::CTRDRBG_AES256_NoDF, &mut dyn EntropySource>>();
/// ```
pub trait ApprovedDRBG: RNG + sealed::Sealed {}

impl sealed::Sealed for HashDRBG_SHA256 {}
impl ApprovedDRBG for HashDRBG_SHA256 {}
impl sealed::Sealed for HashDRBG_SHA512 {}
impl ApprovedDRBG for HashDRBG_SHA512 {}
impl sealed::Sealed for HMACDRBG_SHA256 {}
impl ApprovedDRBG for HMACDRBG_SHA256 {}
impl sealed::Sealed for HMACDRBG_SHA512 {}
impl ApprovedDRBG for HMACDRBG_SHA512 {}
impl sealed::Sealed for CTRDRBG_AES128 {}
impl ApprovedDRBG for CTRDRBG_AES128 {}
impl sealed::Sealed for CTRDRBG_AES192 {}
impl ApprovedDRBG for CTRDRBG_AES192 {}
impl sealed::Sealed for CTRDRBG_AES256 {}
impl ApprovedDRBG for CTRDRBG_AES256 {}
impl<D: ApprovedDRBG, E, const SEED_BUFFER_LEN: usize> sealed::Sealed
    for ReseedingDRBG<D, E, SEED_BUFFER_LEN>
{
}
impl<D, E, const SEED_BUFFER_LEN: usize> ApprovedDRBG for ReseedingDRBG<D, E, SEED_BUFFER_LEN>
where
    D: ApprovedDRBG + SP800_90A_DRBG + NewUninitialized,
    E: EntropySource,
{
}

/// An ECDSA private key on a curve the module offers for ECDSA, with the SHA-2 hash of the
/// curve's strength.
/// Sealed; implemented only for the seven private key types of this module.
pub trait ApprovedECDSAKey: sealed::Sealed + KeyPairGenerator<Error = SignatureError> {
    /// A new key pair, `(pk, sk)`, drawn from `drbg`: the key type's
    /// `KeyPairGenerator::generate`, with the RNG restricted to an approved DRBG.
    ///
    /// # Errors
    /// As that function: [`SignatureError::RNGError`] if `drbg` offers less security strength
    /// than the curve (so [`HashDRBG_SHA256`] is refused for P-384, P-521, brainpoolP384r1 and
    /// brainpoolP512r1) or fails. Also the [self-test errors](self#self-test-errors).
    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(Self::PublicKey, Self), SignatureError> {
        Self::generate(drbg)
    }
}

impl sealed::Sealed for ECDSAP256PrivateKey {}
impl ApprovedECDSAKey for ECDSAP256PrivateKey {}
impl sealed::Sealed for ECDSAP384PrivateKey {}
impl ApprovedECDSAKey for ECDSAP384PrivateKey {}
impl sealed::Sealed for ECDSAP521PrivateKey {}
impl ApprovedECDSAKey for ECDSAP521PrivateKey {}
impl sealed::Sealed for ECDSABp256r1PrivateKey {}
impl ApprovedECDSAKey for ECDSABp256r1PrivateKey {}
impl sealed::Sealed for ECDSABp384r1PrivateKey {}
impl ApprovedECDSAKey for ECDSABp384r1PrivateKey {}
impl sealed::Sealed for ECDSABp512r1PrivateKey {}
impl ApprovedECDSAKey for ECDSABp512r1PrivateKey {}
impl sealed::Sealed for ECDSASecp256K1PrivateKey {}
impl ApprovedECDSAKey for ECDSASecp256K1PrivateKey {}

/// An Ed25519 or Ed448 private key, which signs with the pre-hash form of its algorithm as well.
/// Sealed; implemented only for [`Ed25519PrivateKey`] and [`Ed448PrivateKey`].
///
/// ```
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn main() -> Result<(), bouncycastle_core::errors::SignatureError> {
/// use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
/// use bouncycastle_fips::approved::{ApprovedEdDSAKey, Ed448PrivateKey, HashDRBG_SHA512};
///
/// let mut drbg = HashDRBG_SHA512::new_from_os();
/// let (pk, sk) = Ed448PrivateKey::generate_approved(&mut drbg)?;
/// // Ed448, then Ed448ph, each under an optional context.
/// let sig = sk.sign_deterministic(b"message", b"")?;
/// pk.verify(b"message", b"", &sig)?;
/// let sig = sk.as_prehash().sign_deterministic(b"message", b"")?;
/// pk.as_prehash().verify(b"message", b"", &sig)?;
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "std"))]
/// # fn main() {}
/// ```
pub trait ApprovedEdDSAKey: sealed::Sealed + KeyPairGenerator<Error = SignatureError> {
    /// A new key pair, `(pk, sk)`, drawn from `drbg`: the key type's
    /// `KeyPairGenerator::generate`, with the RNG restricted to an approved DRBG.
    ///
    /// # Errors
    /// As that function: [`SignatureError::RNGError`] if `drbg` offers less security strength
    /// than key generation asks, 128 bits for Ed25519 and 256 bits for Ed448, the least level
    /// at or above the 224 bits of FIPS 186-5 Appendix A.2.3 (so [`HashDRBG_SHA256`] is refused
    /// for Ed448, and a [`HashDRBG_SHA512`] instantiated at 192 bits), or fails. Also the
    /// [self-test errors](self#self-test-errors).
    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(Self::PublicKey, Self), SignatureError> {
        Self::generate(drbg)
    }
}

impl sealed::Sealed for Ed25519PrivateKey {}
impl ApprovedEdDSAKey for Ed25519PrivateKey {}
impl sealed::Sealed for Ed448PrivateKey {}
impl ApprovedEdDSAKey for Ed448PrivateKey {}

/// An ECC CDH private key on a curve the module offers for ECC CDH: P-256, P-384, P-521,
/// brainpoolP256r1, brainpoolP384r1 or brainpoolP512r1. Sealed. IG C.A 1.b allows secp256k1 for
/// ECDSA only, so `ECCDHPrivateKey<Secp256K1>` is not one.
pub trait ApprovedECCDHKey: sealed::Sealed + KeyPairGenerator<Error = KeyAgreementError> {
    /// A new key pair, `(pk, sk)`, drawn from `drbg`: the key type's
    /// `KeyPairGenerator::generate`, with the RNG restricted to an approved DRBG.
    ///
    /// # Errors
    /// As that function: [`KeyAgreementError::RNGError`] if `drbg` offers less security
    /// strength than the curve or fails. Also the [self-test errors](self#self-test-errors).
    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(Self::PublicKey, Self), KeyAgreementError> {
        Self::generate(drbg)
    }
}

impl sealed::Sealed for ECCDHPrivateKey<P256> {}
impl ApprovedECCDHKey for ECCDHPrivateKey<P256> {}
impl sealed::Sealed for ECCDHPrivateKey<P384> {}
impl ApprovedECCDHKey for ECCDHPrivateKey<P384> {}
impl sealed::Sealed for ECCDHPrivateKey<P521> {}
impl ApprovedECCDHKey for ECCDHPrivateKey<P521> {}
impl sealed::Sealed for ECCDHPrivateKey<Bp256r1> {}
impl ApprovedECCDHKey for ECCDHPrivateKey<Bp256r1> {}
impl sealed::Sealed for ECCDHPrivateKey<Bp384r1> {}
impl ApprovedECCDHKey for ECCDHPrivateKey<Bp384r1> {}
impl sealed::Sealed for ECCDHPrivateKey<Bp512r1> {}
impl ApprovedECCDHKey for ECCDHPrivateKey<Bp512r1> {}

/// Begins an ECDSA signature with `sk`, drawing the per-message secret `k` from `drbg`: the
/// key's `SigningKey::create_signer`.
///
/// # Errors
/// As `create_signer`: [`SignatureError::RNGError`] if `drbg` offers less security strength than
/// the curve (so [`HashDRBG_SHA256`] is refused for P-384, P-521, brainpoolP384r1 and
/// brainpoolP512r1) or fails. Also the [self-test errors](self#self-test-errors).
pub fn ecdsa_create_signer<'k, C, H, const SIG_LEN: usize>(
    sk: &'k ECDSAPrivateKey<C, H>,
    drbg: &mut impl ApprovedDRBG,
) -> Result<ECDSASigner<'k, C, H>, SignatureError>
where
    ECDSAPrivateKey<C, H>: ApprovedECDSAKey,
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + CollisionResistantHash,
{
    SigningKey::<ECDSA<C, H>, SIG_LEN>::create_signer(sk, (), drbg)
}

/// The ECDSA signature of `msg` under `sk`, with `k` drawn from `drbg`: the key's
/// `OneShotSigningKey::sign`.
///
/// # Errors
/// Those of [`ecdsa_create_signer`], and those of the signer's final.
pub fn ecdsa_sign<C, H, const SIG_LEN: usize>(
    sk: &ECDSAPrivateKey<C, H>,
    msg: &[u8],
    drbg: &mut impl ApprovedDRBG,
) -> Result<[u8; SIG_LEN], SignatureError>
where
    ECDSAPrivateKey<C, H>: ApprovedECDSAKey,
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + CollisionResistantHash,
{
    OneShotSigningKey::<ECDSA<C, H>, SIG_LEN>::sign(sk, msg, (), drbg)
}

/// As [`ecdsa_sign`], into `output`, which is zeroized first; returns the number of bytes
/// written, always `SIG_LEN`.
///
/// # Errors
/// As [`ecdsa_sign`].
pub fn ecdsa_sign_out<C, H, const SIG_LEN: usize>(
    sk: &ECDSAPrivateKey<C, H>,
    msg: &[u8],
    drbg: &mut impl ApprovedDRBG,
    output: &mut [u8; SIG_LEN],
) -> Result<usize, SignatureError>
where
    ECDSAPrivateKey<C, H>: ApprovedECDSAKey,
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + CollisionResistantHash,
{
    OneShotSigningKey::<ECDSA<C, H>, SIG_LEN>::sign_out(sk, msg, (), drbg, output)
}

/// RSASSA-PSS over an approved hash with its conventional parameters: MGF1 over the same hash, or
/// for SHAKE128 and SHAKE256 the XOF itself, and a salt one hash output long, the most that FIPS
/// 186-5 Section 5.4 allows. Implemented for each signing size, 2048, 3072, 4096 and 8192 bits,
/// over SHA-2, SHA-3, SHAKE128 and SHAKE256. Sealed: other parameters name no approved algorithm.
///
/// ```
/// use bouncycastle_digest::sha3::SHA3_256;
/// use bouncycastle_fips::approved::ApprovedRSAPSS;
/// use bouncycastle_modexp::rsa::{RSA3072, RSASSA_PSS};
///
/// fn approved<A: ApprovedRSAPSS>() {}
/// approved::<RSASSA_PSS<RSA3072, SHA3_256>>();
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_digest::sm3::SM3;
/// use bouncycastle_fips::approved::ApprovedRSAPSS;
/// use bouncycastle_modexp::rsa::{MGF1, RSA3072, RSASSA_PSS};
///
/// fn approved<A: ApprovedRSAPSS>() {}
/// approved::<RSASSA_PSS<RSA3072, SM3, MGF1<SM3, 32>>>();
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_fips::approved::ApprovedRSAPSS;
/// use bouncycastle_modexp::rsa::{MGF1, RSA3072, RSASSA_PSS};
///
/// fn approved<A: ApprovedRSAPSS>() {}
/// approved::<RSASSA_PSS<RSA3072, SHA256, MGF1<SHA256, 64>>>();
/// ```
pub trait ApprovedRSAPSS: RSARandomizedSignatureAlgorithm + sealed::Sealed {}

/// [`ApprovedRSAPSS`] over these hashes, at every size that signs, which is where it verifies.
macro_rules! approved_rsa_pss {
    ($($hash:ty),+) => {$(
        impl<K: RSASigningSize> sealed::Sealed for RSASSA_PSS<K, $hash> {}
        impl<K: RSASigningSize> ApprovedRSAPSS for RSASSA_PSS<K, $hash> {}
        impl<K: RSASigningSize> ApprovedRSAVerification for RSASSA_PSS<K, $hash> {}
    )+};
}

approved_rsa_pss!(SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256);
approved_rsa_pss!(SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256);

/// An RSA private key of a signing size, 2048, 3072, 4096 or 8192 bits, for RSASSA-PKCS1-v1_5 over
/// SHA-2 or SHA-3 or for an [`ApprovedRSAPSS`]. Sealed.
///
/// ```no_run
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn main() -> Result<(), bouncycastle_core::errors::SignatureError> {
/// use bouncycastle_core::signature_key::OneShotVerifyingKey;
/// use bouncycastle_fips::approved::{
///     ApprovedRSAKey, HashDRBG_SHA512, RSA3072_PSS_SHA256, RSAPrivateKey, rsa_pss_sign,
/// };
///
/// let mut drbg = HashDRBG_SHA512::new_from_os();
/// // `pk` is an `ApprovedRSAPublicKey<RSA3072_PSS_SHA256>`.
/// let (pk, sk) = RSAPrivateKey::<RSA3072_PSS_SHA256>::generate_approved(&mut drbg)?;
/// let sig = rsa_pss_sign(&sk, b"message", &mut drbg)?;
/// pk.verify(b"message", (), &sig)?;
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "std"))]
/// # fn main() {}
/// ```
///
/// A key over a hash that is not approved is not one:
///
/// ```compile_fail,E0277
/// use bouncycastle_digest::sm3::SM3;
/// use bouncycastle_fips::approved::{ApprovedRSAKey, RSAPrivateKey};
/// use bouncycastle_modexp::rsa::{RSA3072, RSASSA_PKCS1_v1_5};
///
/// fn approved<K: ApprovedRSAKey>() {}
/// approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA3072, SM3>>>();
/// ```
pub trait ApprovedRSAKey: sealed::Sealed + KeyPairGenerator<Error = SignatureError> {
    /// The public key of a pair, as approved verification takes it: [`ApprovedRSAPublicKey`]
    /// for the key's algorithm.
    type ApprovedPublicKey;

    /// A new key pair, `(pk, sk)`, drawn from `drbg`: the key type's
    /// `KeyPairGenerator::generate`, with the RNG restricted to an approved DRBG. The public key
    /// is of the validated type, as the key of a pair the module generated.
    ///
    /// # Errors
    /// As that function: [`SignatureError::RNGError`] if `drbg` offers less security strength
    /// than the modulus size (so [`HashDRBG_SHA256`] is refused for RSA-8192) or fails, and
    /// [`SignatureError::GenericError`] if FIPS 186-5's limit on candidates is reached, which a
    /// working DRBG does not do. Also the [self-test errors](self#self-test-errors).
    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(Self::ApprovedPublicKey, Self), SignatureError>;
}

impl<A> ApprovedRSAKey for RSAPrivateKey<A>
where
    A: ApprovedRSAVerification,
    A::Size: RSASigningSize,
    Self: sealed::Sealed,
{
    type ApprovedPublicKey = ApprovedRSAPublicKey<A>;

    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(ApprovedRSAPublicKey<A>, Self), SignatureError> {
        // Wrapped inside key generation's wiped frame: taken out of `generate`'s `Result` here,
        // the private key would be left in this frame.
        ValidatedRSAPublicKey::generate_as(drbg, |pk, sk| (ApprovedRSAPublicKey(pk), sk))
    }
}

/// The key types of [`ApprovedRSAKey`] for RSASSA-PKCS1-v1_5 over these hashes, at every size
/// that signs, and [`ApprovedRSAVerification`] for it at every size.
macro_rules! approved_rsa_pkcs1_v1_5 {
    ($($hash:ty),+) => {$(
        impl<K: RSASigningSize> sealed::Sealed for RSAPrivateKey<RSASSA_PKCS1_v1_5<K, $hash>> {}
        impl<K: RSASize> sealed::Sealed for RSASSA_PKCS1_v1_5<K, $hash> {}
        impl<K: RSASize> ApprovedRSAVerification for RSASSA_PKCS1_v1_5<K, $hash> {}
    )+};
}

approved_rsa_pkcs1_v1_5!(SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256);
approved_rsa_pkcs1_v1_5!(SHA3_224, SHA3_256, SHA3_384, SHA3_512);

impl<K: RSASigningSize, H, P> sealed::Sealed for RSAPrivateKey<RSASSA_PSS<K, H, P>> where
    RSASSA_PSS<K, H, P>: ApprovedRSAPSS
{
}

/// An RSA signature algorithm whose verification is approved: RSASSA-PKCS1-v1_5 over SHA-2 or
/// SHA-3 at any size, 1024 and 1536 bits included, where it is legacy use, and an
/// [`ApprovedRSAPSS`] at 2048, 3072, 4096 or 8192 bits. Sealed. Over SHA-1, RIPEMD-160 or SM3 an
/// algorithm is not one:
///
/// ```
/// use bouncycastle_fips::approved::{ApprovedRSAVerification, RSA1024_PKCS1_v1_5_SHA256};
///
/// fn approved<A: ApprovedRSAVerification>() {}
/// approved::<RSA1024_PKCS1_v1_5_SHA256>();
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_digest::sha1::SHA1;
/// use bouncycastle_fips::approved::ApprovedRSAVerification;
/// use bouncycastle_modexp::rsa::{RSA2048, RSASSA_PKCS1_v1_5};
///
/// fn approved<A: ApprovedRSAVerification>() {}
/// approved::<RSASSA_PKCS1_v1_5<RSA2048, SHA1>>();
/// ```
pub trait ApprovedRSAVerification: RSASignatureAlgorithm + sealed::Sealed {}

/// An RSA signature public key whose modulus has passed SP 800-89 Section 5.3.3's tests of it
/// with an approved DRBG (the exponent's range, that section's second test, is not tested), for
/// an algorithm whose verification is approved: the key approved verification is the method of,
/// through `OneShotVerifyingKey` and `VerifyingKey`. It holds `bouncycastle-modexp`'s
/// `ValidatedRSAPublicKey`, which does not become one of these; `RSAPublicComponents`'s
/// `# Key validation` there has the tests, why the exponent's is left out, and the two layers
/// of types.
///
/// Of the assurances FIPS 186-5 Section 3.3 has a verifier hold:
///
/// * that of the public key's validity: **a key that was received is validated where this type
///   is made, once**, with bases from an [`ApprovedDRBG`]: by [`new`](Self::new) or
///   [`from_be`](Self::from_be) from its modulus and exponent, or by
///   [`from_public_key`](Self::from_public_key) from an [`RSAPublicKey`] that something else
///   decoded. A key that fails is an error, and there is no other way to one but
///   [`ApprovedRSAKey::generate_approved`], whose pair the module made;
/// * of the signatory's claimed identity, and that the signatory had the private key (SP 800-89
///   Section 6), which are the application's to obtain.
///
/// ```no_run
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn check(n: &[u8], e: &[u8], sig: &[u8]) -> Result<(), bouncycastle_core::errors::SignatureError> {
/// use bouncycastle_core::signature_key::OneShotVerifyingKey;
/// use bouncycastle_fips::approved::{
///     ApprovedRSAPublicKey, HashDRBG_SHA512, RSA3072_PSS_SHA256,
/// };
///
/// let mut drbg = HashDRBG_SHA512::new_from_os();
/// let pk = ApprovedRSAPublicKey::<RSA3072_PSS_SHA256>::from_be(n, e, &mut drbg)?;
/// pk.verify(b"message", (), sig)?;
/// # Ok(())
/// # }
/// # fn main() {}
/// ```
///
/// An [`RSAPublicKey`] is not made into one without the validation, the field being private:
///
/// ```compile_fail,E0423
/// use bouncycastle_fips::approved::{ApprovedRSAPublicKey, RSA2048_PSS_SHA256};
/// use bouncycastle_modexp::rsa::RSAPublicKey;
///
/// fn unvalidated(pk: RSAPublicKey<RSA2048_PSS_SHA256>) {
///     let _ = ApprovedRSAPublicKey(pk);
/// }
/// ```
///
/// Nor is the plain key, which verifies without it, a name of this module:
///
/// ```compile_fail,E0603
/// use bouncycastle_fips::approved::RSAPublicKey;
/// ```
///
/// The validation draws from an [`ApprovedDRBG`] alone:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::hazmat::FixedSeedRNG;
/// use bouncycastle_fips::approved::{ApprovedRSAPublicKey, RSA2048_PSS_SHA256};
/// use bouncycastle_modexp::rsa::RSAPublicKey;
///
/// fn validated(pk: RSAPublicKey<RSA2048_PSS_SHA256>, rng: &mut FixedSeedRNG<[u8; 64]>) {
///     let _ = ApprovedRSAPublicKey::from_public_key(pk, rng);
/// }
/// ```
///
/// Nor does a key `bouncycastle-modexp` validated become one, whatever RNG that was with:
///
/// ```compile_fail,E0277
/// use bouncycastle_fips::approved::{ApprovedRSAPublicKey, RSA2048_PSS_SHA256};
/// use bouncycastle_modexp::rsa::ValidatedRSAPublicKey;
///
/// fn approved(pk: ValidatedRSAPublicKey<RSA2048_PSS_SHA256>) {
///     let _: ApprovedRSAPublicKey<RSA2048_PSS_SHA256> = pk.into();
/// }
/// ```
///
/// And there is none for an algorithm whose verification is not approved:
///
/// ```compile_fail,E0277
/// use bouncycastle_digest::sha1::SHA1;
/// use bouncycastle_fips::approved::{ApprovedRSAPublicKey, HashDRBG_SHA512};
/// use bouncycastle_modexp::rsa::{RSA2048, RSAPublicKey, RSASSA_PKCS1_v1_5};
///
/// fn validated(pk: RSAPublicKey<RSASSA_PKCS1_v1_5<RSA2048, SHA1>>, drbg: &mut HashDRBG_SHA512) {
///     let _ = ApprovedRSAPublicKey::from_public_key(pk, drbg);
/// }
/// ```
///
/// # 🚨 Security Considerations 🚨
///
/// The validation finds errors, not malice, and a prime sent as a modulus makes it run every
/// round: [`RSAKEMPublicKey::validate`], which runs the same tests, has both.
pub struct ApprovedRSAPublicKey<A: ApprovedRSAVerification>(ValidatedRSAPublicKey<A>);

impl<A: ApprovedRSAVerification> ApprovedRSAPublicKey<A> {
    /// A received public key from its modulus and exponent, validated with the Miller-Rabin bases
    /// drawn from `drbg`: `bouncycastle-modexp`'s `ValidatedRSAPublicKey::new`, with the RNG
    /// restricted to an approved DRBG.
    ///
    /// # Errors
    /// Those of that function: [`SignatureError::DecodingError`] for a key that is not well
    /// formed or not valid, a modulus with a small factor being refused ahead of any look at
    /// `drbg`, and [`SignatureError::RNGError`] if `drbg` offers less security strength than the
    /// modulus size (so [`HashDRBG_SHA256`] is refused for RSA-8192) or fails. Also the
    /// [self-test errors](self#self-test-errors).
    pub fn new(
        n: &<A::Size as RSASize>::Limbs,
        e: u64,
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<Self, SignatureError> {
        ValidatedRSAPublicKey::new(n, e, drbg).map(Self)
    }

    /// As [`Self::new`], from big-endian integers of any length.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn from_be(
        n: &[u8],
        e: &[u8],
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<Self, SignatureError> {
        ValidatedRSAPublicKey::from_be(n, e, drbg).map(Self)
    }

    /// A received public key that exists as an [`RSAPublicKey`], one that
    /// `PublicKey::from_bytes` or `bouncycastle-pkix` decoded, validated with the Miller-Rabin
    /// bases drawn from `drbg`: [`RSAPublicKey::validate`].
    ///
    /// # Errors
    /// Those of that function: [`SignatureError::DecodingError`] for a key that is not valid,
    /// and [`SignatureError::RNGError`] if `drbg` offers less security strength than the modulus
    /// size or fails. Also the [self-test errors](self#self-test-errors).
    pub fn from_public_key(
        pk: RSAPublicKey<A>,
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<Self, SignatureError> {
        ValidatedRSAPublicKey::from_public_key(pk, drbg).map(Self)
    }

    /// The key itself, to encode or to compare. Its own `verify` is also the method of a key
    /// nothing validated.
    pub fn as_public_key(&self) -> &RSAPublicKey<A> {
        self.0.as_public_key()
    }
}

// Written out rather than derived: a derive would bound `A`, which is a marker.
impl<A: ApprovedRSAVerification> Clone for ApprovedRSAPublicKey<A> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<A: ApprovedRSAVerification> core::fmt::Debug for ApprovedRSAPublicKey<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("ApprovedRSAPublicKey").field(&self.0).finish()
    }
}

impl<A: ApprovedRSAVerification> PartialEq for ApprovedRSAPublicKey<A> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<A: ApprovedRSAVerification> Eq for ApprovedRSAPublicKey<A> {}

impl<A, const K_LEN: usize> OneShotVerifyingKey<A, K_LEN> for ApprovedRSAPublicKey<A>
where
    A: ApprovedRSAVerification,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    /// The key's own `OneShotVerifyingKey::verify`.
    ///
    /// # Errors
    /// As that function. Also the [self-test errors](self#self-test-errors).
    fn verify(&self, msg: &[u8], ctx: (), sig: &[u8]) -> Result<(), SignatureError> {
        OneShotVerifyingKey::<A, K_LEN>::verify(&self.0, msg, ctx, sig)
    }
}

impl<A, const K_LEN: usize> VerifyingKey<A, K_LEN> for ApprovedRSAPublicKey<A>
where
    A: ApprovedRSAVerification,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    type Verifier<'k>
        = RSAVerifier<'k, A>
    where
        Self: 'k;

    /// The key's own `VerifyingKey::create_verifier`.
    ///
    /// # Errors
    /// The [self-test errors](self#self-test-errors).
    fn create_verifier<'k>(&'k self, ctx: ()) -> Result<Self::Verifier<'k>, SignatureError> {
        VerifyingKey::<A, K_LEN>::create_verifier(&self.0, ctx)
    }
}

/// Begins an RSASSA-PSS signature with `sk`, drawing the salt from `drbg`: the key's
/// `SigningKey::create_signer`.
///
/// # Errors
/// As `create_signer`: [`SignatureError::RNGError`] if `drbg` fails, whose strength is not
/// compared with the key's, and `KeyMaterialError` for a key that was never filled. Also the
/// [self-test errors](self#self-test-errors).
pub fn rsa_pss_create_signer<'k, A, const K_LEN: usize>(
    sk: &'k RSAPrivateKey<A>,
    drbg: &mut impl ApprovedDRBG,
) -> Result<RSASigner<'k, A>, SignatureError>
where
    A: ApprovedRSAPSS,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    SigningKey::<A, K_LEN>::create_signer(sk, (), drbg)
}

/// The RSASSA-PSS signature of `msg` under `sk`, with the salt drawn from `drbg`: the key's
/// `OneShotSigningKey::sign`.
///
/// ```no_run
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn sign(
/// #     sk: &bouncycastle_fips::approved::RSAPrivateKey<
/// #         bouncycastle_fips::approved::RSA3072_PSS_SHA256,
/// #     >,
/// # ) -> Result<(), bouncycastle_core::errors::SignatureError> {
/// use bouncycastle_core::signature_key::OneShotVerifyingKey;
/// use bouncycastle_fips::approved::{ApprovedRSAPublicKey, HashDRBG_SHA512, rsa_pss_sign};
///
/// let mut drbg = HashDRBG_SHA512::new_from_os();
/// // `sk` is an `RSAPrivateKey<RSA3072_PSS_SHA256>`.
/// let sig = rsa_pss_sign(sk, b"message", &mut drbg)?;
/// let pk = ApprovedRSAPublicKey::from_public_key(sk.pub_key()?, &mut drbg)?;
/// pk.verify(b"message", (), &sig)?;
/// # Ok(())
/// # }
/// # fn main() {}
/// ```
///
/// # Errors
/// Those of [`rsa_pss_create_signer`], and those of the signer's final.
pub fn rsa_pss_sign<A, const K_LEN: usize>(
    sk: &RSAPrivateKey<A>,
    msg: &[u8],
    drbg: &mut impl ApprovedDRBG,
) -> Result<[u8; K_LEN], SignatureError>
where
    A: ApprovedRSAPSS,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    OneShotSigningKey::<A, K_LEN>::sign(sk, msg, (), drbg)
}

/// As [`rsa_pss_sign`], into `output`, which is zeroized first; returns the number of bytes
/// written, always `K_LEN`.
///
/// # Errors
/// As [`rsa_pss_sign`].
pub fn rsa_pss_sign_out<A, const K_LEN: usize>(
    sk: &RSAPrivateKey<A>,
    msg: &[u8],
    drbg: &mut impl ApprovedDRBG,
    output: &mut [u8; K_LEN],
) -> Result<usize, SignatureError>
where
    A: ApprovedRSAPSS,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    OneShotSigningKey::<A, K_LEN>::sign_out(sk, msg, (), drbg, output)
}

/// An RSA key-establishment private key, [`RSAKEMPrivateKey`], of a signing size: 2048, 3072, 4096
/// or 8192 bits. Sealed.
///
/// SP 800-56B Rev. 2 Section 6.4.1.1 has the owner of a key pair obtain assurance that it is valid
/// before its first use in key establishment, in three steps:
/// generation as Section 6.3 specifies, a pair-wise consistency test, and validation.
/// [`generate_approved`](Self::generate_approved) does all three. For a pair that comes from
/// elsewhere, [`validate_approved`](Self::validate_approved) is the third step; the second is a key
/// encapsulated to the public key and decapsulated; and that a party the owner trusts generated
/// it, the first, only the owner can know.
///
/// The sender needs assurance too, of the public key: [`ApprovedRSAKEMPublicKey`], which is what
/// [`generate_approved`](Self::generate_approved) returns the new pair's as.
///
/// ```no_run
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn main() -> Result<(), bouncycastle_core::errors::KEMError> {
/// use bouncycastle_core::kem_key::DecapsulatingKey;
/// use bouncycastle_core::key_material::KeyMaterialTrait;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_fips::approved::{
///     ApprovedRSAKEMKey, HashDRBG_SHA512, OAEPParams, RSA3072KEMPrivateKey, rsa_oaep_encaps,
/// };
///
/// let mut drbg = HashDRBG_SHA512::new_from_os();
/// let (pk, sk) = RSA3072KEMPrivateKey::generate_approved(&mut drbg)?;
/// let params = OAEPParams::<SHA256>::new(b"label");
/// let (ct, key) = rsa_oaep_encaps(&pk, params, &mut drbg)?;
/// assert_eq!(sk.decaps(&ct, params)?.ref_to_bytes(), key.ref_to_bytes());
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "std"))]
/// # fn main() {}
/// ```
pub trait ApprovedRSAKEMKey: sealed::Sealed + KeyPairGenerator<Error = KEMError> {
    /// The public key of a pair, as the approved encapsulations take it:
    /// [`ApprovedRSAKEMPublicKey`] at the key's size.
    type ApprovedPublicKey;

    /// A new key pair, `(pk, sk)`, drawn from `drbg` and validated:
    /// [`RSAKEMPrivateKey::generate_validated`], with the RNG restricted to an approved DRBG. That
    /// is the key type's `KeyPairGenerator::generate` and then
    /// [`validate_approved`](Self::validate_approved), which draws from `drbg` too. The public key
    /// is of the validated type, as the key of a pair that passed.
    ///
    /// # Errors
    /// Those of `generate`: [`KEMError::RNGError`] if `drbg` offers less security strength than the
    /// modulus size (so [`HashDRBG_SHA256`] is refused for RSA-8192) or fails, and
    /// [`KEMError::GenericError`] if FIPS 186-5's limit on candidates is reached, which a working
    /// DRBG does not do. Those of the validation, which a new pair passes. Also the
    /// [self-test errors](self#self-test-errors).
    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(Self::ApprovedPublicKey, Self), KEMError>;

    /// Validates the key pair as SP 800-56B Rev. 2 Section 6.4.1.4.3 does, with the Miller-Rabin
    /// bases drawn from `drbg`: [`RSAKEMPrivateKey::validate`].
    ///
    /// # Errors
    /// Those of that function: [`KEMError::DecodingError`] for a pair that is not valid, and
    /// [`KEMError::RNGError`] if `drbg` offers less security strength than the modulus size or
    /// fails. Also the [self-test errors](self#self-test-errors).
    fn validate_approved(&self, drbg: &mut impl ApprovedDRBG) -> Result<(), KEMError>;
}

impl<K: RSASigningSize> sealed::Sealed for RSAKEMPrivateKey<K> {}
impl<K: RSASigningSize> ApprovedRSAKEMKey for RSAKEMPrivateKey<K> {
    type ApprovedPublicKey = ApprovedRSAKEMPublicKey<K>;

    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(ApprovedRSAKEMPublicKey<K>, Self), KEMError> {
        // The pair has passed key-pair validation, which is more than the public key's own. It
        // is wrapped inside key generation's wiped frame: taken out of `generate_validated`'s
        // `Result` here, the private key would be left in this frame.
        Self::generate_validated_as(drbg, |pk, sk| (ApprovedRSAKEMPublicKey(pk), sk))
    }

    fn validate_approved(&self, drbg: &mut impl ApprovedDRBG) -> Result<(), KEMError> {
        self.validate(drbg)
    }
}

/// An RSA key-establishment public key of a signing size, 2048, 3072, 4096 or 8192 bits, that has
/// passed the partial public-key validation of SP 800-56B Rev. 2 Section 6.4.2.2 with an approved
/// DRBG: the key [`rsa_oaep_encaps`], [`rsa_oaep_transport`], [`rsasve_encaps`] and their `_out`
/// forms take. It holds `bouncycastle-modexp`'s `ValidatedRSAKEMPublicKey`, which does not
/// become one of these (`RSAPublicComponents`'s `# Key validation` there has the two layers).
///
/// SP 800-56B Rev. 2 Section 6.4.2 has the recipient of a public key obtain two assurances:
///
/// * of its validity, "before using it in a key-establishment transaction with its claimed
///   owner". **A key that was received is validated where this type is made, once**, with bases
///   from an [`ApprovedDRBG`]: by [`new`](Self::new) or [`from_be`](Self::from_be) from its modulus
///   and exponent, or by [`from_public_key`](Self::from_public_key) from an [`RSAKEMPublicKey`]
///   that something else decoded. A key that fails is an error, and there is no other way to one
///   but [`ApprovedRSAKEMKey::generate_approved`], whose pair the module validated as it made it;
/// * that the key's claimed owner has the private key (Section 6.4.2.3), which is the
///   application's to obtain.
///
/// ```no_run
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn send(n: &[u8], e: &[u8]) -> Result<(), bouncycastle_core::errors::KEMError> {
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_fips::approved::{
///     ApprovedRSAKEMPublicKey, HashDRBG_SHA512, OAEPParams, rsa_oaep_encaps,
/// };
/// use bouncycastle_modexp::rsa::RSA3072;
///
/// let mut drbg = HashDRBG_SHA512::new_from_os();
/// let pk = ApprovedRSAKEMPublicKey::<RSA3072>::from_be(n, e, &mut drbg)?;
/// let (ct, key) = rsa_oaep_encaps(&pk, OAEPParams::<SHA256>::new(b"label"), &mut drbg)?;
/// # let _ = (ct, key);
/// # Ok(())
/// # }
/// # fn main() {}
/// ```
///
/// An [`RSAKEMPublicKey`] is not one, whatever made it:
///
/// ```compile_fail,E0308
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_fips::approved::{HashDRBG_SHA512, OAEPParams, rsa_oaep_encaps};
/// use bouncycastle_modexp::rsa::rsa_2048::RSA2048KEMPublicKey;
///
/// fn send(pk: &RSA2048KEMPublicKey, drbg: &mut HashDRBG_SHA512) {
///     let _ = rsa_oaep_encaps(pk, OAEPParams::<SHA256>::new(b""), drbg);
/// }
/// ```
///
/// Nor is it made into one without the validation, the field being private:
///
/// ```compile_fail,E0423
/// use bouncycastle_fips::approved::ApprovedRSAKEMPublicKey;
/// use bouncycastle_modexp::rsa::rsa_2048::RSA2048KEMPublicKey;
///
/// fn unvalidated(pk: RSA2048KEMPublicKey) {
///     let _ = ApprovedRSAKEMPublicKey(pk);
/// }
/// ```
///
/// Nor is the plain key, by either of its names, a name of this module:
///
/// ```compile_fail,E0603
/// use bouncycastle_fips::approved::RSAKEMPublicKey;
/// ```
///
/// ```compile_fail,E0432
/// use bouncycastle_fips::approved::RSA2048KEMPublicKey;
/// ```
///
/// And the validation draws from an [`ApprovedDRBG`] alone:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::hazmat::FixedSeedRNG;
/// use bouncycastle_fips::approved::ApprovedRSAKEMPublicKey;
/// use bouncycastle_modexp::rsa::rsa_2048::RSA2048KEMPublicKey;
///
/// fn validated(pk: RSA2048KEMPublicKey, rng: &mut FixedSeedRNG<[u8; 64]>) {
///     let _ = ApprovedRSAKEMPublicKey::from_public_key(pk, rng);
/// }
/// ```
///
/// Nor does a key `bouncycastle-modexp` validated become one, whatever RNG that was with:
///
/// ```compile_fail,E0277
/// use bouncycastle_fips::approved::ApprovedRSAKEMPublicKey;
/// use bouncycastle_modexp::rsa::{RSA2048, ValidatedRSAKEMPublicKey};
///
/// fn approved(pk: ValidatedRSAKEMPublicKey<RSA2048>) {
///     let _: ApprovedRSAKEMPublicKey<RSA2048> = pk.into();
/// }
/// ```
///
/// # 🚨 Security Considerations 🚨
///
/// The validation finds errors, not malice, and a prime sent as a modulus makes it run every
/// round: [`RSAKEMPublicKey::validate`] has both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedRSAKEMPublicKey<K: RSASigningSize>(ValidatedRSAKEMPublicKey<K>);

impl<K: RSASigningSize> ApprovedRSAKEMPublicKey<K> {
    /// A received public key from its modulus and exponent, validated with the Miller-Rabin bases
    /// drawn from `drbg`: `bouncycastle-modexp`'s `ValidatedRSAKEMPublicKey::new`, with the RNG
    /// restricted to an approved DRBG.
    ///
    /// # Errors
    /// Those of that function: [`KEMError::DecodingError`] for a key that is not well formed or
    /// not valid, a modulus with a small factor being refused ahead of any look at `drbg`, and
    /// [`KEMError::RNGError`] if `drbg` offers less security strength than the modulus size (so
    /// [`HashDRBG_SHA256`] is refused for RSA-8192) or fails. Also the
    /// [self-test errors](self#self-test-errors).
    pub fn new(n: &K::Limbs, e: u64, drbg: &mut impl ApprovedDRBG) -> Result<Self, KEMError> {
        ValidatedRSAKEMPublicKey::new(n, e, drbg).map(Self)
    }

    /// As [`Self::new`], from big-endian integers of any length.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn from_be(n: &[u8], e: &[u8], drbg: &mut impl ApprovedDRBG) -> Result<Self, KEMError> {
        ValidatedRSAKEMPublicKey::from_be(n, e, drbg).map(Self)
    }

    /// A received public key that exists as an [`RSAKEMPublicKey`], one that
    /// `PublicKey::from_bytes` or `bouncycastle-pkix` decoded, validated with the Miller-Rabin
    /// bases drawn from `drbg`: [`RSAKEMPublicKey::validate`].
    ///
    /// # Errors
    /// Those of that function: [`KEMError::DecodingError`] for a key that is not valid, and
    /// [`KEMError::RNGError`] if `drbg` offers less security strength than the modulus size or
    /// fails. Also the [self-test errors](self#self-test-errors).
    pub fn from_public_key(
        pk: RSAKEMPublicKey<K>,
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<Self, KEMError> {
        ValidatedRSAKEMPublicKey::from_public_key(pk, drbg).map(Self)
    }

    /// The key itself, to encode or to compare. Its own `encaps` and `transport` take any
    /// `&mut dyn RNG`, and are not the approved services.
    pub fn as_public_key(&self) -> &RSAKEMPublicKey<K> {
        self.0.as_public_key()
    }
}

/// An approved hash of RSAES-OAEP, for the label or under MGF1: SHA-224, SHA-256, SHA-384, SHA-512,
/// SHA-512/224 or SHA-512/256. Sealed. [`OAEPHash`] has SHA-1 besides, which is not offered as
/// approved:
///
/// ```compile_fail,E0277
/// use bouncycastle_digest::sha1::SHA1;
/// use bouncycastle_fips::approved::ApprovedOAEPHash;
///
/// fn approved<H: ApprovedOAEPHash>() {}
/// approved::<SHA1>();
/// ```
pub trait ApprovedOAEPHash: OAEPHash + sealed::Sealed {}

/// [`ApprovedOAEPHash`] for these hashes.
macro_rules! approved_oaep_hash {
    ($($hash:ty),+) => {$(
        impl ApprovedOAEPHash for $hash {}
    )+};
}

// SHA-256 and SHA-512 are sealed with `ApprovedPreHash` below.
impl sealed::Sealed for SHA224 {}
impl sealed::Sealed for SHA384 {}
impl sealed::Sealed for SHA512_224 {}
impl sealed::Sealed for SHA512_256 {}
approved_oaep_hash!(SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256);

/// A new key of `LEN` bytes drawn from `drbg`, and its ciphertext for the validated `pk` under
/// RSAES-OAEP: the key's `EncapsulatingKey::encaps` under [`OAEPParams`]. An example is at
/// [`ApprovedRSAKEMKey`].
///
/// # Errors
/// As `encaps`: [`KEMError::RNGError`] if `drbg` offers less security strength than the algorithm
/// or fails. Also the [self-test errors](self#self-test-errors).
pub fn rsa_oaep_encaps<K, H, M, const K_LEN: usize, const LEN: usize>(
    pk: &ApprovedRSAKEMPublicKey<K>,
    params: OAEPParams<'_, H, M, LEN>,
    drbg: &mut impl ApprovedDRBG,
) -> Result<([u8; K_LEN], KeyMaterial<LEN>), KEMError>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
    H: ApprovedOAEPHash,
    M: ApprovedOAEPHash,
{
    pk.0.encaps(drbg, params)
}

/// As [`rsa_oaep_encaps`], into `ct` and `key`, both zeroized first; returns the number of
/// ciphertext bytes written, always `K_LEN`.
///
/// # Errors
/// As [`rsa_oaep_encaps`].
pub fn rsa_oaep_encaps_out<K, H, M, const K_LEN: usize, const LEN: usize>(
    pk: &ApprovedRSAKEMPublicKey<K>,
    params: OAEPParams<'_, H, M, LEN>,
    drbg: &mut impl ApprovedDRBG,
    ct: &mut [u8; K_LEN],
    key: &mut KeyMaterial<LEN>,
) -> Result<usize, KEMError>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
    H: ApprovedOAEPHash,
    M: ApprovedOAEPHash,
{
    pk.0.encaps_out(drbg, params, ct, key)
}

/// The ciphertext of `key`, which the caller holds, for the validated `pk` under RSAES-OAEP, with
/// the seed drawn from `drbg`: the key's `KeyTransportEncryptingKey::transport`. The private
/// key's `recover` takes it back out.
///
/// # Errors
/// As `transport`: [`KeyTransportError::KeyTooLong`] for a key longer than the modulus and the
/// label's hash leave room for, [`KeyTransportError::KeyMaterialError`] for a zeroized one, and
/// [`KeyTransportError::RNGError`] if `drbg` offers less security strength than the algorithm or
/// fails. Also the [self-test errors](self#self-test-errors).
pub fn rsa_oaep_transport<K, H, M, const K_LEN: usize>(
    pk: &ApprovedRSAKEMPublicKey<K>,
    params: OAEPParams<'_, H, M>,
    key: &dyn KeyMaterialTrait,
    drbg: &mut impl ApprovedDRBG,
) -> Result<[u8; K_LEN], KeyTransportError>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
    H: ApprovedOAEPHash,
    M: ApprovedOAEPHash,
{
    pk.0.transport(drbg, params, key)
}

/// As [`rsa_oaep_transport`], into `ct`, which is zeroized first; returns the number of bytes
/// written, always `K_LEN`.
///
/// # Errors
/// As [`rsa_oaep_transport`].
pub fn rsa_oaep_transport_out<K, H, M, const K_LEN: usize>(
    pk: &ApprovedRSAKEMPublicKey<K>,
    params: OAEPParams<'_, H, M>,
    key: &dyn KeyMaterialTrait,
    drbg: &mut impl ApprovedDRBG,
    ct: &mut [u8; K_LEN],
) -> Result<usize, KeyTransportError>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
    H: ApprovedOAEPHash,
    M: ApprovedOAEPHash,
{
    pk.0.transport_out(drbg, params, key, ct)
}

/// RSASVE of a signing size, 2048, 3072, 4096 or 8192 bits, raw (under `RawSharedSecret`) or with
/// HKDF over SHA-256, SHA-384 or SHA-512 (under `KDFParams`). Sealed.
///
/// # What is claimed
///
/// The shared secret computation of an RSA-based key agreement scheme, KAS-IFC-SSC: path (1) of
/// Scenario 1 of FIPS 140-3 IG D.F, the derivation of a shared secret Z in a scheme of SP 800-56B
/// Rev. 2 Sections 8.2 and 8.3. With HKDF, that and an approved key-derivation method
/// (SP 800-56C Rev. 2), each on its own.
///
/// * **Not a key encapsulation mechanism**, though it has the interface of one. IG D.S Additional
///   Comment 7 has constructions from the schemes of SP 800-56A and SP 800-56B documented as
///   approved key agreement schemes, not as approved KEMs.
/// * **Not the whole of KAS1**, with HKDF either. In KAS1-basic (SP 800-56B Rev. 2 Section 8.2.2)
///   "a nonce is used as a party V-selected contribution to the key-derivation method, ensuring
///   that both parties influence the derived keying material", party V being the one that
///   decapsulates. The module neither makes that nonce nor asks for it. An application that runs
///   KAS1 obtains it and puts it, with the rest of the scheme's fixed information, in the `info` of
///   the KDF.
///
/// The raw secret value is not a key: it goes into an approved key-derivation method and nowhere
/// else. The assurances the scheme asks of the keys are those of RSAES-OAEP, at
/// [`ApprovedRSAKEMKey`] and [`ApprovedRSAKEMPublicKey`].
///
/// ```no_run
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn main() -> Result<(), bouncycastle_core::errors::KEMError> {
/// use bouncycastle_core::kdf_params::{KDFParams, KeyLen};
/// use bouncycastle_core::kem_key::DecapsulatingKey;
/// use bouncycastle_core::key_material::KeyMaterialTrait;
/// use bouncycastle_digest::hkdf::HKDFDescription;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_fips::approved::{
///     ApprovedRSAKEMKey, HashDRBG_SHA512, RSA3072KEMPrivateKey, rsasve_encaps,
/// };
///
/// let mut drbg = HashDRBG_SHA512::new_from_os();
/// let (pk, sk) = RSA3072KEMPrivateKey::generate_approved(&mut drbg)?;
/// let hkdf = HKDFDescription::<SHA256>::new();
/// // For KAS1, with the nonce of the party that has `sk`.
/// let params = KDFParams::new(&hkdf, b"fixed information", KeyLen::<32>);
/// let (ct, key) = rsasve_encaps(&pk, params, &mut drbg)?;
/// assert_eq!(sk.decaps(&ct, params)?.ref_to_bytes(), key.ref_to_bytes());
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "std"))]
/// # fn main() {}
/// ```
///
/// HKDF over a hash that is not approved names no approved algorithm:
///
/// ```
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_fips::approved::ApprovedRSASVE;
/// use bouncycastle_modexp::rsa::{RSA2048, RSASVE_HKDF};
///
/// fn approved<A: ApprovedRSASVE>() {}
/// approved::<RSASVE_HKDF<RSA2048, SHA256>>();
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_digest::sm3::SM3;
/// use bouncycastle_fips::approved::ApprovedRSASVE;
/// use bouncycastle_modexp::rsa::{RSA2048, RSASVE_HKDF};
///
/// fn approved<A: ApprovedRSASVE>() {}
/// approved::<RSASVE_HKDF<RSA2048, SM3>>();
/// ```
pub trait ApprovedRSASVE: KEMAlgorithm + sealed::Sealed {}

impl<K: RSASigningSize> sealed::Sealed for RSASVE<K> {}
impl<K: RSASigningSize> ApprovedRSASVE for RSASVE<K> {}

/// [`ApprovedRSASVE`] for RSASVE with HKDF over these hashes, those of the HKDF aliases here.
macro_rules! approved_rsasve_hkdf {
    ($($hash:ty),+) => {$(
        impl<K: RSASigningSize> sealed::Sealed for RSASVE_HKDF<K, $hash> {}
        impl<K: RSASigningSize> ApprovedRSASVE for RSASVE_HKDF<K, $hash> {}
    )+};
}

approved_rsasve_hkdf!(SHA256, SHA384, SHA512);

/// RSASVE.GENERATE with the secret value drawn from `drbg`: the ciphertext for the validated `pk`,
/// and the secret value itself under `RawSharedSecret` or the key HKDF derives from it under
/// `KDFParams`. It is the key's `EncapsulatingKey::encaps`. An example is at [`ApprovedRSASVE`].
///
/// # Errors
/// As `encaps`: [`KEMError::RNGError`] if `drbg` offers less security strength than the modulus
/// size (so [`HashDRBG_SHA256`] is refused for RSA-8192) or fails, and [`KEMError::KDFError`] with
/// what HKDF refuses. Also the [self-test errors](self#self-test-errors), RSA's or HKDF's.
pub fn rsasve_encaps<K, Params, const K_LEN: usize, const SS_LEN: usize>(
    pk: &ApprovedRSAKEMPublicKey<K>,
    params: Params,
    drbg: &mut impl ApprovedDRBG,
) -> Result<([u8; K_LEN], KeyMaterial<SS_LEN>), KEMError>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
    RSAKEMPublicKey<K>: EncapsulatingKey<Params, K_LEN, SS_LEN, Algorithm: ApprovedRSASVE>,
{
    pk.0.encaps(drbg, params)
}

/// As [`rsasve_encaps`], into `ct` and `ss`, both zeroized first; returns the number of ciphertext
/// bytes written, always `K_LEN`.
///
/// # Errors
/// As [`rsasve_encaps`].
pub fn rsasve_encaps_out<K, Params, const K_LEN: usize, const SS_LEN: usize>(
    pk: &ApprovedRSAKEMPublicKey<K>,
    params: Params,
    drbg: &mut impl ApprovedDRBG,
    ct: &mut [u8; K_LEN],
    ss: &mut KeyMaterial<SS_LEN>,
) -> Result<usize, KEMError>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
    RSAKEMPublicKey<K>: EncapsulatingKey<Params, K_LEN, SS_LEN, Algorithm: ApprovedRSASVE>,
{
    pk.0.encaps_out(drbg, params, ct, ss)
}

/// An ML-KEM private key of either form, `bouncycastle_pqc::mlkem`'s or `mlkem_lowmemory`'s, of
/// any parameter set. Sealed.
pub trait ApprovedMLKEMKey: sealed::Sealed + KeyPairGenerator<Error = KEMError> {
    /// A new key pair, `(pk, sk)`, drawn from `drbg`: the key type's
    /// `KeyPairGenerator::generate`, with the RNG restricted to an approved DRBG.
    ///
    /// # Errors
    /// As that function: [`KEMError::RNGError`] if `drbg` offers less security strength than
    /// the parameter set (so [`HashDRBG_SHA256`] is refused for ML-KEM-768 and ML-KEM-1024) or
    /// fails. Also the [self-test errors](self#self-test-errors).
    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(Self::PublicKey, Self), KEMError> {
        Self::generate(drbg)
    }
}

impl sealed::Sealed for mlkem::MLKEM512PrivateKey {}
impl ApprovedMLKEMKey for mlkem::MLKEM512PrivateKey {}
impl sealed::Sealed for mlkem::MLKEM768PrivateKey {}
impl ApprovedMLKEMKey for mlkem::MLKEM768PrivateKey {}
impl sealed::Sealed for mlkem::MLKEM1024PrivateKey {}
impl ApprovedMLKEMKey for mlkem::MLKEM1024PrivateKey {}
impl sealed::Sealed for mlkem_lowmemory::MLKEM512SeedPrivateKey {}
impl ApprovedMLKEMKey for mlkem_lowmemory::MLKEM512SeedPrivateKey {}
impl sealed::Sealed for mlkem_lowmemory::MLKEM768SeedPrivateKey {}
impl ApprovedMLKEMKey for mlkem_lowmemory::MLKEM768SeedPrivateKey {}
impl sealed::Sealed for mlkem_lowmemory::MLKEM1024SeedPrivateKey {}
impl ApprovedMLKEMKey for mlkem_lowmemory::MLKEM1024SeedPrivateKey {}

/// An ML-DSA private key of either form, `bouncycastle_pqc::mldsa`'s or `mldsa_lowmemory`'s, of
/// any parameter set. Sealed.
pub trait ApprovedMLDSAKey: sealed::Sealed + KeyPairGenerator<Error = SignatureError> {
    /// A new key pair, `(pk, sk)`, drawn from `drbg`: the key type's
    /// `KeyPairGenerator::generate`, with the RNG restricted to an approved DRBG.
    ///
    /// # Errors
    /// As that function: [`SignatureError::RNGError`] if `drbg` offers less security strength
    /// than the parameter set (so [`HashDRBG_SHA256`] is refused for ML-DSA-65 and ML-DSA-87) or
    /// fails. Also the [self-test errors](self#self-test-errors).
    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(Self::PublicKey, Self), SignatureError> {
        Self::generate(drbg)
    }
}

impl sealed::Sealed for mldsa::MLDSA44PrivateKey {}
impl ApprovedMLDSAKey for mldsa::MLDSA44PrivateKey {}
impl sealed::Sealed for mldsa::MLDSA65PrivateKey {}
impl ApprovedMLDSAKey for mldsa::MLDSA65PrivateKey {}
impl sealed::Sealed for mldsa::MLDSA87PrivateKey {}
impl ApprovedMLDSAKey for mldsa::MLDSA87PrivateKey {}
impl sealed::Sealed for mldsa_lowmemory::MLDSA44SeedPrivateKey {}
impl ApprovedMLDSAKey for mldsa_lowmemory::MLDSA44SeedPrivateKey {}
impl sealed::Sealed for mldsa_lowmemory::MLDSA65SeedPrivateKey {}
impl ApprovedMLDSAKey for mldsa_lowmemory::MLDSA65SeedPrivateKey {}
impl sealed::Sealed for mldsa_lowmemory::MLDSA87SeedPrivateKey {}
impl ApprovedMLDSAKey for mldsa_lowmemory::MLDSA87SeedPrivateKey {}

/// An SLH-DSA private key of any of the twelve parameter sets. Sealed.
pub trait ApprovedSLHDSAKey: sealed::Sealed + KeyPairGenerator<Error = SignatureError> {
    /// A new key pair, `(pk, sk)`, drawn from `drbg`: the key type's
    /// `KeyPairGenerator::generate`, with the RNG restricted to an approved DRBG.
    ///
    /// # Errors
    /// As that function: [`SignatureError::RNGError`] if `drbg` offers less security strength
    /// than the parameter set (so [`HashDRBG_SHA256`] is refused for the 192- and 256-bit sets)
    /// or fails. Also the [self-test errors](self#self-test-errors).
    fn generate_approved(
        drbg: &mut impl ApprovedDRBG,
    ) -> Result<(Self::PublicKey, Self), SignatureError> {
        Self::generate(drbg)
    }
}

impl<P: slhdsa::SLHDSAParams> sealed::Sealed for slhdsa::SLHDSAPrivateKey<P> {}
impl<P: slhdsa::SLHDSAParams> ApprovedSLHDSAKey for slhdsa::SLHDSAPrivateKey<P> {}

/// A pre-hash for HashML-DSA and HashSLH-DSA: SHA-256, SHA-512, SHAKE128 or SHAKE256, the four
/// of FIPS 205, Algorithms 23 and 25. Sealed, so hazmat's `AnyStrength` is not one, and each
/// is held to the parameter set's strength (FIPS 204 Section 5.4, FIPS 205 Section 10.2) when a
/// signature is made.
pub trait ApprovedPreHash: PreHash + sealed::Sealed {}

impl sealed::Sealed for SHA256 {}
impl ApprovedPreHash for SHA256 {}
impl sealed::Sealed for SHA512 {}
impl ApprovedPreHash for SHA512 {}
impl sealed::Sealed for SHAKE128 {}
impl ApprovedPreHash for SHAKE128 {}
impl sealed::Sealed for SHAKE256 {}
impl ApprovedPreHash for SHAKE256 {}

/// ML-DSA or SLH-DSA, pure or pre-hashed with an [`ApprovedPreHash`]: the algorithm markers of
/// `bouncycastle_pqc::mldsa`, `mldsa_lowmemory` and `slhdsa`. Sealed.
///
/// A pre-hash signs through [`pqc_sign`] under its own name and not under `AnyStrength`:
///
/// ```
/// use bouncycastle_digest::sha2::SHA512;
/// use bouncycastle_fips::approved::{HashDRBG_SHA512, pqc_sign};
/// use bouncycastle_pqc::mldsa::{HashMLDSA, MLDSA87Params, MLDSA87PrivateKey};
///
/// fn sign(sk: &MLDSA87PrivateKey, drbg: &mut HashDRBG_SHA512) {
///     let view = sk.as_prehash::<SHA512>();
///     let _ = pqc_sign::<HashMLDSA<MLDSA87Params, SHA512>, _, 4627>(&view, b"m", b"", drbg);
/// }
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_digest::sha2::SHA512;
/// use bouncycastle_fips::approved::{HashDRBG_SHA512, pqc_sign};
/// use bouncycastle_pqc::mldsa::hazmat::AnyStrength;
/// use bouncycastle_pqc::mldsa::{HashMLDSA, MLDSA87Params, MLDSA87PrivateKey};
///
/// fn sign(sk: &MLDSA87PrivateKey, drbg: &mut HashDRBG_SHA512) {
///     let view = sk.as_prehash::<AnyStrength<SHA512>>();
///     let _ = pqc_sign::<HashMLDSA<MLDSA87Params, AnyStrength<SHA512>>, _, 4627>(
///         &view, b"m", b"", drbg,
///     );
/// }
/// ```
///
/// and a hash that is not an [`ApprovedPreHash`] names no approved algorithm, SHA-256 doing so
/// where SHA-384 does not:
///
/// ```
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_fips::approved::ApprovedSignature;
/// use bouncycastle_pqc::mldsa::{HashMLDSA, MLDSA44Params};
///
/// fn approved<A: ApprovedSignature>() {}
/// approved::<HashMLDSA<MLDSA44Params, SHA256>>();
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_digest::sha2::SHA384;
/// use bouncycastle_fips::approved::ApprovedSignature;
/// use bouncycastle_pqc::mldsa::{HashMLDSA, MLDSA44Params};
///
/// fn approved<A: ApprovedSignature>() {}
/// approved::<HashMLDSA<MLDSA44Params, SHA384>>();
/// ```
pub trait ApprovedSignature: SignatureAlgorithm + sealed::Sealed {}

impl sealed::Sealed for mldsa::MLDSA44 {}
impl ApprovedSignature for mldsa::MLDSA44 {}
impl<H: ApprovedPreHash> sealed::Sealed for mldsa::HashMLDSA<mldsa::MLDSA44Params, H> {}
impl<H: ApprovedPreHash> ApprovedSignature for mldsa::HashMLDSA<mldsa::MLDSA44Params, H> {}
impl sealed::Sealed for mldsa::MLDSA65 {}
impl ApprovedSignature for mldsa::MLDSA65 {}
impl<H: ApprovedPreHash> sealed::Sealed for mldsa::HashMLDSA<mldsa::MLDSA65Params, H> {}
impl<H: ApprovedPreHash> ApprovedSignature for mldsa::HashMLDSA<mldsa::MLDSA65Params, H> {}
impl sealed::Sealed for mldsa::MLDSA87 {}
impl ApprovedSignature for mldsa::MLDSA87 {}
impl<H: ApprovedPreHash> sealed::Sealed for mldsa::HashMLDSA<mldsa::MLDSA87Params, H> {}
impl<H: ApprovedPreHash> ApprovedSignature for mldsa::HashMLDSA<mldsa::MLDSA87Params, H> {}
impl sealed::Sealed for mldsa_lowmemory::MLDSA44 {}
impl ApprovedSignature for mldsa_lowmemory::MLDSA44 {}
impl<H: ApprovedPreHash> sealed::Sealed
    for mldsa_lowmemory::HashMLDSA<mldsa_lowmemory::MLDSA44Params, H>
{
}
impl<H: ApprovedPreHash> ApprovedSignature
    for mldsa_lowmemory::HashMLDSA<mldsa_lowmemory::MLDSA44Params, H>
{
}
impl sealed::Sealed for mldsa_lowmemory::MLDSA65 {}
impl ApprovedSignature for mldsa_lowmemory::MLDSA65 {}
impl<H: ApprovedPreHash> sealed::Sealed
    for mldsa_lowmemory::HashMLDSA<mldsa_lowmemory::MLDSA65Params, H>
{
}
impl<H: ApprovedPreHash> ApprovedSignature
    for mldsa_lowmemory::HashMLDSA<mldsa_lowmemory::MLDSA65Params, H>
{
}
impl sealed::Sealed for mldsa_lowmemory::MLDSA87 {}
impl ApprovedSignature for mldsa_lowmemory::MLDSA87 {}
impl<H: ApprovedPreHash> sealed::Sealed
    for mldsa_lowmemory::HashMLDSA<mldsa_lowmemory::MLDSA87Params, H>
{
}
impl<H: ApprovedPreHash> ApprovedSignature
    for mldsa_lowmemory::HashMLDSA<mldsa_lowmemory::MLDSA87Params, H>
{
}
impl<P: slhdsa::SLHDSAParams> sealed::Sealed for slhdsa::SLHDSA<P> {}
impl<P: slhdsa::SLHDSAParams> ApprovedSignature for slhdsa::SLHDSA<P> {}
impl<P: slhdsa::SLHDSAParams, H: ApprovedPreHash> sealed::Sealed for slhdsa::HashSLHDSA<P, H> {}
impl<P: slhdsa::SLHDSAParams, H: ApprovedPreHash> ApprovedSignature for slhdsa::HashSLHDSA<P, H> {}

/// [`LMS`] or [`HSS`], whose verification is approved (SP 800-208) and the signing of which is not
/// in this module. Sealed. A verification is the method of the [`LMSPublicKey`] or the
/// [`HSSPublicKey`]:
///
/// ```
/// use bouncycastle_core::errors::SignatureError;
/// use bouncycastle_core::signature_key::OneShotVerifyingKey;
/// use bouncycastle_fips::approved::{ApprovedLMSVerification, HSS, HSSPublicKey, LMS};
///
/// fn verify(pk: &HSSPublicKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
///     pk.verify(msg, (), sig)
/// }
///
/// fn approved<A: ApprovedLMSVerification>() {}
/// approved::<LMS>();
/// approved::<HSS>();
/// ```
///
/// Neither is an [`ApprovedSignature`], which [`pqc_sign`] makes:
///
/// ```compile_fail,E0277
/// use bouncycastle_fips::approved::{ApprovedSignature, HSS};
///
/// fn approved<A: ApprovedSignature>() {}
/// approved::<HSS>();
/// ```
///
/// A validation shows the two in different ways. LMS has CAVP testing, and needs a certificate
/// for every parameter set the module implements; HSS has none, and is vendor-affirmed over that
/// LMS, which the Security Policy has to say (FIPS 140-3 IG C.O; the crate's README has the
/// conditions).
pub trait ApprovedLMSVerification: SignatureAlgorithm + sealed::Sealed {}

impl sealed::Sealed for LMS {}
impl ApprovedLMSVerification for LMS {}
impl sealed::Sealed for HSS {}
impl ApprovedLMSVerification for HSS {}

/// ML-KEM of either form, or one of its pairings with HKDF (ML-KEM-512 with HKDF-SHA-256,
/// ML-KEM-768 and ML-KEM-1024 with HKDF-SHA-512), which derive from the shared secret as
/// FIPS 203 Section 3.3 allows, by SP 800-56C. Sealed.
///
/// An ML-KEM public key encapsulates through [`mlkem_encaps`], and a FrodoKEM one does not:
///
/// ```
/// use bouncycastle_fips::approved::{HashDRBG_SHA512, mlkem_encaps};
/// use bouncycastle_pqc::mlkem::MLKEM768PublicKey;
///
/// fn encaps(pk: &MLKEM768PublicKey, drbg: &mut HashDRBG_SHA512) {
///     let _ = mlkem_encaps::<_, _, 1088, 32>(pk, (), drbg);
/// }
/// ```
/// ```compile_fail,E0277
/// use bouncycastle_fips::approved::{HashDRBG_SHA512, mlkem_encaps};
/// use bouncycastle_pqc::frodokem::{
///     FRODOKEM976_CT_LEN, FRODOKEM976_SS_LEN, FrodoKEM976SHAKEPublicKey,
/// };
///
/// fn encaps(pk: &FrodoKEM976SHAKEPublicKey, drbg: &mut HashDRBG_SHA512) {
///     let _ =
///         mlkem_encaps::<_, _, FRODOKEM976_CT_LEN, FRODOKEM976_SS_LEN>(pk, (), drbg);
/// }
/// ```
pub trait ApprovedKEM: KEMAlgorithm + sealed::Sealed {}

impl sealed::Sealed for mlkem::MLKEM512 {}
impl ApprovedKEM for mlkem::MLKEM512 {}
impl sealed::Sealed for mlkem::MLKEM768 {}
impl ApprovedKEM for mlkem::MLKEM768 {}
impl sealed::Sealed for mlkem::MLKEM1024 {}
impl ApprovedKEM for mlkem::MLKEM1024 {}
impl sealed::Sealed for mlkem_lowmemory::MLKEM512 {}
impl ApprovedKEM for mlkem_lowmemory::MLKEM512 {}
impl sealed::Sealed for mlkem_lowmemory::MLKEM768 {}
impl ApprovedKEM for mlkem_lowmemory::MLKEM768 {}
impl sealed::Sealed for mlkem_lowmemory::MLKEM1024 {}
impl ApprovedKEM for mlkem_lowmemory::MLKEM1024 {}
impl sealed::Sealed for mlkem::MLKEM512_HKDF_SHA256 {}
impl ApprovedKEM for mlkem::MLKEM512_HKDF_SHA256 {}
impl sealed::Sealed for mlkem::MLKEM768_HKDF_SHA512 {}
impl ApprovedKEM for mlkem::MLKEM768_HKDF_SHA512 {}
impl sealed::Sealed for mlkem::MLKEM1024_HKDF_SHA512 {}
impl ApprovedKEM for mlkem::MLKEM1024_HKDF_SHA512 {}

/// A ciphertext and shared secret for the ML-KEM public key `pk`, with the randomness drawn from
/// `drbg`: the key's `EncapsulatingKey::encaps`. `params` is `()` for ML-KEM and the `KDFParams`
/// for a pairing with HKDF.
///
/// # Errors
/// As `encaps`: [`KEMError::RNGError`] if `drbg` offers less security strength than the
/// parameter set or fails. Also the [self-test errors](self#self-test-errors).
pub fn mlkem_encaps<K, Params, const CT_LEN: usize, const SS_LEN: usize>(
    pk: &K,
    params: Params,
    drbg: &mut impl ApprovedDRBG,
) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
where
    K: EncapsulatingKey<Params, CT_LEN, SS_LEN>,
    K::Algorithm: ApprovedKEM,
{
    pk.encaps(drbg, params)
}

/// As [`mlkem_encaps`], into `ct` and `ss`, both zeroized first; returns the number of
/// ciphertext bytes written, always `CT_LEN`.
///
/// # Errors
/// As [`mlkem_encaps`].
pub fn mlkem_encaps_out<K, Params, const CT_LEN: usize, const SS_LEN: usize>(
    pk: &K,
    params: Params,
    drbg: &mut impl ApprovedDRBG,
    ct: &mut [u8; CT_LEN],
    ss: &mut KeyMaterial<SS_LEN>,
) -> Result<usize, KEMError>
where
    K: EncapsulatingKey<Params, CT_LEN, SS_LEN>,
    K::Algorithm: ApprovedKEM,
{
    pk.encaps_out(drbg, params, ct, ss)
}

/// The private key of a hybrid KEM the module allows, of which X25519MLKEM768 (RFC 10024) is the
/// only one. Sealed. **Allowed, and not an approved algorithm.**
///
/// # What is claimed
///
/// Scenario 2 of FIPS 140-3 IG D.S, quoted in [the crate docs](crate#requirements): an approved
/// ML-KEM, and an X25519 that is a "non-approved but allowed algorithm with no security claimed"
/// within the hybrid. The module fixes the pair and the order of the two secrets, ML-KEM's first.
///
/// * **The secret is not a key.** It is the two secrets concatenated, and the application gives it
///   back to an approved key combiner of the module: [`HKDF_SHA256`] and its siblings (SP 800-56C),
///   or the TLS 1.3 key schedule over them, in TLS 1.3 only.
/// * **Its strength.** It is typed at 128 bits, X25519's, which holds whichever of the two
///   algorithms does. IG D.S takes the strength claimed for the hybrid from ML-KEM, and
///   ML-KEM-768's is 192 bits. The two differ, the type claiming the less.
/// * **Its self-test** is ML-KEM's, which every service of the hybrid waits for, and ML-KEM's
///   pair-wise consistency test in key generation. The X25519 half has neither.
///
/// ```
/// # // Seeding from the OS needs the `std` feature.
/// # #[cfg(feature = "std")]
/// # fn main() {
/// use bouncycastle_core::kdf_params::RawSharedSecret;
/// use bouncycastle_core::kem_key::DecapsulatingKey;
/// use bouncycastle_core::traits::KDF;
/// use bouncycastle_fips::approved::{
///     AllowedHybridKEMKey, HKDF_SHA256, HashDRBG_SHA512, X25519MLKEM768PrivateKey,
///     x25519mlkem768_encaps,
/// };
///
/// let mut drbg = HashDRBG_SHA512::new_from_os();
/// let (pk, sk) = X25519MLKEM768PrivateKey::generate_allowed(&mut drbg).unwrap();
/// let (ct, sent) = x25519mlkem768_encaps(&pk, &mut drbg).unwrap();
/// let received = sk.decaps(&ct, RawSharedSecret).unwrap();
///
/// // Each side, the approved key combiner.
/// let ours = HKDF_SHA256::new().derive_key::<32>(&sent, b"application key").unwrap();
/// let theirs = HKDF_SHA256::new().derive_key::<32>(&received, b"application key").unwrap();
/// assert_eq!(ours, theirs);
/// # }
/// # #[cfg(not(feature = "std"))]
/// # fn main() {}
/// ```
///
/// X25519 alone is not one:
///
/// ```compile_fail,E0277
/// use bouncycastle_ec::x25519::X25519PrivateKey;
/// use bouncycastle_fips::approved::AllowedHybridKEMKey;
///
/// fn allowed<K: AllowedHybridKEMKey>() {}
/// allowed::<X25519PrivateKey>();
/// ```
pub trait AllowedHybridKEMKey: sealed::Sealed + KeyPairGenerator<Error = KEMError> {
    /// A new key pair, `(pk, sk)`, for one exchange, drawn from `drbg`: the key type's
    /// `KeyPairGenerator::generate`, with the RNG restricted to an approved DRBG.
    ///
    /// # Errors
    /// As that function: [`KEMError::RNGError`] if `drbg` offers less than ML-KEM-768's 192 bits
    /// of security strength (so [`HashDRBG_SHA256`] is refused) or fails. Also the
    /// [self-test errors](self#self-test-errors), of ML-KEM.
    fn generate_allowed(drbg: &mut impl ApprovedDRBG) -> Result<(Self::PublicKey, Self), KEMError> {
        Self::generate(drbg)
    }
}

impl sealed::Sealed for X25519MLKEM768PrivateKey {}
impl AllowedHybridKEMKey for X25519MLKEM768PrivateKey {}

/// A ciphertext for the X25519MLKEM768 public key `pk` and the secret, with the randomness of both
/// halves drawn from `drbg`: the key's `EncapsulatingKey::encaps`. The secret is input to an
/// approved key combiner and not a key; [`AllowedHybridKEMKey`] has the conditions and an example.
///
/// # Errors
/// As `encaps`: [`KEMError::RNGError`] if `drbg` offers less than ML-KEM-768's 192 bits of
/// security strength (so [`HashDRBG_SHA256`] is refused) or fails, and
/// [`KEMError::InvalidPublicKey`] if the X25519 half of `pk` gives an all-zero secret. Also the
/// [self-test errors](self#self-test-errors), of ML-KEM.
pub fn x25519mlkem768_encaps(
    pk: &X25519MLKEM768PublicKey,
    drbg: &mut impl ApprovedDRBG,
) -> Result<([u8; x25519mlkem768::CT_LEN], KeyMaterial<{ x25519mlkem768::SS_LEN }>), KEMError> {
    pk.encaps(drbg, RawSharedSecret)
}

/// As [`x25519mlkem768_encaps`], into `ct` and `ss`, both zeroized first; returns the number of
/// ciphertext bytes written, always `CT_LEN`.
///
/// # Errors
/// As [`x25519mlkem768_encaps`].
pub fn x25519mlkem768_encaps_out(
    pk: &X25519MLKEM768PublicKey,
    drbg: &mut impl ApprovedDRBG,
    ct: &mut [u8; x25519mlkem768::CT_LEN],
    ss: &mut KeyMaterial<{ x25519mlkem768::SS_LEN }>,
) -> Result<usize, KEMError> {
    pk.encaps_out(drbg, RawSharedSecret, ct, ss)
}

/// Begins a hedged signature with `sk`, an ML-DSA key or a pre-hash view of an ML-DSA or SLH-DSA
/// key, drawing its randomness from `drbg`: the key's `SigningKey::create_signer`.
///
/// # Errors
/// As `create_signer`: [`SignatureError::RNGError`] if `drbg` fails,
/// [`SignatureError::LengthError`] if `ctx` is over 255 bytes, and
/// [`SignatureError::PreHashTooWeak`] for a pre-hash weaker than the parameter set. Also the
/// [self-test errors](self#self-test-errors).
pub fn pqc_create_signer<'k, A, K, const SIG_LEN: usize>(
    sk: &'k K,
    ctx: A::Context<'_>,
    drbg: &mut impl ApprovedDRBG,
) -> Result<K::Signer<'k>, SignatureError>
where
    A: ApprovedSignature,
    K: SigningKey<A, SIG_LEN>,
{
    sk.create_signer(ctx, drbg)
}

/// The hedged signature of `msg` under `sk`, an ML-DSA or SLH-DSA key or a pre-hash view of one,
/// with its randomness drawn from `drbg`: the key's `OneShotSigningKey::sign`.
///
/// # Errors
/// Those of [`pqc_create_signer`], and those of the algorithm's signing.
pub fn pqc_sign<A, K, const SIG_LEN: usize>(
    sk: &K,
    msg: &[u8],
    ctx: A::Context<'_>,
    drbg: &mut impl ApprovedDRBG,
) -> Result<[u8; SIG_LEN], SignatureError>
where
    A: ApprovedSignature,
    K: OneShotSigningKey<A, SIG_LEN>,
{
    sk.sign(msg, ctx, drbg)
}

/// As [`pqc_sign`], into `output`, which is zeroized first; returns the number of bytes written,
/// always `SIG_LEN`.
///
/// # Errors
/// As [`pqc_sign`].
pub fn pqc_sign_out<A, K, const SIG_LEN: usize>(
    sk: &K,
    msg: &[u8],
    ctx: A::Context<'_>,
    drbg: &mut impl ApprovedDRBG,
    output: &mut [u8; SIG_LEN],
) -> Result<usize, SignatureError>
where
    A: ApprovedSignature,
    K: OneShotSigningKey<A, SIG_LEN>,
{
    sk.sign_out(msg, ctx, drbg, output)
}
