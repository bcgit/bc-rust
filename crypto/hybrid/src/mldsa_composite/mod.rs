//! Composite ML-DSA (RFC 10073): an ML-DSA signature and a traditional one (RSASSA-PSS,
//! RSASSA-PKCS1-v1_5, ECDSA, Ed25519 or Ed448) over the same message, valid only if both are.
//! Each of the 18 algorithms of RFC 10073 Section 6 is a marker type here, named as the RFC names
//! it, whose [`CompositeMLDSA`] impl carries its OID, label, pre-hash and sizes.
//! `bouncycastle-pkix` binds them to X.509 and to CMS (RFC 10082; feature `mldsa_composite`).
//!
//! The keys are [`CompositeMLDSAPrivateKey<A>`] and [`CompositeMLDSAPublicKey<A>`], a
//! [`PrivateKey`](bouncycastle_core::traits::PrivateKey) and a
//! [`PublicKey`](bouncycastle_core::traits::PublicKey) of `A::SK_LEN` and `A::PK_LEN` bytes:
//! the components' own encodings one after the other, the ML-DSA private key as its seed. Those
//! are not RFC 10073 Section 4's serializations, which carry an RSA or ECDSA key as DER;
//! `bouncycastle-pkix` writes and reads the RFC's (feature `mldsa_composite`). Key pairs come
//! from [`KeyPairGenerator`](bouncycastle_core::traits::KeyPairGenerator).
//!
//! Signing and verifying are `core`'s signature roles
//! ([`signature_key`](bouncycastle_core::signature_key)), the context being the application's
//! `ctx`. An ECDSA component's DER signature varies in length, so every private key is a
//! [`VariableLengthSigningKey`](bouncycastle_core::signature_key::VariableLengthSigningKey),
//! writing into the front of an array of the algorithm's `SIG_MAX_LEN` bytes and returning the
//! signature's length; where the component is RSA or EdDSA, whose signatures have one length, it
//! is a [`SigningKey`](bouncycastle_core::signature_key::SigningKey) of that length too
//! ([`CompositeSignatureLen`]). The public key is a
//! [`VerifyingKey`](bouncycastle_core::signature_key::VerifyingKey).
//!
//! # Usage Examples
//!
//! ```
//! use bouncycastle_core::signature_key::{OneShotVerifyingKey, VariableLengthOneShotSigningKey};
//! use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
//! use bouncycastle_hybrid::mldsa_composite::{
//!     CompositeMLDSA, CompositeMLDSAPrivateKey, CompositeMLDSAPublicKey,
//!     MLDSA65_ECDSA_P256_SHA512,
//! };
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! type A = MLDSA65_ECDSA_P256_SHA512;
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng)?;
//!
//! // The context is the application's, at most 255 bytes; empty where there is none.
//! let msg = b"The quick brown fox";
//! let ctx: &[u8] = b"an application context";
//! let mut sig = [0u8; A::SIG_MAX_LEN];
//! let sig_len = sk.sign_variable_length_out(msg, ctx, &mut rng, &mut sig)?;
//! pk.verify(msg, ctx, &sig[..sig_len])?;
//!
//! // A key travels as its encoding.
//! let encoded = pk.encode();
//! assert_eq!(CompositeMLDSAPublicKey::<A>::from_bytes(&encoded)?, pk);
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! A message that arrives in pieces is signed and verified as it streams in:
//!
//! ```
//! # use bouncycastle_core::traits::KeyPairGenerator;
//! # use bouncycastle_hybrid::mldsa_composite::{
//! #     CompositeMLDSA, CompositeMLDSAPrivateKey, MLDSA87_ECDSA_P384_SHA512,
//! # };
//! # use bouncycastle_rng::HashDRBG_SHA512;
//! # type A = MLDSA87_ECDSA_P384_SHA512;
//! # let mut rng = HashDRBG_SHA512::new_from_os();
//! # let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng)?;
//! use bouncycastle_core::signature_key::{VariableLengthSigningKey, VerifyingKey};
//! use bouncycastle_core::traits::{SignatureVerifier, VariableLengthSignatureSigner};
//!
//! let mut signer = sk.create_variable_length_signer(&[], &mut rng)?;
//! signer.do_update(b"a message ");
//! signer.do_update(b"in pieces");
//! let mut sig = [0u8; A::SIG_MAX_LEN];
//! let sig_len = signer.do_final_out(&mut sig)?;
//!
//! let mut verifier = pk.create_verifier(&[])?;
//! verifier.do_update(b"a message in pieces");
//! verifier.do_verify_final(&sig[..sig_len])?;
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! An RSA or EdDSA pairing's signatures all have its `SIG_MAX_LEN` bytes, and its private key
//! signs into an array of that length as well:
//!
//! ```
//! # use bouncycastle_core::traits::KeyPairGenerator;
//! # use bouncycastle_hybrid::mldsa_composite::{
//! #     CompositeMLDSA, CompositeMLDSAPrivateKey, MLDSA44_Ed25519_SHA512,
//! # };
//! # use bouncycastle_rng::HashDRBG_SHA512;
//! # type A = MLDSA44_Ed25519_SHA512;
//! # let mut rng = HashDRBG_SHA512::new_from_os();
//! # let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng)?;
//! use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
//!
//! let sig: [u8; A::SIG_MAX_LEN] = sk.sign(b"a message", &[], &mut rng)?;
//! pk.verify(b"a message", &[], &sig)?;
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! A digest made elsewhere, the algorithm's pre-hash of the message (RFC 10073 Section 10.5), is
//! signed with [`sign_ph_out`](CompositeMLDSAPrivateKey::sign_ph_out), and the signature verifies
//! over the message itself:
//!
//! ```
//! # use bouncycastle_core::traits::KeyPairGenerator;
//! # use bouncycastle_hybrid::mldsa_composite::{
//! #     CompositeMLDSA, CompositeMLDSAPreHasher, CompositeMLDSAPrivateKey, MLDSA87_Ed448_SHAKE256,
//! # };
//! # use bouncycastle_rng::HashDRBG_SHA512;
//! # type A = MLDSA87_Ed448_SHAKE256;
//! # let mut rng = HashDRBG_SHA512::new_from_os();
//! # let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng)?;
//! use bouncycastle_core::signature_key::OneShotVerifyingKey;
//!
//! let msg = b"a message hashed by another party";
//! let mut ph = [0u8; A::PH_LEN];
//! CompositeMLDSAPreHasher::<A>::hash_out(msg, &mut ph)?;
//!
//! let mut sig = [0u8; A::SIG_MAX_LEN];
//! let sig_len = sk.sign_ph_out(&ph, b"", &mut rng, &mut sig)?;
//! pk.verify(msg, &[], &sig[..sig_len])?;
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! With the crate's `fips` feature the keys, workers and one-shots here pass the FIPS 140-3
//! module-wide gate; see [the crate docs](crate#features). Composite ML-DSA is not an approved
//! service of the module, whatever its components.
//!
//! # Memory Usage
//!
//! The lengths of the encodings, which are fixed, the most a signature takes, and the in-memory
//! sizes on x86-64, in bytes (RFC 10073 Appendix A has the serializations' sizes):
//!
//! | Algorithm                            | PK    | SK    | Signature | Public key | Private key | Signer | Verifier |
//! |--------------------------------------|-------|-------|-----------|------------|-------------|--------|----------|
//! | MLDSA44-RSA2048-PSS-SHA256           | 1,576 |   680 |     2,676 |      4,392 |      13,376 |  1,016 |      376 |
//! | MLDSA44-RSA2048-PKCS15-SHA256        | 1,576 |   680 |     2,676 |      4,392 |      13,376 |    952 |      376 |
//! | MLDSA44-Ed25519-SHA512               | 1,344 |    64 |     2,484 |      4,208 |      12,600 |    936 |      472 |
//! | MLDSA44-ECDSA-P256-SHA256            | 1,377 |    64 |     2,492 |      4,200 |      12,504 |    984 |      376 |
//! | MLDSA65-RSA3072-PSS-SHA512           | 2,344 | 1,000 |     3,693 |      6,568 |      18,944 |  1,112 |      472 |
//! | MLDSA65-RSA3072-PKCS15-SHA512        | 2,344 | 1,000 |     3,693 |      6,568 |      18,944 |  1,048 |      472 |
//! | MLDSA65-RSA4096-PSS-SHA512           | 2,472 | 1,320 |     3,821 |      6,696 |      19,392 |  1,208 |      472 |
//! | MLDSA65-RSA4096-PKCS15-SHA512        | 2,472 | 1,320 |     3,821 |      6,696 |      19,392 |  1,144 |      472 |
//! | MLDSA65-ECDSA-P256-SHA512            | 2,017 |    64 |     3,381 |      6,248 |      17,624 |  1,080 |      472 |
//! | MLDSA65-ECDSA-P384-SHA512            | 2,049 |    80 |     3,413 |      6,280 |      17,640 |  1,192 |      472 |
//! | MLDSA65-ECDSA-brainpoolP256r1-SHA512 | 2,017 |    64 |     3,381 |      6,248 |      17,624 |  1,080 |      472 |
//! | MLDSA65-Ed25519-SHA512               | 1,984 |    64 |     3,373 |      6,256 |      17,720 |    936 |      472 |
//! | MLDSA87-ECDSA-P384-SHA512            | 2,689 |    80 |     4,731 |      8,328 |      23,784 |  1,192 |      472 |
//! | MLDSA87-ECDSA-brainpoolP384r1-SHA512 | 2,689 |    80 |     4,731 |      8,328 |      23,784 |  1,192 |      472 |
//! | MLDSA87-Ed448-SHAKE256               | 2,649 |    89 |     4,741 |      8,352 |      23,968 |  1,152 |      688 |
//! | MLDSA87-RSA3072-PSS-SHA512           | 2,984 | 1,000 |     5,011 |      8,616 |      25,088 |  1,112 |      472 |
//! | MLDSA87-RSA4096-PSS-SHA512           | 3,112 | 1,320 |     5,139 |      8,744 |      25,536 |  1,208 |      472 |
//! | MLDSA87-ECDSA-P521-SHA512            | 2,725 |    98 |     4,766 |      8,376 |      23,808 |  1,216 |      472 |
//!
//! The private key holds the ML-DSA key expanded beside its seed.
//!
//! Peak stack usage of key generation, signing and verification, measured with
//! `mem_usage_benches/bench_mldsa_composite_mem_usage`: not yet measured. A massif figure wants
//! the bench moved onto the method in `mem_usage_benches/src/measure.rs` first.
//!
//! # 🚨 Security Considerations 🚨
//!
//! RFC 10073 Section 9 applies, and so do ML-DSA's (see [`mldsa`](bouncycastle_pqc::mldsa)). In
//! particular:
//!
//! - **A component key is never used on its own, nor in a second composite.** "Key reuse MUST be
//!   avoided" (RFC 10073 Section 9.3): it opens the composite to stripping attacks, in which a
//!   component signature is taken out and accepted on its own. Generate composite keys afresh; a
//!   private key assembled from component keys already in use is what this forbids.
//! - **The RNG must be a cryptographic one.** Signing draws ML-DSA's `rnd`, RSASSA-PSS's salt and
//!   ECDSA's `k` from it, and the ECDSA component is ECDSA with a random `k`: a `k` an attacker
//!   can predict, or one used twice, gives away the traditional private key.
//! - **Signatures are not strongly unforgeable** (RFC 10073 Section 9.2.2): from one signature of
//!   a message, or two, a different valid signature of the same message can be made without the
//!   key, so a signature's bytes do not identify what was signed. "Applications where SUF-CMA
//!   security is critical SHOULD NOT use Composite ML-DSA."
//! - **[`sign_ph_out`](CompositeMLDSAPrivateKey::sign_ph_out) signs whatever message its digest
//!   is of.** The digest must be [`CompositeMLDSAPreHasher`]'s over the message the signer means
//!   to sign.
//! - **A key or a signer moved by value can leave a copy in dead stack**, which the composite
//!   does not wipe (see [`ecdsa`](bouncycastle_ec::ecdsa)'s Security Considerations): a key
//!   returned by [`from_bytes`](bouncycastle_core::traits::PrivateKey::from_bytes) or
//!   [`generate`](bouncycastle_core::traits::KeyPairGenerator::generate) rather than filled by
//!   their `_out` forms, an RSA or ECDSA component's key, which
//!   [`from_bytes_out`](CompositeMLDSAPrivateKey::from_bytes_out) decodes and moves into place
//!   (an Ed25519 or Ed448 one is decoded where it lives),
//!   and a signer, which holds an ECDSA component's `k`.

mod algorithms;
mod composite;
mod engine;
mod keys;
mod mldsa_component;
mod prehash;
mod trad_ec;
mod trad_rsa;

pub use algorithms::{
    CompositeMLDSA, CompositeMaxSignatureLen, CompositePrivateKeyLen, CompositePublicKeyLen,
    CompositeSignatureLen, MLDSA44_ECDSA_P256_SHA256, MLDSA44_Ed25519_SHA512,
    MLDSA44_RSA2048_PKCS15_SHA256, MLDSA44_RSA2048_PSS_SHA256, MLDSA65_ECDSA_P256_SHA512,
    MLDSA65_ECDSA_P384_SHA512, MLDSA65_ECDSA_brainpoolP256r1_SHA512, MLDSA65_Ed25519_SHA512,
    MLDSA65_RSA3072_PKCS15_SHA512, MLDSA65_RSA3072_PSS_SHA512, MLDSA65_RSA4096_PKCS15_SHA512,
    MLDSA65_RSA4096_PSS_SHA512, MLDSA87_ECDSA_P384_SHA512, MLDSA87_ECDSA_P521_SHA512,
    MLDSA87_ECDSA_brainpoolP384r1_SHA512, MLDSA87_Ed448_SHAKE256, MLDSA87_RSA3072_PSS_SHA512,
    MLDSA87_RSA4096_PSS_SHA512,
};
pub use composite::{
    CompositeMLDSAFixedLengthSigner, CompositeMLDSASigner, CompositeMLDSAVerifier, MAX_CTX_LEN,
    PREFIX,
};
pub use keys::{CompositeMLDSAPrivateKey, CompositeMLDSAPublicKey};
pub use prehash::CompositeMLDSAPreHasher;
