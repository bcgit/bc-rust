//! Names for some of the module's approved services, for an approved-mode application (the
//! `approved-only` feature): type aliases that fix an approved choice, and wrapper functions that
//! take only an approved DRBG.
//!
//! The algorithm crates stay generic: HMAC, HKDF and the one-step and X9.63 KDFs take any hash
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
//! * ECDSA key generation and signing with a random `k`, and ECC CDH key generation, drawing only
//!   from an SP 800-90A Hash_DRBG ([`HashDRBG_SHA256`], [`HashDRBG_SHA512`]): [`ApprovedDRBG`] is
//!   sealed, so the wrappers take no other RNG. [`ApprovedECDSAKey`] and [`ApprovedECCDHKey`] are
//!   sealed too, to the key types of the curves the module offers: for ECDSA each curve with the
//!   SHA-2 hash of its strength ([`ECDSAP256PrivateKey`] is `ECDSAPrivateKey<P256, SHA256>`, and
//!   so on); for ECC CDH the NIST and Brainpool curves. Deterministic ECDSA, verification and
//!   agreement draw nothing, and are used on those key types through `bouncycastle-ec` directly.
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
//! * `KeyPairGenerator::generate` on the ECDSA and ECC CDH key types, and
//!   `SigningKey::create_signer` and `OneShotSigningKey::sign` on the ECDSA ones, take any
//!   `&mut dyn RNG`. [`ApprovedECDSAKey`] and [`ApprovedECCDHKey`] have `KeyPairGenerator` as a
//!   supertrait, so `generate` sits beside `generate_approved`.
//! * `HMACKey::from_key_material_allow_weak` builds an HMAC key under 112 bits.
//! * The `hazmat` modules of the family crates, such as `bouncycastle_digest::hmac::hazmat`'s
//!   `inner_state` and `finish_out`, and the curve arithmetic of `bouncycastle_ec::hazmat`.
//! * [`ApprovedDRBG`] restricts the type of the DRBG, not how it was seeded: a Hash_DRBG the
//!   caller instantiated through `bouncycastle_rng::hazmat::NewUninitialized` from a seed of its
//!   own choosing passes.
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
//! self-test as it is outside it.
//!
//! # Self-test errors
//!
//! Besides the errors each function lists, every function here returns `SelfTestNotPassed`
//! (`SignatureError::SelfTestNotPassed`, `KeyAgreementError::SelfTestNotPassed`) if its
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

use bouncycastle_core::errors::{KeyAgreementError, SignatureError};
use bouncycastle_core::signature_key::{OneShotSigningKey, SigningKey};
use bouncycastle_core::traits::{CollisionResistantHash, KeyPairGenerator, RNG};
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::{
    ECDSA, ECDSACurve, ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey, ECDSASigner,
};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};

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
pub use bouncycastle_digest::x963kdf::{
    X963KDF_SHA224, X963KDF_SHA256, X963KDF_SHA384, X963KDF_SHA512,
};
pub use bouncycastle_rng::{HashDRBG_SHA256, HashDRBG_SHA512};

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

/// The seal: only this module can implement [`ApprovedDRBG`], [`ApprovedECDSAKey`] and
/// [`ApprovedECCDHKey`].
mod sealed {
    pub trait Sealed {}
}

/// An approved random bit generator: an SP 800-90A Hash_DRBG. Sealed; implemented only for
/// [`HashDRBG_SHA256`] and [`HashDRBG_SHA512`].
pub trait ApprovedDRBG: RNG + sealed::Sealed {}

impl sealed::Sealed for HashDRBG_SHA256 {}
impl ApprovedDRBG for HashDRBG_SHA256 {}
impl sealed::Sealed for HashDRBG_SHA512 {}
impl ApprovedDRBG for HashDRBG_SHA512 {}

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
/// As `create_signer`: [`SignatureError::RNGError`] if `drbg` fails. Also the
/// [self-test errors](self#self-test-errors).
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
