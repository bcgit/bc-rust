//! The key agreement recipient's key wrapper over ephemeral-static X25519 and X448 (RFC
//! 8418): [`XdhKeyWrapper`] generates an ephemeral key, derives the key-encryption key
//! from the shared secret and `ECC-CMS-SharedInfo` with the X9.63 KDF (Section 2.1) or
//! HKDF (Section 2.2), and wraps the content-encryption key under it with the AES key
//! wrap. The recipient's side is
//! [`KeyAgreeRecipientKeyUnwrapper`](crate::operator::key_agree::KeyAgreeRecipientKeyUnwrapper) over an X25519 or X448
//! private key, which are [`KeyAgreePrivateKey`]s here.
//!
//! The hashes are the three RFC 8418 Section 7 has schemes for: SHA-256, SHA-384 and
//! SHA-512.

use core::marker::PhantomData;

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey, RNG};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_ec::x448::{X448, X448PrivateKey, X448PublicKey};
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey, X25519PublicKey};

use crate::PkixError;
use crate::asn1::{Any, Oid};
use crate::operator::aes::{Aes, AesKeyLen};
use crate::operator::key_agree::{
    KeyAgreeHash, KeyAgreeKdf, KeyAgreePrivateKey, SHARED_INFO_CAPACITY, WRAP_ID_CAPACITY,
    aes_key_wrap, shared_info, wrap_identifier,
};
use crate::operator::oid;
use crate::operator::{KeyAgreeKeyWrapper, KeyWrapper};
use crate::x509::oid::{ID_X448, ID_X25519};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

#[cfg(doc)]
use crate::operator::key_agree::MAX_UKM_LEN;

mod sealed {
    pub trait Sealed {}
}

/// X25519 or X448, as a key agreement CMS names by its public key's identifier.
pub trait Xdh: sealed::Sealed {
    /// The private key.
    type PrivateKey: KeyAgreePrivateKey;
    /// The public key.
    type PublicKey: Copy;
    /// `id-X25519` or `id-X448` (RFC 8410 Section 3), with "parameters MUST be absent".
    const ALGORITHM: Oid<'static>;

    /// A fresh key pair.
    ///
    /// # Errors
    /// [`PkixError::KeyAgreement`] if `rng` fails.
    fn generate(rng: &mut dyn RNG) -> Result<(Self::PublicKey, Self::PrivateKey), PkixError>;

    /// The public key's octets, as the BIT STRING of an originator key carries them.
    fn public_key_octets(pk: &Self::PublicKey) -> &[u8];
}

impl sealed::Sealed for X25519 {}
impl Xdh for X25519 {
    type PrivateKey = X25519PrivateKey;
    type PublicKey = X25519PublicKey;
    const ALGORITHM: Oid<'static> = ID_X25519;

    fn generate(rng: &mut dyn RNG) -> Result<(Self::PublicKey, Self::PrivateKey), PkixError> {
        Ok(X25519PrivateKey::generate(rng)?)
    }

    fn public_key_octets(pk: &Self::PublicKey) -> &[u8] {
        pk.as_bytes()
    }
}

/// The key's algorithm is `id-X25519`, and the originator its 32 octets. A shared secret
/// that is all zero is refused: "Conforming implementations MUST check whether the
/// computed Diffie-Hellman shared secret is the all-zero value, and abort if so" (RFC 8418
/// Section 2).
impl KeyAgreePrivateKey for X25519PrivateKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(ID_X25519)
    }

    fn derive_kek_out(
        &self,
        originator: &[u8],
        kdf: &KeyAgreeKdf<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PkixError> {
        let originator = X25519PublicKey::from_bytes(originator)?;
        let k: KeyMaterial<32> = self.agree(&originator, RawSharedSecret)?;
        kdf.derive_out(&k, kek)
    }
}

impl sealed::Sealed for X448 {}
impl Xdh for X448 {
    type PrivateKey = X448PrivateKey;
    type PublicKey = X448PublicKey;
    const ALGORITHM: Oid<'static> = ID_X448;

    fn generate(rng: &mut dyn RNG) -> Result<(Self::PublicKey, Self::PrivateKey), PkixError> {
        Ok(X448PrivateKey::generate(rng)?)
    }

    fn public_key_octets(pk: &Self::PublicKey) -> &[u8] {
        pk.as_bytes()
    }
}

/// The key's algorithm is `id-X448`, and the originator its 56 octets; an all-zero shared
/// secret is refused, as for X25519.
impl KeyAgreePrivateKey for X448PrivateKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(ID_X448)
    }

    fn derive_kek_out(
        &self,
        originator: &[u8],
        kdf: &KeyAgreeKdf<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PkixError> {
        let originator = X448PublicKey::from_bytes(originator)?;
        let k: KeyMaterial<56> = self.agree(&originator, RawSharedSecret)?;
        kdf.derive_out(&k, kek)
    }
}

/// A hash RFC 8418 Section 7 has key agreement schemes for.
pub trait XdhHash: sealed::Sealed {
    /// The hash.
    const HASH: KeyAgreeHash;
    /// `dhSinglePass-stdDH-sha*kdf-scheme`.
    const X963_SCHEME: Oid<'static>;
    /// `dhSinglePass-stdDH-hkdf-sha*-scheme`.
    const HKDF_SCHEME: Oid<'static>;
}

impl sealed::Sealed for SHA256 {}
impl XdhHash for SHA256 {
    const HASH: KeyAgreeHash = KeyAgreeHash::Sha256;
    const X963_SCHEME: Oid<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME;
    const HKDF_SCHEME: Oid<'static> = oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME;
}

impl sealed::Sealed for SHA384 {}
impl XdhHash for SHA384 {
    const HASH: KeyAgreeHash = KeyAgreeHash::Sha384;
    const X963_SCHEME: Oid<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA384KDF_SCHEME;
    const HKDF_SCHEME: Oid<'static> = oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA384_SCHEME;
}

impl sealed::Sealed for SHA512 {}
impl XdhHash for SHA512 {
    const HASH: KeyAgreeHash = KeyAgreeHash::Sha512;
    const X963_SCHEME: Oid<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA512KDF_SCHEME;
    const HKDF_SCHEME: Oid<'static> = oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA512_SCHEME;
}

/// A key derivation of RFC 8418 Section 2: [`X963`] or [`Hkdf`] over an [`XdhHash`].
pub trait XdhKdf: sealed::Sealed {
    /// The key agreement scheme that names this derivation.
    const SCHEME: Oid<'static>;

    /// The derivation over a message's user keying material and `ECC-CMS-SharedInfo`.
    fn kdf<'a>(ukm: Option<&'a [u8]>, shared_info: &'a [u8]) -> KeyAgreeKdf<'a>;
}

/// The X9.63 KDF over `H` (RFC 8418 Section 2.1): `KM(i) = Hash(K || INT32(counter=i) ||
/// DER(ECC-CMS-SharedInfo))`. The user keying material is in the SharedInfo only.
pub struct X963<H>(PhantomData<H>);

impl<H> sealed::Sealed for X963<H> {}
impl<H: XdhHash> XdhKdf for X963<H> {
    const SCHEME: Oid<'static> = H::X963_SCHEME;

    fn kdf<'a>(_ukm: Option<&'a [u8]>, shared_info: &'a [u8]) -> KeyAgreeKdf<'a> {
        KeyAgreeKdf::X963 { hash: H::HASH, shared_info }
    }
}

/// HKDF over `H` (RFC 8418 Section 2.2): `PRK = HKDF-Extract(salt, K)`, `KEK =
/// HKDF-Expand(PRK, DER(ECC-CMS-SharedInfo), SizeInOctets(KEK))`, where "If the ukm is
/// present, the ukm is also used as the HKDF salt".
pub struct Hkdf<H>(PhantomData<H>);

impl<H> sealed::Sealed for Hkdf<H> {}
impl<H: XdhHash> XdhKdf for Hkdf<H> {
    const SCHEME: Oid<'static> = H::HKDF_SCHEME;

    fn kdf<'a>(ukm: Option<&'a [u8]>, shared_info: &'a [u8]) -> KeyAgreeKdf<'a> {
        KeyAgreeKdf::Hkdf { hash: H::HASH, salt: ukm, info: shared_info }
    }
}

/// A [`KeyAgreeKeyWrapper`] to one recipient's X25519 or X448 public key (`A`), with the
/// derivation `D`, [`X963<H>`](X963) or [`Hkdf<H>`](Hkdf), and the AES key wrap under a
/// `KEK_LEN`-octet key. The ephemeral key is generated when the wrapper is made, and is for
/// the one recipient: "The ephemeral key pair MUST be used for a single CMS-protected
/// content type, and then it MUST be discarded" (RFC 8418 Section 2).
pub struct XdhKeyWrapper<'u, A: Xdh, D, const KEK_LEN: usize> {
    ephemeral: A::PrivateKey,
    public: A::PublicKey,
    recipient: A::PublicKey,
    wrap: [u8; WRAP_ID_CAPACITY],
    wrap_len: usize,
    ukm: Option<&'u [u8]>,
    _kdf: PhantomData<D>,
}

impl<A: Xdh, D: XdhKdf, const KEK_LEN: usize> XdhKeyWrapper<'static, A, D, KEK_LEN>
where
    Aes<KEK_LEN>: AesKeyLen<KEK_LEN>,
{
    /// A wrapper to `recipient`, with an ephemeral key from `rng` and no user keying
    /// material.
    ///
    /// # Errors
    /// [`PkixError::KeyAgreement`] if the key cannot be generated.
    pub fn new(recipient: &A::PublicKey, rng: &mut dyn RNG) -> Result<Self, PkixError> {
        let (public, ephemeral) = A::generate(rng)?;
        let (wrap, wrap_len) = wrap_identifier::<KEK_LEN>()?;
        Ok(XdhKeyWrapper {
            ephemeral,
            public,
            recipient: *recipient,
            wrap,
            wrap_len,
            ukm: None,
            _kdf: PhantomData,
        })
    }
}

impl<A: Xdh, D, const KEK_LEN: usize> XdhKeyWrapper<'_, A, D, KEK_LEN> {
    /// The wrapper with `ukm`, at most [`MAX_UKM_LEN`] octets, as the user keying material,
    /// which "MUST be selected in a manner that provides, with very high probability, a
    /// unique value" (RFC 8418 Section 2).
    pub fn with_ukm(self, ukm: &[u8]) -> XdhKeyWrapper<'_, A, D, KEK_LEN> {
        XdhKeyWrapper {
            ephemeral: self.ephemeral,
            public: self.public,
            recipient: self.recipient,
            wrap: self.wrap,
            wrap_len: self.wrap_len,
            ukm: Some(ukm),
            _kdf: PhantomData,
        }
    }
}

impl<A: Xdh, D: XdhKdf, const KEK_LEN: usize> KeyAgreeKeyWrapper
    for XdhKeyWrapper<'_, A, D, KEK_LEN>
where
    Aes<KEK_LEN>: AesKeyLen<KEK_LEN>,
{
    fn originator_algorithm(&self) -> AlgorithmIdentifier<'_> {
        AlgorithmIdentifier::new(A::ALGORITHM)
    }

    fn originator_public_key(&self) -> &[u8] {
        A::public_key_octets(&self.public)
    }

    fn ukm(&self) -> Option<&[u8]> {
        self.ukm
    }

    fn key_encryption_algorithm(&self) -> AlgorithmIdentifier<'_> {
        let der = self.wrap.get(..self.wrap_len).unwrap_or(&[]);
        // `der` is the one value `new` encoded, so this is always `Some`.
        let parameters = Any::from_der(der).ok().map(AlgorithmParameters::Unknown);
        AlgorithmIdentifier { algorithm: D::SCHEME, parameters }
    }

    fn wrapped_len(&self, key_len: usize) -> usize {
        // RFC 3394: the wrapped key is one semiblock longer.
        key_len + 8
    }

    fn wrap_out(&self, key: &[u8], out: &mut [u8]) -> Result<usize, PkixError> {
        let mut encoded = [0u8; SHARED_INFO_CAPACITY];
        let info = shared_info(KEK_LEN, self.ukm, &mut encoded)?;
        let mut kek = KeyMaterial::<KEK_LEN>::new();
        // The sender's ephemeral key against the recipient's static one is the agreement
        // the recipient runs the other way round.
        let recipient = A::public_key_octets(&self.recipient);
        self.ephemeral.derive_kek_out(recipient, &D::kdf(self.ukm, info), &mut kek)?;
        aes_key_wrap(kek)?.wrap_out(key, out)
    }
}
