//! The key agreement recipient's key wrapper over ephemeral-static X25519 and X448 (RFC
//! 8418): [`XDHKeyWrapper`] generates an ephemeral key, derives the key-encryption key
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

use crate::PKIXError;
use crate::asn1::{Any, Error, ErrorKind, OID};
use crate::operator::aes::{AESAlgorithm, AESKeyLen};
use crate::operator::key_agree::{
    KeyAgreeHash, KeyAgreeKDF, KeyAgreePrivateKey, SHARED_INFO_CAPACITY, WRAP_ID_CAPACITY,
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
pub trait XDHAlgorithm: sealed::Sealed {
    /// The private key.
    type PrivateKey: KeyAgreePrivateKey;
    /// The public key.
    type PublicKey: Copy;
    /// `id-X25519` or `id-X448` (RFC 8410 Section 3), with "parameters MUST be absent".
    const ALGORITHM: OID<'static>;

    /// A fresh key pair.
    ///
    /// # Errors
    /// [`PKIXError::KeyAgreement`] if `rng` fails.
    fn generate(rng: &mut dyn RNG) -> Result<(Self::PublicKey, Self::PrivateKey), PKIXError>;

    /// The public key's octets, as the BIT STRING of an originator key carries them.
    fn public_key_octets(pk: &Self::PublicKey) -> &[u8];
}

impl sealed::Sealed for X25519 {}
impl XDHAlgorithm for X25519 {
    type PrivateKey = X25519PrivateKey;
    type PublicKey = X25519PublicKey;
    const ALGORITHM: OID<'static> = ID_X25519;

    fn generate(rng: &mut dyn RNG) -> Result<(Self::PublicKey, Self::PrivateKey), PKIXError> {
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
        kdf: &KeyAgreeKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        let originator = X25519PublicKey::from_bytes(originator)?;
        let k: KeyMaterial<32> = self.agree(&originator, RawSharedSecret)?;
        kdf.derive_out(&k, kek)
    }
}

impl sealed::Sealed for X448 {}
impl XDHAlgorithm for X448 {
    type PrivateKey = X448PrivateKey;
    type PublicKey = X448PublicKey;
    const ALGORITHM: OID<'static> = ID_X448;

    fn generate(rng: &mut dyn RNG) -> Result<(Self::PublicKey, Self::PrivateKey), PKIXError> {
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
        kdf: &KeyAgreeKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        let originator = X448PublicKey::from_bytes(originator)?;
        let k: KeyMaterial<56> = self.agree(&originator, RawSharedSecret)?;
        kdf.derive_out(&k, kek)
    }
}

/// A hash RFC 8418 Section 7 has key agreement schemes for.
pub trait XDHHash: sealed::Sealed {
    /// The hash.
    const HASH: KeyAgreeHash;
    /// `dhSinglePass-stdDH-sha*kdf-scheme`.
    const X963_SCHEME: OID<'static>;
    /// `dhSinglePass-stdDH-hkdf-sha*-scheme`.
    const HKDF_SCHEME: OID<'static>;
}

impl sealed::Sealed for SHA256 {}
impl XDHHash for SHA256 {
    const HASH: KeyAgreeHash = KeyAgreeHash::SHA256;
    const X963_SCHEME: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME;
    const HKDF_SCHEME: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME;
}

impl sealed::Sealed for SHA384 {}
impl XDHHash for SHA384 {
    const HASH: KeyAgreeHash = KeyAgreeHash::SHA384;
    const X963_SCHEME: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA384KDF_SCHEME;
    const HKDF_SCHEME: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA384_SCHEME;
}

impl sealed::Sealed for SHA512 {}
impl XDHHash for SHA512 {
    const HASH: KeyAgreeHash = KeyAgreeHash::SHA512;
    const X963_SCHEME: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA512KDF_SCHEME;
    const HKDF_SCHEME: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA512_SCHEME;
}

/// A key derivation of RFC 8418 Section 2: [`XDH_X963`] or [`XDH_HKDF`] over an [`XDHHash`].
#[allow(non_camel_case_types)]
pub trait XDH_KDF: sealed::Sealed {
    /// The key agreement scheme that names this derivation.
    const SCHEME: OID<'static>;

    /// The derivation over a message's user keying material and `ECC-CMS-SharedInfo`.
    fn kdf<'a>(ukm: Option<&'a [u8]>, shared_info: &'a [u8]) -> KeyAgreeKDF<'a>;
}

/// The X9.63 KDF over `H` (RFC 8418 Section 2.1): `KM(i) = Hash(K || INT32(counter=i) ||
/// DER(ECC-CMS-SharedInfo))`. The user keying material is in the SharedInfo only.
#[allow(non_camel_case_types)]
pub struct XDH_X963<H>(PhantomData<H>);

impl<H> sealed::Sealed for XDH_X963<H> {}
impl<H: XDHHash> XDH_KDF for XDH_X963<H> {
    const SCHEME: OID<'static> = H::X963_SCHEME;

    fn kdf<'a>(_ukm: Option<&'a [u8]>, shared_info: &'a [u8]) -> KeyAgreeKDF<'a> {
        KeyAgreeKDF::X963 { hash: H::HASH, shared_info }
    }
}

/// HKDF over `H` (RFC 8418 Section 2.2): `PRK = HKDF-Extract(salt, K)`, `KEK =
/// HKDF-Expand(PRK, DER(ECC-CMS-SharedInfo), SizeInOctets(KEK))`, where "If the ukm is
/// present, the ukm is also used as the HKDF salt".
#[allow(non_camel_case_types)]
pub struct XDH_HKDF<H>(PhantomData<H>);

impl<H> sealed::Sealed for XDH_HKDF<H> {}
impl<H: XDHHash> XDH_KDF for XDH_HKDF<H> {
    const SCHEME: OID<'static> = H::HKDF_SCHEME;

    fn kdf<'a>(ukm: Option<&'a [u8]>, shared_info: &'a [u8]) -> KeyAgreeKDF<'a> {
        KeyAgreeKDF::HKDF { hash: H::HASH, salt: ukm, info: shared_info }
    }
}

/// A [`KeyAgreeKeyWrapper`] to one recipient's X25519 or X448 public key (`A`), with the
/// derivation `D`, [`XDH_X963<H>`](XDH_X963) or [`XDH_HKDF<H>`](XDH_HKDF), and the AES key wrap under a
/// `KEK_LEN`-octet key. An ephemeral key is generated for each key wrapped: "The ephemeral
/// key pair MUST be used for a single CMS-protected content type, and then it MUST be
/// discarded" (RFC 8418 Section 2).
pub struct XDHKeyWrapper<'u, A: XDHAlgorithm, D, const KEK_LEN: usize> {
    recipient: A::PublicKey,
    wrap: [u8; WRAP_ID_CAPACITY],
    wrap_len: usize,
    ukm: Option<&'u [u8]>,
    _kdf: PhantomData<D>,
}

/// [`XDHKeyWrapper`] with the AES key wrap under an AES-128 key.
#[allow(non_camel_case_types)]
pub type XDH_AES128KeyWrapper<'u, A, D> = XDHKeyWrapper<'u, A, D, 16>;
/// [`XDHKeyWrapper`] with the AES key wrap under an AES-256 key.
#[allow(non_camel_case_types)]
pub type XDH_AES256KeyWrapper<'u, A, D> = XDHKeyWrapper<'u, A, D, 32>;

impl<A: XDHAlgorithm, D: XDH_KDF, const KEK_LEN: usize> XDHKeyWrapper<'static, A, D, KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    /// A wrapper to `recipient`, with no user keying material.
    pub fn new(recipient: &A::PublicKey) -> Self {
        let (wrap, wrap_len) = wrap_identifier::<KEK_LEN>();
        XDHKeyWrapper { recipient: *recipient, wrap, wrap_len, ukm: None, _kdf: PhantomData }
    }
}

impl<A: XDHAlgorithm, D, const KEK_LEN: usize> XDHKeyWrapper<'_, A, D, KEK_LEN> {
    /// The wrapper with `ukm`, at most [`MAX_UKM_LEN`] octets, as the user keying material,
    /// which "MUST be selected in a manner that provides, with very high probability, a
    /// unique value" (RFC 8418 Section 2).
    pub fn with_ukm(self, ukm: &[u8]) -> XDHKeyWrapper<'_, A, D, KEK_LEN> {
        XDHKeyWrapper {
            recipient: self.recipient,
            wrap: self.wrap,
            wrap_len: self.wrap_len,
            ukm: Some(ukm),
            _kdf: PhantomData,
        }
    }
}

impl<A: XDHAlgorithm, D: XDH_KDF, const KEK_LEN: usize> KeyAgreeKeyWrapper
    for XDHKeyWrapper<'_, A, D, KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    fn originator_algorithm(&self) -> AlgorithmIdentifier<'_> {
        AlgorithmIdentifier::new(A::ALGORITHM)
    }

    fn originator_public_key_len(&self) -> usize {
        A::public_key_octets(&self.recipient).len()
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

    fn wrap_out(
        &self,
        rng: &mut dyn RNG,
        key: &[u8],
        originator: &mut [u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), PKIXError> {
        originator.fill(0);
        out.fill(0);
        let recipient = A::public_key_octets(&self.recipient);
        let required = recipient.len();
        let slot = originator
            .get_mut(..required)
            .ok_or(Error::new(ErrorKind::InsufficientSize { required }, 0))?;
        let mut encoded = [0u8; SHARED_INFO_CAPACITY];
        let info = shared_info(KEK_LEN, self.ukm, &mut encoded)?;
        let (public, ephemeral) = A::generate(rng)?;
        let mut kek = KeyMaterial::<KEK_LEN>::new();
        // The sender's ephemeral key against the recipient's static one is the agreement
        // the recipient runs the other way round.
        ephemeral.derive_kek_out(recipient, &D::kdf(self.ukm, info), &mut kek)?;
        let wrapped_len = aes_key_wrap(kek)?.wrap_out(rng, key, out)?;
        slot.copy_from_slice(A::public_key_octets(&public));
        Ok((required, wrapped_len))
    }
}
