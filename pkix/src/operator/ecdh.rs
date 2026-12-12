//! The key agreement recipient's key wrapper over ephemeral-static ECDH (RFC 5753 Section
//! 3.1): [`ECDHKeyWrapper`] generates an ephemeral key on the recipient's curve, derives
//! the key-encryption key with the X9.63 KDF (SEC 1 Section 3.6.1) over
//! `ECC-CMS-SharedInfo` and wraps the content-encryption key under it with the AES key
//! wrap. The recipient's side is
//! [`KeyAgreeRecipientKeyUnwrapper`](crate::operator::key_agree::KeyAgreeRecipientKeyUnwrapper)
//! over an ECC CDH private key, which is a [`KeyAgreePrivateKey`] here.
//!
//! The curves are the seven with a `namedCurve` identifier, all of cofactor 1, on which
//! the standard and the cofactor Diffie-Hellman primitives are one function: the wrapper
//! writes the `stdDH` schemes and the unwrapper takes both. The KDF's hashes are SHA-224
//! to SHA-512; the `sha1kdf` schemes are not supported.

use core::marker::PhantomData;

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey, RNG};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};

use crate::PKIXError;
use crate::asn1::{Any, Error, ErrorKind, OID};
use crate::operator::aes::{AESAlgorithm, AESKeyLen};
use crate::operator::key_agree::{
    KeyAgreeHash, KeyAgreeKDF, KeyAgreePrivateKey, SHARED_INFO_CAPACITY, WRAP_ID_CAPACITY,
    aes_key_wrap, shared_info, wrap_identifier,
};
use crate::operator::oid;
use crate::operator::{KeyAgreeKeyWrapper, KeyWrapper};
use crate::x509::algorithms::NamedCurve;
use crate::x509::oid::ID_EC_PUBLIC_KEY;
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

#[cfg(doc)]
use crate::operator::key_agree::MAX_UKM_LEN;

/// The longest uncompressed point, P-521's.
const MAX_POINT_LEN: usize = 133;

mod sealed {
    pub trait Sealed {}
}

/// The key's algorithm is `id-ecPublicKey` with `C` as the `namedCurve`, and the originator
/// a SEC 1 point on it.
impl<C, const Z_LEN: usize, const PK_LEN: usize> KeyAgreePrivateKey for ECCDHPrivateKey<C>
where
    C: NamedCurve + Curve<FeBytes = [u8; Z_LEN], PkUncompressed = [u8; PK_LEN]>,
{
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier {
            algorithm: ID_EC_PUBLIC_KEY,
            parameters: Some(AlgorithmParameters::OID(C::OID)),
        }
    }

    fn derive_kek_out(
        &self,
        originator: &[u8],
        kdf: &KeyAgreeKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        let originator = <ECCDHPublicKey<C> as PublicKey<PK_LEN>>::from_bytes(originator)?;
        let z = AgreementKey::<RawSharedSecret, Z_LEN>::agree(self, &originator, RawSharedSecret)?;
        kdf.derive_out(&z, kek)
    }
}

/// A hash the X9.63 KDF runs over that RFC 5753 Section 7.1.4 has schemes for.
#[allow(non_camel_case_types)]
pub trait ECDH_KDFHash: sealed::Sealed {
    /// The hash.
    const HASH: KeyAgreeHash;
    /// `dhSinglePass-stdDH-sha*kdf-scheme`.
    const STD_DH: OID<'static>;
    /// `dhSinglePass-cofactorDH-sha*kdf-scheme`.
    const COFACTOR_DH: OID<'static>;
}

impl sealed::Sealed for SHA224 {}
impl ECDH_KDFHash for SHA224 {
    const HASH: KeyAgreeHash = KeyAgreeHash::SHA224;
    const STD_DH: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA224KDF_SCHEME;
    const COFACTOR_DH: OID<'static> = oid::DH_SINGLE_PASS_COFACTOR_DH_SHA224KDF_SCHEME;
}

impl sealed::Sealed for SHA256 {}
impl ECDH_KDFHash for SHA256 {
    const HASH: KeyAgreeHash = KeyAgreeHash::SHA256;
    const STD_DH: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME;
    const COFACTOR_DH: OID<'static> = oid::DH_SINGLE_PASS_COFACTOR_DH_SHA256KDF_SCHEME;
}

impl sealed::Sealed for SHA384 {}
impl ECDH_KDFHash for SHA384 {
    const HASH: KeyAgreeHash = KeyAgreeHash::SHA384;
    const STD_DH: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA384KDF_SCHEME;
    const COFACTOR_DH: OID<'static> = oid::DH_SINGLE_PASS_COFACTOR_DH_SHA384KDF_SCHEME;
}

impl sealed::Sealed for SHA512 {}
impl ECDH_KDFHash for SHA512 {
    const HASH: KeyAgreeHash = KeyAgreeHash::SHA512;
    const STD_DH: OID<'static> = oid::DH_SINGLE_PASS_STD_DH_SHA512KDF_SCHEME;
    const COFACTOR_DH: OID<'static> = oid::DH_SINGLE_PASS_COFACTOR_DH_SHA512KDF_SCHEME;
}

/// A [`KeyAgreeKeyWrapper`] to one recipient's public key on `C`: ephemeral-static ECDH,
/// the X9.63 KDF over `H` and the AES key wrap under a `KEK_LEN`-octet key, as
/// `dhSinglePass-stdDH-sha*kdf-scheme`. The ephemeral key is generated when the wrapper is
/// made, and is for the one recipient.
pub struct ECDHKeyWrapper<'u, C: Curve, H, const KEK_LEN: usize> {
    ephemeral: ECCDHPrivateKey<C>,
    recipient: ECCDHPublicKey<C>,
    point: [u8; MAX_POINT_LEN],
    point_len: usize,
    wrap: [u8; WRAP_ID_CAPACITY],
    wrap_len: usize,
    ukm: Option<&'u [u8]>,
    _hash: PhantomData<H>,
}

impl<C, H, const KEK_LEN: usize, const PK_LEN: usize> ECDHKeyWrapper<'static, C, H, KEK_LEN>
where
    C: NamedCurve + Curve<PkUncompressed = [u8; PK_LEN]>,
    H: ECDH_KDFHash,
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    /// A wrapper to `recipient`, with an ephemeral key from `rng` and no user keying
    /// material.
    ///
    /// # Errors
    /// [`PKIXError::KeyAgreement`] if the key cannot be generated.
    pub fn new(recipient: &ECCDHPublicKey<C>, rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        let (public, ephemeral) = ECCDHPrivateKey::<C>::generate(rng)?;
        let too_small = |required| Error::new(ErrorKind::InsufficientSize { required }, 0);
        let mut point = [0u8; MAX_POINT_LEN];
        let encoded: [u8; PK_LEN] = public.encode();
        point.get_mut(..PK_LEN).ok_or(too_small(PK_LEN))?.copy_from_slice(&encoded);
        let (wrap, wrap_len) = wrap_identifier::<KEK_LEN>()?;
        Ok(ECDHKeyWrapper {
            ephemeral,
            recipient: *recipient,
            point,
            point_len: PK_LEN,
            wrap,
            wrap_len,
            ukm: None,
            _hash: PhantomData,
        })
    }
}

impl<C: Curve, H, const KEK_LEN: usize> ECDHKeyWrapper<'_, C, H, KEK_LEN> {
    /// The wrapper with `ukm`, at most [`MAX_UKM_LEN`] octets, as the user keying material:
    /// "message originators SHOULD include the ukm" (RFC 5753 Section 3.1.1).
    pub fn with_ukm(self, ukm: &[u8]) -> ECDHKeyWrapper<'_, C, H, KEK_LEN> {
        ECDHKeyWrapper {
            ephemeral: self.ephemeral,
            recipient: self.recipient,
            point: self.point,
            point_len: self.point_len,
            wrap: self.wrap,
            wrap_len: self.wrap_len,
            ukm: Some(ukm),
            _hash: PhantomData,
        }
    }
}

impl<C, H, const KEK_LEN: usize, const Z_LEN: usize> KeyAgreeKeyWrapper
    for ECDHKeyWrapper<'_, C, H, KEK_LEN>
where
    C: NamedCurve + Curve<FeBytes = [u8; Z_LEN]>,
    H: ECDH_KDFHash,
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    /// `id-ecPublicKey` without parameters: "Implementations SHOULD generate absent
    /// parameters for the id-ecPublicKey object identifier in the KeyAgreeRecipientInfo
    /// originator field" (RFC 5753 Section 7.1.2).
    fn originator_algorithm(&self) -> AlgorithmIdentifier<'_> {
        AlgorithmIdentifier::new(ID_EC_PUBLIC_KEY)
    }

    fn originator_public_key(&self) -> &[u8] {
        self.point.get(..self.point_len).unwrap_or(&[])
    }

    fn ukm(&self) -> Option<&[u8]> {
        self.ukm
    }

    fn key_encryption_algorithm(&self) -> AlgorithmIdentifier<'_> {
        let der = self.wrap.get(..self.wrap_len).unwrap_or(&[]);
        // `der` is the one value `new` encoded, so this is always `Some`.
        let parameters = Any::from_der(der).ok().map(AlgorithmParameters::Unknown);
        AlgorithmIdentifier { algorithm: H::STD_DH, parameters }
    }

    fn wrapped_len(&self, key_len: usize) -> usize {
        // RFC 3394: the wrapped key is one semiblock longer.
        key_len + 8
    }

    fn wrap_out(&self, key: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        let mut encoded = [0u8; SHARED_INFO_CAPACITY];
        let shared_info = shared_info(KEK_LEN, self.ukm, &mut encoded)?;
        let z = AgreementKey::<RawSharedSecret, Z_LEN>::agree(
            &self.ephemeral, &self.recipient, RawSharedSecret,
        )?;
        let mut kek = KeyMaterial::<KEK_LEN>::new();
        KeyAgreeKDF::X963 { hash: H::HASH, shared_info }.derive_out(&z, &mut kek)?;
        aes_key_wrap(kek)?.wrap_out(key, out)
    }
}
