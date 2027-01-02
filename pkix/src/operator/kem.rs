//! The KEM recipient's key wrapper and unwrapper (RFC 9629) over a KEM key, HKDF and the
//! AES key wrap: [`KEM_AESKeyWrapper`] encapsulates to a [`KEMPublicKey`], derives the
//! key-encryption key from the shared secret and wraps the content-encryption key under
//! it; [`KEM_AESKeyUnwrapper`] has a [`KEMPrivateKey`] decapsulate and derive that key, and
//! unwraps under it, with the derivation and key wrap the message names, of those its
//! [`KEMUnwrapPolicy`] accepts.
//!
//! The two key traits are implemented for ML-KEM-512, -768 and -1024 (RFC 9936) under the
//! `mlkem` feature; a KEM key held in a device implements [`KEMPrivateKey`] itself, and is
//! handed the derivation as a [`KEMKDF`], every parameter readable. RFC
//! 9936 Section 2.1 requires HKDF with SHA-256, AES-Wrap-128 with ML-KEM-512 and
//! AES-Wrap-256 with ML-KEM-768 and -1024; the types here do not hold a caller to that
//! pairing.

use core::marker::PhantomData;

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::hkdf::{HKDF, HKDFParams};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};

use crate::PKIXError;
use crate::asn1::{Asn1, Error, ErrorKind, OID, OctetString, encode_to_slice};
use crate::operator::aes::{AESAlgorithm, AESKeyLen, AESKeyWrap};
use crate::operator::oid;
use crate::operator::{
    KEMEncryptedKey, KEMKeyUnwrapper, KEMKeyWrapper, KeyUnwrapper, KeyWrapper, check_key,
    check_shared_secret,
};
use crate::x509::AlgorithmIdentifier;

/// The longest user keying material taken into a derivation here.
pub const MAX_UKM_LEN: usize = 256;

/// A public key of a KEM that CMS names by an algorithm identifier.
pub trait KEMPublicKey {
    /// The shared secret.
    type SharedSecret: KeyMaterialTrait;

    /// The KEM's identifier, as `KEMRecipientInfo.kem` carries it.
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// The ciphertext's length.
    fn ciphertext_len(&self) -> usize;

    /// Encapsulates: the ciphertext goes into the front of `ct`, and the shared secret is
    /// returned.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `ct` is shorter than
    /// [`ciphertext_len`](Self::ciphertext_len), and the KEM's own.
    fn encaps_out(&self, rng: &mut dyn RNG, ct: &mut [u8])
    -> Result<Self::SharedSecret, PKIXError>;
}

/// The hash of a KEM recipient's key derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KEMKDFHash {
    /// SHA-256.
    SHA256,
    /// SHA-384.
    SHA384,
    /// SHA-512.
    SHA512,
}

/// How a KEM recipient's key-encryption key comes of the shared secret (RFC 9629 Section
/// 5), with everything the derivation is made from: the length aside, which is the key's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KEMKDF<'a> {
    /// HKDF (RFC 5869) with no salt: `KEK = HKDF-Expand(HKDF-Extract("", ss), info, L)`.
    /// "When used with KEMRecipientInfo, the salt parameter is unused; that is, it is the
    /// zero-length string" (RFC 9936 Section 2.2.1), and so for any KEM: a salt "is carried
    /// as a parameter to the KeyDerivationAlgorithmIdentifier if present" (RFC 9629 Section
    /// 5), and the parameters of an HKDF identifier "SHALL be absent" (RFC 8619 Section 2).
    HKDF {
        /// The hash.
        hash: KEMKDFHash,
        /// The info: the DER of `CMSORIforKEMOtherInfo`, or for the protection of a CMP message
        /// of `KemOtherInfo` (RFC 9810 Section 5.1.3.4).
        info: &'a [u8],
    },
}

fn hkdf_out<H: HKDFParams>(
    shared_secret: &dyn KeyMaterialTrait,
    info: &[u8],
    len: usize,
    kek: &mut dyn KeyMaterialTrait,
) -> Result<(), PKIXError> {
    HKDF::<H>::extract_and_expand_out(&KeyMaterial0::new(), shared_secret, info, len, kek)?;
    Ok(())
}

impl KEMKDF<'_> {
    /// Derives `kek`, at its capacity, from `shared_secret`: what a [`KEMPrivateKey`] in
    /// software does once it has decapsulated. `kek` has the strength the derivation
    /// credits it, at most the shared secret's.
    ///
    /// # Errors
    /// [`PKIXError::KDF`] with
    /// [`KeyMaterialError::ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey)
    /// if `shared_secret` is empty, all zero or typed `Zeroized`, which is no shared
    /// secret: the key-encryption key would be one that anybody can compute.
    /// [`PKIXError::KDF`] too if the derivation refuses its input or the length.
    pub fn derive_out(
        &self,
        shared_secret: &dyn KeyMaterialTrait,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        self.derive_len_out(shared_secret, kek.capacity(), kek)
    }

    /// [`derive_out`](Self::derive_out) for a key of `len` octets, in a `kek` that may hold more.
    pub(crate) fn derive_len_out(
        &self,
        shared_secret: &dyn KeyMaterialTrait,
        len: usize,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        check_shared_secret(shared_secret)?;
        match *self {
            KEMKDF::HKDF { hash, info } => match hash {
                KEMKDFHash::SHA256 => hkdf_out::<SHA256>(shared_secret, info, len, kek),
                KEMKDFHash::SHA384 => hkdf_out::<SHA384>(shared_secret, info, len, kek),
                KEMKDFHash::SHA512 => hkdf_out::<SHA512>(shared_secret, info, len, kek),
            },
        }
    }
}

/// A recipient's private key of a KEM that CMS names by an algorithm identifier, in
/// software or in a device: it decapsulates and derives the key-encryption key, the
/// derivation being the caller's to name and the key's to run. The shared secret does not
/// leave the key. The key derived is a MAC key where the protection of a CMP message
/// (`crate::cmp::KemBasedMacKey`) asks for it.
pub trait KEMPrivateKey {
    /// The KEM's identifier, as `KEMRecipientInfo.kem` carries it.
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// Decapsulates `ct` and derives `kek`, filled to its capacity, from the shared secret
    /// with `kdf`. A key that does not derive with [`KEMKDF::derive_out`] labels `kek`
    /// itself, with no more strength than the derivation credits: the least of the KEM's
    /// and the hash's. `set_bytes_as_type` credits the whole length, so such a key lowers
    /// the label after it.
    ///
    /// A ciphertext of the KEM's length that is not one made for this key is not an error
    /// where the KEM rejects implicitly, as ML-KEM does: `kek` is then another key, and
    /// nothing says so.
    ///
    /// # Errors
    /// [`PKIXError::KEM`] if `ct` is not a ciphertext's length, and the KEM's and the
    /// derivation's own; `kek` is then not to be used. An `Ok` says that `kek` was filled: one
    /// left empty or all zero is refused, and one that holds any other value that is not derived
    /// from the shared secret is not noticed.
    fn derive_kek_out(
        &self,
        ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError>;
}

mod sealed {
    pub trait Sealed {}
}

#[cfg(feature = "mac")]
impl KEMKDFHash {
    /// The hash of the HKDF that `algorithm` names, which has no parameters: "the parameters
    /// component of that type SHALL be absent" (RFC 8619 Section 2).
    pub(crate) fn of_hkdf(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, PKIXError> {
        let hashes = [
            (KEMKDFHash::SHA256, oid::ID_ALG_HKDF_WITH_SHA256),
            (KEMKDFHash::SHA384, oid::ID_ALG_HKDF_WITH_SHA384),
            (KEMKDFHash::SHA512, oid::ID_ALG_HKDF_WITH_SHA512),
        ];
        let named = hashes.into_iter().find(|(_, hkdf)| *hkdf == algorithm.algorithm);
        match named {
            Some((hash, _)) if algorithm.parameters.is_none() => Ok(hash),
            _ => Err(PKIXError::AlgorithmMismatch),
        }
    }
}

/// A hash HKDF has a CMS identifier with (RFC 8619): SHA-256, SHA-384 or SHA-512.
pub trait HKDFHash: HKDFParams + sealed::Sealed {
    /// The hash.
    const HASH: KEMKDFHash;
    /// `id-alg-hkdf-with-sha*`.
    const HKDF: OID<'static>;
}

impl sealed::Sealed for SHA256 {}
impl HKDFHash for SHA256 {
    const HASH: KEMKDFHash = KEMKDFHash::SHA256;
    const HKDF: OID<'static> = oid::ID_ALG_HKDF_WITH_SHA256;
}
impl sealed::Sealed for SHA384 {}
impl HKDFHash for SHA384 {
    const HASH: KEMKDFHash = KEMKDFHash::SHA384;
    const HKDF: OID<'static> = oid::ID_ALG_HKDF_WITH_SHA384;
}
impl sealed::Sealed for SHA512 {}
impl HKDFHash for SHA512 {
    const HASH: KEMKDFHash = KEMKDFHash::SHA512;
    const HKDF: OID<'static> = oid::ID_ALG_HKDF_WITH_SHA512;
}

/// `CMSORIforKEMOtherInfo ::= SEQUENCE { wrap KeyEncryptionAlgorithmIdentifier, kekLength
/// INTEGER (1..65535), ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL }` (RFC 9629 Section
/// 5), whose DER encoding is the KDF's info.
#[derive(Asn1)]
struct CmsOriForKemOtherInfo<'a> {
    wrap: AlgorithmIdentifier<'a>,
    kek_length: u16,
    #[asn1(explicit = 0)]
    ukm: Option<OctetString<'a>>,
}

/// Room for a `CMSORIforKEMOtherInfo` with the longest user keying material.
const OTHER_INFO_CAPACITY: usize = 32 + MAX_UKM_LEN;

/// The DER of the `CMSORIforKEMOtherInfo` for the key wrap `wrap` under a `kek_len`-octet
/// key, with `ukm`, in the front of `encoded`.
fn other_info<'b>(
    wrap: OID<'static>,
    kek_len: u16,
    ukm: Option<&[u8]>,
    encoded: &'b mut [u8; OTHER_INFO_CAPACITY],
) -> Result<&'b [u8], PKIXError> {
    if ukm.is_some_and(|ukm| ukm.len() > MAX_UKM_LEN) {
        return Err(Error::new(ErrorKind::InsufficientSize { required: MAX_UKM_LEN }, 0).into());
    }
    let info = CmsOriForKemOtherInfo {
        wrap: AlgorithmIdentifier::new(wrap),
        kek_length: kek_len,
        ukm: ukm.map(OctetString::new),
    };
    Ok(encode_to_slice(&info, encoded)?)
}

/// The AES key wrap under a derived key-encryption key.
fn aes_key_wrap<const KEK_LEN: usize>(
    kek: &mut KeyMaterial<KEK_LEN>,
) -> Result<AESKeyWrap<KEK_LEN>, PKIXError>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    // RFC 9936 Section 2.1 pairs ML-KEM-768 with AES-Wrap-256, a key longer than the KEM's
    // strength (Table 1: "a 256-bit key is typically used because AES-192 is not as commonly
    // deployed"). The derived key keeps the strength the KDF gave it, and the key wrap takes
    // it at that. Only its type is set, in a window because a key the KDF typed `Unknown`
    // is not otherwise retyped.
    do_hazardous_operations(kek, |kek| kek.set_key_type(KeyType::SymmetricCipherKey))
        .map_err(KDFError::from)?;
    let key_wrap = AESKeyWrap::from_key_material_allow_weak(kek)?;
    // The device that derived the key may have left it unwritten.
    check_key(kek.ref_to_bytes())?;
    Ok(key_wrap)
}

/// The AES key wrap under the key-encryption key of a shared secret: HKDF over `H` with
/// the info RFC 9629 Section 5 gives, and `KEK_LEN` octets of output.
fn key_wrap<H: HKDFHash, const KEK_LEN: usize>(
    shared_secret: &impl KeyMaterialTrait,
    ukm: Option<&[u8]>,
) -> Result<AESKeyWrap<KEK_LEN>, PKIXError>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let wrap = <AESAlgorithm<KEK_LEN> as AESKeyLen<KEK_LEN>>::WRAP;
    let mut encoded = [0u8; OTHER_INFO_CAPACITY];
    let info = other_info(wrap, KEK_LEN as u16, ukm, &mut encoded)?;
    let mut kek = KeyMaterial::<KEK_LEN>::new();
    KEMKDF::HKDF { hash: H::HASH, info }.derive_out(shared_secret, &mut kek)?;
    aes_key_wrap(&mut kek)
}

/// A [`KEMKeyWrapper`] to the KEM public key `K`, with HKDF over `H` and the AES key wrap
/// under a `KEK_LEN`-octet key. Each use encapsulates afresh.
#[allow(non_camel_case_types)]
pub struct KEM_AESKeyWrapper<'k, 'u, K, H, const KEK_LEN: usize> {
    pk: &'k K,
    ukm: Option<&'u [u8]>,
    _hash: PhantomData<H>,
}

/// [`KEM_AESKeyWrapper`] with the AES key wrap under an AES-128 key.
#[allow(non_camel_case_types)]
pub type KEM_AES128KeyWrapper<'k, 'u, K, H> = KEM_AESKeyWrapper<'k, 'u, K, H, 16>;
/// [`KEM_AESKeyWrapper`] with the AES key wrap under an AES-256 key.
#[allow(non_camel_case_types)]
pub type KEM_AES256KeyWrapper<'k, 'u, K, H> = KEM_AESKeyWrapper<'k, 'u, K, H, 32>;

impl<'k, 'u, K, H, const KEK_LEN: usize> KEM_AESKeyWrapper<'k, 'u, K, H, KEK_LEN> {
    /// A wrapper to `pk`, with no user keying material.
    pub fn new(pk: &'k K) -> Self {
        KEM_AESKeyWrapper { pk, ukm: None, _hash: PhantomData }
    }

    /// With `ukm` as the user keying material: it is sent in the recipient information and
    /// goes into the derivation. At most [`MAX_UKM_LEN`] octets; a longer one is refused
    /// when a key is wrapped.
    pub fn with_ukm(mut self, ukm: &'u [u8]) -> Self {
        self.ukm = Some(ukm);
        self
    }
}

impl<K, H, const KEK_LEN: usize> KEMKeyWrapper for KEM_AESKeyWrapper<'_, '_, K, H, KEK_LEN>
where
    K: KEMPublicKey,
    H: HKDFHash,
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.pk.kem_algorithm()
    }

    fn kdf_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(H::HKDF)
    }

    fn wrap_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(<AESAlgorithm<KEK_LEN> as AESKeyLen<KEK_LEN>>::WRAP)
    }

    fn kek_len(&self) -> u16 {
        KEK_LEN as u16
    }

    fn ukm(&self) -> Option<&[u8]> {
        self.ukm
    }

    fn ciphertext_len(&self) -> usize {
        self.pk.ciphertext_len()
    }

    /// RFC 3394: eight octets more than the key.
    fn wrapped_len(&self, key_len: usize) -> usize {
        key_len + 8
    }

    fn wrap_out(
        &self,
        rng: &mut dyn RNG,
        key: &[u8],
        kemct: &mut [u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), PKIXError> {
        kemct.fill(0);
        out.fill(0);
        let shared_secret = self.pk.encaps_out(rng, kemct)?;
        let wrap = key_wrap::<H, KEK_LEN>(&shared_secret, self.ukm)?;
        let required = wrap.wrapped_len(key.len());
        if out.len() < required {
            return Err(Error::new(ErrorKind::InsufficientSize { required }, 0).into());
        }
        Ok((self.pk.ciphertext_len(), wrap.wrap_out(rng, key, out)?))
    }
}

/// Which key derivations and key wraps an [`KEM_AESKeyUnwrapper`] accepts of those it
/// supports. The default accepts them all.
///
/// ```
/// use bouncycastle_pkix::operator::kem::KEMUnwrapPolicy;
/// use bouncycastle_pkix::operator::oid;
///
/// let policy = KEMUnwrapPolicy::new()
///     .kdfs(&[oid::ID_ALG_HKDF_WITH_SHA256, oid::ID_ALG_HKDF_WITH_SHA512])
///     .key_wraps(&[oid::ID_AES256_WRAP]);
/// # let _ = policy;
/// ```
#[derive(Clone, Copy, Debug)]
pub struct KEMUnwrapPolicy<'a> {
    kdfs: Option<&'a [OID<'a>]>,
    key_wraps: Option<&'a [OID<'a>]>,
}

impl<'a> KEMUnwrapPolicy<'a> {
    /// The policy that accepts everything the unwrapper supports.
    pub const fn new() -> Self {
        KEMUnwrapPolicy { kdfs: None, key_wraps: None }
    }

    /// Accepts only the key derivation functions whose identifiers are listed.
    pub const fn kdfs(mut self, accepted: &'a [OID<'a>]) -> Self {
        self.kdfs = Some(accepted);
        self
    }

    /// Accepts only the key-encryption algorithms whose identifiers are listed.
    pub const fn key_wraps(mut self, accepted: &'a [OID<'a>]) -> Self {
        self.key_wraps = Some(accepted);
        self
    }
}

impl Default for KEMUnwrapPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// A [`KEMKeyUnwrapper`] with the KEM private key `K` that takes the key derivation and
/// the key wrap from the recipient information: HKDF with SHA-256, SHA-384 or SHA-512, and
/// the AES key wrap under a 128-, 192- or 256-bit key.
///
/// A recipient information that names another KEM than `K`'s, or a derivation or key wrap
/// that is not one of those, is [`PKIXError::AlgorithmMismatch`]; one the policy does not
/// accept is [`PKIXError::NotAcceptedByPolicy`].
#[allow(non_camel_case_types)]
pub struct KEM_AESKeyUnwrapper<'k, 'p, K: ?Sized> {
    sk: &'k K,
    policy: KEMUnwrapPolicy<'p>,
}

impl<'k, K: ?Sized> KEM_AESKeyUnwrapper<'k, 'static, K> {
    /// An unwrapper with `sk` that accepts every derivation and key wrap it supports.
    pub fn new(sk: &'k K) -> Self {
        KEM_AESKeyUnwrapper { sk, policy: KEMUnwrapPolicy::new() }
    }
}

impl<'k, K: ?Sized> KEM_AESKeyUnwrapper<'k, '_, K> {
    /// The unwrapper limited to what `policy` accepts.
    pub fn with_policy<'p>(self, policy: KEMUnwrapPolicy<'p>) -> KEM_AESKeyUnwrapper<'k, 'p, K> {
        KEM_AESKeyUnwrapper { sk: self.sk, policy }
    }
}

/// The key wrap's length is known, and `encrypted` names it and `kdf`.
fn unwrap_at<K: KEMPrivateKey + ?Sized, const KEK_LEN: usize>(
    sk: &K,
    kdf: &KEMKDF<'_>,
    encrypted: &KEMEncryptedKey<'_>,
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let mut kek = KeyMaterial::<KEK_LEN>::new();
    sk.derive_kek_out(encrypted.kemct, kdf, &mut kek)?;
    aes_key_wrap(&mut kek)?.unwrap_out(encrypted.wrap, encrypted.encrypted_key, out)
}

impl<K: KEMPrivateKey + ?Sized> KEMKeyUnwrapper for KEM_AESKeyUnwrapper<'_, '_, K> {
    fn unwrap_out(
        &self,
        encrypted: &KEMEncryptedKey<'_>,
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        // Nothing stale is left where a key is looked for, whichever way this returns.
        out.fill(0);
        let accepted = |list: Option<&[OID<'_>]>, algorithm: &OID<'_>| {
            list.is_none_or(|list| list.iter().any(|accepted| accepted == algorithm))
        };
        let (kdf, wrap) = (&encrypted.kdf.algorithm, &encrypted.wrap.algorithm);
        if !accepted(self.policy.kdfs, kdf) || !accepted(self.policy.key_wraps, wrap) {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        let (wrap, kek_len) = if *wrap == oid::ID_AES128_WRAP {
            (oid::ID_AES128_WRAP, 16)
        } else if *wrap == oid::ID_AES192_WRAP {
            (oid::ID_AES192_WRAP, 24)
        } else if *wrap == oid::ID_AES256_WRAP {
            (oid::ID_AES256_WRAP, 32)
        } else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let (kdf, hash) = if *kdf == oid::ID_ALG_HKDF_WITH_SHA256 {
            (oid::ID_ALG_HKDF_WITH_SHA256, KEMKDFHash::SHA256)
        } else if *kdf == oid::ID_ALG_HKDF_WITH_SHA384 {
            (oid::ID_ALG_HKDF_WITH_SHA384, KEMKDFHash::SHA384)
        } else if *kdf == oid::ID_ALG_HKDF_WITH_SHA512 {
            (oid::ID_ALG_HKDF_WITH_SHA512, KEMKDFHash::SHA512)
        } else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        // Each of the three identifiers has no parameters (RFC 9936 Appendix A's module, RFC
        // 8619 Section 2, RFC 3565 Section 2.3.2), which the comparison holds them to.
        if *encrypted.kem != self.sk.kem_algorithm()
            || *encrypted.kdf != AlgorithmIdentifier::new(kdf)
            || *encrypted.wrap != AlgorithmIdentifier::new(wrap.clone())
            || encrypted.kek_len != kek_len
        {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let mut encoded = [0u8; OTHER_INFO_CAPACITY];
        let info = other_info(wrap, kek_len, encrypted.ukm, &mut encoded)?;
        let kdf = KEMKDF::HKDF { hash, info };
        match kek_len {
            16 => unwrap_at::<K, 16>(self.sk, &kdf, encrypted, out),
            24 => unwrap_at::<K, 24>(self.sk, &kdf, encrypted, out),
            _ => unwrap_at::<K, 32>(self.sk, &kdf, encrypted, out),
        }
    }
}

#[cfg(feature = "mlkem")]
mod mlkem {
    use bouncycastle_core::errors::KEMError;
    use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
    use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
    use bouncycastle_core::traits::RNG;
    use bouncycastle_pqc::mlkem::{
        MLKEM512_CT_LEN, MLKEM512PrivateKey, MLKEM512PublicKey, MLKEM768_CT_LEN,
        MLKEM768PrivateKey, MLKEM768PublicKey, MLKEM1024_CT_LEN, MLKEM1024PrivateKey,
        MLKEM1024PublicKey,
    };

    use super::{KEMKDF, KEMPrivateKey, KEMPublicKey};
    use crate::PKIXError;
    use crate::asn1::{Error, ErrorKind};
    use crate::x509::{AlgorithmIdentifier, oid};

    /// ML-KEM's shared secret is 32 octets at every parameter set (FIPS 203 Table 3).
    const SS_LEN: usize = 32;

    fn encaps<K: EncapsulatingKey<(), CT_LEN, SS_LEN>, const CT_LEN: usize>(
        pk: &K,
        rng: &mut dyn RNG,
        ct: &mut [u8],
    ) -> Result<KeyMaterial<SS_LEN>, PKIXError> {
        let ct: &mut [u8; CT_LEN] = ct
            .get_mut(..CT_LEN)
            .and_then(|ct| ct.try_into().ok())
            .ok_or(Error::new(ErrorKind::InsufficientSize { required: CT_LEN }, 0))?;
        let mut shared_secret = KeyMaterial::new();
        pk.encaps_out(rng, (), ct, &mut shared_secret)?;
        Ok(shared_secret)
    }

    fn derive_kek_out<K: DecapsulatingKey<(), CT_LEN, SS_LEN>, const CT_LEN: usize>(
        sk: &K,
        ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        let ct: &[u8; CT_LEN] = ct
            .try_into()
            .map_err(|_| KEMError::DecodingError("not a ciphertext of this parameter set"))?;
        let mut shared_secret = KeyMaterial::<SS_LEN>::new();
        sk.decaps_out(ct, (), &mut shared_secret)?;
        kdf.derive_out(&shared_secret, kek)
    }

    impl KEMPublicKey for MLKEM512PublicKey {
        type SharedSecret = KeyMaterial<SS_LEN>;
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512)
        }
        fn ciphertext_len(&self) -> usize {
            MLKEM512_CT_LEN
        }
        fn encaps_out(
            &self,
            rng: &mut dyn RNG,
            ct: &mut [u8],
        ) -> Result<Self::SharedSecret, PKIXError> {
            encaps::<_, MLKEM512_CT_LEN>(self, rng, ct)
        }
    }

    impl KEMPublicKey for MLKEM768PublicKey {
        type SharedSecret = KeyMaterial<SS_LEN>;
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_768)
        }
        fn ciphertext_len(&self) -> usize {
            MLKEM768_CT_LEN
        }
        fn encaps_out(
            &self,
            rng: &mut dyn RNG,
            ct: &mut [u8],
        ) -> Result<Self::SharedSecret, PKIXError> {
            encaps::<_, MLKEM768_CT_LEN>(self, rng, ct)
        }
    }

    impl KEMPublicKey for MLKEM1024PublicKey {
        type SharedSecret = KeyMaterial<SS_LEN>;
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_1024)
        }
        fn ciphertext_len(&self) -> usize {
            MLKEM1024_CT_LEN
        }
        fn encaps_out(
            &self,
            rng: &mut dyn RNG,
            ct: &mut [u8],
        ) -> Result<Self::SharedSecret, PKIXError> {
            encaps::<_, MLKEM1024_CT_LEN>(self, rng, ct)
        }
    }

    impl KEMPrivateKey for MLKEM512PrivateKey {
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512)
        }
        fn derive_kek_out(
            &self,
            ct: &[u8],
            kdf: &KEMKDF<'_>,
            kek: &mut dyn KeyMaterialTrait,
        ) -> Result<(), PKIXError> {
            derive_kek_out::<_, MLKEM512_CT_LEN>(self, ct, kdf, kek)
        }
    }

    impl KEMPrivateKey for MLKEM768PrivateKey {
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_768)
        }
        fn derive_kek_out(
            &self,
            ct: &[u8],
            kdf: &KEMKDF<'_>,
            kek: &mut dyn KeyMaterialTrait,
        ) -> Result<(), PKIXError> {
            derive_kek_out::<_, MLKEM768_CT_LEN>(self, ct, kdf, kek)
        }
    }

    impl KEMPrivateKey for MLKEM1024PrivateKey {
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_1024)
        }
        fn derive_kek_out(
            &self,
            ct: &[u8],
            kdf: &KEMKDF<'_>,
            kek: &mut dyn KeyMaterialTrait,
        ) -> Result<(), PKIXError> {
            derive_kek_out::<_, MLKEM1024_CT_LEN>(self, ct, kdf, kek)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::symmetric_key::KeyStrength;

    /// The key-encryption key has the strength the KDF gave it, the shared secret's, not what
    /// a 256-bit key wrap could carry; one derived from a secret of no known strength has none.
    #[test]
    fn the_kek_has_the_shared_secrets_strength() {
        let mut shared_secret = KeyMaterial::<32>::new();
        do_hazardous_operations(&mut shared_secret, |ss| {
            ss.set_bytes_as_type(&[0x5A; 32], KeyType::SharedSecret)?;
            ss.set_security_strength(SecurityStrength::_192bit)
        })
        .unwrap();
        let wrap = key_wrap::<SHA512, 32>(&shared_secret, None).unwrap();
        assert_eq!(wrap.security_strength(), SecurityStrength::_192bit);

        let unknown = KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::Unknown).unwrap();
        let wrap = key_wrap::<SHA512, 32>(&unknown, None).unwrap();
        assert_eq!(wrap.security_strength(), SecurityStrength::None);
    }

    /// A shared secret of `len` octets as a KEM hands it out, at the strength it claims.
    fn secret(len: usize, key_type: KeyType, strength: SecurityStrength) -> KeyMaterial<64> {
        let octets: [u8; 64] = core::array::from_fn(|i| 0xA0 ^ i as u8);
        let mut secret = KeyMaterial::<64>::new();
        do_hazardous_operations(&mut secret, |ss| {
            ss.set_bytes_as_type(&octets[..len], key_type)?;
            ss.set_security_strength(strength)
        })
        .unwrap();
        secret
    }

    /// What the key wrap under the derived key makes of a fixed key, and the strength it
    /// reports: the key-encryption key by its effect, and its label.
    fn wrapped<H: HKDFHash, const KEK_LEN: usize>(
        shared_secret: &KeyMaterial<64>,
        ukm: Option<&[u8]>,
    ) -> ([u8; 24], SecurityStrength)
    where
        AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
    {
        let wrap = key_wrap::<H, KEK_LEN>(shared_secret, ukm).unwrap();
        let mut out = [0u8; 24];
        let mut rng = bouncycastle_rng::DefaultRNG::default();
        assert_eq!(wrap.wrap_out(&mut rng, &[0xC5; 16], &mut out), Ok(24));
        (out, wrap.security_strength())
    }

    fn hex(text: &str) -> [u8; 24] {
        core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    /// The derivation over each hash, key wrap and form of user keying material, from shared
    /// secrets of 16, 24 and 32 octets: the wrapped key fixes the key-encryption key's
    /// octets, and the strength is the least of the secret's and HKDF's for the hash, none
    /// where the secret is shorter than HKDF credits.
    #[test]
    fn the_kek_and_its_strength_are_known_answers() {
        use KeyType::{SharedSecret, Unknown};
        use SecurityStrength::{_128bit, _192bit, _256bit};
        let long = [0x3C; MAX_UKM_LEN];
        assert_eq!(
            wrapped::<SHA256, 16>(&secret(32, SharedSecret, _128bit), None),
            (hex("4D5D79F30B26513CA2E614B0A4B4944FA159AEFD80391D8A"), _128bit)
        );
        assert_eq!(
            wrapped::<SHA384, 24>(&secret(32, SharedSecret, _192bit), Some(b"ukm")),
            (hex("D3FE514125925FB4DD8E76BD7244FA3DA0DB5B59E378A015"), _192bit)
        );
        assert_eq!(
            wrapped::<SHA512, 32>(&secret(32, Unknown, SecurityStrength::None), None),
            (hex("65EBD9AAB5D34908BE4E563C6AB20388DB080E6344A61A2B"), SecurityStrength::None)
        );
        assert_eq!(
            wrapped::<SHA256, 32>(&secret(16, SharedSecret, _128bit), Some(&long)),
            (hex("5FA86E244C738C7D00F6FCB0A0600BF21EAE81D098AC8865"), _128bit)
        );
        assert_eq!(
            wrapped::<SHA512, 32>(&secret(24, SharedSecret, _192bit), Some(b"")),
            (hex("1EB3819FB2523298BF7845620AD819AA899643F5575C2CE6"), SecurityStrength::None)
        );
        assert_eq!(
            wrapped::<SHA384, 16>(&secret(32, SharedSecret, _256bit), None),
            (hex("B55430BC5F7FCA87247F7EBB54824EE277E81284B2F97205"), _128bit)
        );
        let sha256_256 = hex("D9690E2DDF816A506B6B14C4644F6599F42250D7C941EF43");
        for strength in [_192bit, _256bit] {
            assert_eq!(
                wrapped::<SHA256, 32>(&secret(32, SharedSecret, strength), None),
                (sha256_256, _128bit)
            );
        }
    }
}
