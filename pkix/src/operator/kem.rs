//! The KEM recipient's key wrapper and unwrapper (RFC 9629) over a KEM key, HKDF and the
//! AES key wrap: [`KEM_AESKeyWrapper`] encapsulates to a [`KEMPublicKey`], derives the
//! key-encryption key from the shared secret and wraps the content-encryption key under
//! it; [`KEM_AESKeyUnwrapper`] decapsulates with a [`KEMPrivateKey`] and reverses that, with
//! the derivation and key wrap the message names, of those its [`KEMUnwrapPolicy`] accepts.
//!
//! The two key traits are implemented for ML-KEM-512, -768 and -1024 (RFC 9936) under the
//! `mlkem` feature; a KEM key held in a device implements [`KEMPrivateKey`] itself. RFC
//! 9936 Section 2.1 requires HKDF with SHA-256, AES-Wrap-128 with ML-KEM-512 and
//! AES-Wrap-256 with ML-KEM-768 and -1024; the types here do not hold a caller to that
//! pairing.

use core::cell::RefCell;
use core::marker::PhantomData;

use bouncycastle_core::errors::{KDFError, KEMError, RNGError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::hkdf::{HKDF, HKDFParams};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};

use crate::PKIXError;
use crate::asn1::{Asn1, Error, ErrorKind, OID, OctetString, encode_to_slice};
use crate::operator::aes::{AESAlgorithm, AESKeyLen, AESKeyWrap};
use crate::operator::oid;
use crate::operator::{KEMEncryptedKey, KEMKeyUnwrapper, KEMKeyWrapper, KeyUnwrapper, KeyWrapper};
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

/// A private key of a KEM that CMS names by an algorithm identifier.
pub trait KEMPrivateKey {
    /// The shared secret.
    type SharedSecret: KeyMaterialTrait;

    /// The KEM's identifier, as `KEMRecipientInfo.kem` carries it.
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// The shared secret of `ct`.
    ///
    /// # Errors
    /// [`PKIXError::KEM`] if `ct` is not a ciphertext's length, and the KEM's own.
    fn decaps(&self, ct: &[u8]) -> Result<Self::SharedSecret, PKIXError>;
}

mod sealed {
    pub trait Sealed {}
}

/// A hash HKDF has a CMS identifier with (RFC 8619): SHA-256, SHA-384 or SHA-512.
pub trait HKDFHash: HKDFParams + sealed::Sealed {
    /// `id-alg-hkdf-with-sha*`.
    const HKDF: OID<'static>;
}

impl sealed::Sealed for SHA256 {}
impl HKDFHash for SHA256 {
    const HKDF: OID<'static> = oid::ID_ALG_HKDF_WITH_SHA256;
}
impl sealed::Sealed for SHA384 {}
impl HKDFHash for SHA384 {
    const HKDF: OID<'static> = oid::ID_ALG_HKDF_WITH_SHA384;
}
impl sealed::Sealed for SHA512 {}
impl HKDFHash for SHA512 {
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

/// The AES key wrap under the key-encryption key of a shared secret: HKDF over `H` with
/// no salt (RFC 9936 Section 2.2.1), the info RFC 9629 Section 5 gives, and `KEK_LEN`
/// octets of output.
fn key_wrap<H: HKDFHash, const KEK_LEN: usize>(
    shared_secret: &impl KeyMaterialTrait,
    ukm: Option<&[u8]>,
) -> Result<AESKeyWrap<KEK_LEN>, PKIXError>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    if ukm.is_some_and(|ukm| ukm.len() > MAX_UKM_LEN) {
        return Err(Error::new(ErrorKind::InsufficientSize { required: MAX_UKM_LEN }, 0).into());
    }
    let info = CmsOriForKemOtherInfo {
        wrap: AlgorithmIdentifier::new(<AESAlgorithm<KEK_LEN> as AESKeyLen<KEK_LEN>>::WRAP),
        kek_length: KEK_LEN as u16,
        ukm: ukm.map(OctetString::new),
    };
    let mut encoded = [0u8; 32 + MAX_UKM_LEN];
    let info = encode_to_slice(&info, &mut encoded)?;
    let mut kek = KeyMaterial::<KEK_LEN>::new();
    HKDF::<H>::extract_and_expand_out(
        &KeyMaterial0::new(),
        shared_secret,
        info,
        KEK_LEN,
        &mut kek,
    )?;
    // RFC 9936 Section 2.1 pairs ML-KEM-768 with AES-Wrap-256, a key longer than the KEM's
    // strength (Table 1: "a 256-bit key is typically used because AES-192 is not as commonly
    // deployed"). The derived key keeps the strength the KDF gave it, and the key wrap takes
    // it at that. Only its type is set, in a window because a key the KDF typed `Unknown`
    // is not otherwise retyped.
    do_hazardous_operations(&mut kek, |kek| kek.set_key_type(KeyType::SymmetricCipherKey))
        .map_err(KDFError::from)?;
    AESKeyWrap::from_key_material_allow_weak(&kek)
}

/// A [`KEMKeyWrapper`] to the KEM public key `K`, with HKDF over `H` and the AES key wrap
/// under a `KEK_LEN`-octet key. Each use encapsulates afresh, drawing from the RNG it was
/// made with.
#[allow(non_camel_case_types)]
pub struct KEM_AESKeyWrapper<'k, 'r, 'u, K, H, const KEK_LEN: usize> {
    pk: &'k K,
    // A wrapper is used through `&self`, once per recipient, and each use draws.
    rng: RefCell<&'r mut dyn RNG>,
    ukm: Option<&'u [u8]>,
    _hash: PhantomData<H>,
}

impl<'k, 'r, 'u, K, H, const KEK_LEN: usize> KEM_AESKeyWrapper<'k, 'r, 'u, K, H, KEK_LEN> {
    /// A wrapper to `pk`, drawing from `rng`, with no user keying material.
    pub fn new(pk: &'k K, rng: &'r mut dyn RNG) -> Self {
        KEM_AESKeyWrapper { pk, rng: RefCell::new(rng), ukm: None, _hash: PhantomData }
    }

    /// With `ukm` as the user keying material: it is sent in the recipient information and
    /// goes into the derivation. At most [`MAX_UKM_LEN`] octets; a longer one is refused
    /// when a key is wrapped.
    pub fn with_ukm(mut self, ukm: &'u [u8]) -> Self {
        self.ukm = Some(ukm);
        self
    }
}

impl<K, H, const KEK_LEN: usize> KEMKeyWrapper for KEM_AESKeyWrapper<'_, '_, '_, K, H, KEK_LEN>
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
        key: &[u8],
        kemct: &mut [u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), PKIXError> {
        let shared_secret = {
            // Held only for this call, which hands the RNG to nothing that could call back.
            let mut rng = self.rng.try_borrow_mut().map_err(|_| {
                KEMError::RNGError(RNGError::GenericError("the wrapper's RNG is in use"))
            })?;
            self.pk.encaps_out(&mut **rng, kemct)?
        };
        let wrap = key_wrap::<H, KEK_LEN>(&shared_secret, self.ukm)?;
        let required = wrap.wrapped_len(key.len());
        if out.len() < required {
            return Err(Error::new(ErrorKind::InsufficientSize { required }, 0).into());
        }
        Ok((self.pk.ciphertext_len(), wrap.wrap_out(key, out)?))
    }
}

/// Recovers the key of `encrypted` with `sk`, as HKDF over `H` and the AES key wrap under a
/// `KEK_LEN`-octet key, [`PKIXError::AlgorithmMismatch`] if it names anything else.
fn unwrap_as<K: KEMPrivateKey, H: HKDFHash, const KEK_LEN: usize>(
    sk: &K,
    encrypted: &KEMEncryptedKey<'_>,
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    // Each of the three identifiers has no parameters (RFC 9936 Section 3's module, RFC
    // 8619 Section 2, RFC 3565 Section 2.3.2), which the comparison holds them to.
    let wrap = AlgorithmIdentifier::new(<AESAlgorithm<KEK_LEN> as AESKeyLen<KEK_LEN>>::WRAP);
    if *encrypted.kem != sk.kem_algorithm()
        || *encrypted.kdf != AlgorithmIdentifier::new(H::HKDF)
        || *encrypted.wrap != wrap
        || usize::from(encrypted.kek_len) != KEK_LEN
    {
        return Err(PKIXError::AlgorithmMismatch);
    }
    let shared_secret = sk.decaps(encrypted.kemct)?;
    let kek = key_wrap::<H, KEK_LEN>(&shared_secret, encrypted.ukm)?;
    kek.unwrap_out(&wrap, encrypted.encrypted_key, out)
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
pub struct KEM_AESKeyUnwrapper<'k, 'p, K> {
    sk: &'k K,
    policy: KEMUnwrapPolicy<'p>,
}

impl<'k, K> KEM_AESKeyUnwrapper<'k, 'static, K> {
    /// An unwrapper with `sk` that accepts every derivation and key wrap it supports.
    pub fn new(sk: &'k K) -> Self {
        KEM_AESKeyUnwrapper { sk, policy: KEMUnwrapPolicy::new() }
    }
}

impl<'k, K> KEM_AESKeyUnwrapper<'k, '_, K> {
    /// The unwrapper limited to what `policy` accepts.
    pub fn with_policy<'p>(self, policy: KEMUnwrapPolicy<'p>) -> KEM_AESKeyUnwrapper<'k, 'p, K> {
        KEM_AESKeyUnwrapper { sk: self.sk, policy }
    }
}

impl<K: KEMPrivateKey> KEM_AESKeyUnwrapper<'_, '_, K> {
    /// The key wrap is known; the derivation is the one `encrypted` names.
    fn unwrap_at<const KEK_LEN: usize>(
        &self,
        encrypted: &KEMEncryptedKey<'_>,
        out: &mut [u8],
    ) -> Result<usize, PKIXError>
    where
        AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
    {
        let kdf = &encrypted.kdf.algorithm;
        if *kdf == oid::ID_ALG_HKDF_WITH_SHA256 {
            unwrap_as::<K, SHA256, KEK_LEN>(self.sk, encrypted, out)
        } else if *kdf == oid::ID_ALG_HKDF_WITH_SHA384 {
            unwrap_as::<K, SHA384, KEK_LEN>(self.sk, encrypted, out)
        } else if *kdf == oid::ID_ALG_HKDF_WITH_SHA512 {
            unwrap_as::<K, SHA512, KEK_LEN>(self.sk, encrypted, out)
        } else {
            Err(PKIXError::AlgorithmMismatch)
        }
    }
}

impl<K: KEMPrivateKey> KEMKeyUnwrapper for KEM_AESKeyUnwrapper<'_, '_, K> {
    fn unwrap_out(
        &self,
        encrypted: &KEMEncryptedKey<'_>,
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        let accepted = |list: Option<&[OID<'_>]>, algorithm: &OID<'_>| {
            list.is_none_or(|list| list.iter().any(|accepted| accepted == algorithm))
        };
        let (kdf, wrap) = (&encrypted.kdf.algorithm, &encrypted.wrap.algorithm);
        if !accepted(self.policy.kdfs, kdf) || !accepted(self.policy.key_wraps, wrap) {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        // `unwrap_as` holds `kekLength` and the identifiers' parameters to the algorithms.
        if *wrap == oid::ID_AES128_WRAP {
            self.unwrap_at::<16>(encrypted, out)
        } else if *wrap == oid::ID_AES192_WRAP {
            self.unwrap_at::<24>(encrypted, out)
        } else if *wrap == oid::ID_AES256_WRAP {
            self.unwrap_at::<32>(encrypted, out)
        } else {
            Err(PKIXError::AlgorithmMismatch)
        }
    }
}

#[cfg(feature = "mlkem")]
mod mlkem {
    use bouncycastle_core::errors::KEMError;
    use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
    use bouncycastle_core::key_material::KeyMaterial;
    use bouncycastle_core::traits::RNG;
    use bouncycastle_pqc::mlkem::{
        MLKEM512_CT_LEN, MLKEM512PrivateKey, MLKEM512PublicKey, MLKEM768_CT_LEN,
        MLKEM768PrivateKey, MLKEM768PublicKey, MLKEM1024_CT_LEN, MLKEM1024PrivateKey,
        MLKEM1024PublicKey,
    };

    use super::{KEMPrivateKey, KEMPublicKey};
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

    fn decaps<K: DecapsulatingKey<(), CT_LEN, SS_LEN>, const CT_LEN: usize>(
        sk: &K,
        ct: &[u8],
    ) -> Result<KeyMaterial<SS_LEN>, PKIXError> {
        let ct: &[u8; CT_LEN] = ct
            .try_into()
            .map_err(|_| KEMError::DecodingError("not a ciphertext of this parameter set"))?;
        Ok(sk.decaps(ct, ())?)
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
        type SharedSecret = KeyMaterial<SS_LEN>;
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512)
        }
        fn decaps(&self, ct: &[u8]) -> Result<Self::SharedSecret, PKIXError> {
            decaps::<_, MLKEM512_CT_LEN>(self, ct)
        }
    }

    impl KEMPrivateKey for MLKEM768PrivateKey {
        type SharedSecret = KeyMaterial<SS_LEN>;
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_768)
        }
        fn decaps(&self, ct: &[u8]) -> Result<Self::SharedSecret, PKIXError> {
            decaps::<_, MLKEM768_CT_LEN>(self, ct)
        }
    }

    impl KEMPrivateKey for MLKEM1024PrivateKey {
        type SharedSecret = KeyMaterial<SS_LEN>;
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_1024)
        }
        fn decaps(&self, ct: &[u8]) -> Result<Self::SharedSecret, PKIXError> {
            decaps::<_, MLKEM1024_CT_LEN>(self, ct)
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
}
