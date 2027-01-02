//! What key agreement recipients share whatever the key's algorithm: the recipient's
//! private key as a trait, the derivation of the key-encryption key, and the unwrapper.
//!
//! The recipient's key is a [`KeyAgreePrivateKey`]: it is handed the originator's key and
//! the derivation as a [`KeyAgreeKDF`], every parameter readable, and gives back the
//! key-encryption key. That is the shape of `bouncycastle_core`'s `AgreementKey` over
//! `KDFParams`, with the hash and the length chosen at run time, as the message chooses
//! them; a key held in a device implements it by handing the device the same derivation.
//! It is implemented in [`ecdh`](crate::operator::ecdh) for the ECC CDH keys (RFC 5753) and
//! in [`xdh`](crate::operator::xdh) for X25519 and X448 (RFC 8418), which have the key
//! wrappers. [`KeyAgreeRecipientKeyUnwrapper`] opens what any of them wrapped, under the
//! scheme and key wrap the message names, of those its [`KeyAgreeUnwrapPolicy`] accepts.

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::hkdf::{HKDF, HKDFParams};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::x963kdf::{X963KDF, X963KDFParams};

use crate::PKIXError;
use crate::asn1::{Asn1, Config, Error, ErrorKind, OID, OctetString, encode_to_slice};
use crate::operator::aes::{AESAlgorithm, AESKeyLen, AESKeyWrap};
use crate::operator::oid;
use crate::operator::{
    KeyAgreeEncryptedKey, KeyAgreeKeyUnwrapper, KeyUnwrapper, KeyWrapper, check_key,
    check_shared_secret,
};
use crate::x509::oid::{ID_EC_PUBLIC_KEY, ID_X448, ID_X25519};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

/// The longest user keying material taken into a derivation here.
pub const MAX_UKM_LEN: usize = 256;

/// Room for an AES key wrap's identifier: a SEQUENCE of one nine-octet OBJECT IDENTIFIER.
pub(in crate::operator) const WRAP_ID_CAPACITY: usize = 16;

/// The hash of a key agreement's key derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAgreeHash {
    /// SHA-224.
    SHA224,
    /// SHA-256.
    SHA256,
    /// SHA-384.
    SHA384,
    /// SHA-512.
    SHA512,
}

/// How a key agreement's key-encryption key comes of its shared secret, with everything
/// the derivation is made from: the length aside, which is the key's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAgreeKDF<'a> {
    /// The X9.63 KDF (SEC 1 Section 3.6.1, RFC 8418 Section 2.1): `Hash(K || counter ||
    /// SharedInfo)`, block by block.
    X963 {
        /// The hash.
        hash: KeyAgreeHash,
        /// The SharedInfo: the DER of `ECC-CMS-SharedInfo`.
        shared_info: &'a [u8],
    },
    /// HKDF (RFC 5869, RFC 8418 Section 2.2): `PRK = HKDF-Extract(salt, K)`, then
    /// `HKDF-Expand(PRK, info, length)`.
    HKDF {
        /// The hash, SHA-256 to SHA-512.
        hash: KeyAgreeHash,
        /// The salt: the user keying material, when the message has any.
        salt: Option<&'a [u8]>,
        /// The info: the DER of `ECC-CMS-SharedInfo`.
        info: &'a [u8],
    },
}

fn x963_out<H: X963KDFParams>(
    k: &dyn KeyMaterialTrait,
    shared_info: &[u8],
    kek: &mut dyn KeyMaterialTrait,
) -> Result<(), PKIXError> {
    let len = kek.capacity();
    X963KDF::<H>::new().derive_key_out(k, shared_info, len, kek)?;
    Ok(())
}

fn hkdf_out<H: HKDFParams>(
    k: &dyn KeyMaterialTrait,
    salt: Option<&[u8]>,
    info: &[u8],
    kek: &mut dyn KeyMaterialTrait,
) -> Result<(), PKIXError> {
    let len = kek.capacity();
    match salt {
        // An empty salt is no salt: HMAC pads either to a block of zeros.
        Some(salt) if !salt.is_empty() => {
            if salt.len() > MAX_UKM_LEN {
                let required = MAX_UKM_LEN;
                return Err(Error::new(ErrorKind::InsufficientSize { required }, 0).into());
            }
            // The salt is a public value, sent in the message: typed as a nonce, HKDF
            // credits it no entropy.
            let salt =
                KeyMaterial::<MAX_UKM_LEN>::from_bytes_as_type(salt, KeyType::CryptographicRandom)
                    .map_err(KDFError::from)?;
            HKDF::<H>::extract_and_expand_out(&salt, k, info, len, kek)?;
        }
        _ => {
            HKDF::<H>::extract_and_expand_out(&KeyMaterial0::new(), k, info, len, kek)?;
        }
    }
    Ok(())
}

impl KeyAgreeKDF<'_> {
    /// Derives `kek`, at its capacity, from the shared secret `k`: what a
    /// [`KeyAgreePrivateKey`] in software does once it has agreed.
    ///
    /// # Errors
    /// [`PKIXError::KDF`] with
    /// [`KeyMaterialError::ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey)
    /// if `k` is empty, all zero or typed `Zeroized`, which is no shared secret: the
    /// key-encryption key would be one that anybody can compute. [`PKIXError::KDF`] too if the
    /// derivation refuses its input, and [`PKIXError::AlgorithmMismatch`] for HKDF over
    /// SHA-224, which has no scheme.
    pub fn derive_out(
        &self,
        k: &dyn KeyMaterialTrait,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        check_shared_secret(k)?;
        match *self {
            KeyAgreeKDF::X963 { hash, shared_info } => match hash {
                KeyAgreeHash::SHA224 => x963_out::<SHA224>(k, shared_info, kek),
                KeyAgreeHash::SHA256 => x963_out::<SHA256>(k, shared_info, kek),
                KeyAgreeHash::SHA384 => x963_out::<SHA384>(k, shared_info, kek),
                KeyAgreeHash::SHA512 => x963_out::<SHA512>(k, shared_info, kek),
            },
            KeyAgreeKDF::HKDF { hash, salt, info } => match hash {
                KeyAgreeHash::SHA224 => Err(PKIXError::AlgorithmMismatch),
                KeyAgreeHash::SHA256 => hkdf_out::<SHA256>(k, salt, info, kek),
                KeyAgreeHash::SHA384 => hkdf_out::<SHA384>(k, salt, info, kek),
                KeyAgreeHash::SHA512 => hkdf_out::<SHA512>(k, salt, info, kek),
            },
        }
    }
}

/// A recipient's key agreement private key, in software or in a device: it agrees with an
/// originator's public key and derives the key-encryption key, the derivation being the
/// caller's to name and the key's to run.
pub trait KeyAgreePrivateKey {
    /// The key's algorithm, as its certificate's `SubjectPublicKeyInfo` carries it:
    /// `id-ecPublicKey` with the `namedCurve`, `id-X25519` or `id-X448`.
    fn algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// Agrees with `originator`, the content of an `OriginatorPublicKey.publicKey` (a SEC 1
    /// point, or an X25519 or X448 public key), and derives `kek`, at its capacity, from
    /// the shared secret with `kdf`.
    ///
    /// # Errors
    /// An `originator` that is not a public key of the algorithm or gives no shared
    /// secret, and the derivation's own; `kek` is then not to be used. An `Ok` says that `kek`
    /// was filled: one left empty or all zero is refused, and one that holds any other value that
    /// is not derived from the shared secret is not noticed.
    fn derive_kek_out(
        &self,
        originator: &[u8],
        kdf: &KeyAgreeKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError>;
}

/// `ECC-CMS-SharedInfo ::= SEQUENCE { keyInfo AlgorithmIdentifier, entityUInfo [0] EXPLICIT
/// OCTET STRING OPTIONAL, suppPubInfo [2] EXPLICIT OCTET STRING }` (RFC 5753 Section 7.2),
/// whose DER encoding is the KDF's SharedInfo.
#[derive(Asn1)]
struct EccCmsSharedInfo<'a> {
    key_info: AlgorithmIdentifier<'a>,
    #[asn1(explicit = 0)]
    entity_u_info: Option<OctetString<'a>>,
    #[asn1(explicit = 2)]
    supp_pub_info: OctetString<'a>,
}

/// Room for an `ECC-CMS-SharedInfo` with the longest user keying material.
pub(in crate::operator) const SHARED_INFO_CAPACITY: usize = 48 + MAX_UKM_LEN;

/// The AES key wrap's identifier for a key of `kek_len` octets.
fn wrap_oid(kek_len: usize) -> Result<OID<'static>, PKIXError> {
    match kek_len {
        16 => Ok(oid::ID_AES128_WRAP),
        24 => Ok(oid::ID_AES192_WRAP),
        32 => Ok(oid::ID_AES256_WRAP),
        _ => Err(PKIXError::AlgorithmMismatch),
    }
}

/// The DER of the `ECC-CMS-SharedInfo` for the AES key wrap under a `kek_len`-octet key,
/// with `ukm` as its entityUInfo, in the front of `encoded`.
pub(in crate::operator) fn shared_info<'b>(
    kek_len: usize,
    ukm: Option<&[u8]>,
    encoded: &'b mut [u8; SHARED_INFO_CAPACITY],
) -> Result<&'b [u8], PKIXError> {
    if ukm.is_some_and(|ukm| ukm.len() > MAX_UKM_LEN) {
        return Err(Error::new(ErrorKind::InsufficientSize { required: MAX_UKM_LEN }, 0).into());
    }
    // "suppPubInfo contains the length of the generated KEK, in bits, represented as a
    // 32-bit number".
    let kek_bits = (8 * kek_len as u32).to_be_bytes();
    let info = EccCmsSharedInfo {
        // "the AES wraps have absent parameters".
        key_info: AlgorithmIdentifier::new(wrap_oid(kek_len)?),
        entity_u_info: ukm.map(OctetString::new),
        supp_pub_info: OctetString::new(&kek_bits),
    };
    Ok(encode_to_slice(&info, encoded)?)
}

/// The AES key wrap under a derived key-encryption key.
pub(in crate::operator) fn aes_key_wrap<const KEK_LEN: usize>(
    mut kek: KeyMaterial<KEK_LEN>,
) -> Result<AESKeyWrap<KEK_LEN>, PKIXError>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    // The scheme and the key wrap are the message's to pair, and a 256-bit key wrap over
    // P-256 is a common pairing. The derived key keeps the strength the KDF gave it, and the
    // key wrap takes it at that. Only its type is set, in a window because a key the KDF
    // typed `Unknown` is not otherwise retyped.
    do_hazardous_operations(&mut kek, |kek| kek.set_key_type(KeyType::SymmetricCipherKey))
        .map_err(KDFError::from)?;
    let key_wrap = AESKeyWrap::from_key_material_allow_weak(&kek)?;
    // The device that derived the key may have left it unwritten.
    check_key(kek.ref_to_bytes())?;
    Ok(key_wrap)
}

/// The encoding of the AES key wrap's identifier, the scheme's parameters, and its length.
pub(in crate::operator) fn wrap_identifier<const KEK_LEN: usize>() -> ([u8; WRAP_ID_CAPACITY], usize)
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let mut wrap = [0u8; WRAP_ID_CAPACITY];
    let identifier = AlgorithmIdentifier::new(<AESAlgorithm<KEK_LEN> as AESKeyLen<KEK_LEN>>::WRAP);
    // Each of the three identifiers is 13 octets, which `wrap` holds, so this encodes.
    let wrap_len = encode_to_slice(&identifier, &mut wrap).map_or(0, |encoded| encoded.len());
    (wrap, wrap_len)
}

/// The key wrap `encrypted` names, once `policy` has accepted it and the scheme.
fn accepted_key_wrap<'a>(
    encrypted: &KeyAgreeEncryptedKey<'a>,
    policy: &KeyAgreeUnwrapPolicy<'_>,
) -> Result<OID<'a>, PKIXError> {
    // The parameters of the key agreement algorithm are the KeyWrapAlgorithm (RFC 5753
    // Section 7.1.4), and "the AES wraps have absent parameters" (Section 7.2).
    let Some(AlgorithmParameters::Unknown(wrap)) = &encrypted.key_encryption_algorithm.parameters
    else {
        return Err(PKIXError::AlgorithmMismatch);
    };
    let wrap: AlgorithmIdentifier<'a> =
        wrap.decode_as(&Config::DER).map_err(|_| PKIXError::AlgorithmMismatch)?;
    if wrap.parameters.is_some() {
        return Err(PKIXError::AlgorithmMismatch);
    }
    let accepted = |list: Option<&[OID<'_>]>, algorithm: &OID<'_>| {
        list.is_none_or(|list| list.iter().any(|accepted| accepted == algorithm))
    };
    let scheme = &encrypted.key_encryption_algorithm.algorithm;
    if !accepted(policy.schemes, scheme) || !accepted(policy.key_wraps, &wrap.algorithm) {
        return Err(PKIXError::NotAcceptedByPolicy);
    }
    Ok(wrap.algorithm)
}

/// Which schemes and key wraps a [`KeyAgreeRecipientKeyUnwrapper`] accepts of those it supports. The
/// default accepts them all.
///
/// ```
/// use bouncycastle_pkix::operator::key_agree::KeyAgreeUnwrapPolicy;
/// use bouncycastle_pkix::operator::oid;
///
/// let policy = KeyAgreeUnwrapPolicy::new()
///     .schemes(&[oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME])
///     .key_wraps(&[oid::ID_AES256_WRAP]);
/// # let _ = policy;
/// ```
#[derive(Clone, Copy, Debug)]
pub struct KeyAgreeUnwrapPolicy<'a> {
    schemes: Option<&'a [OID<'a>]>,
    key_wraps: Option<&'a [OID<'a>]>,
}

impl<'a> KeyAgreeUnwrapPolicy<'a> {
    /// The policy that accepts everything the unwrapper supports.
    pub const fn new() -> Self {
        KeyAgreeUnwrapPolicy { schemes: None, key_wraps: None }
    }

    /// Accepts only the key agreement schemes whose identifiers are listed.
    pub const fn schemes(mut self, accepted: &'a [OID<'a>]) -> Self {
        self.schemes = Some(accepted);
        self
    }

    /// Accepts only the key wraps whose identifiers are listed.
    pub const fn key_wraps(mut self, accepted: &'a [OID<'a>]) -> Self {
        self.key_wraps = Some(accepted);
        self
    }
}

impl Default for KeyAgreeUnwrapPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// A [`KeyAgreeKeyUnwrapper`] with the recipient's private key `K`, a [`KeyAgreePrivateKey`], that takes the scheme
/// and the key wrap from the recipient information. What it takes follows the key's
/// algorithm:
///
/// - an EC key (RFC 5753): standard or cofactor ECDH with the X9.63 KDF over SHA-224,
///   SHA-256, SHA-384 or SHA-512, from an originator key on the same curve;
/// - an X25519 or X448 key (RFC 8418): the X9.63 KDF or HKDF over SHA-256, SHA-384 or
///   SHA-512, from an originator key of the same algorithm;
///
/// each with the AES key wrap under a 128-, 192- or 256-bit key.
///
/// An originator key, scheme or key wrap that is not one of those is
/// [`PKIXError::AlgorithmMismatch`]; one the policy does not accept is
/// [`PKIXError::NotAcceptedByPolicy`].
pub struct KeyAgreeRecipientKeyUnwrapper<'k, 'p, K: ?Sized> {
    sk: &'k K,
    policy: KeyAgreeUnwrapPolicy<'p>,
}

impl<'k, K: ?Sized> KeyAgreeRecipientKeyUnwrapper<'k, 'static, K> {
    /// An unwrapper with `sk` that accepts every scheme and key wrap it supports.
    pub fn new(sk: &'k K) -> Self {
        KeyAgreeRecipientKeyUnwrapper { sk, policy: KeyAgreeUnwrapPolicy::new() }
    }
}

impl<'k, K: ?Sized> KeyAgreeRecipientKeyUnwrapper<'k, '_, K> {
    /// The unwrapper limited to what `policy` accepts.
    pub fn with_policy<'p>(
        self,
        policy: KeyAgreeUnwrapPolicy<'p>,
    ) -> KeyAgreeRecipientKeyUnwrapper<'k, 'p, K> {
        KeyAgreeRecipientKeyUnwrapper { sk: self.sk, policy }
    }
}

/// The derivation a scheme names, and whether an EC key and an X25519 or X448 key take it.
struct Scheme {
    hkdf: bool,
    hash: KeyAgreeHash,
    ec: bool,
    xdh: bool,
}

fn scheme_of(scheme: &OID<'_>) -> Option<Scheme> {
    use KeyAgreeHash::{SHA224, SHA256, SHA384, SHA512};
    // RFC 5753 Section 7.1.4 has the X9.63 schemes, for EC keys; RFC 8418 Section 7 takes
    // its stdDH ones over SHA-256, SHA-384 and SHA-512 for X25519 and X448, and adds HKDF.
    let x963 = |hash, xdh| Some(Scheme { hkdf: false, hash, ec: true, xdh });
    let hkdf = |hash| Some(Scheme { hkdf: true, hash, ec: false, xdh: true });
    if *scheme == oid::DH_SINGLE_PASS_STD_DH_SHA224KDF_SCHEME {
        x963(SHA224, false)
    } else if *scheme == oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME {
        x963(SHA256, true)
    } else if *scheme == oid::DH_SINGLE_PASS_STD_DH_SHA384KDF_SCHEME {
        x963(SHA384, true)
    } else if *scheme == oid::DH_SINGLE_PASS_STD_DH_SHA512KDF_SCHEME {
        x963(SHA512, true)
    } else if *scheme == oid::DH_SINGLE_PASS_COFACTOR_DH_SHA224KDF_SCHEME {
        x963(SHA224, false)
    } else if *scheme == oid::DH_SINGLE_PASS_COFACTOR_DH_SHA256KDF_SCHEME {
        x963(SHA256, false)
    } else if *scheme == oid::DH_SINGLE_PASS_COFACTOR_DH_SHA384KDF_SCHEME {
        x963(SHA384, false)
    } else if *scheme == oid::DH_SINGLE_PASS_COFACTOR_DH_SHA512KDF_SCHEME {
        x963(SHA512, false)
    } else if *scheme == oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME {
        hkdf(SHA256)
    } else if *scheme == oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA384_SCHEME {
        hkdf(SHA384)
    } else if *scheme == oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA512_SCHEME {
        hkdf(SHA512)
    } else {
        None
    }
}

/// The key wrap's length is known.
fn unwrap_at<K: KeyAgreePrivateKey + ?Sized, const KEK_LEN: usize>(
    sk: &K,
    kdf: &KeyAgreeKDF<'_>,
    encrypted: &KeyAgreeEncryptedKey<'_>,
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let mut kek = KeyMaterial::<KEK_LEN>::new();
    sk.derive_kek_out(encrypted.originator_public_key, kdf, &mut kek)?;
    let key_wrap = aes_key_wrap(kek)?;
    let identifier = KeyWrapper::algorithm_identifier(&key_wrap);
    key_wrap.unwrap_out(&identifier, encrypted.encrypted_key, out)
}

impl<K: KeyAgreePrivateKey + ?Sized> KeyAgreeKeyUnwrapper
    for KeyAgreeRecipientKeyUnwrapper<'_, '_, K>
{
    fn unwrap_out(
        &self,
        encrypted: &KeyAgreeEncryptedKey<'_>,
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        // Nothing stale is left where a key is looked for, whichever way this returns.
        out.fill(0);
        let wrap = accepted_key_wrap(encrypted, &self.policy)?;
        let kek_len = if wrap == oid::ID_AES128_WRAP {
            16
        } else if wrap == oid::ID_AES192_WRAP {
            24
        } else if wrap == oid::ID_AES256_WRAP {
            32
        } else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let scheme = scheme_of(&encrypted.key_encryption_algorithm.algorithm)
            .ok_or(PKIXError::AlgorithmMismatch)?;

        let key = self.sk.algorithm();
        let originator = encrypted.originator_algorithm;
        let taken = if key.algorithm == ID_EC_PUBLIC_KEY {
            // RFC 5753 Section 3.1.1: id-ecPublicKey, whose parameters "MUST be absent,
            // ECParameters, or NULL", and "If the parameters are ECParameters, then they
            // MUST be namedCurve".
            let on_curve = match &originator.parameters {
                None | Some(AlgorithmParameters::Null(_)) => true,
                curve @ Some(AlgorithmParameters::OID(_)) => *curve == key.parameters,
                Some(AlgorithmParameters::Unknown(_)) => false,
            };
            scheme.ec && originator.algorithm == ID_EC_PUBLIC_KEY && on_curve
        } else if key.algorithm == ID_X25519 || key.algorithm == ID_X448 {
            // RFC 8418 Section 3.2: "The originatorKey algorithm field MUST contain the
            // id-X25519 or the id-X448 object identifier", whose parameters are absent.
            scheme.xdh && *originator == AlgorithmIdentifier::new(key.algorithm)
        } else {
            false
        };
        if !taken {
            return Err(PKIXError::AlgorithmMismatch);
        }

        let mut encoded = [0u8; SHARED_INFO_CAPACITY];
        let info = shared_info(kek_len, encrypted.ukm, &mut encoded)?;
        let kdf = if scheme.hkdf {
            // "If the ukm is present, the ukm is also used as the HKDF salt."
            KeyAgreeKDF::HKDF { hash: scheme.hash, salt: encrypted.ukm, info }
        } else {
            KeyAgreeKDF::X963 { hash: scheme.hash, shared_info: info }
        };
        match kek_len {
            16 => unwrap_at::<K, 16>(self.sk, &kdf, encrypted, out),
            24 => unwrap_at::<K, 24>(self.sk, &kdf, encrypted, out),
            _ => unwrap_at::<K, 32>(self.sk, &kdf, encrypted, out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::symmetric_key::KeyStrength;

    /// The key wrap takes a derived key at the strength it came with, not its length's.
    #[test]
    fn the_key_wrap_has_the_derived_keys_strength() {
        let full = KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::CryptographicRandom)
            .unwrap();
        let mut kek = full.clone();
        kek.set_security_strength(SecurityStrength::_128bit).unwrap();
        assert_eq!(aes_key_wrap(kek).unwrap().security_strength(), SecurityStrength::_128bit);
        assert_eq!(aes_key_wrap(full).unwrap().security_strength(), SecurityStrength::_256bit);

        let unknown = KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::Unknown).unwrap();
        assert_eq!(aes_key_wrap(unknown).unwrap().security_strength(), SecurityStrength::None);
    }
}
