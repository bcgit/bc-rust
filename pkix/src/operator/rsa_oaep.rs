//! RSAES-OAEP key transport (RFC 8017 Section 7.1) as the [`KeyWrapper`] and
//! [`KeyUnwrapper`] of a CMS key-transport recipient (RFC 3560), over the RSA module's
//! key-establishment keys.
//!
//! The hash and MGF1's hash are each one of RFC 4055 Section 2.1's five (SHA-1, SHA-224,
//! SHA-256, SHA-384, SHA-512), and P is empty, the one value "Implementations MUST support".
//! A wrapper names the two in its type; an unwrapper takes them from the message, of those
//! its [`RsaOaepPolicy`] accepts. The public key comes from a certificate through
//! [`Certificate::public_key`](crate::x509::Certificate::public_key).
//!
//! # 🚨 Security Considerations 🚨
//!
//! An unwrapper reports every ciphertext it does not decrypt as the one
//! [`KeyTransportError::DecryptionFailed`], computed without branching on the padding. A
//! caller must keep it that way: nothing that tells a sender why a message was refused may
//! be reported, logged or timed.

use core::cell::RefCell;
use core::marker::PhantomData;

use bouncycastle_core::errors::{KeyTransportError, RNGError};
use bouncycastle_core::key_material::{KeyMaterial, KeyType, Secret};
use bouncycastle_core::key_transport_key::{KeyTransportDecryptingKey, KeyTransportEncryptingKey};
use bouncycastle_core::traits::{AlgorithmOID, RNG};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::{
    OAEPHash, OAEPParams, RSAKEMPrivateKey, RSAKEMPublicKey, RSASigningSize, RSASize,
};

use crate::PkixError;
use crate::asn1::{Error, ErrorKind, Null, Oid};
use crate::operator::algorithms::{OaepFunctions, RsaPssHash, oaep_identifier};
use crate::operator::oid::{ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512};
use crate::operator::{KeyUnwrapper, KeyWrapper};
use crate::x509::AlgorithmIdentifier;
use crate::x509::{AlgorithmParameters, oid};

/// The longest content-encryption key transported: the key-material buffer's size.
const MAX_KEY_LEN: usize = 64;

/// A [`KeyWrapper`] that encrypts a content-encryption key to an RSA public key with
/// RSAES-OAEP over `H` and MGF1 with `M`, writing `id-RSAES-OAEP` with those parameters.
/// The seed of each encryption is drawn from the RNG it is made with.
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAKEMPrivateKey;
/// use bouncycastle_pkix::operator::rsa_oaep::{RsaOaepKeyUnwrapper, RsaOaepKeyWrapper};
/// use bouncycastle_pkix::operator::{KeyUnwrapper, KeyWrapper};
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
///
/// let wrapper = RsaOaepKeyWrapper::<_, SHA256>::new(&pk, &mut rng);
/// let mut wrapped = [0u8; 256];
/// let len = wrapper.wrap_out(&[0x42; 16], &mut wrapped)?;
///
/// let unwrapper = RsaOaepKeyUnwrapper::new(&sk);
/// let mut key = [0u8; 256];
/// let algorithm = wrapper.algorithm_identifier();
/// let key_len = unwrapper.unwrap_out(&algorithm, &wrapped[..len], &mut key)?;
/// assert_eq!(&key[..key_len], &[0x42; 16]);
/// # Ok::<(), bouncycastle_pkix::PkixError>(())
/// ```
pub struct RsaOaepKeyWrapper<'k, 'r, K: RSASize, H, M = H> {
    pk: &'k RSAKEMPublicKey<K>,
    // A wrapper is used through `&self`, once per recipient, and each use draws a seed.
    rng: RefCell<&'r mut dyn RNG>,
    _hashes: PhantomData<(H, M)>,
}

impl<'k, 'r, K: RSASize, H, M> RsaOaepKeyWrapper<'k, 'r, K, H, M> {
    /// A wrapper to `pk`, drawing from `rng`.
    pub fn new(pk: &'k RSAKEMPublicKey<K>, rng: &'r mut dyn RNG) -> Self {
        RsaOaepKeyWrapper { pk, rng: RefCell::new(rng), _hashes: PhantomData }
    }
}

impl<K, H, M, const K_LEN: usize> KeyWrapper for RsaOaepKeyWrapper<'_, '_, K, H, M>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
    H: RsaPssHash + OAEPHash,
    M: RsaPssHash + OAEPHash,
{
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        oaep_identifier::<H, M>()
    }

    /// The modulus's length, whatever the key's.
    fn wrapped_len(&self, _key_len: usize) -> usize {
        K_LEN
    }

    fn wrap_out(&self, key: &[u8], out: &mut [u8]) -> Result<usize, PkixError> {
        let ciphertext: &mut [u8; K_LEN] = out
            .get_mut(..K_LEN)
            .and_then(|out| out.try_into().ok())
            .ok_or(Error::new(ErrorKind::InsufficientSize { required: K_LEN }, 0))?;
        let key = KeyMaterial::<MAX_KEY_LEN>::from_bytes_as_type(key, KeyType::SymmetricCipherKey)
            .map_err(KeyTransportError::KeyMaterialError)?;
        // Held only for this call, which hands the RNG to nothing that could call back.
        let mut rng = self.rng.try_borrow_mut().map_err(|_| {
            KeyTransportError::RNGError(RNGError::GenericError("the wrapper's RNG is in use"))
        })?;
        let params = OAEPParams::<H, M>::new(&[]);
        Ok(self.pk.transport_out(&mut **rng, params, &key, ciphertext)?)
    }
}

/// Which hashes an [`RsaOaepKeyUnwrapper`] accepts, as the OAEP hash and as MGF1's, of the
/// five it supports. The default accepts them all.
///
/// ```
/// use bouncycastle_pkix::operator::oid;
/// use bouncycastle_pkix::operator::rsa_oaep::RsaOaepPolicy;
///
/// let sha2 = [oid::ID_SHA256, oid::ID_SHA384, oid::ID_SHA512];
/// let policy = RsaOaepPolicy::new().hashes(&sha2).mgf1_hashes(&sha2);
/// # let _ = policy;
/// ```
#[derive(Clone, Copy, Debug)]
pub struct RsaOaepPolicy<'a> {
    hashes: Option<&'a [Oid<'a>]>,
    mgf1_hashes: Option<&'a [Oid<'a>]>,
}

impl<'a> RsaOaepPolicy<'a> {
    /// The policy that accepts everything the unwrapper supports.
    pub const fn new() -> Self {
        RsaOaepPolicy { hashes: None, mgf1_hashes: None }
    }

    /// Accepts only the listed hashes as the OAEP hash.
    pub const fn hashes(mut self, accepted: &'a [Oid<'a>]) -> Self {
        self.hashes = Some(accepted);
        self
    }

    /// Accepts only the listed hashes as MGF1's.
    pub const fn mgf1_hashes(mut self, accepted: &'a [Oid<'a>]) -> Self {
        self.mgf1_hashes = Some(accepted);
        self
    }
}

impl Default for RsaOaepPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// One of the hashes RFC 4055 Section 2.1 lists for RSAES-OAEP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OaepHashAlgorithm {
    /// SHA-1, the default of an absent field.
    Sha1,
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl OaepHashAlgorithm {
    /// The hash's object identifier.
    pub const fn oid(self) -> Oid<'static> {
        match self {
            OaepHashAlgorithm::Sha1 => ID_SHA1,
            OaepHashAlgorithm::Sha224 => ID_SHA224,
            OaepHashAlgorithm::Sha256 => ID_SHA256,
            OaepHashAlgorithm::Sha384 => ID_SHA384,
            OaepHashAlgorithm::Sha512 => ID_SHA512,
        }
    }

    /// The hash `is` holds of: the identifier's hash, or its MGF1's.
    fn named(is: impl Fn(&[u8]) -> bool) -> Option<Self> {
        [
            (OaepHashAlgorithm::Sha1, SHA1::OID_DER),
            (OaepHashAlgorithm::Sha224, SHA224::OID_DER),
            (OaepHashAlgorithm::Sha256, SHA256::OID_DER),
            (OaepHashAlgorithm::Sha384, SHA384::OID_DER),
            (OaepHashAlgorithm::Sha512, SHA512::OID_DER),
        ]
        .into_iter()
        .find_map(|(hash, oid_der)| is(oid_der).then_some(hash))
    }
}

/// What an `id-RSAES-OAEP` identifier names, as a private key is handed it: the hash and
/// MGF1's hash. The mask generation function is MGF1 and P is empty; an identifier that
/// says otherwise does not reach a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsaOaepParameters {
    /// The hash over P.
    pub hash: OaepHashAlgorithm,
    /// MGF1's hash.
    pub mgf1_hash: OaepHashAlgorithm,
}

/// The private key of an RSA key-transport recipient: the workspace's
/// [`RSAKEMPrivateKey`], or a key held in a token or an HSM, which is handed the functions
/// as data and names them to the device (the hash and MGF of a PKCS #11 OAEP mechanism,
/// say).
///
/// # 🚨 Security Considerations 🚨
/// An implementation reports every ciphertext it does not decrypt as the one
/// [`KeyTransportError::DecryptionFailed`], and takes the same time over each.
pub trait KeyTransportPrivateKey {
    /// The key's algorithm, as its certificate's `SubjectPublicKeyInfo` carries it:
    /// `rsaEncryption`. A key under another does not decrypt.
    fn algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// Decrypts `encrypted` with RSAES-OAEP under `parameters`, writing the key it carried
    /// to the front of `key` and returning its length. `key` is zeroized first, and holds
    /// nothing of a key after an error.
    ///
    /// # Errors
    /// [`KeyTransportError::DecryptionFailed`] for a ciphertext that does not decrypt, and
    /// [`ErrorKind::InsufficientSize`] if `key` is shorter than what was carried.
    fn recover_key_out(
        &self,
        parameters: &RsaOaepParameters,
        encrypted: &[u8],
        key: &mut [u8],
    ) -> Result<usize, PkixError>;
}

impl<K, const K_LEN: usize> RSAKEMPrivateKeyRecover<K_LEN> for RSAKEMPrivateKey<K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    fn recover<H: OAEPHash, M: OAEPHash>(
        &self,
        encrypted: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PkixError> {
        out.fill(0);
        // A ciphertext is the modulus's length; its length is public.
        let ciphertext: &[u8; K_LEN] =
            encrypted.try_into().map_err(|_| KeyTransportError::DecryptionFailed)?;
        let mut key = Secret::<[u8; MAX_KEY_LEN]>::new();
        let len = self.recover_out(ciphertext, OAEPParams::<H, M>::new(&[]), &mut key)?;
        let recovered = key.get(..len).unwrap_or(&[]);
        out.get_mut(..len)
            .ok_or(Error::new(ErrorKind::InsufficientSize { required: len }, 0))?
            .copy_from_slice(recovered);
        Ok(len)
    }
}

/// The key's decryption under a hash and an MGF1 hash named as types.
trait RSAKEMPrivateKeyRecover<const K_LEN: usize> {
    fn recover<H: OAEPHash, M: OAEPHash>(
        &self,
        encrypted: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PkixError>;

    /// The hash is `H`; MGF1's is `mgf1_hash`.
    fn recover_with<H: OAEPHash>(
        &self,
        mgf1_hash: OaepHashAlgorithm,
        encrypted: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PkixError> {
        match mgf1_hash {
            OaepHashAlgorithm::Sha1 => self.recover::<H, SHA1>(encrypted, out),
            OaepHashAlgorithm::Sha224 => self.recover::<H, SHA224>(encrypted, out),
            OaepHashAlgorithm::Sha256 => self.recover::<H, SHA256>(encrypted, out),
            OaepHashAlgorithm::Sha384 => self.recover::<H, SHA384>(encrypted, out),
            OaepHashAlgorithm::Sha512 => self.recover::<H, SHA512>(encrypted, out),
        }
    }
}

impl<K, const K_LEN: usize> KeyTransportPrivateKey for RSAKEMPrivateKey<K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier {
            algorithm: oid::RSA_ENCRYPTION,
            parameters: Some(AlgorithmParameters::Null(Null)),
        }
    }

    fn recover_key_out(
        &self,
        parameters: &RsaOaepParameters,
        encrypted: &[u8],
        key: &mut [u8],
    ) -> Result<usize, PkixError> {
        let mgf1_hash = parameters.mgf1_hash;
        match parameters.hash {
            OaepHashAlgorithm::Sha1 => self.recover_with::<SHA1>(mgf1_hash, encrypted, key),
            OaepHashAlgorithm::Sha224 => self.recover_with::<SHA224>(mgf1_hash, encrypted, key),
            OaepHashAlgorithm::Sha256 => self.recover_with::<SHA256>(mgf1_hash, encrypted, key),
            OaepHashAlgorithm::Sha384 => self.recover_with::<SHA384>(mgf1_hash, encrypted, key),
            OaepHashAlgorithm::Sha512 => self.recover_with::<SHA512>(mgf1_hash, encrypted, key),
        }
    }
}

/// Whether `list`, if there is one, has `hash`.
fn accepted(list: Option<&[Oid<'_>]>, hash: OaepHashAlgorithm) -> bool {
    list.is_none_or(|list| list.contains(&hash.oid()))
}

/// A [`KeyUnwrapper`] that recovers a content-encryption key with an RSA private key, from
/// a ciphertext under `id-RSAES-OAEP`. The hash and MGF1's hash are the ones the
/// identifier's parameters name, each one of RFC 4055 Section 2.1's five, with the empty P.
/// The key is any [`KeyTransportPrivateKey`]: one held in a device is a key type, not
/// another unwrapper.
///
/// Any other identifier, and a key that is not an `rsaEncryption` key, is
/// [`PkixError::AlgorithmMismatch`], and a hash the policy does not accept is
/// [`PkixError::NotAcceptedByPolicy`].
pub struct RsaOaepKeyUnwrapper<'k, 'p, S: KeyTransportPrivateKey + ?Sized> {
    sk: &'k S,
    policy: RsaOaepPolicy<'p>,
}

impl<'k, S: KeyTransportPrivateKey + ?Sized> RsaOaepKeyUnwrapper<'k, 'static, S> {
    /// An unwrapper with `sk` that accepts every hash it supports.
    pub fn new(sk: &'k S) -> Self {
        RsaOaepKeyUnwrapper { sk, policy: RsaOaepPolicy::new() }
    }
}

impl<'k, S: KeyTransportPrivateKey + ?Sized> RsaOaepKeyUnwrapper<'k, '_, S> {
    /// The unwrapper limited to what `policy` accepts.
    pub fn with_policy<'p>(self, policy: RsaOaepPolicy<'p>) -> RsaOaepKeyUnwrapper<'k, 'p, S> {
        RsaOaepKeyUnwrapper { sk: self.sk, policy }
    }
}

impl<S: KeyTransportPrivateKey + ?Sized> KeyUnwrapper for RsaOaepKeyUnwrapper<'_, '_, S> {
    fn unwrap_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        wrapped: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PkixError> {
        // Nothing stale is left where a key is looked for, whichever way this returns.
        out.fill(0);
        let functions = OaepFunctions::of(algorithm).ok_or(PkixError::AlgorithmMismatch)?;
        let hash = OaepHashAlgorithm::named(|oid_der| functions.hash_is_der(oid_der));
        let mgf1_hash = OaepHashAlgorithm::named(|oid_der| functions.mgf1_hash_is_der(oid_der));
        let (Some(hash), Some(mgf1_hash)) = (hash, mgf1_hash) else {
            return Err(PkixError::AlgorithmMismatch);
        };
        if self.sk.algorithm().algorithm != oid::RSA_ENCRYPTION {
            return Err(PkixError::AlgorithmMismatch);
        }
        if !accepted(self.policy.hashes, hash) || !accepted(self.policy.mgf1_hashes, mgf1_hash) {
            return Err(PkixError::NotAcceptedByPolicy);
        }
        self.sk.recover_key_out(&RsaOaepParameters { hash, mgf1_hash }, wrapped, out)
    }
}
