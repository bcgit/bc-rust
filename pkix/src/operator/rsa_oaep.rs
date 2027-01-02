//! RSAES-OAEP key transport (RFC 8017 Section 7.1) as the [`KeyWrapper`] and
//! [`KeyUnwrapper`] of a CMS key-transport recipient (RFC 3560), over the RSA module's
//! key-establishment keys.
//!
//! The hash and MGF1's hash are each one of RFC 4055 Section 2.1's five (SHA-1, SHA-224,
//! SHA-256, SHA-384, SHA-512), and P is empty, the one value "Implementations MUST support".
//! A wrapper names the two in its type; an unwrapper takes them from the message, of those
//! its [`RSA_OAEPPolicy`] accepts. The public key comes from a certificate through
//! [`Certificate::public_key`](crate::x509::Certificate::public_key).
//!
//! # 🚨 Security Considerations 🚨
//!
//! An unwrapper reports every ciphertext it does not decrypt as the one
//! [`KeyTransportError::DecryptionFailed`], computed without branching on the padding. A
//! caller must keep it that way: nothing that tells a sender why a message was refused may
//! be reported, logged or timed.

use core::marker::PhantomData;

use bouncycastle_core::errors::KeyTransportError;
use bouncycastle_core::key_material::{KeyMaterial, KeyType, Secret};
use bouncycastle_core::key_transport_key::{KeyTransportDecryptingKey, KeyTransportEncryptingKey};
use bouncycastle_core::traits::{AlgorithmOID, RNG};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::{
    OAEPHash, OAEPParams, RSAKEMPrivateKey, RSAKEMPublicKey, RSASigningSize, RSASize,
};

use crate::PKIXError;
use crate::asn1::{Error, ErrorKind, Null, OID};
use crate::operator::algorithms::{OAEPFunctions, RSA_PSSHash, oaep_identifier};
use crate::operator::oid::{ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512};
use crate::operator::{KeyUnwrapper, KeyWrapper, check_key, zeroized_on_error};
use crate::x509::AlgorithmIdentifier;
use crate::x509::{AlgorithmParameters, oid};

/// The longest content-encryption key transported: the key-material buffer's size.
const MAX_KEY_LEN: usize = 64;

/// A [`KeyWrapper`] that encrypts a content-encryption key to an RSA public key with
/// RSAES-OAEP over `H` and MGF1 with `M`, writing `id-RSAES-OAEP` with those parameters.
/// The seed of each encryption is drawn from the RNG the key is wrapped with.
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAKEMPrivateKey;
/// use bouncycastle_pkix::operator::rsa_oaep::{RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper};
/// use bouncycastle_pkix::operator::{KeyUnwrapper, KeyWrapper};
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
///
/// let wrapper = RSA_OAEPKeyWrapper::<_, SHA256>::new(&pk);
/// let mut wrapped = [0u8; 256];
/// let len = wrapper.wrap_out(&mut rng, &[0x42; 16], &mut wrapped)?;
///
/// let unwrapper = RSA_OAEPKeyUnwrapper::new(&sk);
/// let mut key = [0u8; 256];
/// let algorithm = wrapper.algorithm_identifier();
/// let key_len = unwrapper.unwrap_out(&algorithm, &wrapped[..len], &mut key)?;
/// assert_eq!(&key[..key_len], &[0x42; 16]);
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
#[allow(non_camel_case_types)]
pub struct RSA_OAEPKeyWrapper<'k, K: RSASize, H, M = H> {
    pk: &'k RSAKEMPublicKey<K>,
    _hashes: PhantomData<(H, M)>,
}

impl<'k, K: RSASize, H, M> RSA_OAEPKeyWrapper<'k, K, H, M> {
    /// A wrapper to `pk`, which is used as it is given: nothing here completes the partial
    /// public-key validation of SP 800-56B Rev. 2 Section 6.4.2.2, of which the key's constructor
    /// made the tests that need no RNG. A caller that needs the rest of a key it received calls
    /// [`RSAKEMPublicKey::validate`] on the key first.
    pub fn new(pk: &'k RSAKEMPublicKey<K>) -> Self {
        RSA_OAEPKeyWrapper { pk, _hashes: PhantomData }
    }
}

impl<K, H, M, const K_LEN: usize> KeyWrapper for RSA_OAEPKeyWrapper<'_, K, H, M>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
    H: RSA_PSSHash + OAEPHash,
    M: RSA_PSSHash + OAEPHash,
{
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        oaep_identifier::<H, M>()
    }

    /// The modulus's length, whatever the key's.
    fn wrapped_len(&self, _key_len: usize) -> usize {
        K_LEN
    }

    fn wrap_out(&self, rng: &mut dyn RNG, key: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        out.fill(0);
        let ciphertext: &mut [u8; K_LEN] = out
            .get_mut(..K_LEN)
            .and_then(|out| out.try_into().ok())
            .ok_or(Error::new(ErrorKind::InsufficientSize { required: K_LEN }, 0))?;
        let key = KeyMaterial::<MAX_KEY_LEN>::from_bytes_as_type(key, KeyType::SymmetricCipherKey)
            .map_err(KeyTransportError::KeyMaterialError)?;
        let params = OAEPParams::<H, M>::new(&[]);
        Ok(self.pk.transport_out(rng, params, &key, ciphertext)?)
    }
}

/// Which hashes an [`RSA_OAEPKeyUnwrapper`] accepts, as the OAEP hash and as MGF1's, of the
/// five it supports. The default accepts them all.
///
/// ```
/// use bouncycastle_pkix::operator::oid;
/// use bouncycastle_pkix::operator::rsa_oaep::RSA_OAEPPolicy;
///
/// let sha2 = [oid::ID_SHA256, oid::ID_SHA384, oid::ID_SHA512];
/// let policy = RSA_OAEPPolicy::new().hashes(&sha2).mgf1_hashes(&sha2);
/// # let _ = policy;
/// ```
#[derive(Clone, Copy, Debug)]
#[allow(non_camel_case_types)]
pub struct RSA_OAEPPolicy<'a> {
    hashes: Option<&'a [OID<'a>]>,
    mgf1_hashes: Option<&'a [OID<'a>]>,
}

impl<'a> RSA_OAEPPolicy<'a> {
    /// The policy that accepts everything the unwrapper supports.
    pub const fn new() -> Self {
        RSA_OAEPPolicy { hashes: None, mgf1_hashes: None }
    }

    /// Accepts only the listed hashes as the OAEP hash.
    pub const fn hashes(mut self, accepted: &'a [OID<'a>]) -> Self {
        self.hashes = Some(accepted);
        self
    }

    /// Accepts only the listed hashes as MGF1's.
    pub const fn mgf1_hashes(mut self, accepted: &'a [OID<'a>]) -> Self {
        self.mgf1_hashes = Some(accepted);
        self
    }
}

impl Default for RSA_OAEPPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// One of the hashes RFC 4055 Section 2.1 lists for RSAES-OAEP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAEPHashAlgorithm {
    /// SHA-1, the default of an absent field.
    SHA1,
    /// SHA-224.
    SHA224,
    /// SHA-256.
    SHA256,
    /// SHA-384.
    SHA384,
    /// SHA-512.
    SHA512,
}

impl OAEPHashAlgorithm {
    /// The hash's object identifier.
    pub const fn oid(self) -> OID<'static> {
        match self {
            OAEPHashAlgorithm::SHA1 => ID_SHA1,
            OAEPHashAlgorithm::SHA224 => ID_SHA224,
            OAEPHashAlgorithm::SHA256 => ID_SHA256,
            OAEPHashAlgorithm::SHA384 => ID_SHA384,
            OAEPHashAlgorithm::SHA512 => ID_SHA512,
        }
    }

    /// The hash `is` holds of: the identifier's hash, or its MGF1's.
    fn named(is: impl Fn(&[u8]) -> bool) -> Option<Self> {
        [
            (OAEPHashAlgorithm::SHA1, SHA1::OID_DER),
            (OAEPHashAlgorithm::SHA224, SHA224::OID_DER),
            (OAEPHashAlgorithm::SHA256, SHA256::OID_DER),
            (OAEPHashAlgorithm::SHA384, SHA384::OID_DER),
            (OAEPHashAlgorithm::SHA512, SHA512::OID_DER),
        ]
        .into_iter()
        .find_map(|(hash, oid_der)| is(oid_der).then_some(hash))
    }
}

/// What an `id-RSAES-OAEP` identifier names, as a private key is handed it: the hash and
/// MGF1's hash. The mask generation function is MGF1 and P is empty; an identifier that
/// says otherwise does not reach a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub struct RSA_OAEPParameters {
    /// The hash over P.
    pub hash: OAEPHashAlgorithm,
    /// MGF1's hash.
    pub mgf1_hash: OAEPHashAlgorithm,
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
        parameters: &RSA_OAEPParameters,
        encrypted: &[u8],
        key: &mut [u8],
    ) -> Result<usize, PKIXError>;
}

impl<K, const K_LEN: usize> RSAKEMPrivateKeyRecover<K_LEN> for RSAKEMPrivateKey<K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    fn recover<H: OAEPHash, M: OAEPHash>(
        &self,
        encrypted: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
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
    ) -> Result<usize, PKIXError>;

    /// The hash is `H`; MGF1's is `mgf1_hash`.
    fn recover_with<H: OAEPHash>(
        &self,
        mgf1_hash: OAEPHashAlgorithm,
        encrypted: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        match mgf1_hash {
            OAEPHashAlgorithm::SHA1 => self.recover::<H, SHA1>(encrypted, out),
            OAEPHashAlgorithm::SHA224 => self.recover::<H, SHA224>(encrypted, out),
            OAEPHashAlgorithm::SHA256 => self.recover::<H, SHA256>(encrypted, out),
            OAEPHashAlgorithm::SHA384 => self.recover::<H, SHA384>(encrypted, out),
            OAEPHashAlgorithm::SHA512 => self.recover::<H, SHA512>(encrypted, out),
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
        parameters: &RSA_OAEPParameters,
        encrypted: &[u8],
        key: &mut [u8],
    ) -> Result<usize, PKIXError> {
        let mgf1_hash = parameters.mgf1_hash;
        match parameters.hash {
            OAEPHashAlgorithm::SHA1 => self.recover_with::<SHA1>(mgf1_hash, encrypted, key),
            OAEPHashAlgorithm::SHA224 => self.recover_with::<SHA224>(mgf1_hash, encrypted, key),
            OAEPHashAlgorithm::SHA256 => self.recover_with::<SHA256>(mgf1_hash, encrypted, key),
            OAEPHashAlgorithm::SHA384 => self.recover_with::<SHA384>(mgf1_hash, encrypted, key),
            OAEPHashAlgorithm::SHA512 => self.recover_with::<SHA512>(mgf1_hash, encrypted, key),
        }
    }
}

/// Whether `list`, if there is one, has `hash`.
fn accepted(list: Option<&[OID<'_>]>, hash: OAEPHashAlgorithm) -> bool {
    list.is_none_or(|list| list.contains(&hash.oid()))
}

/// A [`KeyUnwrapper`] that recovers a content-encryption key with an RSA private key, from
/// a ciphertext under `id-RSAES-OAEP`. The hash and MGF1's hash are the ones the
/// identifier's parameters name, each one of RFC 4055 Section 2.1's five, with the empty P.
/// The key is any [`KeyTransportPrivateKey`]: one held in a device is a key type, not
/// another unwrapper.
///
/// Any other identifier, and a key that is not an `rsaEncryption` key, is
/// [`PKIXError::AlgorithmMismatch`], and a hash the policy does not accept is
/// [`PKIXError::NotAcceptedByPolicy`]. A recovered key that is empty or all zero, as a device that
/// reports success and writes nothing leaves, is [`PKIXError::Cipher`].
#[allow(non_camel_case_types)]
pub struct RSA_OAEPKeyUnwrapper<'k, 'p, S: KeyTransportPrivateKey + ?Sized> {
    sk: &'k S,
    policy: RSA_OAEPPolicy<'p>,
}

impl<'k, S: KeyTransportPrivateKey + ?Sized> RSA_OAEPKeyUnwrapper<'k, 'static, S> {
    /// An unwrapper with `sk` that accepts every hash it supports.
    pub fn new(sk: &'k S) -> Self {
        RSA_OAEPKeyUnwrapper { sk, policy: RSA_OAEPPolicy::new() }
    }
}

impl<'k, S: KeyTransportPrivateKey + ?Sized> RSA_OAEPKeyUnwrapper<'k, '_, S> {
    /// The unwrapper limited to what `policy` accepts.
    pub fn with_policy<'p>(self, policy: RSA_OAEPPolicy<'p>) -> RSA_OAEPKeyUnwrapper<'k, 'p, S> {
        RSA_OAEPKeyUnwrapper { sk: self.sk, policy }
    }
}

impl<S: KeyTransportPrivateKey + ?Sized> KeyUnwrapper for RSA_OAEPKeyUnwrapper<'_, '_, S> {
    fn unwrap_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        wrapped: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        // Nothing stale is left where a key is looked for, whichever way this returns.
        out.fill(0);
        let functions = OAEPFunctions::of(algorithm).ok_or(PKIXError::AlgorithmMismatch)?;
        let hash = OAEPHashAlgorithm::named(|oid_der| functions.hash_is_der(oid_der));
        let mgf1_hash = OAEPHashAlgorithm::named(|oid_der| functions.mgf1_hash_is_der(oid_der));
        let (Some(hash), Some(mgf1_hash)) = (hash, mgf1_hash) else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        if self.sk.algorithm().algorithm != oid::RSA_ENCRYPTION {
            return Err(PKIXError::AlgorithmMismatch);
        }
        if !accepted(self.policy.hashes, hash) || !accepted(self.policy.mgf1_hashes, mgf1_hash) {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        let parameters = RSA_OAEPParameters { hash, mgf1_hash };
        zeroized_on_error(out, |out| {
            let required = self.sk.recover_key_out(&parameters, wrapped, out)?;
            let key = out
                .get(..required)
                .ok_or(Error::new(ErrorKind::InsufficientSize { required }, 0))?;
            check_key(key)?;
            Ok(required)
        })
    }
}
