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
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::{
    OAEPHash, OAEPParams, RSAKEMPrivateKey, RSAKEMPublicKey, RSASigningSize, RSASize,
};

use crate::PkixError;
use crate::asn1::{Error, ErrorKind, Oid};
use crate::operator::algorithms::{OaepFunctions, RsaPssHash, oaep_identifier};
use crate::operator::{KeyUnwrapper, KeyWrapper};
use crate::x509::AlgorithmIdentifier;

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

/// Whether `list`, if there is one, has the hash whose DER OBJECT IDENTIFIER is `oid_der`.
fn accepted(list: Option<&[Oid<'_>]>, oid_der: &[u8]) -> bool {
    list.is_none_or(|list| list.iter().any(|oid| oid_der.get(2..) == Some(oid.as_bytes())))
}

/// A [`KeyUnwrapper`] that recovers a content-encryption key with an RSA private key, from
/// a ciphertext under `id-RSAES-OAEP`. The hash and MGF1's hash are the ones the
/// identifier's parameters name, each one of RFC 4055 Section 2.1's five, with the empty P.
/// A device that holds the private key implements [`KeyUnwrapper`] itself.
///
/// Any other identifier is [`PkixError::AlgorithmMismatch`], and a hash the policy does not
/// accept is [`PkixError::NotAcceptedByPolicy`].
pub struct RsaOaepKeyUnwrapper<'k, 'p, K: RSASize> {
    sk: &'k RSAKEMPrivateKey<K>,
    policy: RsaOaepPolicy<'p>,
}

impl<'k, K: RSASize> RsaOaepKeyUnwrapper<'k, 'static, K> {
    /// An unwrapper with `sk` that accepts every hash it supports.
    pub fn new(sk: &'k RSAKEMPrivateKey<K>) -> Self {
        RsaOaepKeyUnwrapper { sk, policy: RsaOaepPolicy::new() }
    }
}

impl<'k, K: RSASize> RsaOaepKeyUnwrapper<'k, '_, K> {
    /// The unwrapper limited to what `policy` accepts.
    pub fn with_policy<'p>(self, policy: RsaOaepPolicy<'p>) -> RsaOaepKeyUnwrapper<'k, 'p, K> {
        RsaOaepKeyUnwrapper { sk: self.sk, policy }
    }
}

impl<K, const K_LEN: usize> RsaOaepKeyUnwrapper<'_, '_, K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    /// Recovers the key under `H` and MGF1 with `M`.
    fn recover<H, M>(&self, wrapped: &[u8], out: &mut [u8]) -> Result<usize, PkixError>
    where
        H: RsaPssHash + OAEPHash,
        M: RsaPssHash + OAEPHash,
    {
        if !accepted(self.policy.hashes, H::OID_DER)
            || !accepted(self.policy.mgf1_hashes, M::OID_DER)
        {
            return Err(PkixError::NotAcceptedByPolicy);
        }
        // A ciphertext is the modulus's length; its length is public.
        let ciphertext: &[u8; K_LEN] =
            wrapped.try_into().map_err(|_| KeyTransportError::DecryptionFailed)?;
        let mut key = Secret::<[u8; MAX_KEY_LEN]>::new();
        let len = self.sk.recover_out(ciphertext, OAEPParams::<H, M>::new(&[]), &mut key)?;
        let recovered = key.get(..len).unwrap_or(&[]);
        out.get_mut(..len)
            .ok_or(Error::new(ErrorKind::InsufficientSize { required: len }, 0))?
            .copy_from_slice(recovered);
        Ok(len)
    }

    /// The hash is `H`; MGF1's is the one `functions` names.
    fn recover_with<H: RsaPssHash + OAEPHash>(
        &self,
        functions: &OaepFunctions<'_>,
        wrapped: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PkixError> {
        if functions.mgf1_hash_is::<SHA1>() {
            self.recover::<H, SHA1>(wrapped, out)
        } else if functions.mgf1_hash_is::<SHA224>() {
            self.recover::<H, SHA224>(wrapped, out)
        } else if functions.mgf1_hash_is::<SHA256>() {
            self.recover::<H, SHA256>(wrapped, out)
        } else if functions.mgf1_hash_is::<SHA384>() {
            self.recover::<H, SHA384>(wrapped, out)
        } else if functions.mgf1_hash_is::<SHA512>() {
            self.recover::<H, SHA512>(wrapped, out)
        } else {
            Err(PkixError::AlgorithmMismatch)
        }
    }
}

impl<K, const K_LEN: usize> KeyUnwrapper for RsaOaepKeyUnwrapper<'_, '_, K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    fn unwrap_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        wrapped: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PkixError> {
        let functions = OaepFunctions::of(algorithm).ok_or(PkixError::AlgorithmMismatch)?;
        if functions.hash_is::<SHA1>() {
            self.recover_with::<SHA1>(&functions, wrapped, out)
        } else if functions.hash_is::<SHA224>() {
            self.recover_with::<SHA224>(&functions, wrapped, out)
        } else if functions.hash_is::<SHA256>() {
            self.recover_with::<SHA256>(&functions, wrapped, out)
        } else if functions.hash_is::<SHA384>() {
            self.recover_with::<SHA384>(&functions, wrapped, out)
        } else if functions.hash_is::<SHA512>() {
            self.recover_with::<SHA512>(&functions, wrapped, out)
        } else {
            Err(PkixError::AlgorithmMismatch)
        }
    }
}
