//! RSASSA-PKCS1-v1_5 (RFC 8017 §8.2); described on [`RSASSA_PKCS1_v1_5`].

use crate::rsa::emsa_pkcs1_v1_5::{
    emsa_pkcs1_v1_5_encode_from_hash, emsa_pkcs1_v1_5_verify_from_hash,
};
use crate::rsa::rsassa::{RSADeterministicSignatureAlgorithm, RSASignatureAlgorithm};
use crate::rsa::size::{RSASize, min_strength};
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::SignatureAlgorithm;
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, CollisionResistantHash, HashAlgParams, HashOneShot,
};
use bouncycastle_utils::const_str::ConstStr;
use core::marker::PhantomData;

/// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2) over the hash `H` at the modulus size `K`: the algorithm
/// marker the key role traits are implemented over, named `RSASSA-PKCS1-v1_5-<hash>`
/// (`RSASSA-PKCS1-v1_5-SHA256`), at the lesser of the size's and the hash's strength.
/// [`RSAPrivateKey`](crate::rsa::RSAPrivateKey) signs through [`DeterministicSigningKey`](bouncycastle_core::signature_key::DeterministicSigningKey) at a signing size: PKCS#1 v1.5
/// draws nothing, so the same key and message always give the same signature.
/// [`RSAPublicKey`](crate::rsa::RSAPublicKey) verifies through [`VerifyingKey`](bouncycastle_core::signature_key::VerifyingKey) at any size. The key names
/// the marker, so a call names nothing: `sk.sign_deterministic(msg, ())`.
/// RSA has no context, so `ctx` is `()`.
///
/// Signing requires a [`CollisionResistantHash`]; verification does not. A key over SHA-1
/// verifies and does not sign:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::signature_key::DeterministicOneShotSigningKey;
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAPrivateComponents;
/// use bouncycastle_modexp::rsa::RSASSA_PKCS1_v1_5;
/// use bouncycastle_digest::sha1::SHA1;
///
/// let z = [0u64; 16];
/// let sk = RSAPrivateComponents::<RSA2048>::from_crt_components(&z, &z, &z, &z, &z, 65537).unwrap();
/// let sk = sk.key::<RSASSA_PKCS1_v1_5<RSA2048, SHA1>>();
/// let _ = DeterministicOneShotSigningKey::<RSASSA_PKCS1_v1_5<RSA2048, SHA1>, 256>::sign_deterministic(
///     &sk, b"message", None,
/// );
/// ```
///
/// A caller who must make such a signature names the hash as
/// [`WithoutCollisionResistance<SHA1>`](bouncycastle_core::hazmat::WithoutCollisionResistance).
#[allow(non_camel_case_types)]
pub struct RSASSA_PKCS1_v1_5<K: RSASize, H> {
    _params: PhantomData<(K, H)>,
}

impl<K: RSASize, H: HashAlgParams> RSASSA_PKCS1_v1_5<K, H> {
    const NAME: ConstStr<40> = ConstStr::concat(&["RSASSA-PKCS1-v1_5-", H::ALG_NAME]);
}

impl<K: RSASize, H: HashAlgParams> Algorithm for RSASSA_PKCS1_v1_5<K, H> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength =
        min_strength(K::STRENGTH, H::MAX_SECURITY_STRENGTH);
}

impl<K: RSASize, H: HashAlgParams> SignatureAlgorithm for RSASSA_PKCS1_v1_5<K, H> {
    type Context<'c> = ();
}

impl<K: RSASize, H: HashOneShot + HashAlgParams + AlgorithmOID> RSASignatureAlgorithm
    for RSASSA_PKCS1_v1_5<K, H>
{
    type Size = K;
    type Hash = H;

    fn emsa_verify<const K_LEN: usize>(m_hash: &[u8], em: &[u8; K_LEN]) -> bool {
        const { assert!(K_LEN == K::K_LEN, "K_LEN is the size's modulus length") };
        emsa_pkcs1_v1_5_verify_from_hash::<H, K_LEN>(m_hash, em)
    }
}

impl<K: RSASize, H: HashOneShot + HashAlgParams + AlgorithmOID + CollisionResistantHash>
    RSADeterministicSignatureAlgorithm for RSASSA_PKCS1_v1_5<K, H>
{
    fn emsa_encode<const K_LEN: usize>(m_hash: &[u8]) -> Result<[u8; K_LEN], SignatureError> {
        const { assert!(K_LEN == K::K_LEN, "K_LEN is the size's modulus length") };
        emsa_pkcs1_v1_5_encode_from_hash::<H, K_LEN>(m_hash)
    }
}
