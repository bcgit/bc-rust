//! The RSA traditional components, RSASSA-PSS and RSASSA-PKCS1-v1_5 from
//! [`bouncycastle_modexp::rsa`]: their keys in that module's raw encodings, the public key `n ||
//! e` and the private key `p || q || dP || dQ || qInv || e`, and the signature RSASSA-PSS-SIGN's
//! or RSASSA-PKCS1-V1_5-SIGN's output, the modulus length (RFC 8017 Sections 8.1.1 and 8.2.1),
//! as RFC 10073 Section 4 has it. RFC 10073's own encodings of the keys, an `RSAPublicKey` and an
//! `RSAPrivateKey`, are written and read by `bouncycastle-pkix`.

use crate::mldsa_composite::engine::TradComponent;
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::signature_key::{DeterministicSigningKey, OneShotVerifyingKey, SigningKey};
use bouncycastle_core::traits::{
    FinishToken, KeyPairGenerator, PrivateKey, PublicKey, RNG, SignatureSigner,
};
use bouncycastle_modexp::rsa::{
    RSADeterministicSignatureAlgorithm, RSADeterministicSigner, RSAPrivateKey, RSAPublicKey,
    RSARandomizedSignatureAlgorithm, RSASSA_PKCS1_v1_5, RSASSA_PSS, RSASigner, RSASigningSize,
    RSASize,
};

/// What an encoder or signer returns for a buffer of the wrong length, which the composite never
/// passes: its buffers are cut at the components' lengths.
const SHORT: SignatureError = SignatureError::LengthError("output buffer is too short");

/// RSASSA-PSS over the modulus size `K` and the hash `H`, with MGF1 over `H` and a salt of `H`'s
/// output length, which RFC 10073 Section 6.1 fixes and are `RSASSA_PSS`'s `Conventional`
/// parameters.
impl<K, H, const K_LEN: usize, const PK_LEN: usize, const SK_LEN: usize> TradComponent
    for RSASSA_PSS<K, H>
where
    K: RSASigningSize
        + RSASize<
            Modulus = [u8; K_LEN],
            PublicKeyEncoded = [u8; PK_LEN],
            PrivateKeyEncoded = [u8; SK_LEN],
        > + 'static,
    H: 'static,
    Self: RSARandomizedSignatureAlgorithm<Size = K>,
{
    type PublicKey = RSAPublicKey<Self>;
    type PrivateKey = RSAPrivateKey<Self>;
    type Signer<'k> = RSASigner<'k, Self>;

    const NAME: &'static str = <Self as bouncycastle_core::traits::Algorithm>::ALG_NAME;
    const PK_LEN: usize = PK_LEN;
    const SK_LEN: usize = SK_LEN;
    const SIG_MAX_LEN: usize = K_LEN;
    const SIG_LEN_IS_FIXED: bool = true;

    fn zeroized() -> RSAPrivateKey<Self> {
        RSAPrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut RSAPrivateKey<Self>) -> Result<(), SignatureError> {
        <RSAPrivateKey<Self> as KeyPairGenerator>::generate_out(rng, sk)
    }

    fn pub_key(sk: &RSAPrivateKey<Self>) -> Result<RSAPublicKey<Self>, SignatureError> {
        sk.pub_key()
    }

    fn encode_public_key(pk: &RSAPublicKey<Self>, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<PK_LEN>() {
            <RSAPublicKey<Self> as PublicKey<PK_LEN>>::encode_out(pk, out);
        }
    }

    fn decode_public_key(bytes: &[u8]) -> Result<RSAPublicKey<Self>, KeyDecodingError> {
        <RSAPublicKey<Self> as PublicKey<PK_LEN>>::from_bytes(bytes)
    }

    fn encode_private_key(sk: &RSAPrivateKey<Self>, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<SK_LEN>() {
            <RSAPrivateKey<Self> as PrivateKey<SK_LEN>>::encode_out(sk, out);
        }
    }

    fn decode_private_key_out(
        bytes: &[u8],
        sk: &mut RSAPrivateKey<Self>,
    ) -> Result<(), KeyDecodingError> {
        *sk = <RSAPrivateKey<Self> as PrivateKey<SK_LEN>>::from_bytes(bytes)?;
        Ok(())
    }

    fn create_signer<'k>(
        sk: &'k RSAPrivateKey<Self>,
        rng: &mut dyn RNG,
    ) -> Result<RSASigner<'k, Self>, SignatureError> {
        <RSAPrivateKey<Self> as SigningKey<Self, K_LEN>>::create_signer(sk, (), rng)
    }

    fn finish_signer(
        signer: &mut RSASigner<'_, Self>,
        token: &FinishToken,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        let (out, _) = out.split_first_chunk_mut::<K_LEN>().ok_or(SHORT)?;
        <RSASigner<'_, Self> as SignatureSigner<K_LEN>>::do_update(signer, msg);
        <RSASigner<'_, Self> as SignatureSigner<K_LEN>>::finish_signature_into(signer, token, out)
    }

    fn verify(pk: &RSAPublicKey<Self>, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        <RSAPublicKey<Self> as OneShotVerifyingKey<Self, K_LEN>>::verify(pk, msg, (), sig)
    }
}

/// RSASSA-PKCS1-v1_5 over the modulus size `K` and the hash `H`.
impl<K, H, const K_LEN: usize, const PK_LEN: usize, const SK_LEN: usize> TradComponent
    for RSASSA_PKCS1_v1_5<K, H>
where
    K: RSASigningSize
        + RSASize<
            Modulus = [u8; K_LEN],
            PublicKeyEncoded = [u8; PK_LEN],
            PrivateKeyEncoded = [u8; SK_LEN],
        > + 'static,
    H: 'static,
    Self: RSADeterministicSignatureAlgorithm<Size = K>,
{
    type PublicKey = RSAPublicKey<Self>;
    type PrivateKey = RSAPrivateKey<Self>;
    type Signer<'k> = RSADeterministicSigner<'k, Self>;

    const NAME: &'static str = <Self as bouncycastle_core::traits::Algorithm>::ALG_NAME;
    const PK_LEN: usize = PK_LEN;
    const SK_LEN: usize = SK_LEN;
    const SIG_MAX_LEN: usize = K_LEN;
    const SIG_LEN_IS_FIXED: bool = true;

    fn zeroized() -> RSAPrivateKey<Self> {
        RSAPrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut RSAPrivateKey<Self>) -> Result<(), SignatureError> {
        <RSAPrivateKey<Self> as KeyPairGenerator>::generate_out(rng, sk)
    }

    fn pub_key(sk: &RSAPrivateKey<Self>) -> Result<RSAPublicKey<Self>, SignatureError> {
        sk.pub_key()
    }

    fn encode_public_key(pk: &RSAPublicKey<Self>, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<PK_LEN>() {
            <RSAPublicKey<Self> as PublicKey<PK_LEN>>::encode_out(pk, out);
        }
    }

    fn decode_public_key(bytes: &[u8]) -> Result<RSAPublicKey<Self>, KeyDecodingError> {
        <RSAPublicKey<Self> as PublicKey<PK_LEN>>::from_bytes(bytes)
    }

    fn encode_private_key(sk: &RSAPrivateKey<Self>, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<SK_LEN>() {
            <RSAPrivateKey<Self> as PrivateKey<SK_LEN>>::encode_out(sk, out);
        }
    }

    fn decode_private_key_out(
        bytes: &[u8],
        sk: &mut RSAPrivateKey<Self>,
    ) -> Result<(), KeyDecodingError> {
        *sk = <RSAPrivateKey<Self> as PrivateKey<SK_LEN>>::from_bytes(bytes)?;
        Ok(())
    }

    // PKCS#1 v1.5 draws nothing.
    fn create_signer<'k>(
        sk: &'k RSAPrivateKey<Self>,
        _rng: &mut dyn RNG,
    ) -> Result<RSADeterministicSigner<'k, Self>, SignatureError> {
        <RSAPrivateKey<Self> as DeterministicSigningKey<Self, K_LEN>>::create_signer_deterministic(
            sk,
            (),
        )
    }

    fn finish_signer(
        signer: &mut RSADeterministicSigner<'_, Self>,
        token: &FinishToken,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        let (out, _) = out.split_first_chunk_mut::<K_LEN>().ok_or(SHORT)?;
        <RSADeterministicSigner<'_, Self> as SignatureSigner<K_LEN>>::do_update(signer, msg);
        <RSADeterministicSigner<'_, Self> as SignatureSigner<K_LEN>>::finish_signature_into(
            signer, token, out,
        )
    }

    fn verify(pk: &RSAPublicKey<Self>, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        <RSAPublicKey<Self> as OneShotVerifyingKey<Self, K_LEN>>::verify(pk, msg, (), sig)
    }
}
