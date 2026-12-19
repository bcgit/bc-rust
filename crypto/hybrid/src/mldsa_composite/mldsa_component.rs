//! The ML-DSA component: [`bouncycastle_pqc::mldsa`]'s keys and signer at one parameter set,
//! through the `core` roles they implement.

use crate::mldsa_composite::engine::MLDSAComponent;
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SigningKey};
use bouncycastle_core::traits::{
    Algorithm, FinishToken, KeyPairFromSeed, KeyPairGenerator, PublicKey, RNG, SignatureSigner,
};
use bouncycastle_pqc::mldsa::{
    MLDSA, MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA44Params, MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
    MLDSA65Params, MLDSA87_PK_LEN, MLDSA87_SIG_LEN, MLDSA87Params, MLDSAPrivateKey,
    MLDSAPrivateKeyTrait, MLDSAPublicKey, MLDSASigner, PublicKeyLen, SignatureLen,
};
use core::marker::PhantomData;

/// ML-DSA at the parameter set `P`, whose public key is `PK_LEN` bytes and signature `SIG_LEN`:
/// the lengths are what lets the `core` roles, which name them as const parameters, be called
/// here, and `P: PublicKeyLen<PK_LEN> + SignatureLen<SIG_LEN>` holds only for `P`'s own.
pub struct MLDSAWith<P, const PK_LEN: usize, const SIG_LEN: usize>(PhantomData<P>);

/// ML-DSA-44.
pub type MLDSA44Component = MLDSAWith<MLDSA44Params, MLDSA44_PK_LEN, MLDSA44_SIG_LEN>;
/// ML-DSA-65.
pub type MLDSA65Component = MLDSAWith<MLDSA65Params, MLDSA65_PK_LEN, MLDSA65_SIG_LEN>;
/// ML-DSA-87.
pub type MLDSA87Component = MLDSAWith<MLDSA87Params, MLDSA87_PK_LEN, MLDSA87_SIG_LEN>;

impl<P, const PK_LEN: usize, const SIG_LEN: usize> MLDSAComponent for MLDSAWith<P, PK_LEN, SIG_LEN>
where
    P: PublicKeyLen<PK_LEN> + SignatureLen<SIG_LEN> + 'static,
{
    type PublicKey = MLDSAPublicKey<P>;
    type PrivateKey = MLDSAPrivateKey<P>;
    type Signer<'k> = MLDSASigner<'k, P, MLDSAPrivateKey<P>>;

    const NAME: &'static str = <MLDSA<P> as Algorithm>::ALG_NAME;
    const STRENGTH: SecurityStrength = <MLDSA<P> as Algorithm>::MAX_SECURITY_STRENGTH;
    const PK_LEN: usize = PK_LEN;
    const SIG_LEN: usize = SIG_LEN;

    fn zeroized() -> MLDSAPrivateKey<P> {
        MLDSAPrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut MLDSAPrivateKey<P>) -> Result<(), SignatureError> {
        <MLDSAPrivateKey<P> as KeyPairGenerator>::generate_out(rng, sk)
    }

    fn from_seed_out(
        seed: &KeyMaterial<32>,
        sk: &mut MLDSAPrivateKey<P>,
    ) -> Result<(), SignatureError> {
        <MLDSAPrivateKey<P> as KeyPairFromSeed<32>>::from_seed_out(seed, sk)
    }

    fn seed(sk: &MLDSAPrivateKey<P>) -> Option<&KeyMaterial<32>> {
        <MLDSAPrivateKey<P> as MLDSAPrivateKeyTrait<P>>::seed(sk)
    }

    fn pub_key(sk: &MLDSAPrivateKey<P>) -> Result<MLDSAPublicKey<P>, SignatureError> {
        <MLDSAPrivateKey<P> as KeyPairGenerator>::pub_key(sk)
    }

    fn encode_public_key(pk: &MLDSAPublicKey<P>, out: &mut [u8]) {
        if let Some(out) = out.first_chunk_mut::<PK_LEN>() {
            <MLDSAPublicKey<P> as PublicKey<PK_LEN>>::encode_out(pk, out);
        }
    }

    fn decode_public_key(bytes: &[u8]) -> Result<MLDSAPublicKey<P>, KeyDecodingError> {
        <MLDSAPublicKey<P> as PublicKey<PK_LEN>>::from_bytes(bytes)
    }

    fn create_signer<'k>(
        sk: &'k MLDSAPrivateKey<P>,
        ctx: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError> {
        <MLDSAPrivateKey<P> as SigningKey<MLDSA<P>, SIG_LEN>>::create_signer(sk, ctx, rng)
    }

    fn finish_signer(
        signer: &mut Self::Signer<'_>,
        token: &FinishToken,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        let (out, _) = out.split_first_chunk_mut::<SIG_LEN>().ok_or(SHORT)?;
        <Self::Signer<'_> as SignatureSigner<SIG_LEN>>::do_update(signer, msg);
        <Self::Signer<'_> as SignatureSigner<SIG_LEN>>::finish_signature_into(signer, token, out)
    }

    fn verify(
        pk: &MLDSAPublicKey<P>,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        <MLDSAPublicKey<P> as OneShotVerifyingKey<MLDSA<P>, SIG_LEN>>::verify(pk, msg, ctx, sig)
    }
}

/// What a component's encoder or signer returns for a buffer it cannot fill.
const SHORT: SignatureError = SignatureError::LengthError("output buffer is too short");
