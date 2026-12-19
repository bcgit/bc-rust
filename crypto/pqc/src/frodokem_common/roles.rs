//! What both FrodoKEM modules' key roles check and produce alike: the checks on a key-generation
//! seed and on an RNG, and the typing of a shared secret.

use crate::frodokem_common::params::FrodoKEMParams;
use bouncycastle_core::errors::{KEMError, RNGError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::RNG;

/// The checks a key-generation seed must pass: `P::KEYGEN_RND_LEN` bytes, typed
/// [`KeyType::Seed`] or [`KeyType::CryptographicRandom`], at the parameter set's strength.
pub(crate) fn check_seed<P: FrodoKEMParams>(seed: &dyn KeyMaterialTrait) -> Result<(), KEMError> {
    if !(seed.key_type() == KeyType::Seed || seed.key_type() == KeyType::CryptographicRandom)
        || seed.key_len() != P::KEYGEN_RND_LEN
    {
        return Err(KEMError::KeyGenError(
            "Seed must be all of s || seedSE || z, KeyType::Seed or KeyType::CryptographicRandom.",
        ));
    }
    if seed.security_strength() < P::MAX_SECURITY_STRENGTH {
        return Err(KEMError::KeyGenError(
            "Seed SecurityStrength must match algorithm security strength",
        ));
    }
    Ok(())
}

/// An RNG at least as strong as the parameter set, or the error that refuses it.
pub(crate) fn check_rng<P: FrodoKEMParams>(rng: &dyn RNG) -> Result<(), KEMError> {
    if rng.security_strength() < P::MAX_SECURITY_STRENGTH {
        Err(RNGError::SecurityStrengthInsufficientForAlgorithm)?;
    }
    Ok(())
}

/// The shared secret into `key`: full-entropy bytes at the parameter set's strength, typed inside
/// the hazardous window, where an all-zero value is not re-typed `Zeroized` (it is a valid secret,
/// of negligible probability). `key` is left zeroized on an error.
pub(crate) fn shared_secret_key_out<P: FrodoKEMParams, const SS_LEN: usize>(
    k: &[u8; SS_LEN],
    key: &mut KeyMaterial<SS_LEN>,
) -> Result<(), KEMError> {
    let typed = do_hazardous_operations(key, |key| {
        key.set_bytes_as_type(k, KeyType::CryptographicRandom)?;
        key.set_security_strength(P::MAX_SECURITY_STRENGTH)
    });
    if typed.is_err() {
        key.zeroize();
    }
    Ok(typed?)
}
