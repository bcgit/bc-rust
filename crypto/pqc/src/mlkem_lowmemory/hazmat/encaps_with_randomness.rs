//! [`EncapsWithRandomness`]: ML-KEM.Encaps_internal with the randomness supplied by the caller.

use crate::mlkem_lowmemory::mlkem::{MLKEM, MLKEM_RND_LEN, MLKEM_SS_LEN};
use crate::mlkem_lowmemory::mlkem_keys::MLKEMPublicKey;
use crate::mlkem_lowmemory::params::{CiphertextLen, MLKEMParams};

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::key_material::KeyMaterial;

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::errors::KeyMaterialError;
#[allow(unused_imports)]
use bouncycastle_core::kem_key::EncapsulatingKey;
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyType;
// end of imports needed for docs

/// FIPS 203 Algorithm 17, ML-KEM.Encaps_internal(ek, m), with `m` supplied by the caller.
///
/// # 🚨 Security Considerations 🚨
/// `m` is the encapsulation randomness, the message the underlying PKE encrypts. It must be 32
/// bytes of fresh, uniformly random, secret data for every call: any deterministic KEM, like any
/// deterministic encryption, fails every indistinguishability notion (IND-CPA, IND-CCA2), and a
/// predictable `m` hands an attacker the shared secret. [`EncapsulatingKey::encaps`] draws `m`
/// from the DRBG and is the method to use; this exists for known-answer tests and for
/// environments that must supply their own randomness.
///
/// `m` is a [`KeyMaterial`] of exactly 32 bytes typed [`KeyType::Seed`] or
/// [`KeyType::CryptographicRandom`], at the parameter set's security strength or above, as a
/// key-generation seed is. The shared secret is the [`KeyMaterial`] [`EncapsulatingKey::encaps`]
/// returns: [`KeyType::CryptographicRandom`] at the parameter set's security strength.
///
/// A trait rather than an inherent method so that the operation is only reachable with this
/// module's path in scope; see [`bouncycastle_core::hazmat`].
pub trait EncapsWithRandomness<const CT_LEN: usize> {
    /// Encapsulates to this key using `m` as the randomness, returning the ciphertext and the
    /// shared secret.
    ///
    /// # Errors
    /// [`KEMError::KeyMaterialError`] for an `m` of another type
    /// ([`KeyMaterialError::InvalidKeyType`], which is also what unfilled or all-zero material gets), not 32
    /// bytes ([`KeyMaterialError::InvalidLength`]) or weaker than the parameter set
    /// ([`KeyMaterialError::SecurityStrength`]).
    fn encaps_with_randomness(
        &self,
        m: &KeyMaterial<MLKEM_RND_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<MLKEM_SS_LEN>), KEMError>;
}

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize> EncapsWithRandomness<CT_LEN>
    for MLKEMPublicKey<P>
{
    fn encaps_with_randomness(
        &self,
        m: &KeyMaterial<MLKEM_RND_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<MLKEM_SS_LEN>), KEMError> {
        MLKEM::<P>::encaps_with_randomness::<CT_LEN>(self, m)
    }
}
