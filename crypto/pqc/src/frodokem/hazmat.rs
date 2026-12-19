//! Raw FrodoKEM operations whose safe use is the caller's responsibility; see
//! [`bouncycastle_core::hazmat`] for what the path means and the supported uses.
//!
//! [`EncapsWithRandomness`] takes 𝑢 ‖ 𝑠𝑎𝑙𝑡 from the caller; the [`EncapsulatingKey`] methods
//! draw it from the RNG and are the ones to use. Key generation from caller randomness is
//! [`KeyPairFromSeed`](bouncycastle_core::traits::KeyPairFromSeed), whose seed is
//! 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧.

#[cfg(feature = "alloc")]
use crate::frodokem::FrodoKEMPublicKeyExpanded;
use crate::frodokem::frodokem::{
    FrodoKEM, Generate, HAZMAT_ENCAPS_WIPE_ROWS, HAZMAT_ENCAPS_WIPE_WORDS,
};
use crate::frodokem::frodokem_keys::FrodoKEMPublicKey;
use crate::frodokem::params::{CiphertextLen, EncapsRandomnessLen, SharedSecretLen};
use crate::frodokem_common::WipeGuard;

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

/// Encapsulation (Section 8.2) with 𝑢 ‖ 𝑠𝑎𝑙𝑡 supplied by the caller, in the one piece Section
/// 8.2 step 1 draws (𝑢 alone for eFrodoKEM).
///
/// # 🚨 Security Considerations 🚨
/// The randomness must be fresh, uniformly random and secret for every call: an encapsulation
/// under a known 𝑢 hands an attacker the shared secret, and a repeated 𝑢 ‖ 𝑠𝑎𝑙𝑡 repeats the
/// ciphertext and the secret. [`EncapsulatingKey::encaps`] draws it from the RNG and is the
/// method to use; this exists for known-answer tests and for environments that must supply
/// their own randomness.
///
/// The randomness is a [`KeyMaterial`] of exactly `RND_LEN` bytes typed [`KeyType::Seed`] or
/// [`KeyType::CryptographicRandom`], at the parameter set's security strength or above, as a
/// key-generation seed is. The shared secret is the [`KeyMaterial`] [`EncapsulatingKey::encaps`]
/// returns: [`KeyType::CryptographicRandom`] at the parameter set's security strength.
///
/// A trait rather than an inherent method so that the operation is only reachable with this
/// module's path in scope; see [`bouncycastle_core::hazmat`].
pub trait EncapsWithRandomness<const RND_LEN: usize, const CT_LEN: usize, const SS_LEN: usize> {
    /// Encapsulates to this key using `randomness` = 𝑢 ‖ 𝑠𝑎𝑙𝑡, returning the ciphertext and
    /// the shared secret.
    ///
    /// # Errors
    /// [`KEMError::KeyMaterialError`] for randomness of another type
    /// ([`KeyMaterialError::InvalidKeyType`], which is also what unfilled or all-zero material gets), not
    /// `RND_LEN` bytes ([`KeyMaterialError::InvalidLength`]) or weaker than the parameter set
    /// ([`KeyMaterialError::SecurityStrength`]).
    fn encaps_with_randomness(
        &self,
        randomness: &KeyMaterial<RND_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>;
}

impl<P, const RND_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>
    EncapsWithRandomness<RND_LEN, CT_LEN, SS_LEN> for FrodoKEMPublicKey<P>
where
    P: EncapsRandomnessLen<RND_LEN> + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    fn encaps_with_randomness(
        &self,
        randomness: &KeyMaterial<RND_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        let _wipe = WipeGuard::<P::Row, HAZMAT_ENCAPS_WIPE_ROWS, HAZMAT_ENCAPS_WIPE_WORDS>::new();
        FrodoKEM::<P>::encaps_with_randomness_body(self, Generate, randomness)
    }
}

/// As for [`FrodoKEMPublicKey`], with A read from the key.
#[cfg(feature = "alloc")]
impl<P, const RND_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>
    EncapsWithRandomness<RND_LEN, CT_LEN, SS_LEN> for FrodoKEMPublicKeyExpanded<P>
where
    P: EncapsRandomnessLen<RND_LEN> + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    fn encaps_with_randomness(
        &self,
        randomness: &KeyMaterial<RND_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        FrodoKEM::<P>::encaps_with_randomness_cached(self.pk(), &self.A, randomness)
    }
}
