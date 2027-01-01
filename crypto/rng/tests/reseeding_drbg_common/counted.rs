//! A DRBG whose drop a test can see.

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_rng::SP800_90A_DRBG;
use bouncycastle_rng::hazmat::NewUninitialized;
use std::cell::Cell;

thread_local! {
    /// How many [`Counted`] DRBGs this thread holds that are instantiated.
    pub static INSTANTIATED: Cell<u32> = const { Cell::new(0) };
}

/// `D`, counted in [`INSTANTIATED`] from its instantiation to its drop.
pub struct Counted<D>(D, bool);

impl<D> Drop for Counted<D> {
    fn drop(&mut self) {
        INSTANTIATED.set(INSTANTIATED.get() - u32::from(self.1));
    }
}

impl<D: NewUninitialized> NewUninitialized for Counted<D> {
    fn new_uninitialized() -> Self {
        Self(D::new_uninitialized(), false)
    }
}

impl<D: SP800_90A_DRBG> SP800_90A_DRBG for Counted<D> {
    const MAX_SECURITY_STRENGTH: SecurityStrength = D::MAX_SECURITY_STRENGTH;
    const FULL_ENTROPY_SEED_LEN: Option<usize> = D::FULL_ENTROPY_SEED_LEN;
    const MAX_BYTES_PER_REQUEST: u64 = D::MAX_BYTES_PER_REQUEST;
    const MAX_PERSONALIZATION_STRING_LEN: u64 = D::MAX_PERSONALIZATION_STRING_LEN;
    const MAX_ADDITIONAL_INPUT_LEN: u64 = D::MAX_ADDITIONAL_INPUT_LEN;

    fn instantiate(
        &mut self,
        prediction_resistance: bool,
        seed: impl KeyMaterialTrait,
        nonce: &impl KeyMaterialTrait,
        ps: &[u8],
        strength: SecurityStrength,
    ) -> Result<(), RNGError> {
        self.0.instantiate(prediction_resistance, seed, nonce, ps, strength)?;
        self.1 = true;
        INSTANTIATED.set(INSTANTIATED.get() + 1);
        Ok(())
    }

    fn reseed<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        seed: &K,
        ai: &[u8],
    ) -> Result<(), RNGError> {
        self.0.reseed(seed, ai)
    }

    fn generate_out(&mut self, ai: &[u8], out: &mut [u8]) -> Result<usize, RNGError> {
        self.0.generate_out(ai, out)
    }

    fn generate_keymaterial_out<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        ai: &[u8],
        out: &mut K,
    ) -> Result<usize, RNGError> {
        self.0.generate_keymaterial_out(ai, out)
    }
}
