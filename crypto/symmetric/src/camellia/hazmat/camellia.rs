//! The public engine types, and the encryption and decryption entry points (RFC 3713 Sec 2.3).

use crate::camellia::round::rounds;
use crate::camellia::schedule::{
    Camellia128Params, Camellia192Params, Camellia256Params, CamelliaParams, expand, k, ke, kw,
};
use crate::camellia::{BLOCK_LEN, LANES};
use crate::modes::{CBCCSNames, KWInvNames, KWNames, ModeNames};
use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::Algorithm;
use bouncycastle_utils::secret::Secret;

/// One Camellia block.
pub type Block = [u8; BLOCK_LEN];

/// The Camellia keyed permutation, parameterised by key length, constant-time: the engine under
/// [`Camellia128Key`](crate::camellia::Camellia128Key).
///
/// Use the aliases [`Camellia128Internal`], [`Camellia192Internal`] and [`Camellia256Internal`]
/// rather than naming this directly. `P` is sealed to the three parameter sets of RFC 3713, so no
/// fourth instantiation exists.
///
/// The only state is the subkeys, held in a [`Secret`] so that they are zeroized on drop and
/// redacted from `Debug`. There is no direction flag and no initialisation state: decryption is
/// encryption with the subkeys read in the swapped order of Sec 2.3.3, so both directions work
/// from the same stored schedule, and a constructed value is always ready to use -- there is no
/// `init()` or `reset()`, unlike an engine that lays the subkeys out differently depending on the
/// direction it is initialised for.
#[derive(Clone)]
pub struct CamelliaInternal<P: CamelliaParams> {
    schedule: Secret<P::Schedule>,
}

// Written out rather than derived so that `P`, a marker type, need not be `PartialEq`. `Secret`'s
// equality inspects every byte of the schedule, so the time taken does not say where two differ.
impl<P: CamelliaParams> PartialEq for CamelliaInternal<P> {
    fn eq(&self, other: &Self) -> bool {
        self.schedule == other.schedule
    }
}

impl<P: CamelliaParams> Eq for CamelliaInternal<P> {}

/// Camellia-128: 16-byte key, 18 rounds (RFC 3713 Sec 2.3.1).
#[allow(non_camel_case_types)]
pub type Camellia128Internal = CamelliaInternal<Camellia128Params>;
/// Camellia-192: 24-byte key, 24 rounds (RFC 3713 Sec 2.3.2).
#[allow(non_camel_case_types)]
pub type Camellia192Internal = CamelliaInternal<Camellia192Params>;
/// Camellia-256: 32-byte key, 24 rounds (RFC 3713 Sec 2.3.2).
#[allow(non_camel_case_types)]
pub type Camellia256Internal = CamelliaInternal<Camellia256Params>;

impl<P: CamelliaParams> CamelliaInternal<P> {
    /// Checks a key is fit to use before it is expanded.
    ///
    /// The key must be tagged [`KeyType::SymmetricCipherKey`], must be exactly `P::KEY_LEN` bytes
    /// of the buffer, and must carry a [`SecurityStrength`] at least equal to its own length --
    /// which is what a key of this length from a correctly-instantiated RNG or KDF will have.
    /// The checks exist to catch a key that arrived from somewhere it should not have: a seed
    /// reused as a cipher key, or a 32-byte buffer holding material only derived at the 128-bit
    /// strength.
    ///
    /// Takes `&dyn KeyMaterialTrait` so the three constructors, whose `KeyMaterial<N>` capacities
    /// differ, can share one implementation. `allow_weak` skips the strength check and no
    /// other.
    ///
    /// With the `fips` cargo feature the FIPS 140-3 module-wide gate comes first, before any
    /// check of the key: `SymmetricCipherError::SelfTestNotPassed` in the error state, or if
    /// the software integrity test of a program built with it fails.
    fn validate(key: &dyn KeyMaterialTrait, allow_weak: bool) -> Result<(), SymmetricCipherError> {
        crate::service_gate::admit_key()?;
        if key.key_type() != KeyType::SymmetricCipherKey {
            return Err(KeyMaterialError::InvalidKeyType(
                "Camellia requires a key of type KeyType::SymmetricCipherKey.",
            )
            .into());
        }
        if key.key_len() != P::KEY_LEN {
            return Err(KeyMaterialError::InvalidLength.into());
        }
        if !allow_weak && key.security_strength() < SecurityStrength::from_bytes(P::KEY_LEN) {
            return Err(KeyMaterialError::SecurityStrength(
                "The provided key has a lower security strength than the Camellia key length \
                 implies.",
            )
            .into());
        }
        Ok(())
    }

    /// Encrypts four independent blocks in place (Sec 2.3.1 / Sec 2.3.2): the subkeys in the
    /// order the schedule lists them.
    ///
    /// This is the natural unit of work. The S-box circuit substitutes 32 bytes per pass and a
    /// round substitutes eight bytes per block, so four blocks fill it exactly; fewer blocks cost
    /// the same. Modes whose blocks are independent -- CTR, and the decryption direction of CBC
    /// and CFB -- reach it as the `BlockPermutation` four-block batch; CBC encryption cannot,
    /// since its blocks are serially dependent.
    ///
    /// Every input length is fixed, so there is no error to return.
    ///
    /// # Panics
    /// With the `fips` cargo feature, once the module is in the FIPS 140-3 error state: data
    /// output is inhibited in it, and Camellia has no self-test of its own to stop it sooner.
    pub fn encrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        crate::service_gate::assert_operational(P::ALG_NAME);
        let s = self.schedule.as_ref();
        rounds(blocks, P::ROUNDS, |i| kw(s, i), |i| k(s, i), |i| ke::<P>(s, i));
    }

    /// Decrypts four independent blocks in place (Sec 2.3.3): "the same way as the encryption
    /// procedure by reversing the order of the subkeys", namely `kw1 <-> kw3`, `kw2 <-> kw4`,
    /// `k_i <-> k_{n+1-i}` for `n` rounds, and `ke_i <-> ke_{m+1-i}` for `m` FL keys. See
    /// [`CamelliaInternal::encrypt_4blocks`], for the panic too.
    pub fn decrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        crate::service_gate::assert_operational(P::ALG_NAME);
        let s = self.schedule.as_ref();
        rounds(
            blocks,
            P::ROUNDS,
            |i| kw(s, [3, 4, 1, 2][i - 1]),
            |i| k(s, P::ROUNDS + 1 - i),
            |i| ke::<P>(s, P::FL_KEYS + 1 - i),
        );
    }

    /// Encrypts one block in place.
    ///
    /// The circuit always processes four lanes, so a single-block call puts the block in every
    /// lane and discards three results: it does four blocks' worth of work. Use
    /// [`CamelliaInternal::encrypt_4blocks`] where independent blocks
    /// are available.
    ///
    /// Filling the spare lanes with copies costs exactly what zeros would, and buys a free
    /// self-check: all four lanes must agree, which `debug_assert` verifies. It is not a security
    /// property; the spare lanes are never returned either way.
    pub(in crate::camellia) fn encrypt_block(&self, block: &mut Block) {
        let mut lanes = [*block; LANES];
        self.encrypt_4blocks(&mut lanes);
        debug_assert!(lanes.iter().all(|b| *b == lanes[0]), "all lanes must agree");
        *block = lanes[0];
    }

    /// Decrypts one block in place. See [`BlockPermutation::encrypt_block`] for the four-lane
    /// caveat.
    pub(in crate::camellia) fn decrypt_block(&self, block: &mut Block) {
        let mut lanes = [*block; LANES];
        self.decrypt_4blocks(&mut lanes);
        debug_assert!(lanes.iter().all(|b| *b == lanes[0]), "all lanes must agree");
        *block = lanes[0];
    }

    /// Encrypts two blocks in place, in lanes 0 and 1; the other two lanes carry copies of the
    /// first and are discarded. Two blocks for the price of four, but twice as good as two
    /// [`BlockPermutation::encrypt_block`] calls, which is why the trait method uses it.
    pub(in crate::camellia) fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        let mut lanes = [blocks[0]; LANES];
        lanes[1] = blocks[1];
        self.encrypt_4blocks(&mut lanes);
        *blocks = [lanes[0], lanes[1]];
    }

    /// Decrypts two blocks in place. See [`BlockPermutation::encrypt_2blocks`].
    pub(in crate::camellia) fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        let mut lanes = [blocks[0]; LANES];
        lanes[1] = blocks[1];
        self.decrypt_4blocks(&mut lanes);
        *blocks = [lanes[0], lanes[1]];
    }
}

impl Camellia128Internal {
    /// Expands a 16-byte key into the Camellia-128 subkeys (Sec 2.2).
    ///
    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not [`KeyType::SymmetricCipherKey`].
    /// * [`KeyMaterialError::InvalidLength`] if the key is not 16 bytes long.
    /// * [`KeyMaterialError::SecurityStrength`] if the key carries a strength below 128 bits.
    pub(in crate::camellia) fn new(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::camellia) fn keyed(
        key: &KeyMaterial<16>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        Ok(Self { schedule: expand::<Camellia128Params>(key.ref_to_bytes()) })
    }
}

impl Camellia192Internal {
    /// Expands a 24-byte key into the Camellia-192 subkeys (Sec 2.2).
    ///
    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not [`KeyType::SymmetricCipherKey`].
    /// * [`KeyMaterialError::InvalidLength`] if the key is not 24 bytes long.
    /// * [`KeyMaterialError::SecurityStrength`] if the key carries a strength below 128 bits.
    pub(in crate::camellia) fn new(key: &KeyMaterial<24>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::camellia) fn keyed(
        key: &KeyMaterial<24>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        Ok(Self { schedule: expand::<Camellia192Params>(key.ref_to_bytes()) })
    }
}

impl Camellia256Internal {
    /// Expands a 32-byte key into the Camellia-256 subkeys (Sec 2.2).
    ///
    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not [`KeyType::SymmetricCipherKey`].
    /// * [`KeyMaterialError::InvalidLength`] if the key is not 32 bytes long.
    /// * [`KeyMaterialError::SecurityStrength`] if the key carries a strength below 128 bits.
    pub(in crate::camellia) fn new(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::camellia) fn keyed(
        key: &KeyMaterial<32>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        Ok(Self { schedule: expand::<Camellia256Params>(key.ref_to_bytes()) })
    }
}

impl Algorithm for Camellia128Internal {
    const ALG_NAME: &'static str = Camellia128Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl Algorithm for Camellia192Internal {
    const ALG_NAME: &'static str = Camellia192Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
}

impl Algorithm for Camellia256Internal {
    const ALG_NAME: &'static str = Camellia256Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

// The three `ElectronicCodeBook` / `BlockPermutation` impl pairs are one-line delegations to the
// inherent methods above,
// written out longhand rather than generated because `cargo mutants` cannot see into macro bodies.
//
// Each fills the lanes in its pair and four-block methods: two blocks in two of the four lanes
// cost one circuit pass per round where two single-block calls would cost two, and four blocks
// are one full pass where two pair calls would be two.

impl KeyExpansion<16> for Camellia128Internal {
    fn new(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
        Camellia128Internal::new(key)
    }

    fn new_allow_weak(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
        Camellia128Internal::keyed(key, true)
    }
}

impl BlockPermutation<BLOCK_LEN> for Camellia128Internal {
    fn encrypt_block(&self, block: &mut Block) {
        CamelliaInternal::encrypt_block(self, block)
    }
    fn decrypt_block(&self, block: &mut Block) {
        CamelliaInternal::decrypt_block(self, block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        CamelliaInternal::encrypt_2blocks(self, blocks)
    }
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        CamelliaInternal::decrypt_2blocks(self, blocks)
    }
    fn encrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        CamelliaInternal::encrypt_4blocks(self, blocks)
    }
    fn decrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        CamelliaInternal::decrypt_4blocks(self, blocks)
    }
    fn assert_operational(&self) {
        crate::service_gate::assert_operational(Self::ALG_NAME);
    }
}

impl KeyExpansion<24> for Camellia192Internal {
    fn new(key: &KeyMaterial<24>) -> Result<Self, SymmetricCipherError> {
        Camellia192Internal::new(key)
    }

    fn new_allow_weak(key: &KeyMaterial<24>) -> Result<Self, SymmetricCipherError> {
        Camellia192Internal::keyed(key, true)
    }
}

impl BlockPermutation<BLOCK_LEN> for Camellia192Internal {
    fn encrypt_block(&self, block: &mut Block) {
        CamelliaInternal::encrypt_block(self, block)
    }
    fn decrypt_block(&self, block: &mut Block) {
        CamelliaInternal::decrypt_block(self, block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        CamelliaInternal::encrypt_2blocks(self, blocks)
    }
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        CamelliaInternal::decrypt_2blocks(self, blocks)
    }
    fn encrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        CamelliaInternal::encrypt_4blocks(self, blocks)
    }
    fn decrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        CamelliaInternal::decrypt_4blocks(self, blocks)
    }
    fn assert_operational(&self) {
        crate::service_gate::assert_operational(Self::ALG_NAME);
    }
}

impl KeyExpansion<32> for Camellia256Internal {
    fn new(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        Camellia256Internal::new(key)
    }

    fn new_allow_weak(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        Camellia256Internal::keyed(key, true)
    }
}

impl BlockPermutation<BLOCK_LEN> for Camellia256Internal {
    fn encrypt_block(&self, block: &mut Block) {
        CamelliaInternal::encrypt_block(self, block)
    }
    fn decrypt_block(&self, block: &mut Block) {
        CamelliaInternal::decrypt_block(self, block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        CamelliaInternal::encrypt_2blocks(self, blocks)
    }
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        CamelliaInternal::decrypt_2blocks(self, blocks)
    }
    fn encrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        CamelliaInternal::encrypt_4blocks(self, blocks)
    }
    fn decrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        CamelliaInternal::decrypt_4blocks(self, blocks)
    }
    fn assert_operational(&self) {
        crate::service_gate::assert_operational(Self::ALG_NAME);
    }
}

// Every mode is named: RFC 5528 defines Camellia in CTR and CCM and RFC 6367 in GCM, and the
// keys carry the matching role pairs, with GMAC's pair inherent on the key.
impl ModeNames for Camellia128Internal {
    const CBC_ALG_NAME: &'static str = "Camellia_CBC_128";
    const CCM_ALG_NAME: &'static str = "Camellia_CCM_128";
    const CFB_ALG_NAME: &'static str = "Camellia_CFB_128";
    const CFB8_ALG_NAME: &'static str = "Camellia_CFB8_128";
    const CMAC_ALG_NAME: &'static str = "Camellia_CMAC_128";
    const CTR_ALG_NAME: &'static str = "Camellia_CTR_128";
    const ECB_ALG_NAME: &'static str = "Camellia_ECB_128";
    const GCM_ALG_NAME: &'static str = "Camellia_GCM_128";
    const GMAC_ALG_NAME: &'static str = "Camellia_GMAC_128";
    const OFB_ALG_NAME: &'static str = "Camellia_OFB_128";
}

impl KWNames for Camellia128Internal {
    const KW_ALG_NAME: &'static str = "Camellia_KW_128";
    const KWP_ALG_NAME: &'static str = "Camellia_KWP_128";
}

impl KWInvNames for Camellia128Internal {
    const KW_INV_ALG_NAME: &'static str = "Camellia_KW_INV_128";
    const KWP_INV_ALG_NAME: &'static str = "Camellia_KWP_INV_128";
}

impl CBCCSNames for Camellia128Internal {
    const CBC_CS1_ALG_NAME: &'static str = "Camellia_CBC_CS1_128";
    const CBC_CS2_ALG_NAME: &'static str = "Camellia_CBC_CS2_128";
    const CBC_CS3_ALG_NAME: &'static str = "Camellia_CBC_CS3_128";
}

impl ModeNames for Camellia192Internal {
    const CBC_ALG_NAME: &'static str = "Camellia_CBC_192";
    const CCM_ALG_NAME: &'static str = "Camellia_CCM_192";
    const CFB_ALG_NAME: &'static str = "Camellia_CFB_192";
    const CFB8_ALG_NAME: &'static str = "Camellia_CFB8_192";
    const CMAC_ALG_NAME: &'static str = "Camellia_CMAC_192";
    const CTR_ALG_NAME: &'static str = "Camellia_CTR_192";
    const ECB_ALG_NAME: &'static str = "Camellia_ECB_192";
    const GCM_ALG_NAME: &'static str = "Camellia_GCM_192";
    const GMAC_ALG_NAME: &'static str = "Camellia_GMAC_192";
    const OFB_ALG_NAME: &'static str = "Camellia_OFB_192";
}

impl KWNames for Camellia192Internal {
    const KW_ALG_NAME: &'static str = "Camellia_KW_192";
    const KWP_ALG_NAME: &'static str = "Camellia_KWP_192";
}

impl KWInvNames for Camellia192Internal {
    const KW_INV_ALG_NAME: &'static str = "Camellia_KW_INV_192";
    const KWP_INV_ALG_NAME: &'static str = "Camellia_KWP_INV_192";
}

impl CBCCSNames for Camellia192Internal {
    const CBC_CS1_ALG_NAME: &'static str = "Camellia_CBC_CS1_192";
    const CBC_CS2_ALG_NAME: &'static str = "Camellia_CBC_CS2_192";
    const CBC_CS3_ALG_NAME: &'static str = "Camellia_CBC_CS3_192";
}

impl ModeNames for Camellia256Internal {
    const CBC_ALG_NAME: &'static str = "Camellia_CBC_256";
    const CCM_ALG_NAME: &'static str = "Camellia_CCM_256";
    const CFB_ALG_NAME: &'static str = "Camellia_CFB_256";
    const CFB8_ALG_NAME: &'static str = "Camellia_CFB8_256";
    const CMAC_ALG_NAME: &'static str = "Camellia_CMAC_256";
    const CTR_ALG_NAME: &'static str = "Camellia_CTR_256";
    const ECB_ALG_NAME: &'static str = "Camellia_ECB_256";
    const GCM_ALG_NAME: &'static str = "Camellia_GCM_256";
    const GMAC_ALG_NAME: &'static str = "Camellia_GMAC_256";
    const OFB_ALG_NAME: &'static str = "Camellia_OFB_256";
}

impl KWNames for Camellia256Internal {
    const KW_ALG_NAME: &'static str = "Camellia_KW_256";
    const KWP_ALG_NAME: &'static str = "Camellia_KWP_256";
}

impl KWInvNames for Camellia256Internal {
    const KW_INV_ALG_NAME: &'static str = "Camellia_KW_INV_256";
    const KWP_INV_ALG_NAME: &'static str = "Camellia_KWP_INV_256";
}

impl CBCCSNames for Camellia256Internal {
    const CBC_CS1_ALG_NAME: &'static str = "Camellia_CBC_CS1_256";
    const CBC_CS2_ALG_NAME: &'static str = "Camellia_CBC_CS2_256";
    const CBC_CS3_ALG_NAME: &'static str = "Camellia_CBC_CS3_256";
}

impl<P: CamelliaParams> core::fmt::Debug for CamelliaInternal<P> {
    /// Prints the algorithm name only. The subkeys are secret and are never formatted.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(P::ALG_NAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decryption_subkey_swap_is_section_2_3_3() {
        // kw1 <-> kw3, kw2 <-> kw4; k_i <-> k_{n+1-i}; ke_i <-> ke_{m+1-i}. The table below is
        // the RFC's, and the closures in decrypt_4blocks must implement exactly it.
        let swap_kw = |i: usize| [3, 4, 1, 2][i - 1];
        assert_eq!([swap_kw(1), swap_kw(2), swap_kw(3), swap_kw(4)], [3, 4, 1, 2]);
        // 128-bit key: k1 <-> k18 ... k9 <-> k10; ke1 <-> ke4, ke2 <-> ke3.
        let n = Camellia128Params::ROUNDS;
        let swapped: [usize; 18] = core::array::from_fn(|i| n + 1 - (i + 1));
        let expected: [usize; 18] = core::array::from_fn(|i| 18 - i);
        assert_eq!(swapped, expected);
        let m = Camellia128Params::FL_KEYS;
        let swapped: [usize; 4] = core::array::from_fn(|i| m + 1 - (i + 1));
        assert_eq!(swapped, [4, 3, 2, 1]);
        // 192- or 256-bit key: k1 <-> k24 ... k12 <-> k13; ke1 <-> ke6, ke2 <-> ke5, ke3 <-> ke4.
        let n = Camellia256Params::ROUNDS;
        assert_eq!(n + 1 - 1, 24);
        assert_eq!(n + 1 - 12, 13);
        let m = Camellia256Params::FL_KEYS;
        let swapped: [usize; 6] = core::array::from_fn(|i| m + 1 - (i + 1));
        assert_eq!(swapped, [6, 5, 4, 3, 2, 1]);
    }
}
