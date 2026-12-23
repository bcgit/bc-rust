//! The public engine types, and the encryption and decryption entry points (RFC 5794 Sec 2.3).

use crate::aria::round::{RoundKey, diffuse, rounds};
use crate::aria::schedule::{ARIA128Params, ARIA192Params, ARIA256Params, ARIAParams, ek, expand};
use crate::aria::{BLOCK_LEN, LANES};
use crate::modes::{CBCCSNames, KWInvNames, KWNames, ModeNames};
use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::Algorithm;
use bouncycastle_utils::secret::Secret;

/// One ARIA block.
pub type Block = [u8; BLOCK_LEN];

/// The ARIA keyed permutation, parameterised by key length, constant-time: the engine under
/// [`ARIA128Key`](crate::aria::ARIA128Key).
///
/// Use the aliases [`ARIA128Internal`], [`ARIA192Internal`] and [`ARIA256Internal`] rather than
/// naming this directly. `P` is sealed to the three parameter sets of RFC 5794, so no fourth
/// instantiation exists.
///
/// The only state is the encryption round keys, held in a [`Secret`] so that they are zeroized on
/// drop and redacted from `Debug`. There is no direction flag and no initialisation state:
/// decryption uses the same rounds with the decryption round keys of Sec 2.2 (`dk1 = ek{n+1}`,
/// `dk{i} = A(ek{n+2-i})`, `dk{n+1} = ek1`), which are derived from the stored encryption keys as
/// each round needs them, so both directions work from one stored schedule and a constructed
/// value is always ready to use -- there is no `init()` or `reset()`, unlike an engine that lays
/// the keys out differently depending on the direction it is initialised for.
#[derive(Clone)]
pub struct ARIAInternal<P: ARIAParams> {
    schedule: Secret<P::Schedule>,
}

// Written out rather than derived so that `P`, a marker type, need not be `PartialEq`. `Secret`'s
// equality inspects every byte of the schedule, so the time taken does not say where two differ.
impl<P: ARIAParams> PartialEq for ARIAInternal<P> {
    fn eq(&self, other: &Self) -> bool {
        self.schedule == other.schedule
    }
}

impl<P: ARIAParams> Eq for ARIAInternal<P> {}

/// ARIA-128: 16-byte key, 12 rounds (RFC 5794 Sec 2.3.1.1).
#[allow(non_camel_case_types)]
pub type ARIA128Internal = ARIAInternal<ARIA128Params>;
/// ARIA-192: 24-byte key, 14 rounds (RFC 5794 Sec 2.3.1.2).
#[allow(non_camel_case_types)]
pub type ARIA192Internal = ARIAInternal<ARIA192Params>;
/// ARIA-256: 32-byte key, 16 rounds (RFC 5794 Sec 2.3.1.3).
#[allow(non_camel_case_types)]
pub type ARIA256Internal = ARIAInternal<ARIA256Params>;

impl<P: ARIAParams> ARIAInternal<P> {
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
                "ARIA requires a key of type KeyType::SymmetricCipherKey.",
            )
            .into());
        }
        if key.key_len() != P::KEY_LEN {
            return Err(KeyMaterialError::InvalidLength.into());
        }
        if !allow_weak && key.security_strength() < SecurityStrength::from_bytes(P::KEY_LEN) {
            return Err(KeyMaterialError::SecurityStrength(
                "The provided key has a lower security strength than the ARIA key length implies.",
            )
            .into());
        }
        Ok(())
    }

    /// Encrypts four independent blocks in place (Sec 2.3.1): the encryption round keys
    /// `ek1 .. ek{n+1}` in order.
    ///
    /// This is the natural unit of work. Each S-box circuit substitutes 16 bytes per pass and a
    /// substitution layer sends four bytes of each block through each of the four S-boxes, so four
    /// blocks fill the four passes exactly; fewer blocks cost the same. Modes whose blocks are
    /// independent -- CTR, and the decryption direction of CBC and CFB -- reach it through
    /// the `BlockPermutation` four-block batch; CBC encryption cannot, since its blocks
    /// are serially dependent.
    ///
    /// Every input length is fixed, so there is no error to return.
    ///
    /// # Panics
    /// With the `fips` cargo feature, once the module is in the FIPS 140-3 error state: data
    /// output is inhibited in it, and ARIA has no self-test of its own to stop it sooner.
    pub fn encrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        crate::service_gate::assert_operational(P::ALG_NAME);
        let s = self.schedule.as_ref();
        rounds(blocks, P::ROUNDS, |i| ek(s, i));
    }

    /// Decrypts four independent blocks in place (Sec 2.3.2): "the same as the encryption process
    /// except that encryption round keys are replaced by decryption round keys", with Sec 2.2's
    /// `dk1 = ek{n+1}`, `dk{i} = A(ek{n+2-i})` for `i = 2 .. n`, and `dk{n+1} = ek1`, each derived
    /// from the stored encryption keys as the round needs it. See [`ARIAInternal::encrypt_4blocks`], for the panic
    /// too.
    pub fn decrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        crate::service_gate::assert_operational(P::ALG_NAME);
        let s = self.schedule.as_ref();
        let n = P::ROUNDS;
        rounds(blocks, n, |i| -> RoundKey {
            if i == 1 {
                ek(s, n + 1)
            } else if i == n + 1 {
                ek(s, 1)
            } else {
                let mut k = ek(s, n + 2 - i);
                diffuse(&mut k);
                k
            }
        });
    }

    /// Encrypts one block in place.
    ///
    /// The circuits always process four lanes, so a single-block call puts the block in every
    /// lane and discards three results: it does four blocks' worth of work. Use
    /// [`ARIAInternal::encrypt_4blocks`] where independent blocks are
    /// available.
    ///
    /// Filling the spare lanes with copies costs exactly what zeros would, and buys a free
    /// self-check: all four lanes must agree, which `debug_assert` verifies. It is not a security
    /// property; the spare lanes are never returned either way.
    pub(in crate::aria) fn encrypt_block(&self, block: &mut Block) {
        let mut lanes = [*block; LANES];
        self.encrypt_4blocks(&mut lanes);
        debug_assert!(lanes.iter().all(|b| *b == lanes[0]), "all lanes must agree");
        *block = lanes[0];
    }

    /// Decrypts one block in place. See [`BlockPermutation::encrypt_block`] for the four-lane
    /// caveat.
    pub(in crate::aria) fn decrypt_block(&self, block: &mut Block) {
        let mut lanes = [*block; LANES];
        self.decrypt_4blocks(&mut lanes);
        debug_assert!(lanes.iter().all(|b| *b == lanes[0]), "all lanes must agree");
        *block = lanes[0];
    }

    /// Encrypts two blocks in place, in lanes 0 and 1; the other two lanes carry copies of the
    /// first and are discarded. Two blocks for the price of four, but twice as good as two
    /// [`BlockPermutation::encrypt_block`] calls, which is why the trait method uses it.
    pub(in crate::aria) fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        let mut lanes = [blocks[0]; LANES];
        lanes[1] = blocks[1];
        self.encrypt_4blocks(&mut lanes);
        *blocks = [lanes[0], lanes[1]];
    }

    /// Decrypts two blocks in place. See [`BlockPermutation::encrypt_2blocks`].
    pub(in crate::aria) fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        let mut lanes = [blocks[0]; LANES];
        lanes[1] = blocks[1];
        self.decrypt_4blocks(&mut lanes);
        *blocks = [lanes[0], lanes[1]];
    }
}

impl ARIA128Internal {
    /// Expands a 16-byte key into the ARIA-128 round keys (Sec 2.2).
    ///
    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not [`KeyType::SymmetricCipherKey`].
    /// * [`KeyMaterialError::InvalidLength`] if the key is not 16 bytes long.
    /// * [`KeyMaterialError::SecurityStrength`] if the key carries a strength below 128 bits.
    pub(in crate::aria) fn new(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::aria) fn keyed(
        key: &KeyMaterial<16>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        Ok(Self { schedule: expand::<ARIA128Params>(key.ref_to_bytes()) })
    }
}

impl ARIA192Internal {
    /// Expands a 24-byte key into the ARIA-192 round keys. See [`KeyExpansion::new`] for the error
    /// cases.
    pub(in crate::aria) fn new(key: &KeyMaterial<24>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::aria) fn keyed(
        key: &KeyMaterial<24>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        Ok(Self { schedule: expand::<ARIA192Params>(key.ref_to_bytes()) })
    }
}

impl ARIA256Internal {
    /// Expands a 32-byte key into the ARIA-256 round keys. See [`KeyExpansion::new`] for the error
    /// cases.
    pub(in crate::aria) fn new(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::aria) fn keyed(
        key: &KeyMaterial<32>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        Ok(Self { schedule: expand::<ARIA256Params>(key.ref_to_bytes()) })
    }
}

impl Algorithm for ARIA128Internal {
    const ALG_NAME: &'static str = ARIA128Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl Algorithm for ARIA192Internal {
    const ALG_NAME: &'static str = ARIA192Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
}

impl Algorithm for ARIA256Internal {
    const ALG_NAME: &'static str = ARIA256Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

// The three `ElectronicCodeBook` / `BlockPermutation` impl pairs are one-line delegations to the
// inherent methods above,
// written out longhand rather than generated because `cargo mutants` cannot see into macro bodies.
//
// Each fills the lanes in its pair and four-block methods: two blocks in two of the four lanes
// cost one set of circuit passes per round where two single-block calls would cost two, and four
// blocks are one full pass where two pair calls would be two.

impl KeyExpansion<16> for ARIA128Internal {
    fn new(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
        ARIA128Internal::new(key)
    }

    fn new_allow_weak(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
        ARIA128Internal::keyed(key, true)
    }
}

impl BlockPermutation<BLOCK_LEN> for ARIA128Internal {
    fn encrypt_block(&self, block: &mut Block) {
        ARIAInternal::encrypt_block(self, block)
    }
    fn decrypt_block(&self, block: &mut Block) {
        ARIAInternal::decrypt_block(self, block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        ARIAInternal::encrypt_2blocks(self, blocks)
    }
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        ARIAInternal::decrypt_2blocks(self, blocks)
    }
    fn encrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        ARIAInternal::encrypt_4blocks(self, blocks)
    }
    fn decrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        ARIAInternal::decrypt_4blocks(self, blocks)
    }
    fn assert_operational(&self) {
        crate::service_gate::assert_operational(Self::ALG_NAME);
    }
}

impl KeyExpansion<24> for ARIA192Internal {
    fn new(key: &KeyMaterial<24>) -> Result<Self, SymmetricCipherError> {
        ARIA192Internal::new(key)
    }

    fn new_allow_weak(key: &KeyMaterial<24>) -> Result<Self, SymmetricCipherError> {
        ARIA192Internal::keyed(key, true)
    }
}

impl BlockPermutation<BLOCK_LEN> for ARIA192Internal {
    fn encrypt_block(&self, block: &mut Block) {
        ARIAInternal::encrypt_block(self, block)
    }
    fn decrypt_block(&self, block: &mut Block) {
        ARIAInternal::decrypt_block(self, block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        ARIAInternal::encrypt_2blocks(self, blocks)
    }
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        ARIAInternal::decrypt_2blocks(self, blocks)
    }
    fn encrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        ARIAInternal::encrypt_4blocks(self, blocks)
    }
    fn decrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        ARIAInternal::decrypt_4blocks(self, blocks)
    }
    fn assert_operational(&self) {
        crate::service_gate::assert_operational(Self::ALG_NAME);
    }
}

impl KeyExpansion<32> for ARIA256Internal {
    fn new(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        ARIA256Internal::new(key)
    }

    fn new_allow_weak(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        ARIA256Internal::keyed(key, true)
    }
}

impl BlockPermutation<BLOCK_LEN> for ARIA256Internal {
    fn encrypt_block(&self, block: &mut Block) {
        ARIAInternal::encrypt_block(self, block)
    }
    fn decrypt_block(&self, block: &mut Block) {
        ARIAInternal::decrypt_block(self, block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        ARIAInternal::encrypt_2blocks(self, blocks)
    }
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        ARIAInternal::decrypt_2blocks(self, blocks)
    }
    fn encrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        ARIAInternal::encrypt_4blocks(self, blocks)
    }
    fn decrypt_4blocks(&self, blocks: &mut [Block; LANES]) {
        ARIAInternal::decrypt_4blocks(self, blocks)
    }
    fn assert_operational(&self) {
        crate::service_gate::assert_operational(Self::ALG_NAME);
    }
}

// RFC 5794 Appendix B assigns object identifiers to ARIA in ECB, CBC, CFB (whose parameters carry
// the segment size, so CFB8 is `id-aria*-cfb` with `k = 8`), OFB, CTR, CMAC, GCM and CCM, among
// others; GMAC has none, and is named here only because the trait asks for every mode.
impl ModeNames for ARIA128Internal {
    const CBC_ALG_NAME: &'static str = "ARIA_CBC_128";
    const CCM_ALG_NAME: &'static str = "ARIA_CCM_128";
    const CFB_ALG_NAME: &'static str = "ARIA_CFB_128";
    const CFB8_ALG_NAME: &'static str = "ARIA_CFB8_128";
    const CMAC_ALG_NAME: &'static str = "ARIA_CMAC_128";
    const CTR_ALG_NAME: &'static str = "ARIA_CTR_128";
    const ECB_ALG_NAME: &'static str = "ARIA_ECB_128";
    const GCM_ALG_NAME: &'static str = "ARIA_GCM_128";
    const GMAC_ALG_NAME: &'static str = "ARIA_GMAC_128";
    const OFB_ALG_NAME: &'static str = "ARIA_OFB_128";
}

impl KWNames for ARIA128Internal {
    const KW_ALG_NAME: &'static str = "ARIA_KW_128";
    const KWP_ALG_NAME: &'static str = "ARIA_KWP_128";
}

impl KWInvNames for ARIA128Internal {
    const KW_INV_ALG_NAME: &'static str = "ARIA_KW_INV_128";
    const KWP_INV_ALG_NAME: &'static str = "ARIA_KWP_INV_128";
}

impl CBCCSNames for ARIA128Internal {
    const CBC_CS1_ALG_NAME: &'static str = "ARIA_CBC_CS1_128";
    const CBC_CS2_ALG_NAME: &'static str = "ARIA_CBC_CS2_128";
    const CBC_CS3_ALG_NAME: &'static str = "ARIA_CBC_CS3_128";
}

impl ModeNames for ARIA192Internal {
    const CBC_ALG_NAME: &'static str = "ARIA_CBC_192";
    const CCM_ALG_NAME: &'static str = "ARIA_CCM_192";
    const CFB_ALG_NAME: &'static str = "ARIA_CFB_192";
    const CFB8_ALG_NAME: &'static str = "ARIA_CFB8_192";
    const CMAC_ALG_NAME: &'static str = "ARIA_CMAC_192";
    const CTR_ALG_NAME: &'static str = "ARIA_CTR_192";
    const ECB_ALG_NAME: &'static str = "ARIA_ECB_192";
    const GCM_ALG_NAME: &'static str = "ARIA_GCM_192";
    const GMAC_ALG_NAME: &'static str = "ARIA_GMAC_192";
    const OFB_ALG_NAME: &'static str = "ARIA_OFB_192";
}

impl KWNames for ARIA192Internal {
    const KW_ALG_NAME: &'static str = "ARIA_KW_192";
    const KWP_ALG_NAME: &'static str = "ARIA_KWP_192";
}

impl KWInvNames for ARIA192Internal {
    const KW_INV_ALG_NAME: &'static str = "ARIA_KW_INV_192";
    const KWP_INV_ALG_NAME: &'static str = "ARIA_KWP_INV_192";
}

impl CBCCSNames for ARIA192Internal {
    const CBC_CS1_ALG_NAME: &'static str = "ARIA_CBC_CS1_192";
    const CBC_CS2_ALG_NAME: &'static str = "ARIA_CBC_CS2_192";
    const CBC_CS3_ALG_NAME: &'static str = "ARIA_CBC_CS3_192";
}

impl ModeNames for ARIA256Internal {
    const CBC_ALG_NAME: &'static str = "ARIA_CBC_256";
    const CCM_ALG_NAME: &'static str = "ARIA_CCM_256";
    const CFB_ALG_NAME: &'static str = "ARIA_CFB_256";
    const CFB8_ALG_NAME: &'static str = "ARIA_CFB8_256";
    const CMAC_ALG_NAME: &'static str = "ARIA_CMAC_256";
    const CTR_ALG_NAME: &'static str = "ARIA_CTR_256";
    const ECB_ALG_NAME: &'static str = "ARIA_ECB_256";
    const GCM_ALG_NAME: &'static str = "ARIA_GCM_256";
    const GMAC_ALG_NAME: &'static str = "ARIA_GMAC_256";
    const OFB_ALG_NAME: &'static str = "ARIA_OFB_256";
}

impl KWNames for ARIA256Internal {
    const KW_ALG_NAME: &'static str = "ARIA_KW_256";
    const KWP_ALG_NAME: &'static str = "ARIA_KWP_256";
}

impl KWInvNames for ARIA256Internal {
    const KW_INV_ALG_NAME: &'static str = "ARIA_KW_INV_256";
    const KWP_INV_ALG_NAME: &'static str = "ARIA_KWP_INV_256";
}

impl CBCCSNames for ARIA256Internal {
    const CBC_CS1_ALG_NAME: &'static str = "ARIA_CBC_CS1_256";
    const CBC_CS2_ALG_NAME: &'static str = "ARIA_CBC_CS2_256";
    const CBC_CS3_ALG_NAME: &'static str = "ARIA_CBC_CS3_256";
}

impl<P: ARIAParams> core::fmt::Debug for ARIAInternal<P> {
    /// Prints the algorithm name only. The round keys are secret and are never formatted.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(P::ALG_NAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sec 2.2's decryption keys -- `dk1 = ek{n+1}`, `dk{i} = A(ek{n+2-i})` for `i = 2 .. n`,
    /// `dk{n+1} = ek1` -- and Sec 2.3.2, "the same as the encryption process except that
    /// encryption round keys are replaced by decryption round keys", transcribed one round at a
    /// time on Appendix A.1's ciphertext: the transcription must give the plaintext back, and
    /// `decrypt_4blocks`, whose own key map is the thing under test, must agree with it.
    #[test]
    fn test_decryption_key_order_is_section_2_2() {
        use crate::aria::round::{diffuse, fe1, fo1, sl2};
        let key_bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
        let key =
            KeyMaterial::<16>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey).unwrap();
        let aria = ARIA128Internal::new(&key).unwrap();
        let s = aria.schedule.as_ref();
        let n = 12;
        let dk = |i: usize| -> RoundKey {
            if i == 1 {
                ek(s, n + 1)
            } else if i == n + 1 {
                ek(s, 1)
            } else {
                let mut k = ek(s, n + 2 - i);
                diffuse(&mut k);
                k
            }
        };
        let to_state = |v: u128| -> RoundKey {
            let b = v.to_be_bytes();
            let (w, _) = b.as_chunks::<4>();
            core::array::from_fn(|i| u32::from_be_bytes(w[i]))
        };
        let xor = |a: RoundKey, b: RoundKey| -> RoundKey { core::array::from_fn(|i| a[i] ^ b[i]) };
        let ciphertext = 0xd718fbd6ab644c739da95f3be6451778u128;
        // Rounds 1 .. n-1 as FO / FE with dk_i (Sec 2.3.1.1 with the keys of Sec 2.3.2).
        let mut p = to_state(ciphertext);
        for round in 1..n {
            p = if round % 2 == 1 { fo1(p, &dk(round)) } else { fe1(p, &dk(round)) };
        }
        // Round n: P = SL2(P_{n-1} ^ dk_n) ^ dk_{n+1}.
        let mut lanes = [xor(p, dk(n)); LANES];
        sl2(&mut lanes);
        let transcribed = xor(lanes[0], dk(n + 1));
        assert_eq!(transcribed, to_state(0x00112233445566778899aabbccddeeff), "the transcription");
        // The engine, through the key map under test, on all four lanes.
        let mut blocks = [ciphertext.to_be_bytes(); LANES];
        aria.decrypt_4blocks(&mut blocks);
        for block in blocks {
            assert_eq!(block, 0x00112233445566778899aabbccddeeffu128.to_be_bytes());
        }
    }

    /// Appendix A.1, 128-bit key: the intermediate round values `P1 .. P11` and the ciphertext,
    /// through a literal one-round-at-a-time transcription of Sec 2.3.1.1, which the four-lane
    /// `rounds` must agree with.
    #[test]
    fn test_appendix_a_1_intermediate_values() {
        use crate::aria::round::{fe1, fo1};
        let key_bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
        let key =
            KeyMaterial::<16>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey).unwrap();
        let aria = ARIA128Internal::new(&key).unwrap();
        let s = aria.schedule.as_ref();
        let to_state = |v: u128| -> RoundKey {
            let b = v.to_be_bytes();
            let (w, _) = b.as_chunks::<4>();
            core::array::from_fn(|i| u32::from_be_bytes(w[i]))
        };
        let expected: [u128; 11] = [
            0x7fc7f12befd0a0791de87fa96b469f52,
            0xac8de17e49f7c5117618993162b189e9,
            0xc3e8d59ec2e62d5249ca2741653cb7dd,
            0x5d4aebb165e141ff759f669e1e85cc45,
            0x7806e469f68874c5004b5f4a046bbcfa,
            0x110f93c9a630cdd51f97d2202413345a,
            0xe054428ef088fef97928241cd3be499e,
            0x5734f38ea1ca3ddd102e71f95e1d5f97,
            0x4903325be3e500cccd52fba4354a39ae,
            0xcb8c508e2c4f87880639dc896d25ec9d,
            0xe7e0d2457ed73d23d481424095afdca0,
        ];
        let mut p = to_state(0x00112233445566778899aabbccddeeff);
        for (i, want) in expected.iter().enumerate() {
            let round = i + 1;
            p = if round % 2 == 1 { fo1(p, &ek(s, round)) } else { fe1(p, &ek(s, round)) };
            assert_eq!(p, to_state(*want), "P{round}");
        }
        // Round 12: C = SL2(P11 ^ ek12) ^ ek13, via the engine on the original plaintext.
        let mut block = 0x00112233445566778899aabbccddeeffu128.to_be_bytes();
        aria.encrypt_block(&mut block);
        assert_eq!(block, 0xd718fbd6ab644c739da95f3be6451778u128.to_be_bytes());
    }
}
