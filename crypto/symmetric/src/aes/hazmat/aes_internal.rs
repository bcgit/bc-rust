//! The raw AES permutation: CIPHER() and INVCIPHER() (FIPS 197 Sec 5.1 and Sec 5.3).
//!
//! Under [`hazmat`](crate::aes::hazmat) because [`AESInternal`] transforms exactly one block: it is
//! the primitive under the modes in this module, not a cipher for data.
//!
//! # Usage Examples
//!
//! ## Encrypting and decrypting a single block
//!
//! ```
//! use bouncycastle_symmetric::aes::hazmat::AES128Internal;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::hazmat::{BlockPermutation, ElectronicCodeBook, KeyExpansion};
//!
//! let key = KeyMaterial::<16>::from_bytes_as_type(
//!     &[0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
//!       0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c],
//!     KeyType::SymmetricCipherKey,
//! ).expect("a 16-byte symmetric cipher key");
//!
//! let aes = AES128Internal::new(&key).expect("a valid AES-128 key");
//!
//! // Sample plaintext from FIPS 197 Appendix B.
//! let mut block: [u8; 16] = [0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
//!                            0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34];
//! aes.encrypt_block(&mut block);
//!
//! // `block` now contains the ciphertext.
//! // Double-check it against the sample ciphertext from FIPS 197 Appdx B.
//! assert_eq!(block, [0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb,
//!                    0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32]);
//!
//! // The same value decrypts, from the same instantiated aes object.
//! aes.decrypt_block(&mut block);
//!
//! // `block` now contains the original plaintext again.
//! assert_eq!(block, [0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
//!                    0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34]);
//! ```
//!
//! ## Two or four blocks at a time
//!
//! The bit-sliced state is generic over its word width, and each 16 bits of width holds one
//! block: `u16` planes hold one block, `u32` planes two and `u64` planes four (see the
//! `bitslice` module in the source). The round functions cost about the same whatever the
//! width, so on a 64-bit machine four independent blocks cost little more than one. Where a
//! caller has them, [`BlockPermutation::encrypt_4blocks`] is 3.0x the throughput of four
//! [`BlockPermutation::encrypt_block`] calls on x86-64 (3.7x for decryption), and
//! [`BlockPermutation::encrypt_2blocks`] 1.75x that of two (1.95x for decryption); the module
//! docs have the table and the benches record the numbers:
//!
//! ```
//! use bouncycastle_symmetric::aes::hazmat::AES256Internal;
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_core::hazmat::{BlockPermutation, ElectronicCodeBook, KeyExpansion};
//!
//! let key = KeyMaterial::<32>::from_bytes_as_type(&[0x01; 32], KeyType::SymmetricCipherKey)
//!     .expect("a 32-byte symmetric cipher key");
//! let aes = AES256Internal::new(&key).expect("a valid AES-256 key");
//!
//! let mut pair = [[0u8; 16], [1u8; 16]];
//! aes.encrypt_2blocks(&mut pair);
//! aes.decrypt_2blocks(&mut pair);
//! assert_eq!(pair, [[0u8; 16], [1u8; 16]]);
//!
//! let mut four = [[0u8; 16], [1u8; 16], [2u8; 16], [3u8; 16]];
//! aes.encrypt_4blocks(&mut four);
//! aes.decrypt_4blocks(&mut four);
//! assert_eq!(four, [[0u8; 16], [1u8; 16], [2u8; 16], [3u8; 16]]);
//! ```

use crate::aes::bitslice::{Block, BlockPlanes, PlaneWord, Planes};
use crate::aes::round::{add_round_key, inv_mix_columns, inv_shift_rows, mix_columns, shift_rows};
use crate::aes::sbox::{inv_sbox, sbox};
use crate::aes::schedule::{expand, round_key};
use crate::aes::{AES128Params, AES192Params, AES256Params, AESParams};
use crate::modes::hazmat::gcm_siv::GCMSIVPermutation;
use crate::modes::hazmat::xts::XTSPermutation;
use crate::modes::{CBCCSNames, KWInvNames, KWNames, ModeNames};
use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::Algorithm;
use bouncycastle_utils::secret::Secret;

// Imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::hazmat::ElectronicCodeBook;
// End imports needed for docs

/// The AES keyed permutation, parameterised by key length.
///
/// Use the aliases [`AES128Internal`], [`AES192Internal`] and [`AES256Internal`] rather than naming this directly.
/// `P` is sealed to the three parameter sets of FIPS 197 Table 3, so no fourth instantiation
/// exists.
///
/// The only state is the key schedule, held in a [`Secret`] so that it is zeroized on drop and
/// redacted from `Debug`. There is no direction flag and no initialisation state: both directions
/// work from the same schedule (see the `inv_cipher` method), and a constructed value is always
/// ready to use, so there is no `init()` or `reset()`.
#[derive(Clone)]
pub struct AESInternal<P: AESParams> {
    schedule: Secret<P::Schedule>,
}

// Written out rather than derived so that `P`, a marker type, need not be `PartialEq`. Round key
// 0 is the key itself (FIPS 197 Sec 5.2), so two schedules are equal exactly when the keys are;
// `Secret`'s equality inspects every byte, so the time taken does not say where they differ.
impl<P: AESParams> PartialEq for AESInternal<P> {
    fn eq(&self, other: &Self) -> bool {
        self.schedule == other.schedule
    }
}

impl<P: AESParams> Eq for AESInternal<P> {}

/// AES-128: 16-byte key, 10 rounds (FIPS 197 Table 3).
#[allow(non_camel_case_types)]
pub type AES128Internal = AESInternal<AES128Params>;
/// AES-192: 24-byte key, 12 rounds (FIPS 197 Table 3).
#[allow(non_camel_case_types)]
pub type AES192Internal = AESInternal<AES192Params>;
/// AES-256: 32-byte key, 14 rounds (FIPS 197 Table 3).
#[allow(non_camel_case_types)]
pub type AES256Internal = AESInternal<AES256Params>;

impl<P: AESParams> AESInternal<P> {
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
    fn validate(key: &dyn KeyMaterialTrait, allow_weak: bool) -> Result<(), SymmetricCipherError> {
        if key.key_type() != KeyType::SymmetricCipherKey {
            return Err(KeyMaterialError::InvalidKeyType(
                "AES requires a key of type KeyType::SymmetricCipherKey.",
            )
            .into());
        }
        if key.key_len() != P::KEY_LEN {
            return Err(KeyMaterialError::InvalidLength.into());
        }
        if !allow_weak && key.security_strength() < SecurityStrength::from_bytes(P::KEY_LEN) {
            return Err(KeyMaterialError::SecurityStrength(
                "The provided key has a lower security strength than the AES key length implies.",
            )
            .into());
        }
        Ok(())
    }

    /// CIPHER() on every block in the state at once (FIPS 197 Sec 5.1, Algorithm 1).
    ///
    /// `T` is the plane width, and so the number of blocks: one, two or four. The body is the
    /// same at every width; see [`crate::aes::bitslice`].
    ///
    /// Algorithm 1 line by line: line 3 is the initial ADDROUNDKEY() with `w[0..3]`; lines 4-9 are
    /// the `Nr - 1` full rounds; lines 10-12 are the final round, which omits MIXCOLUMNS(); line
    /// 13 returns the state.
    fn cipher<T: PlaneWord>(&self, q: &mut Planes<T>) {
        // line 3: state = state XOR w[0..3]
        add_round_key(q, &round_key::<P, T>(&self.schedule, 0));

        // lines 4-9: for round from 1 to Nr - 1
        for round in 1..P::NR {
            sbox(q); // line 5, SUBBYTES()
            shift_rows(q); // line 6, SHIFTROWS()
            mix_columns(q); // line 7, MIXCOLUMNS()
            add_round_key(q, &round_key::<P, T>(&self.schedule, round)); // line 8
        }

        // lines 10-12: the final round has no MIXCOLUMNS()
        sbox(q);
        shift_rows(q);
        add_round_key(q, &round_key::<P, T>(&self.schedule, P::NR));
    }

    /// INVCIPHER() on every block in the state at once (FIPS 197 Sec 5.3, Algorithm 3).
    ///
    /// This is the **straight** inverse cipher of Algorithm 3, not the equivalent inverse cipher
    /// of Sec 5.3.5. That matters: Algorithm 3 applies INVMIXCOLUMNS() *after* ADDROUNDKEY(),
    /// which lets it use the ordinary key schedule, whereas Sec 5.3.5 reorders the round to put
    /// the two the other way round and needs a separate schedule with INVMIXCOLUMNS() applied to
    /// each round key (Algorithm 5, KEYEXPANSIONEIC()).
    ///
    /// Following Algorithm 3 is therefore what allows one [`AESInternal`] value to encrypt *and* decrypt
    /// from a single stored schedule, with no second copy and no transformation at construction
    /// time -- which is the whole reason this module can offer both directions at 176-240 bytes of
    /// state.
    ///
    /// Line by line: line 3 is ADDROUNDKEY() with the last round key; lines 4-9 are the
    /// `Nr - 1` full inverse rounds; lines 10-12 are the final one, which omits INVMIXCOLUMNS();
    /// line 13 returns the state.
    fn inv_cipher<T: PlaneWord>(&self, q: &mut Planes<T>) {
        // line 3: state = state XOR w[4*Nr .. 4*Nr+3]
        add_round_key(q, &round_key::<P, T>(&self.schedule, P::NR));

        // lines 4-9: for round from Nr - 1 down to 1
        for round in (1..P::NR).rev() {
            inv_shift_rows(q); // line 5, INVSHIFTROWS()
            inv_sbox(q); // line 6, INVSUBBYTES()
            add_round_key(q, &round_key::<P, T>(&self.schedule, round)); // line 7
            inv_mix_columns(q); // line 8, INVMIXCOLUMNS()
        }

        // lines 10-12: the final inverse round has no INVMIXCOLUMNS()
        inv_shift_rows(q);
        inv_sbox(q);
        add_round_key(q, &round_key::<P, T>(&self.schedule, 0));
    }

    /// Encrypts the blocks a `T`-wide state holds, in place: transpose in, [`Self::cipher`],
    /// transpose out.
    #[inline(always)]
    fn encrypt<T: BlockPlanes>(&self, blocks: &mut T::Blocks) {
        let mut q = T::pack(blocks);
        self.cipher(&mut q);
        T::unpack(&mut q, blocks);
    }

    /// Decrypts the blocks a `T`-wide state holds, in place: transpose in, [`Self::inv_cipher`],
    /// transpose out.
    #[inline(always)]
    fn decrypt<T: BlockPlanes>(&self, blocks: &mut T::Blocks) {
        let mut q = T::pack(blocks);
        self.inv_cipher(&mut q);
        T::unpack(&mut q, blocks);
    }

    /// Encrypts one block in place, on `u16` planes.
    ///
    /// This is the right call when only one block is available -- CBC and CFB encryption, whose
    /// blocks are serially dependent -- and it does no wasted work: the `u16` state holds
    /// exactly one block. Where two or four independent blocks are available, which for a mode
    /// of operation means CTR or the decryption direction of CBC and CFB, prefer
    /// [`Self::encrypt_2blocks`] or [`Self::encrypt_4blocks`], which cost little more per call.
    ///
    /// Infallible: a constructed [`AESInternal`] is always usable and every input length is fixed.
    pub(in crate::aes) fn encrypt_block(&self, block: &mut Block) {
        self.encrypt::<u16>(core::array::from_mut(block));
    }

    /// Decrypts one block in place, on `u16` planes. See [`Self::encrypt_block`].
    pub(in crate::aes) fn decrypt_block(&self, block: &mut Block) {
        self.decrypt::<u16>(core::array::from_mut(block));
    }

    /// Encrypts two independent blocks in place, on `u32` planes, for about the cost of one.
    /// See [`Self::encrypt_block`] for when to use which.
    pub(in crate::aes) fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        self.encrypt::<u32>(blocks);
    }

    /// Decrypts two independent blocks in place, on `u32` planes. See [`Self::encrypt_block`].
    pub(in crate::aes) fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        self.decrypt::<u32>(blocks);
    }

    /// Encrypts four independent blocks in place, on `u64` planes, for about the cost of one.
    /// See [`Self::encrypt_block`] for when to use which.
    pub(in crate::aes) fn encrypt_4blocks(&self, blocks: &mut [Block; 4]) {
        self.encrypt::<u64>(blocks);
    }

    /// Decrypts four independent blocks in place, on `u64` planes. See [`Self::encrypt_block`].
    pub(in crate::aes) fn decrypt_4blocks(&self, blocks: &mut [Block; 4]) {
        self.decrypt::<u64>(blocks);
    }
}

// The three constructors and `Algorithm` impls below are written out longhand rather than
// generated with `macro_rules!`: `cargo mutants` cannot see into macro bodies, so a macro would
// hide the key checks and the security-strength constants from mutation testing (see CLAUDE.md).
// Each `new` differs only in the `KeyMaterial<N>` capacity it accepts, which is what makes a
// wrong-length key a compile error at the call site rather than a runtime error.

impl AES128Internal {
    /// Expands a 16-byte key into an AES-128 schedule.
    ///
    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not [`KeyType::SymmetricCipherKey`].
    /// * [`KeyMaterialError::InvalidLength`] if the key is not 16 bytes long.
    /// * [`KeyMaterialError::SecurityStrength`] if the key carries a strength below 128 bits.
    pub(in crate::aes) fn new(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::aes) fn keyed(
        key: &KeyMaterial<16>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        // `validate` checked key_len() == 16, which is exactly what ref_to_bytes() spans.
        let bytes: &[u8; 16] = key
            .ref_to_bytes()
            .try_into()
            .map_err(|_| SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidLength))?;
        Ok(Self { schedule: expand::<AES128Params, 16>(bytes) })
    }

    /// Expands 16 raw bytes into an AES-128 schedule, with none of the checks
    /// [`KeyExpansion::new`](bouncycastle_core::hazmat::KeyExpansion::new) makes on a
    /// [`KeyMaterial`]: no key type, no security strength, and an all-zero key is accepted. The
    /// schedule is the one `new` builds from the same bytes.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The checks it skips are what stop a seed, a MAC key or low-strength material being used as
    /// a cipher key by mistake. This is for a key that is not a [`KeyMaterial`] and needs none of
    /// that, such as one that is public by design: FrodoKEM's 𝑠𝑒𝑒𝑑A, from which its public matrix
    /// is generated with AES-128. A secret cipher key goes through `new`. The schedule is held in
    /// a [`Secret`] and wiped on drop either way, but the caller's `key` is not touched.
    ///
    /// # Panics
    /// With the `fips` feature, if the AES self-test has not passed: this passes the gate the
    /// `KeyExpansion` constructors pass, which runs the self-test on first use, and has no error
    /// to return for a refusal.
    pub fn new_from_raw_key(key: &[u8; 16]) -> Self {
        // FIPS 140-3 IG 10.3.A: no AES key before the AES self-test has passed.
        #[cfg(feature = "fips")]
        if let Err(e) = crate::aes::self_test::require_passed() {
            if let Some(help) = bouncycastle_digest::integrity::start_up_help() {
                panic!("AES cannot be used: {help}");
            }
            panic!("AES cannot be used: {e:?}");
        }
        Self { schedule: expand::<AES128Params, 16>(key) }
    }
}

impl AES192Internal {
    /// Expands a 24-byte key into an AES-192 schedule. See [`AES128Internal::new`] for the error cases.
    pub(in crate::aes) fn new(key: &KeyMaterial<24>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::aes) fn keyed(
        key: &KeyMaterial<24>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        // `validate` checked key_len() == 24, which is exactly what ref_to_bytes() spans.
        let bytes: &[u8; 24] = key
            .ref_to_bytes()
            .try_into()
            .map_err(|_| SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidLength))?;
        Ok(Self { schedule: expand::<AES192Params, 24>(bytes) })
    }
}

impl AES256Internal {
    /// Expands a 32-byte key into an AES-256 schedule. See [`AES128Internal::new`] for the error cases.
    pub(in crate::aes) fn new(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        Self::keyed(key, false)
    }

    /// [`new`](Self::new), without its strength check if `allow_weak`.
    pub(in crate::aes) fn keyed(
        key: &KeyMaterial<32>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        Self::validate(key, allow_weak)?;
        // `validate` checked key_len() == 32, which is exactly what ref_to_bytes() spans.
        let bytes: &[u8; 32] = key
            .ref_to_bytes()
            .try_into()
            .map_err(|_| SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidLength))?;
        Ok(Self { schedule: expand::<AES256Params, 32>(bytes) })
    }
}

impl Algorithm for AES128Internal {
    const ALG_NAME: &'static str = AES128Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl Algorithm for AES192Internal {
    const ALG_NAME: &'static str = AES192Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
}

impl Algorithm for AES256Internal {
    const ALG_NAME: &'static str = AES256Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

// AES-GCM-SIV is defined for 16- and 32-byte keys (RFC 8452 Sections 4 and 6), so AES-192 does
// not carry the marker and `AES192Key<GCM_SIV>` is not a type.
impl GCMSIVPermutation for AES128Internal {
    const GCM_SIV_ALG_NAME: &'static str = "AES_GCM_SIV_128";
}
impl GCMSIVPermutation for AES256Internal {
    const GCM_SIV_ALG_NAME: &'static str = "AES_GCM_SIV_256";
}

// SP 800-38E Sec 4 has two key sizes, 256 bits for XTS-AES-128 and 512 for XTS-AES-256, so
// AES-192 does not carry the marker.
impl XTSPermutation for AES128Internal {}
impl XTSPermutation for AES256Internal {}

// The `Algorithm` impls above name the permutation. Each mode over it is a different algorithm,
// reported under the name of its public alias (`AES_CBC_128` and so on).

impl ModeNames for AES128Internal {
    const CBC_ALG_NAME: &'static str = "AES_CBC_128";
    const CCM_ALG_NAME: &'static str = "AES_CCM_128";
    const CFB_ALG_NAME: &'static str = "AES_CFB_128";
    const CFB8_ALG_NAME: &'static str = "AES_CFB8_128";
    const CMAC_ALG_NAME: &'static str = "AES_CMAC_128";
    const CTR_ALG_NAME: &'static str = "AES_CTR_128";
    const ECB_ALG_NAME: &'static str = "AES_ECB_128";
    const GCM_ALG_NAME: &'static str = "AES_GCM_128";
    const GMAC_ALG_NAME: &'static str = "AES_GMAC_128";
    const OFB_ALG_NAME: &'static str = "AES_OFB_128";
}

impl KWNames for AES128Internal {
    const KW_ALG_NAME: &'static str = "AES_KW_128";
    const KWP_ALG_NAME: &'static str = "AES_KWP_128";
}

impl KWInvNames for AES128Internal {
    const KW_INV_ALG_NAME: &'static str = "AES_KW_INV_128";
    const KWP_INV_ALG_NAME: &'static str = "AES_KWP_INV_128";
}

impl CBCCSNames for AES128Internal {
    const CBC_CS1_ALG_NAME: &'static str = "AES_CBC_CS1_128";
    const CBC_CS2_ALG_NAME: &'static str = "AES_CBC_CS2_128";
    const CBC_CS3_ALG_NAME: &'static str = "AES_CBC_CS3_128";
}

impl ModeNames for AES192Internal {
    const CBC_ALG_NAME: &'static str = "AES_CBC_192";
    const CCM_ALG_NAME: &'static str = "AES_CCM_192";
    const CFB_ALG_NAME: &'static str = "AES_CFB_192";
    const CFB8_ALG_NAME: &'static str = "AES_CFB8_192";
    const CMAC_ALG_NAME: &'static str = "AES_CMAC_192";
    const CTR_ALG_NAME: &'static str = "AES_CTR_192";
    const ECB_ALG_NAME: &'static str = "AES_ECB_192";
    const GCM_ALG_NAME: &'static str = "AES_GCM_192";
    const GMAC_ALG_NAME: &'static str = "AES_GMAC_192";
    const OFB_ALG_NAME: &'static str = "AES_OFB_192";
}

impl KWNames for AES192Internal {
    const KW_ALG_NAME: &'static str = "AES_KW_192";
    const KWP_ALG_NAME: &'static str = "AES_KWP_192";
}

impl KWInvNames for AES192Internal {
    const KW_INV_ALG_NAME: &'static str = "AES_KW_INV_192";
    const KWP_INV_ALG_NAME: &'static str = "AES_KWP_INV_192";
}

impl CBCCSNames for AES192Internal {
    const CBC_CS1_ALG_NAME: &'static str = "AES_CBC_CS1_192";
    const CBC_CS2_ALG_NAME: &'static str = "AES_CBC_CS2_192";
    const CBC_CS3_ALG_NAME: &'static str = "AES_CBC_CS3_192";
}

impl ModeNames for AES256Internal {
    const CBC_ALG_NAME: &'static str = "AES_CBC_256";
    const CCM_ALG_NAME: &'static str = "AES_CCM_256";
    const CFB_ALG_NAME: &'static str = "AES_CFB_256";
    const CFB8_ALG_NAME: &'static str = "AES_CFB8_256";
    const CMAC_ALG_NAME: &'static str = "AES_CMAC_256";
    const CTR_ALG_NAME: &'static str = "AES_CTR_256";
    const ECB_ALG_NAME: &'static str = "AES_ECB_256";
    const GCM_ALG_NAME: &'static str = "AES_GCM_256";
    const GMAC_ALG_NAME: &'static str = "AES_GMAC_256";
    const OFB_ALG_NAME: &'static str = "AES_OFB_256";
}

impl KWNames for AES256Internal {
    const KW_ALG_NAME: &'static str = "AES_KW_256";
    const KWP_ALG_NAME: &'static str = "AES_KWP_256";
}

impl KWInvNames for AES256Internal {
    const KW_INV_ALG_NAME: &'static str = "AES_KW_INV_256";
    const KWP_INV_ALG_NAME: &'static str = "AES_KWP_INV_256";
}

impl CBCCSNames for AES256Internal {
    const CBC_CS1_ALG_NAME: &'static str = "AES_CBC_CS1_256";
    const CBC_CS2_ALG_NAME: &'static str = "AES_CBC_CS2_256";
    const CBC_CS3_ALG_NAME: &'static str = "AES_CBC_CS3_256";
}
