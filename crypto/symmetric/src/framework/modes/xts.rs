//! XTS, the "XEX Tweakable Block Cipher with Ciphertext Stealing" (SP 800-38E Sec 3), as IEEE Std
//! 1619-2007 specifies it for AES and NIST SP 800-38E approves it. The IEEE standard is referred
//! to here by way of SP 800-38E and FIPS 140-3 IG C.I.
//!
//! XTS encrypts one *data unit* -- a disk sector, say -- under a key and a 128-bit *tweak* that
//! names the data unit's position, and the ciphertext is exactly as long as the plaintext: there
//! is no IV, no nonce, no padding and no tag. A data unit is at least one block, 16 bytes ("one
//! or more complete blocks followed by a single, non-empty partial block", SP 800-38E Sec 3),
//! and at most 2^20 blocks, 16 MiB, a limit that SP 800-38E Sec 4 requires where Subclause 5.1
//! of the IEEE standard recommends it: "The length of the data unit for any instance of an
//! implementation of XTS-AES shall not exceed 2^20 AES blocks". A data unit that is not a whole
//! number of blocks is encrypted with ciphertext stealing, so its ciphertext is as long as it
//! is. This implementation takes data units of whole bytes: SP 800-38E Sec 4 lets an
//! implementation "further restrict the length of the data units for any key".
//!
//! The key is [`XTSKey`], built with `from_key_material` from the XTS key `Key = Key_1 | Key_2`
//! (FIPS 140-3 IG C.I: "the concatenation of two AES keys, denoted by Key_1 and Key_2"): two
//! keys for the permutation, `Key_1` encrypting the data and `Key_2` the tweak (the roles NIST's
//! ACVP vectors are computed under), so 32 bytes over a permutation with a 16-byte key and 64
//! over one with a 32-byte key, the 256- and 512-bit keys of XTS-AES-128 and XTS-AES-256
//! (SP 800-38E Sec 4). Each call takes one data unit of any
//! length in that range and refuses one outside it; keeping every data unit under a key to one
//! length is the caller's to do (see the security considerations). The
//! ready-made `XTS_AES_128_Key` / `XTS_AES_256_Key` aliases are in `bouncycastle_symmetric::aes`. AES is
//! the only cipher SP 800-38E approves XTS for, so no other cipher here makes a key; see
//! [`XTSKey`].
//!
//! # The tweak
//!
//! The tweak value `i` is the data unit's position, a non-negative integer, such as a sector
//! number; each data unit under a key has its own. [`XTSKey::encrypt_data_unit_inplace`] and
//! [`XTSKey::decrypt_data_unit_inplace`] take `i` as a number, the data unit's sequence number.
//! What is encrypted under `Key_2` is its 128-bit little-endian encoding, which is how NIST's
//! ACVP vectors that give a sequence number are computed, so sector 255's tweak is
//! `FF 00 .. 00`, and [`XTSKey::encrypt_inplace`] and [`XTSKey::decrypt_inplace`] take those 16
//! bytes, for a caller that holds the tweak as bytes.
//!
//! # Usage Examples
//!
//! The mode is defined over AES only, so the runnable examples are in `bouncycastle_symmetric::aes`, on
//! `XTS_AES_128_Key`. The shape:
//!
//! ```text
//! let key = XTS_AES_256_Key::from_key_material(&material)?;   // once, Key = Key_1 | Key_2
//! key.encrypt_data_unit_inplace(7, &mut sector)?;             // per data unit, under its number
//! ```
//!
//! # 🚨 Security Considerations 🚨
//!
//! ## XTS provides confidentiality only
//!
//! SP 800-38E's abstract: "The mode does not provide authentication of the data or its source." A
//! changed ciphertext block decrypts to an unpredictable plaintext block rather than to an error,
//! and an older ciphertext of a data unit decrypts to the older plaintext. Each 16-byte block is
//! encrypted on its own under its position's mask, so someone who sees two versions of a data
//! unit learns which of its blocks changed, and the same plaintext under the same key and tweak
//! always gives the same ciphertext; Annex D of IEEE Std 1619-2007 discusses the design choices
//! behind these limits (SP 800-38E Sec 3). Where any of that matters, authenticate the data, or
//! use an AEAD, which a format that can store a nonce and a tag should.
//!
//! ## XTS is for storage
//!
//! SP 800-38E Sec 3: "The XTS-AES mode was not designed for other purposes, such as the
//! encryption of data in transit", and FIPS 140-3 IG C.I: "AES-XTS is only approved for storage
//! purposes."
//!
//! ## One length, and one tweak per data unit, under a key
//!
//! SP 800-38E Sec 4 defines an instance of XTS-AES, "as specified in" IEEE Std 1619-2007, by "a
//! secret key" and "a single, fixed length for the data units that the key protects". Each data
//! unit under the key also needs its own tweak: two encrypted under one key and one tweak are
//! encrypted under the same masks, so a block that is equal in both, at the same offset, has an
//! equal ciphertext in both, and a ciphertext block of one can be pasted into the other. The key
//! takes a data unit of any valid length at every call, so keeping all of its data units to one
//! length, each under its own tweak, is the caller's obligation, which a second length, or a
//! second disk, under the same key does not meet.
//!
//! ## No count of the data under a key
//!
//! Nothing here counts the blocks a key has encrypted, and how much data one key protects is the
//! caller's decision. SP 800-38E Sec 3 sends an implementer to Annex D of IEEE Std 1619-2007 for
//! the design choices of XTS: "Prospective implementers of XTS-AES should consider this
//! information carefully to ensure that XTS-AES is an appropriate solution for a given threat
//! model."
//!
//! ## `Key_1` and `Key_2` must be independent
//!
//! FIPS 140-3 IG C.I requires `Key_1` and `Key_2` to be "generated and/or established
//! independently", and a module to "check explicitly that Key_1 ≠ Key_2": with equal halves, XTS
//! falls to a chosen-ciphertext attack. The key's constructor refuses equal halves, and one of
//! all zeros, but it cannot check independence. Draw the whole key from an RNG, with
//! `FromKeyMaterial::generate`, rather than deriving one half from the other.

use crate::framework::{STRENGTH_PAD, field};
use crate::modes::hazmat::xts::XTSPermutation;
use crate::{Decrypting, Encrypting};
use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromKeyMaterial, KeyStrength};
use bouncycastle_core::traits::Algorithm;
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::min;
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::in_wiped_frame;

/// The block length XTS is defined on: 128 bits, the width of the field GF(2^128) in which the
/// tweak's mask is multiplied by α from one block to the next.
const BLOCK_LEN: usize = 16;

/// A 128-bit block.
type Block = [u8; BLOCK_LEN];

/// The length of the tweak, in bytes: the 128-bit tweak value `i`.
pub const XTS_TWEAK_LEN: usize = 16;

/// The shortest data unit, in bytes: one block, 128 bits (SP 800-38E Sec 3).
pub const XTS_MIN_DATA_UNIT_LEN: usize = BLOCK_LEN;

/// The longest data unit, in bytes: 2^20 blocks, 16 MiB (SP 800-38E Sec 4).
pub const XTS_MAX_DATA_UNIT_LEN: usize = (1 << 20) * BLOCK_LEN;

/// An XTS key over the permutation `P`: `Key_1` and `Key_2`, each expanded once, when the key is
/// made.
///
/// SP 800-38E approves XTS for AES, with a 256- or a 512-bit key, and for nothing else, so a key
/// is made only over a permutation that carries [`XTSPermutation`], which
/// `bouncycastle_symmetric::aes` implements for AES-128 and AES-256. One over a permutation
/// without the marker, another cipher of this crate or a caller's own, does not compile:
///
/// ```compile_fail,E0277
/// use bouncycastle_symmetric::aria::hazmat::ARIA128Internal;
/// use bouncycastle_symmetric::modes::XTSKey;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::FromKeyMaterial;
///
/// let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)
///     .expect("a 32-byte symmetric cipher key");
/// // The same line over `AES128Internal` compiles: ARIA is not AES.
/// let key = <XTSKey<ARIA128Internal> as FromKeyMaterial<32>>::from_key_material(&material);
/// ```
///
/// ```compile_fail,E0277
/// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
/// # use toy::ToyBlockCipher;
/// use bouncycastle_symmetric::modes::XTSKey;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::FromKeyMaterial;
///
/// let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)
///     .expect("a 32-byte symmetric cipher key");
/// let key = <XTSKey<ToyBlockCipher> as FromKeyMaterial<32>>::from_key_material(&material);
/// ```
///
/// Built with [`FromKeyMaterial`] from `Key = Key_1 | Key_2`, which is 32 bytes over a permutation
/// with a 16-byte key and 64 over one with a 32-byte key, tagged [`KeyType::SymmetricCipherKey`].
/// It encrypts and decrypts one data unit at a time, in place, under the data unit's tweak; see
/// the [module docs](self) for the tweak, and for the security considerations.
///
/// # Construction
///
/// `from_key_material` refuses the key, as a [`SymmetricCipherError::KeyMaterialError`], with:
/// * [`KeyMaterialError::InvalidKeyType`] if it is not tagged [`KeyType::SymmetricCipherKey`],
///   or if either half is all zeros, which the permutation refuses as it does an all-zero key;
/// * [`KeyMaterialError::InvalidLength`] if it holds fewer bytes than the full key length;
/// * [`KeyMaterialError::GenericError`] if `Key_1` and `Key_2` are equal (FIPS 140-3 IG C.I);
/// * [`KeyMaterialError::SecurityStrength`] if it is tagged below the permutation's strength.
///   Each half carries the key's strength, capped at what the half's length can carry.
///
/// `from_key_material_allow_weak` drops the last of these and keeps the rest; the key then
/// operates at the strength of its material, which [`KeyStrength`] reports.
pub struct XTSKey<P> {
    // The two expanded keys, which the permutation holds and wipes on drop (AES keeps its
    // schedule in a `Secret`), and the strength, which is public.
    /// `Key_1`, which encrypts the data.
    key1: P,
    /// `Key_2`, which encrypts the tweak.
    key2: P,
    /// The strength of the material the key was made from, capped at the permutation's.
    strength: SecurityStrength,
    /// Zero bytes where the layout would have padding after `strength`, as
    /// [`BlockCipherKey`](crate::BlockCipherKey) has them: they fill a state of alignment 4
    /// or less, which AES's is.
    _pad: [u8; STRENGTH_PAD],
}

impl<P> XTSKey<P> {
    /// That this key type has no padding of its own, after its two keys: a field left out,
    /// the pad removed and a pad too short each fail it. Evaluated where a key is made
    /// (`expand_halves`), which fails a build that makes one and not `cargo check` or a
    /// build of this library alone, and by `bouncycastle_symmetric::aes` for its two XTS
    /// keys, which fails the library's.
    pub(crate) const NO_PADDING: () = assert!(
        size_of::<Self>()
            == field(|s: &Self| &s.key1)
                + field(|s: &Self| &s.key2)
                + field(|s: &Self| &s.strength)
                + field(|s: &Self| &s._pad),
        "XTSKey has padding"
    );
}

impl<P> KeyStrength for XTSKey<P> {
    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

impl<P: BlockPermutation<BLOCK_LEN>> XTSKey<P> {
    /// Encrypts one data unit in place under its tweak, and returns the number of bytes written,
    /// `data_unit.len()`: the ciphertext is as long as the plaintext. Over a permutation that
    /// decrypts only ([`BlockPermutation::DECRYPT_ONLY`]) it does not compile:
    ///
    /// ```compile_fail,E0080
    /// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
    /// # use toy::ToyBlockCipher;
    /// use bouncycastle_symmetric::modes::XTSKey;
    /// use bouncycastle_core::hazmat::BlockPermutation;
    /// # use bouncycastle_core::errors::SymmetricCipherError;
    /// # use bouncycastle_core::hazmat::KeyExpansion;
    /// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
    /// # use bouncycastle_core::security_strength::SecurityStrength;
    /// use bouncycastle_core::symmetric_key::FromKeyMaterial;
    /// # use bouncycastle_core::traits::Algorithm;
    ///
    /// struct DecryptOnly(ToyBlockCipher);
    ///
    /// impl BlockPermutation<16> for DecryptOnly {
    ///     const DECRYPT_ONLY: bool = true;
    /// #   fn encrypt_block(&self, block: &mut [u8; 16]) { self.0.encrypt_block(block) }
    /// #   fn decrypt_block(&self, block: &mut [u8; 16]) { self.0.decrypt_block(block) }
    /// #   fn encrypt_2blocks(&self, blocks: &mut [[u8; 16]; 2]) { self.0.encrypt_2blocks(blocks) }
    /// #   fn decrypt_2blocks(&self, blocks: &mut [[u8; 16]; 2]) { self.0.decrypt_2blocks(blocks) }
    /// #   fn encrypt_4blocks(&self, blocks: &mut [[u8; 16]; 4]) { self.0.encrypt_4blocks(blocks) }
    /// #   fn decrypt_4blocks(&self, blocks: &mut [[u8; 16]; 4]) { self.0.decrypt_4blocks(blocks) }
    /// }
    /// # impl bouncycastle_symmetric::modes::hazmat::xts::XTSPermutation for DecryptOnly {}
    /// # impl Algorithm for DecryptOnly {
    /// #     const ALG_NAME: &'static str = "DecryptOnly";
    /// #     const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// # }
    /// # impl KeyExpansion<16> for DecryptOnly {
    /// #     fn new(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
    /// #         ToyBlockCipher::new(key).map(Self)
    /// #     }
    /// # }
    ///
    /// let key_bytes: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
    /// let material = KeyMaterial::<32>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey)
    ///     .expect("a 32-byte symmetric cipher key");
    /// let key = XTSKey::<DecryptOnly>::from_key_material(&material).expect("an XTS key");
    /// let mut sector = [0x5Au8; 512];
    /// // Refused when the program is built: the permutation decrypts only.
    /// let _ = key.encrypt_inplace(&[0u8; 16], &mut sector);
    /// ```
    ///
    /// The same key does decrypt:
    ///
    /// ```
    /// # mod toy { include!("../../../tests/common/toy_block_cipher.rs"); }
    /// # use toy::ToyBlockCipher;
    /// use bouncycastle_symmetric::modes::XTSKey;
    /// use bouncycastle_core::hazmat::BlockPermutation;
    /// # use bouncycastle_core::errors::SymmetricCipherError;
    /// # use bouncycastle_core::hazmat::KeyExpansion;
    /// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
    /// # use bouncycastle_core::security_strength::SecurityStrength;
    /// use bouncycastle_core::symmetric_key::FromKeyMaterial;
    /// # use bouncycastle_core::traits::Algorithm;
    ///
    /// struct DecryptOnly(ToyBlockCipher);
    ///
    /// impl BlockPermutation<16> for DecryptOnly {
    ///     const DECRYPT_ONLY: bool = true;
    /// #   fn encrypt_block(&self, block: &mut [u8; 16]) { self.0.encrypt_block(block) }
    /// #   fn decrypt_block(&self, block: &mut [u8; 16]) { self.0.decrypt_block(block) }
    /// #   fn encrypt_2blocks(&self, blocks: &mut [[u8; 16]; 2]) { self.0.encrypt_2blocks(blocks) }
    /// #   fn decrypt_2blocks(&self, blocks: &mut [[u8; 16]; 2]) { self.0.decrypt_2blocks(blocks) }
    /// #   fn encrypt_4blocks(&self, blocks: &mut [[u8; 16]; 4]) { self.0.encrypt_4blocks(blocks) }
    /// #   fn decrypt_4blocks(&self, blocks: &mut [[u8; 16]; 4]) { self.0.decrypt_4blocks(blocks) }
    /// }
    /// # impl bouncycastle_symmetric::modes::hazmat::xts::XTSPermutation for DecryptOnly {}
    /// # impl Algorithm for DecryptOnly {
    /// #     const ALG_NAME: &'static str = "DecryptOnly";
    /// #     const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// # }
    /// # impl KeyExpansion<16> for DecryptOnly {
    /// #     fn new(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
    /// #         ToyBlockCipher::new(key).map(Self)
    /// #     }
    /// # }
    ///
    /// let key_bytes: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
    /// let material = KeyMaterial::<32>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey)
    ///     .expect("a 32-byte symmetric cipher key");
    /// let key = XTSKey::<DecryptOnly>::from_key_material(&material).expect("an XTS key");
    /// let mut sector = [0x5Au8; 512];
    /// // Decryption is not gated.
    /// assert_eq!(key.decrypt_inplace(&[0u8; 16], &mut sector), Ok(512));
    /// ```
    ///
    /// # Errors
    ///
    /// A data unit shorter than [`XTS_MIN_DATA_UNIT_LEN`] is refused with
    /// [`SymmetricCipherError::InvalidInputLength`], and one longer than
    /// [`XTS_MAX_DATA_UNIT_LEN`] with [`SymmetricCipherError::DataLimitExceeded`]; a refused data
    /// unit is left as it was.
    pub fn encrypt_inplace(
        &self,
        tweak: &[u8; XTS_TWEAK_LEN],
        data_unit: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.key1.assert_operational();
        const {
            assert!(
                !P::DECRYPT_ONLY,
                "this permutation decrypts only (BlockPermutation::DECRYPT_ONLY): no data unit may be encrypted over it"
            )
        };
        check_data_unit_len(data_unit.len())?;
        encrypt(&self.key1, &self.key2, tweak, data_unit);
        Ok(data_unit.len())
    }

    /// Decrypts one data unit in place under the tweak it was encrypted under, and returns the
    /// number of bytes written, `data_unit.len()`. There is nothing to verify: any data unit of a
    /// valid length decrypts, a modified one to unpredictable plaintext.
    ///
    /// # Errors
    ///
    /// As for [`encrypt_inplace`](Self::encrypt_inplace): a data unit shorter than
    /// [`XTS_MIN_DATA_UNIT_LEN`] or longer than [`XTS_MAX_DATA_UNIT_LEN`] is refused, and left as
    /// it was.
    pub fn decrypt_inplace(
        &self,
        tweak: &[u8; XTS_TWEAK_LEN],
        data_unit: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.key1.assert_operational();
        check_data_unit_len(data_unit.len())?;
        decrypt(&self.key1, &self.key2, tweak, data_unit);
        Ok(data_unit.len())
    }

    /// [`encrypt_inplace`](Self::encrypt_inplace) for the data unit with sequence number
    /// `sequence_number`: the tweak is the number's little-endian encoding (see the module docs
    /// on the tweak), so the caller does not choose a byte order.
    ///
    /// # Errors
    ///
    /// As for [`encrypt_inplace`](Self::encrypt_inplace).
    pub fn encrypt_data_unit_inplace(
        &self,
        sequence_number: u128,
        data_unit: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.encrypt_inplace(&sequence_number.to_le_bytes(), data_unit)
    }

    /// [`decrypt_inplace`](Self::decrypt_inplace) for the data unit with sequence number
    /// `sequence_number`, the number it was encrypted under.
    ///
    /// # Errors
    ///
    /// As for [`decrypt_inplace`](Self::decrypt_inplace).
    pub fn decrypt_data_unit_inplace(
        &self,
        sequence_number: u128,
        data_unit: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.decrypt_inplace(&sequence_number.to_le_bytes(), data_unit)
    }
}

/// The bounds on a data unit's length, checked before the data unit is touched, so that the
/// private functions below are never handed one outside them.
fn check_data_unit_len(len: usize) -> Result<(), SymmetricCipherError> {
    if len < XTS_MIN_DATA_UNIT_LEN {
        return Err(SymmetricCipherError::InvalidInputLength(
            "an XTS data unit is at least one block, 16 bytes (SP 800-38E Sec 3)",
        ));
    }
    if len > XTS_MAX_DATA_UNIT_LEN {
        return Err(SymmetricCipherError::DataLimitExceeded);
    }
    Ok(())
}

/// How much stack making a key wipes below itself, in 64-bit words: the construction copies
/// each half out as a key for the permutation, expands it and moves the two schedules into
/// the key. The deepest is an XTS-AES-256 key on the bit-sliced AES of a build that has the
/// hardware engine as well (under the `portable` engine cap, or on a CPU without the
/// instructions), which reaches the expansion through the detected engine's constructor. The
/// least that leaves nothing there, by `dev_scripts/check_symmetric_stack.sh` under
/// `BC_AES_ENGINE=portable` with the wipe's margin taken out, was 311 words in the x86-64
/// release build on rustc 1.88 (310 leave two bytes), and with the `fips` feature 233 on 1.100
/// and no more than 258 on 1.97-nightly. On arm64 Linux under rustc 1.88 it is 390 to 392:
/// that figure was not measured but derived from the depths the harness printed for the bytes
/// a wipe of 338 words left (the furthest 3199 bytes below the call, that wipe's frame ending
/// at 3040). A least is of one binary, and moves with what else the harness holds; this is a
/// quarter more than 392.
///
/// The wipe's frame is of this size on every target: making a key takes 4.2 kB of stack.
const KEY_WIPED_STACK_WORDS: usize = 490;

// One impl per key length, because the XTS key's length, twice the permutation's, cannot be
// written as an expression over the permutation's on stable Rust.

impl<P> FromKeyMaterial<32> for XTSKey<P>
where
    P: KeyExpansion<16> + BlockPermutation<BLOCK_LEN> + XTSPermutation,
{
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;

    /// Splits the 32-byte `Key_1 | Key_2` into two 16-byte keys and expands each; see
    /// [`XTSKey`] for when it refuses.
    fn from_key_material(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: the module-wide gate, before any check of the key, as for a
        // `BlockCipherKey`, and above the wiped frame.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| expand_halves::<P, 16, 32>(key, false))
    }

    fn from_key_material_allow_weak(key: &KeyMaterial<32>) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: the module-wide gate, before any check of the key, as for a
        // `BlockCipherKey`, and above the wiped frame.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| expand_halves::<P, 16, 32>(key, true))
    }
}

impl<P> FromKeyMaterial<64> for XTSKey<P>
where
    P: KeyExpansion<32> + BlockPermutation<BLOCK_LEN> + XTSPermutation,
{
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;

    /// Splits the 64-byte `Key_1 | Key_2` into two 32-byte keys and expands each; see
    /// [`XTSKey`] for when it refuses.
    fn from_key_material(key: &KeyMaterial<64>) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: the module-wide gate, before any check of the key, as for a
        // `BlockCipherKey`, and above the wiped frame.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| expand_halves::<P, 32, 64>(key, false))
    }

    fn from_key_material_allow_weak(key: &KeyMaterial<64>) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: the module-wide gate, before any check of the key, as for a
        // `BlockCipherKey`, and above the wiped frame.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| expand_halves::<P, 32, 64>(key, true))
    }
}

/// Parses `key` as `Key_1 | Key_2` and expands each half for `P`, after the checks that belong to
/// the XTS key as a whole: its type, its length, and `Key_1 != Key_2`. The permutation then checks
/// each half as it would any key of its own, but for its strength if `allow_weak`.
fn expand_halves<P, const HALF: usize, const FULL: usize>(
    key: &KeyMaterial<FULL>,
    allow_weak: bool,
) -> Result<XTSKey<P>, SymmetricCipherError>
where
    P: KeyExpansion<HALF> + Algorithm,
{
    const { assert!(FULL == 2 * HALF, "an XTS key is two keys for the permutation") };
    const { XTSKey::<P>::NO_PADDING };

    // The halves are retagged for the permutation below, so the XTS key's own type is checked
    // here; otherwise a MAC key, say, would pass as a cipher key.
    if key.key_type() != KeyType::SymmetricCipherKey {
        return Err(KeyMaterialError::InvalidKeyType(
            "XTS requires a key of type KeyType::SymmetricCipherKey.",
        )
        .into());
    }
    // A `KeyMaterial<FULL>` can hold fewer than FULL bytes. Splitting a short key would hand the
    // permutation a short second half, or none; refuse it rather than take the buffer's zeros.
    if key.key_len() != FULL {
        return Err(KeyMaterialError::InvalidLength.into());
    }

    // Key = Key_1 | Key_2, two halves of equal size (FIPS 140-3 IG C.I, Background).
    let (key1, key2) = key.ref_to_bytes().split_at(HALF);

    // FIPS 140-3 IG C.I: "The module shall check explicitly that Key_1 ≠ Key_2, regardless of how
    // Key_1 and Key_2 are obtained." In constant time; only the outcome, a refusal, is public.
    if ct_eq_bytes(key1, key2) {
        return Err(KeyMaterialError::GenericError(
            "XTS requires Key_1 != Key_2 (FIPS 140-3 IG C.I).",
        )
        .into());
    }

    let strength = key.security_strength();
    let expand = |bytes: &[u8]| {
        let half = half(bytes, strength)?;
        if allow_weak { P::new_allow_weak(&half) } else { P::new(&half) }
    };
    Ok(XTSKey {
        key1: expand(key1)?,
        key2: expand(key2)?,
        strength: SecurityStrength::weaker_of(strength, P::MAX_SECURITY_STRENGTH),
        _pad: [0; STRENGTH_PAD],
    })
}

/// One half of the XTS key as a key for the permutation: `bytes` tagged
/// [`KeyType::SymmetricCipherKey`], at the XTS key's `strength` capped at what `HALF` bytes carry.
///
/// `from_bytes_as_type` credits a key with its full length, which for an XTS key tagged below
/// that would raise its strength in the halves; lowering it again needs no hazardous-operations
/// window. An all-zero half comes back [`KeyType::Zeroized`], at no strength, for the permutation
/// to refuse.
fn half<const HALF: usize>(
    bytes: &[u8],
    strength: SecurityStrength,
) -> Result<KeyMaterial<HALF>, SymmetricCipherError> {
    let mut half = KeyMaterial::<HALF>::from_bytes_as_type(bytes, KeyType::SymmetricCipherKey)?;
    let capped = *min(&strength, &half.security_strength());
    half.set_security_strength(capped)?;
    Ok(half)
}

// The algorithm is IEEE Std 1619-2007's. The comments take two sets of names from SP 800-38E:
// the procedures XTS-AES-blockEnc and -blockDec on one block and XTS-AES-Enc and -Dec on a data
// unit (Sec 4), and the blocks P_0 .. P_m and C_0 .. C_m of a data unit (Sec 5). `T`, `α`, `PP`,
// `CC` and `CP` are the comments' own. The NIST ACVP
// and Wycheproof vectors in `bouncycastle_symmetric::aes` pin the conventions that
// interoperability rests on: the order of the key halves, the byte order of the tweak and of the
// multiplication by α, and the order of the two blocks that ciphertext stealing produces.

/// The cipher call of XTS-AES-blockEnc and XTS-AES-blockDec, the only part in which the two
/// directions differ: the forward cipher under `Key_1` when encrypting, the inverse when
/// decrypting. The mask, and its XOR on either side of the cipher, are the same in both.
trait CipherStep<P> {
    fn one(key1: &P, block: &mut Block);
    fn two(key1: &P, blocks: &mut [Block; 2]);
    fn four(key1: &P, blocks: &mut [Block; 4]);
}

impl<P: BlockPermutation<BLOCK_LEN>> CipherStep<P> for Encrypting {
    fn one(key1: &P, block: &mut Block) {
        key1.encrypt_block(block);
    }

    fn two(key1: &P, blocks: &mut [Block; 2]) {
        key1.encrypt_2blocks(blocks);
    }

    fn four(key1: &P, blocks: &mut [Block; 4]) {
        key1.encrypt_4blocks(blocks);
    }
}

impl<P: BlockPermutation<BLOCK_LEN>> CipherStep<P> for Decrypting {
    fn one(key1: &P, block: &mut Block) {
        key1.decrypt_block(block);
    }

    fn two(key1: &P, blocks: &mut [Block; 2]) {
        key1.decrypt_2blocks(blocks);
    }

    fn four(key1: &P, blocks: &mut [Block; 4]) {
        key1.decrypt_4blocks(blocks);
    }
}

/// `T ⊗ α`: multiplication by α = x in GF(2^128), modulo x^128 + x^7 + x^2 + x + 1. Byte 0 is
/// the first byte of the AES block, and bit k of byte j is the coefficient of x^(8j + k).
///
/// That is a one-bit shift towards the top across the bytes, from byte 0 up. When the bit
/// shifted out of byte 15, the coefficient of x^127, is set, x^128 reduces to x^7 + x^2 + x + 1,
/// and 0x87 is XORed into byte 0. The reduction is selected with a mask rather than a branch,
/// since `T` is secret (it is the tweak encrypted under `Key_2`), as CMAC's doubling does.
fn mul_alpha(t: &mut Block) {
    // The carry out of x^127, read before byte 15 is overwritten.
    let carry = t[BLOCK_LEN - 1] >> 7;
    // From the top byte down, so that byte k - 1 still holds its old value when byte k takes its
    // top bit.
    for k in (1..BLOCK_LEN).rev() {
        t[k] = (t[k] << 1) | (t[k - 1] >> 7);
    }
    t[0] = (t[0] << 1) ^ (0x87 & 0u8.wrapping_sub(carry));
}

/// `block ^= mask`.
fn xor_into(block: &mut Block, mask: &Block) {
    for (b, m) in block.iter_mut().zip(mask) {
        *b ^= m;
    }
}

/// XTS-AES-blockEnc (`D = Encrypting`) or -blockDec (`D = Decrypting`) of one block in place,
/// under the mask `t`, which is `T = AES-enc(Key_2, i) ⊗ α^j` for the block's index `j`: `T` is
/// XORed in, the cipher runs under `Key_1`, and `T` is XORed in again.
fn xex<P, D: CipherStep<P>>(key1: &P, t: &Block, block: &mut Block) {
    xor_into(block, t); // PP = P ^ T (CC = C ^ T)
    D::one(key1, block); // CC = AES-enc(Key_1, PP) (PP = AES-dec(Key_1, CC))
    xor_into(block, t); // C = CC ^ T (P = PP ^ T)
}

/// [`xex`] on each of `blocks` in turn, with consecutive indices: the first under the mask in `t`
/// and each later one under the mask before it times α. Returns with `t` holding the mask for the
/// index after the last block.
///
/// Given its mask, each block is independent of the others, so they go through the permutation
/// four at a time, then two, then one; the masks are the same sequence whatever the grouping.
fn xex_blocks<P, D: CipherStep<P>>(key1: &P, t: &mut Block, blocks: &mut [Block]) {
    // The masks of the blocks in flight. Declared once, before the loops, so that they are
    // zeroized once, after them.
    let mut masks: Secret<[Block; 4]> = Secret::new();

    let (fours, rest) = blocks.as_chunks_mut::<4>();
    for four in fours {
        for (block, mask) in four.iter_mut().zip(masks.iter_mut()) {
            *mask = *t;
            xor_into(block, mask);
            mul_alpha(t);
        }
        D::four(key1, four);
        for (block, mask) in four.iter_mut().zip(masks.iter()) {
            xor_into(block, mask);
        }
    }

    // At most three blocks are left: a pair and a single, or one of them, or none.
    let (twos, ones) = rest.as_chunks_mut::<2>();
    for two in twos {
        for (block, mask) in two.iter_mut().zip(masks.iter_mut()) {
            *mask = *t;
            xor_into(block, mask);
            mul_alpha(t);
        }
        D::two(key1, two);
        for (block, mask) in two.iter_mut().zip(masks.iter()) {
            xor_into(block, mask);
        }
    }
    for one in ones {
        xex::<P, D>(key1, t, one);
        mul_alpha(t);
    }
}

/// Sets `t` to the mask of block 0 of a data unit under the tweak `i`: `T = AES-enc(Key_2, i) ⊗
/// α^0`, the tweak encrypted under `Key_2` in both directions.
///
/// The mask is written into the caller's `Secret`, which wipes it on drop; returned by value, it
/// would be moved out of a local here that nothing wipes.
fn first_mask<P: BlockPermutation<BLOCK_LEN>>(key2: &P, i: &Block, t: &mut Block) {
    *t = *i;
    key2.encrypt_block(t);
}

/// XTS-AES-Enc of the data unit `data`, in place, under the tweak `i`. `data` is from
/// [`XTS_MIN_DATA_UNIT_LEN`] to [`XTS_MAX_DATA_UNIT_LEN`] bytes long, which the callers check.
fn encrypt<P: BlockPermutation<BLOCK_LEN>>(key1: &P, key2: &P, i: &Block, data: &mut [u8]) {
    let mut t: Secret<Block> = Secret::new();
    first_mask(key2, i, &mut t);

    // `blocks` are P_0 .. P_{m-1}, the whole blocks, and `tail` is P_m, the b < 16 bytes after
    // them, which is empty when the data unit is a whole number of blocks.
    let (blocks, tail) = data.as_chunks_mut::<BLOCK_LEN>();

    // XTS-AES-blockEnc(P_q, i, q) for every whole block. Without a partial block that is the
    // whole data unit; with one, the last result is CC, which ciphertext stealing takes apart.
    xex_blocks::<P, Encrypting>(key1, &mut t, blocks);

    // Ciphertext stealing. Swapping CC's first b bytes with the tail puts them, C_m, in the
    // tail, after C_{m-1} (the order of SP 800-38E Sec 5), and leaves PP = P_m | CP in the
    // block, CP being the rest of CC; PP is then encrypted under index m -- the mask now in
    // `t` -- to C_{m-1}. Every index here depends on the length alone.
    if !tail.is_empty()
        && let Some(last) = blocks.last_mut()
    {
        last[..tail.len()].swap_with_slice(tail);
        xex::<P, Encrypting>(key1, &t, last);
    }
}

/// XTS-AES-Dec of the data unit `data`, in place, under the tweak `i`. The length is as for
/// [`encrypt`].
fn decrypt<P: BlockPermutation<BLOCK_LEN>>(key1: &P, key2: &P, i: &Block, data: &mut [u8]) {
    let mut t: Secret<Block> = Secret::new();
    first_mask(key2, i, &mut t);
    let (blocks, tail) = data.as_chunks_mut::<BLOCK_LEN>();

    // With a partial block, ciphertext stealing undoes the encryption's last two block
    // operations, which used indices m - 1 and m, in the reverse order: C_{m-1} first, under m.
    if !tail.is_empty()
        && let Some((last, head)) = blocks.split_last_mut()
    {
        // P_q = XTS-AES-blockDec(C_q, i, q) for q < m - 1, which leaves the mask of m - 1 in `t`.
        xex_blocks::<P, Decrypting>(key1, &mut t, head);

        // PP = XTS-AES-blockDec(C_{m-1}, i, m) = P_m | CP, under the mask after `t`'s.
        let mut t_m: Secret<Block> = Secret::new();
        *t_m = *t;
        mul_alpha(&mut t_m);
        xex::<P, Decrypting>(key1, &t_m, last);

        // Swapping the first b bytes back puts P_m in the tail and CC = C_m | CP in the block,
        // and P_{m-1} = XTS-AES-blockDec(CC, i, m - 1).
        last[..tail.len()].swap_with_slice(tail);
        xex::<P, Decrypting>(key1, &t, last);
    } else {
        // P_q = XTS-AES-blockDec(C_q, i, q) for every block.
        xex_blocks::<P, Decrypting>(key1, &mut t, blocks);
    }
}
