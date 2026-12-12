//! Toy [`ElectronicCodeBook`] implementations, for testing the mode independently of any real cipher.
//!
//! These are **not** cryptography. They exist so the structural properties of a mode -- chaining,
//! sequencing, the pair/remainder split, direction typing -- can be tested without an AES
//! dependency and without a real cipher's vectors getting in the way. The real known-answer tests
//! are in the `aes` module's `tests/aes_sp800_38a_*_tests.rs`.
//!
//! # Why not XOR
//!
//! The obvious toy, `block[i] ^= key[i]`, is its own inverse. That would make `encrypt_block` and
//! `decrypt_block` the same function, which hides exactly the bugs these tests are for: a CBC
//! decryptor that called the forward function, or an encryptor that called the inverse, would still
//! round-trip. [`Toy`] is therefore asymmetric: it rotates before XOR-ing, so the two directions are
//! genuinely different functions.

// Each test binary that includes this module uses a subset of it -- `cfb_tests.rs` needs
// `ForwardOnlyToy`, `cbc_tests.rs` does not -- and an unused item in an integration test's private
// module is otherwise a dead-code warning.
#![allow(dead_code)]

use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::Algorithm;
use bouncycastle_symmetric::modes::{CBCCSNames, KWInvNames, KWNames, ModeNames};

/// Block and key length of the toy ciphers, chosen to match AES so the tests exercise the same
/// shapes the real thing will.
pub const TOY_LEN: usize = 16;

/// Shared key validation, so the toys reject the same keys a real permutation would and the
/// framework's key-handling checks are meaningful; `allow_weak` skips the strength check, as
/// theirs does.
fn validate(key: &dyn KeyMaterialTrait, allow_weak: bool) -> Result<(), SymmetricCipherError> {
    if key.key_type() != KeyType::SymmetricCipherKey {
        return Err(
            KeyMaterialError::InvalidKeyType("toy cipher needs a SymmetricCipherKey").into()
        );
    }
    if key.key_len() != TOY_LEN {
        return Err(KeyMaterialError::InvalidLength.into());
    }
    if !allow_weak && key.security_strength() < SecurityStrength::_128bit {
        return Err(KeyMaterialError::SecurityStrength("toy cipher needs a 128-bit key").into());
    }
    Ok(())
}

/// An asymmetric toy permutation: `encrypt` is `rotate_left(1)` then XOR with the key byte.
///
/// A true permutation on each byte, so it is a true permutation on the block, and its inverse is
/// distinctly different code (XOR then `rotate_right(1)`).
#[derive(Clone)]
pub struct Toy {
    key: [u8; TOY_LEN],
}

impl Algorithm for Toy {
    const ALG_NAME: &'static str = "Toy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl ModeNames for Toy {
    const CBC_ALG_NAME: &'static str = "Toy_CBC";
    const CCM_ALG_NAME: &'static str = "Toy_CCM";
    const CFB_ALG_NAME: &'static str = "Toy_CFB";
    const CFB8_ALG_NAME: &'static str = "Toy_CFB8";
    const CMAC_ALG_NAME: &'static str = "Toy_CMAC";
    const CTR_ALG_NAME: &'static str = "Toy_CTR";
    const ECB_ALG_NAME: &'static str = "Toy_ECB";
    const GCM_ALG_NAME: &'static str = "Toy_GCM";
    const GMAC_ALG_NAME: &'static str = "Toy_GMAC";
    const OFB_ALG_NAME: &'static str = "Toy_OFB";
}

impl KWNames for Toy {
    const KW_ALG_NAME: &'static str = "Toy_KW";
    const KWP_ALG_NAME: &'static str = "Toy_KWP";
}

impl KWInvNames for Toy {
    const KW_INV_ALG_NAME: &'static str = "Toy_KW_INV";
    const KWP_INV_ALG_NAME: &'static str = "Toy_KWP_INV";
}

impl CBCCSNames for Toy {
    const CBC_CS1_ALG_NAME: &'static str = "Toy_CBC_CS1";
    const CBC_CS2_ALG_NAME: &'static str = "Toy_CBC_CS2";
    const CBC_CS3_ALG_NAME: &'static str = "Toy_CBC_CS3";
}

impl KeyExpansion<TOY_LEN> for Toy {
    fn new(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        validate(key, false)?;
        let mut bytes = [0u8; TOY_LEN];
        bytes.copy_from_slice(key.ref_to_bytes());
        Ok(Self { key: bytes })
    }

    fn new_allow_weak(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        validate(key, true)?;
        let mut bytes = [0u8; TOY_LEN];
        bytes.copy_from_slice(key.ref_to_bytes());
        Ok(Self { key: bytes })
    }
}

impl BlockPermutation<TOY_LEN> for Toy {
    fn encrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        for (b, k) in block.iter_mut().zip(self.key.iter()) {
            *b = b.rotate_left(1) ^ *k;
        }
    }

    fn decrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        for (b, k) in block.iter_mut().zip(self.key.iter()) {
            *b = (*b ^ *k).rotate_right(1);
        }
    }

    // The toy has no unit wider than a block, so the batch methods are single-block loops.
    fn encrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        for block in blocks.iter_mut() {
            self.encrypt_block(block);
        }
    }

    fn decrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        for block in blocks.iter_mut() {
            self.decrypt_block(block);
        }
    }

    fn encrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        for block in blocks.iter_mut() {
            self.encrypt_block(block);
        }
    }

    fn decrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        for block in blocks.iter_mut() {
            self.decrypt_block(block);
        }
    }
}

/// A deliberately broken toy whose pair methods **swap** their two results.
///
/// Used to prove that the mode really does take the pair path: with this permutation, a CBC
/// decryptor that uses `decrypt_2blocks` must produce something other than the correct plaintext.
/// If a test using this still round-trips, the pair path is dead code and the coverage claimed for
/// it is false.
///
/// Its single-block methods are identical to [`Toy`]'s, so the two agree on odd-length input.
#[derive(Clone)]
pub struct SwappedPairToy {
    inner: Toy,
}

impl Algorithm for SwappedPairToy {
    const ALG_NAME: &'static str = "SwappedPairToy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl ModeNames for SwappedPairToy {
    const CBC_ALG_NAME: &'static str = "SwappedPairToy_CBC";
    const CCM_ALG_NAME: &'static str = "SwappedPairToy_CCM";
    const CFB_ALG_NAME: &'static str = "SwappedPairToy_CFB";
    const CFB8_ALG_NAME: &'static str = "SwappedPairToy_CFB8";
    const CMAC_ALG_NAME: &'static str = "SwappedPairToy_CMAC";
    const CTR_ALG_NAME: &'static str = "SwappedPairToy_CTR";
    const ECB_ALG_NAME: &'static str = "SwappedPairToy_ECB";
    const GCM_ALG_NAME: &'static str = "SwappedPairToy_GCM";
    const GMAC_ALG_NAME: &'static str = "SwappedPairToy_GMAC";
    const OFB_ALG_NAME: &'static str = "SwappedPairToy_OFB";
}

impl KWNames for SwappedPairToy {
    const KW_ALG_NAME: &'static str = "SwappedPairToy_KW";
    const KWP_ALG_NAME: &'static str = "SwappedPairToy_KWP";
}

impl KWInvNames for SwappedPairToy {
    const KW_INV_ALG_NAME: &'static str = "SwappedPairToy_KW_INV";
    const KWP_INV_ALG_NAME: &'static str = "SwappedPairToy_KWP_INV";
}

impl CBCCSNames for SwappedPairToy {
    const CBC_CS1_ALG_NAME: &'static str = "SwappedPairToy_CBC_CS1";
    const CBC_CS2_ALG_NAME: &'static str = "SwappedPairToy_CBC_CS2";
    const CBC_CS3_ALG_NAME: &'static str = "SwappedPairToy_CBC_CS3";
}

impl KeyExpansion<TOY_LEN> for SwappedPairToy {
    fn new(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        Ok(Self { inner: Toy::new(key)? })
    }
}

impl BlockPermutation<TOY_LEN> for SwappedPairToy {
    fn encrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        self.inner.encrypt_block(block);
    }

    fn decrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        self.inner.decrypt_block(block);
    }

    fn encrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        self.inner.encrypt_block(&mut blocks[0]);
        self.inner.encrypt_block(&mut blocks[1]);
        blocks.swap(0, 1);
    }

    fn decrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        self.inner.decrypt_block(&mut blocks[0]);
        self.inner.decrypt_block(&mut blocks[1]);
        blocks.swap(0, 1);
    }

    // Two (swapped) pair calls, so four blocks are wrong too: the fault is in the pair path, and
    // a mode that batches fours still goes through it.
    fn encrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        let (pairs, _) = blocks.as_mut_slice().as_chunks_mut::<2>();
        for pair in pairs {
            self.encrypt_2blocks(pair);
        }
    }

    fn decrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        let (pairs, _) = blocks.as_mut_slice().as_chunks_mut::<2>();
        for pair in pairs {
            self.decrypt_2blocks(pair);
        }
    }
}

/// A toy whose **inverse cipher function panics**.
///
/// SP 800-38A Sec 6.3 applies the forward cipher function in both directions of CFB, so a correct
/// `CFBWorker` never touches `decrypt_block`, `decrypt_2blocks` or `decrypt_4blocks`. Running a full CFB round trip over this
/// permutation turns that claim into a test: if either decryption entry point is ever reached, the
/// test panics with the message below rather than quietly producing a right answer for the wrong
/// reason.
///
/// This is deliberately not a valid [`ElectronicCodeBook`] -- it cannot pass
/// `TestFrameworkElectronicCodeBook`, which exercises both directions -- so it is only ever used with
/// `CFBWorker`. Its forward methods delegate to [`Toy`], including the pair and four-block methods, so a CFB round trip
/// over it must agree with one over `Toy`.
#[derive(Clone)]
pub struct ForwardOnlyToy {
    inner: Toy,
}

impl Algorithm for ForwardOnlyToy {
    const ALG_NAME: &'static str = "ForwardOnlyToy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl ModeNames for ForwardOnlyToy {
    const CBC_ALG_NAME: &'static str = "ForwardOnlyToy_CBC";
    const CCM_ALG_NAME: &'static str = "ForwardOnlyToy_CCM";
    const CFB_ALG_NAME: &'static str = "ForwardOnlyToy_CFB";
    const CFB8_ALG_NAME: &'static str = "ForwardOnlyToy_CFB8";
    const CMAC_ALG_NAME: &'static str = "ForwardOnlyToy_CMAC";
    const CTR_ALG_NAME: &'static str = "ForwardOnlyToy_CTR";
    const ECB_ALG_NAME: &'static str = "ForwardOnlyToy_ECB";
    const GCM_ALG_NAME: &'static str = "ForwardOnlyToy_GCM";
    const GMAC_ALG_NAME: &'static str = "ForwardOnlyToy_GMAC";
    const OFB_ALG_NAME: &'static str = "ForwardOnlyToy_OFB";
}

impl KWNames for ForwardOnlyToy {
    const KW_ALG_NAME: &'static str = "ForwardOnlyToy_KW";
    const KWP_ALG_NAME: &'static str = "ForwardOnlyToy_KWP";
}

impl KWInvNames for ForwardOnlyToy {
    const KW_INV_ALG_NAME: &'static str = "ForwardOnlyToy_KW_INV";
    const KWP_INV_ALG_NAME: &'static str = "ForwardOnlyToy_KWP_INV";
}

impl KeyExpansion<TOY_LEN> for ForwardOnlyToy {
    fn new(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        Ok(Self { inner: Toy::new(key)? })
    }
}

impl BlockPermutation<TOY_LEN> for ForwardOnlyToy {
    fn encrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        self.inner.encrypt_block(block);
    }

    fn decrypt_block(&self, _block: &mut [u8; TOY_LEN]) {
        panic!("CFB must never call the inverse cipher function (SP 800-38A Sec 6.3)");
    }

    fn encrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        self.inner.encrypt_2blocks(blocks);
    }

    fn decrypt_2blocks(&self, _blocks: &mut [[u8; TOY_LEN]; 2]) {
        panic!("CFB must never call the inverse cipher pair function (SP 800-38A Sec 6.3)");
    }

    fn encrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        self.inner.encrypt_4blocks(blocks);
    }

    fn decrypt_4blocks(&self, _blocks: &mut [[u8; TOY_LEN]; 4]) {
        panic!("CFB must never call the inverse cipher four-block function (SP 800-38A Sec 6.3)");
    }
}

/// A [`Toy`] whose `encrypt_4blocks` / `decrypt_4blocks` return their four results rotated by one
/// slot, while every other method -- single block and pair -- is correct.
///
/// The four-block analogue of [`SwappedPairToy`]: a CBC decryptor that uses `decrypt_4blocks`
/// must produce something other than the correct plaintext for four or more blocks, while fewer
/// than four, which go through the pair and single paths, still round-trip.
#[derive(Clone)]
pub struct SwappedFourToy {
    inner: Toy,
}

impl Algorithm for SwappedFourToy {
    const ALG_NAME: &'static str = "SwappedFourToy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl ModeNames for SwappedFourToy {
    const CBC_ALG_NAME: &'static str = "SwappedFourToy_CBC";
    const CCM_ALG_NAME: &'static str = "SwappedFourToy_CCM";
    const CFB_ALG_NAME: &'static str = "SwappedFourToy_CFB";
    const CFB8_ALG_NAME: &'static str = "SwappedFourToy_CFB8";
    const CMAC_ALG_NAME: &'static str = "SwappedFourToy_CMAC";
    const CTR_ALG_NAME: &'static str = "SwappedFourToy_CTR";
    const ECB_ALG_NAME: &'static str = "SwappedFourToy_ECB";
    const GCM_ALG_NAME: &'static str = "SwappedFourToy_GCM";
    const GMAC_ALG_NAME: &'static str = "SwappedFourToy_GMAC";
    const OFB_ALG_NAME: &'static str = "SwappedFourToy_OFB";
}

impl KWNames for SwappedFourToy {
    const KW_ALG_NAME: &'static str = "SwappedFourToy_KW";
    const KWP_ALG_NAME: &'static str = "SwappedFourToy_KWP";
}

impl KWInvNames for SwappedFourToy {
    const KW_INV_ALG_NAME: &'static str = "SwappedFourToy_KW_INV";
    const KWP_INV_ALG_NAME: &'static str = "SwappedFourToy_KWP_INV";
}

impl CBCCSNames for SwappedFourToy {
    const CBC_CS1_ALG_NAME: &'static str = "SwappedFourToy_CBC_CS1";
    const CBC_CS2_ALG_NAME: &'static str = "SwappedFourToy_CBC_CS2";
    const CBC_CS3_ALG_NAME: &'static str = "SwappedFourToy_CBC_CS3";
}

impl KeyExpansion<TOY_LEN> for SwappedFourToy {
    fn new(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        Ok(Self { inner: Toy::new(key)? })
    }
}

impl BlockPermutation<TOY_LEN> for SwappedFourToy {
    fn encrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        self.inner.encrypt_block(block);
    }

    fn decrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        self.inner.decrypt_block(block);
    }

    fn encrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        self.inner.encrypt_2blocks(blocks);
    }

    fn decrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        self.inner.decrypt_2blocks(blocks);
    }

    fn encrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        for block in blocks.iter_mut() {
            self.inner.encrypt_block(block);
        }
        blocks.rotate_left(1);
    }

    fn decrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        for block in blocks.iter_mut() {
            self.inner.decrypt_block(block);
        }
        blocks.rotate_left(1);
    }
}

/// Builds a `KeyMaterial` for the toys from a fixed non-zero pattern.
pub fn toy_key() -> KeyMaterial<TOY_LEN> {
    let bytes: [u8; TOY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    KeyMaterial::<TOY_LEN>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a valid toy key")
}

/// The OS-backed DRBG the mode tests draw IVs and nonces from.
pub fn os_rng() -> bouncycastle_rng::HashDRBG_SHA512 {
    bouncycastle_rng::HashDRBG_SHA512::new_from_os()
}
