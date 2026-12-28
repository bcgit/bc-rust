//! The AES cipher and inverse cipher (FIPS 197 Sec 5) on AES-NI.
//!
//! [`expand_128`], [`expand_192`] and [`expand_256`] are KEYEXPANSION() (Sec 5.2), producing
//! the round keys as `Nr + 1` blocks of sixteen bytes; [`equivalent_inverse_round_keys`] is
//! the extra step of KEYEXPANSIONEIC() (Sec 5.3.5, Algorithm 5) that turns them into the `dw`
//! array the inverse cipher on `AESDEC` needs. [`encrypt_blocks`] is CIPHER() (Sec 5.1,
//! Algorithm 1) and [`decrypt_blocks`] is EQINVCIPHER() (Sec 5.3.5, Algorithm 4), each on one,
//! two, four, eight or sixteen independent blocks at once, as bc-fips `aesenc_8_blocks_128b()`
//! and `aesdec_8_blocks_128b()` (`native_c/intel/aes/aes_common_128b.h`) do.
//!
//! The schedules are the same arrays `arm64_le`'s kernels take where that back end is
//! built, so the engine holds them the same way on both.
//!
//! There is no state. The caller owns the round keys and is expected to hold them in a
//! zeroize-on-drop wrapper (`bouncycastle_utils::secret::Secret`), as the crate's
//! AES does.

use super::intrinsics::V128;
use crate::asm::aes_common::{RCON, check_rounds};
use crate::asm::{Block, RoundKeys128, RoundKeys192, RoundKeys256};

/// `ROTWORD([a0, a1, a2, a3]) = [a1, a2, a3, a0]` (Eq. 5.10).
#[inline(always)]
fn rot_word(w: [u8; 4]) -> [u8; 4] {
    [w[1], w[2], w[3], w[0]]
}

/// `SUBWORD([a0, a1, a2, a3]) = [SBOX(a0), SBOX(a1), SBOX(a2), SBOX(a3)]` (Eq. 5.11), with no
/// S-box table: `AESENCLAST(x, 0)` computes `SHIFTROWS(SUBBYTES(x))`, and when all four columns
/// of `x` hold the same word, SHIFTROWS moves identical bytes onto each other and is the
/// identity, so lane 0 of the result is SUBWORD of that word. Nothing is indexed by the key.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn sub_word(w: [u8; 4]) -> [u8; 4] {
    V128::splat_u32(u32::from_le_bytes(w)).aesenclast(V128::zero()).lane0_u32().to_le_bytes()
}

/// KEYEXPANSION() (Sec 5.2, Algorithm 2), writing `w` straight into the caller's round-key
/// blocks, so that no copy of the schedule is made: word `w[i]` is bytes `4 * (i % 4)..` of
/// block `i / 4`. `KEY_LEN` is `4 * Nk` and `N` is `Nr + 1`, both fixed by the three public
/// wrappers.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
fn expand<const KEY_LEN: usize, const N: usize>(key: &[u8; KEY_LEN], w: &mut [Block; N]) {
    const {
        assert!(
            (KEY_LEN == 16 && N == 11) || (KEY_LEN == 24 && N == 13) || (KEY_LEN == 32 && N == 15),
            "FIPS 197 Table 3: Nk = 4, 6, 8 words with Nr = 10, 12, 14 rounds"
        );
    };
    let nk = KEY_LEN / 4;
    // The 4 * N words, in order; both remainders are empty, since 16 * N and KEY_LEN are
    // multiples of 4.
    let (words, _) = w.as_flattened_mut().as_chunks_mut::<4>();
    let (key_words, _) = key.as_chunks::<4>();

    // Lines 2-6: the first Nk words are the key itself.
    for (word, key_word) in words.iter_mut().zip(key_words) {
        *word = *key_word;
    }

    // Lines 7-16. `i` runs over `nk..4 * N` with `nk >= 4`, so `i - 1`, `i - nk` and `i` all
    // index within `words`, whose length is `4 * N`.
    for i in nk..4 * N {
        // Line 8: temp <- w[i - 1]
        let mut temp = words[i - 1];
        if i % nk == 0 {
            // Line 10: temp <- SUBWORD(ROTWORD(temp)) XOR Rcon[i / Nk]
            temp = sub_word(rot_word(temp));
            temp[0] ^= RCON[i / nk - 1];
        } else if nk > 6 && i % nk == 4 {
            // Line 12 (AES-256 only): temp <- SUBWORD(temp)
            temp = sub_word(temp);
        }
        // Line 14: w[i] <- w[i - Nk] XOR temp
        let prev = words[i - nk];
        for (b, (p, t)) in words[i].iter_mut().zip(prev.iter().zip(temp)) {
            *b = p ^ t;
        }
    }
}

/// KEYEXPANSION() for a 128-bit key (Sec 5.2): `Nk = 4`, `Nr = 10`.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn expand_128(key: &[u8; 16], w: &mut RoundKeys128) {
    expand(key, w)
}

/// KEYEXPANSION() for a 192-bit key (Sec 5.2): `Nk = 6`, `Nr = 12`.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn expand_192(key: &[u8; 24], w: &mut RoundKeys192) {
    expand(key, w)
}

/// KEYEXPANSION() for a 256-bit key (Sec 5.2): `Nk = 8`, `Nr = 14`.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn expand_256(key: &[u8; 32], w: &mut RoundKeys256) {
    expand(key, w)
}

/// Lines 19-22 of KEYEXPANSIONEIC() (Sec 5.3.5, Algorithm 5), into the caller's `dw`: `w` with
/// INVMIXCOLUMNS() applied to round keys `1..=Nr-1`; the first and last are unchanged. This is
/// the schedule [`decrypt_blocks`] consumes.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn equivalent_inverse_round_keys<const N: usize>(w: &[Block; N], dw: &mut [Block; N]) {
    check_rounds::<N>();
    let nr = N - 1;
    *dw = *w;
    for round_key in &mut dw[1..nr] {
        *round_key = V128::from_bytes(round_key).aesimc().to_bytes();
    }
}

/// CIPHER() (Sec 5.1, Algorithm 1) on `B` independent blocks in place, `B` being 1, 2, 4, 8 or
/// 16.
///
/// `AESENC(state, k)` is lines 5-8 of one iteration and `AESENCLAST(state, k)` lines 10-12, so
/// the cipher is line 3's ADDROUNDKEY() with `w[0]` as a plain XOR, `Nr - 1` `aesenc`s and one
/// `aesenclast`, Algorithm 1's order exactly. The `B` states advance together through each
/// round so that independent chains overlap in the pipeline; the result is indistinguishable
/// from `B` single-block calls.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn encrypt_blocks<const N: usize, const B: usize>(
    w: &[Block; N],
    blocks: &mut [Block; B],
) {
    check_rounds::<N>();
    const {
        assert!(
            B == 1 || B == 2 || B == 4 || B == 8 || B == 16,
            "one, two, four, eight or sixteen blocks per call"
        );
    };
    let nr = N - 1;
    let k = V128::from_bytes(&w[0]);
    let mut state: [V128; B] = core::array::from_fn(|i| V128::from_bytes(&blocks[i]).xor(k));
    for round_key in &w[1..nr] {
        let k = V128::from_bytes(round_key);
        for s in state.iter_mut() {
            *s = s.aesenc(k);
        }
    }
    let k = V128::from_bytes(&w[nr]);
    for (block, s) in blocks.iter_mut().zip(state) {
        *block = s.aesenclast(k).to_bytes();
    }
}

/// EQINVCIPHER() (Sec 5.3.5, Algorithm 4) on `B` independent blocks in place, `B` being 1, 2,
/// 4, 8 or 16, over the `dw` schedule from [`equivalent_inverse_round_keys`].
///
/// `AESDEC(state, k)` is lines 5-8 of one iteration and `AESDECLAST(state, k)` lines 10-12, so
/// the inverse cipher is line 3's ADDROUNDKEY() with `dw[Nr]` as a plain XOR, `aesdec` with
/// `dw[Nr-1]` down to `dw[1]`, and `aesdeclast` with `dw[0]`.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn decrypt_blocks<const N: usize, const B: usize>(
    dw: &[Block; N],
    blocks: &mut [Block; B],
) {
    check_rounds::<N>();
    const {
        assert!(
            B == 1 || B == 2 || B == 4 || B == 8 || B == 16,
            "one, two, four, eight or sixteen blocks per call"
        );
    };
    let nr = N - 1;
    let k = V128::from_bytes(&dw[nr]);
    let mut state: [V128; B] = core::array::from_fn(|i| V128::from_bytes(&blocks[i]).xor(k));
    for round_key in dw[1..nr].iter().rev() {
        let k = V128::from_bytes(round_key);
        for s in state.iter_mut() {
            *s = s.aesdec(k);
        }
    }
    let k = V128::from_bytes(&dw[0]);
    for (block, s) in blocks.iter_mut().zip(state) {
        *block = s.aesdeclast(k).to_bytes();
    }
}
