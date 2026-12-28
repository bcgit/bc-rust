//! The VAES tier: AES (FIPS 197 Sec 5) on YMM registers, two blocks to a register, a port of
//! bc-fips's `aesenc_16_blocks_256b()` and `aesdec_16_blocks_256b()`
//! (`native_c/intel/aes/aes_common_256b.h`): each round key is broadcast to both halves of a
//! register and one `VAESENC` / `VAESDEC` runs a round on two blocks. Up to sixteen blocks are in
//! flight in eight registers.
//!
//! The rounds are those of [`super::aes::encrypt_blocks`] and [`super::aes::decrypt_blocks`] on
//! the same `w` and `dw` schedules; only the width changes. `tests/aes_kernel_tests.rs` pins the
//! two tiers against each other and against FIPS 197.
//!
//! Exists only under `cfg(bouncycastle_asm_wide)`, which the crate's build script sets for Rust
//! 1.89 and later, the first release with these intrinsics on stable.
//!
//! The departure from bc-fips: a pair of blocks enters a register through two sixteen-byte loads
//! joined with `VINSERTI128` and leaves through `VEXTRACTI128` and two stores, so that
//! [`V128::from_bytes`] and [`V128::to_bytes`] stay the only loads and stores in the crate; bc-fips
//! loads and stores thirty-two bytes at a time.

use super::intrinsics::V128;
use super::trace::{self, Step};
use crate::asm::Block;
use crate::asm::aes_common::check_rounds;
use core::arch::x86_64::{
    __m256i, _mm256_add_epi64, _mm256_aesdec_epi128, _mm256_aesdeclast_epi128,
    _mm256_aesenc_epi128, _mm256_aesenclast_epi128, _mm256_broadcastsi128_si256,
    _mm256_castsi128_si256, _mm256_castsi256_si128, _mm256_extracti128_si256,
    _mm256_inserti128_si256, _mm256_set_epi64x, _mm256_shuffle_epi8, _mm256_xor_si256,
};

/// One 256-bit YMM register holding two blocks: the first in the low half (bytes 0..16), the
/// second in the high half.
#[derive(Clone, Copy)]
#[repr(transparent)]
struct V256(__m256i);

impl V256 {
    /// The two blocks of `pair`, the first in the low half.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn from_pair(pair: &[Block; 2]) -> V256 {
        let lo = V128::from_bytes(&pair[0]).raw();
        let hi = V128::from_bytes(&pair[1]).raw();
        V256(_mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo), hi))
    }

    /// The two blocks, the low half first.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn to_pair(self) -> [Block; 2] {
        let lo = V128::from_raw(_mm256_castsi256_si128(self.0));
        let hi = V128::from_raw(_mm256_extracti128_si256::<1>(self.0));
        [lo.to_bytes(), hi.to_bytes()]
    }

    /// `block` in both halves (bc-fips's `_mm256_broadcastsi128_si256` of a round key).
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn broadcast(block: &Block) -> V256 {
        V256(_mm256_broadcastsi128_si256(V128::from_bytes(block).raw()))
    }

    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn xor(self, other: V256) -> V256 {
        V256(_mm256_xor_si256(self.0, other.0))
    }

    /// Each 64-bit lane plus the same lane of `other`, modulo `2^64` (`VPADDQ`).
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn add_u64(self, other: V256) -> V256 {
        V256(_mm256_add_epi64(self.0, other.0))
    }

    /// `lo` in the low 64-bit lane of the low half and `hi` in that of the high half, zero
    /// elsewhere: the counter steps added to the reversed counter blocks.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn steps(lo: u64, hi: u64) -> V256 {
        V256(_mm256_set_epi64x(0, hi as i64, 0, lo as i64))
    }

    /// Each half's sixteen bytes reversed.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn reverse_bytes(self) -> V256 {
        let mask = _mm256_set_epi64x(
            0x0001_0203_0405_0607, 0x0809_0a0b_0c0d_0e0f, 0x0001_0203_0405_0607,
            0x0809_0a0b_0c0d_0e0f,
        );
        V256(_mm256_shuffle_epi8(self.0, mask))
    }

    /// `VAESENC`: `AESENC` on each half.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn aesenc(self, round_key: V256) -> V256 {
        V256(_mm256_aesenc_epi128(self.0, round_key.0))
    }

    /// `VAESENCLAST`: `AESENCLAST` on each half.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn aesenclast(self, round_key: V256) -> V256 {
        V256(_mm256_aesenclast_epi128(self.0, round_key.0))
    }

    /// `VAESDEC`: `AESDEC` on each half.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn aesdec(self, round_key: V256) -> V256 {
        V256(_mm256_aesdec_epi128(self.0, round_key.0))
    }

    /// `VAESDECLAST`: `AESDECLAST` on each half.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
    #[inline]
    fn aesdeclast(self, round_key: V256) -> V256 {
        V256(_mm256_aesdeclast_epi128(self.0, round_key.0))
    }
}

/// CIPHER() (Sec 5.1, Algorithm 1) on `B` independent blocks in place, `B` being 1, 2, 4, 8 or
/// 16: [`super::aes::encrypt_blocks`] with the pairs of blocks on YMM registers, and a last odd
/// block, when `B` is 1, on an XMM register. [`Aes`](super::Aes) calls it for eight and sixteen.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof of the VAES tier, whose existence is the
/// precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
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
    let (pairs, odd) = blocks.as_chunks_mut::<2>();
    let k = V256::broadcast(&w[0]);
    // Zero in the slots no pair fills, which nothing reads.
    let mut state = [k.xor(k); 8];
    for (s, pair) in state.iter_mut().zip(pairs.iter()) {
        *s = V256::from_pair(pair).xor(k);
    }
    for round_key in &w[1..nr] {
        let k = V256::broadcast(round_key);
        for s in state.iter_mut().take(pairs.len()) {
            *s = s.aesenc(k);
        }
    }
    let k = V256::broadcast(&w[nr]);
    for (pair, s) in pairs.iter_mut().zip(state) {
        *pair = s.aesenclast(k).to_pair();
    }
    for block in odd.iter_mut() {
        super::aes::encrypt_blocks(w, core::array::from_mut(block));
    }
}

/// EQINVCIPHER() (Sec 5.3.5, Algorithm 4) on `B` independent blocks in place, over the `dw`
/// schedule: [`super::aes::decrypt_blocks`] with the pairs of blocks on YMM registers, as
/// [`encrypt_blocks`].
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof of the VAES tier, whose existence is the
/// precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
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
    let (pairs, odd) = blocks.as_chunks_mut::<2>();
    let k = V256::broadcast(&dw[nr]);
    // Zero in the slots no pair fills, which nothing reads.
    let mut state = [k.xor(k); 8];
    for (s, pair) in state.iter_mut().zip(pairs.iter()) {
        *s = V256::from_pair(pair).xor(k);
    }
    for round_key in dw[1..nr].iter().rev() {
        let k = V256::broadcast(round_key);
        for s in state.iter_mut().take(pairs.len()) {
            *s = s.aesdec(k);
        }
    }
    let k = V256::broadcast(&dw[0]);
    for (pair, s) in pairs.iter_mut().zip(state) {
        *pair = s.aesdeclast(k).to_pair();
    }
    for block in odd.iter_mut() {
        super::aes::decrypt_blocks(dw, core::array::from_mut(block));
    }
}

/// `G` registers of CTR keystream, two counter blocks to a register, for counters `j .. j + 2G`,
/// XORed into `pairs`, which holds `G` pairs (bc-fips `aes_ctr256_wide()` for `2G` blocks): the
/// reversed counter broadcast to both halves, the high half one further on (`SPREAD_256`), each
/// later register two further (`INC_CTR_256`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
#[inline]
fn ctr_pass<const N: usize, const G: usize>(
    w: &[Block; N],
    iv_rev: V128,
    j: u64,
    pairs: &mut [[Block; 2]],
) {
    let nr = N - 1;
    let c =
        V256(_mm256_broadcastsi128_si256(iv_rev.raw())).add_u64(V256::steps(j, j.wrapping_add(1)));
    let k = V256::broadcast(&w[0]);
    let mut state: [V256; G] = core::array::from_fn(|g| {
        let step = 2 * g as u64;
        c.add_u64(V256::steps(step, step)).reverse_bytes().xor(k)
    });
    for round_key in w.iter().take(nr).skip(1) {
        let k = V256::broadcast(round_key);
        for s in state.iter_mut() {
            *s = s.aesenc(k);
        }
    }
    let k = V256::broadcast(&w[nr]);
    for (pair, s) in pairs.iter_mut().zip(state) {
        *pair = V256::from_pair(pair).xor(s.aesenclast(k)).to_pair();
    }
}

/// [`super::ctr::ctr_xor`] with sixteen blocks to a pass on YMM registers, then a pass of eight,
/// then the AES-NI passes for the rest (bc-fips `ctr256w.c`'s `ctr_process_bytes()`).
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof of the VAES tier, whose existence is the
/// precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes")]
pub(crate) fn ctr_xor<const N: usize>(
    w: &[Block; N],
    iv: &Block,
    first: u64,
    blocks: &mut [Block],
) {
    check_rounds::<N>();
    let iv_rev = super::ctr::iv_reversed(iv);
    let mut j = first;
    let (sixteens, rest) = blocks.as_chunks_mut::<16>();
    for sixteen in sixteens.iter_mut() {
        trace::step(Step::WideCtrSixteen);
        let (pairs, _) = sixteen.as_chunks_mut::<2>();
        ctr_pass::<N, 8>(w, iv_rev, j, pairs);
        j = j.wrapping_add(16);
    }
    let (eights, rest) = rest.as_chunks_mut::<8>();
    for eight in eights.iter_mut() {
        trace::step(Step::WideCtrEight);
        let (pairs, _) = eight.as_chunks_mut::<2>();
        ctr_pass::<N, 4>(w, iv_rev, j, pairs);
        j = j.wrapping_add(8);
    }
    super::ctr::xor_from(w, iv_rev, j, rest);
}
