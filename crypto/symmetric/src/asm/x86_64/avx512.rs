//! The AVX-512 tier: GCM's bulk loops (NIST SP 800-38D Algorithms 3, 4 and 5) on ZMM registers,
//! sixteen blocks at a time, a port of bc-fips's `vaesf` tier: `process_buffer_enc()` and
//! `process_buffer_dec()` (`native_c/intel/gcm/gcm512w.c`) with `spreadCtr()`,
//! `apply_aes_no_reduction()`, `apply_aes_with_reduction()`, `apply_aes_with_reduction_dec()`,
//! `gfmul_multi_reduce()` and `reduceWide()` (`gcmHash512.h`).
//!
//! A group is sixteen blocks in four registers of four. Each register's blocks are multiplied
//! lane by lane by four powers of `H`, the first register's by `H^16, H^15, H^14, H^13` and the
//! last's by `H^4, H^3, H^2, H`, with the running hash added into the first block, so the sum of
//! all sixteen products is Sec 6.4's `(Y ⊕ X1)•H^16 ⊕ X2•H^15 ⊕ ... ⊕ X16•H` taken a group at a
//! time. The four products of each lane are summed across registers with a three-way XOR
//! (`VPTERNLOGQ`), the four lanes are folded into one, and that 256-bit sum is reduced once, with
//! `ghash::reduce`'s steps placed between the last AES rounds in bc-fips's order for
//! each round count. As in [`super::gcm`], encryption folds the group before while the current
//! one is encrypted and folds the last after the loop; decryption folds and decrypts each group
//! in one pass.
//!
//! The departures from bc-fips's source:
//!
//! * The counter blocks are built from the nonce and the 32-bit counter, added lane by lane and
//!   byte-swapped into place, rather than carried byte-swapped between calls; `inc32` wraps
//!   modulo `2^32` (Sec 6.2).
//! * Blocks enter and leave the registers through [`V128::from_bytes`] and [`V128::to_bytes`],
//!   joined with `VINSERTI32X4` and split with `VEXTRACTI32X4`, so those two stay the only loads
//!   and stores in the crate; bc-fips loads and stores sixty-four bytes at a time.
//! * The running hash enters the first lane with a zero-extending cast
//!   (`_mm512_zextsi128_si512`), where bc-fips's `_mm512_castsi128_si512` leaves the upper lanes
//!   undefined.
//! * The round count is the schedule's length `N`, a const; groups are walked by iterator.
//!
//! Exists only under `cfg(bouncycastle_asm_wide)` (Rust 1.89 and later). The results are those
//! of GCTR followed by GHASH, block for block; `tests/gcm_kernel_tests.rs` pins them against
//! [`super::aes::encrypt_blocks`] and [`super::ghash::mul`] and against the other tiers.

use super::ghash::{load, load_power, store};
use super::intrinsics::V128;
use super::trace::{self, Step};
use crate::asm::aes_common::check_rounds;
use crate::asm::{Block, Element, Power};
use core::arch::x86_64::{
    __m512i, _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_xor_si256, _mm512_add_epi32,
    _mm512_add_epi64, _mm512_aesenc_epi128, _mm512_aesenclast_epi128, _mm512_broadcast_i32x4,
    _mm512_bslli_epi128, _mm512_bsrli_epi128, _mm512_castsi512_si128, _mm512_clmulepi64_epi128,
    _mm512_extracti32x4_epi32, _mm512_extracti64x4_epi64, _mm512_inserti32x4, _mm512_or_si512,
    _mm512_set_epi32, _mm512_shuffle_epi8, _mm512_ternarylogic_epi64, _mm512_xor_si512,
    _mm512_zextsi128_si512,
};

/// GCM's nonce length: the 96-bit IV of Algorithm 4 step 2.
const NONCE_LEN: usize = super::gcm::NONCE_LEN;

/// One 512-bit ZMM register holding four blocks, block `i` in lane `i` (bytes `16i..16i+16`).
#[derive(Clone, Copy)]
#[repr(transparent)]
struct V512(__m512i);

impl V512 {
    /// The four blocks of `quad`, in lanes 0 to 3.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn from_quad(quad: &[Block; 4]) -> V512 {
        V512::join([
            V128::from_bytes(&quad[0]),
            V128::from_bytes(&quad[1]),
            V128::from_bytes(&quad[2]),
            V128::from_bytes(&quad[3]),
        ])
    }

    /// Four registers in lanes 0 to 3.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn join(v: [V128; 4]) -> V512 {
        let x = _mm512_zextsi128_si512(v[0].raw());
        let x = _mm512_inserti32x4::<1>(x, v[1].raw());
        let x = _mm512_inserti32x4::<2>(x, v[2].raw());
        V512(_mm512_inserti32x4::<3>(x, v[3].raw()))
    }

    /// The four lanes as registers.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn split(self) -> [V128; 4] {
        [
            V128::from_raw(_mm512_castsi512_si128(self.0)),
            V128::from_raw(_mm512_extracti32x4_epi32::<1>(self.0)),
            V128::from_raw(_mm512_extracti32x4_epi32::<2>(self.0)),
            V128::from_raw(_mm512_extracti32x4_epi32::<3>(self.0)),
        ]
    }

    /// `v` in all four lanes.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn broadcast(v: V128) -> V512 {
        V512(_mm512_broadcast_i32x4(v.raw()))
    }

    /// `v` in lane 0 and zero in the others.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn lane0(v: V128) -> V512 {
        V512(_mm512_zextsi128_si512(v.raw()))
    }

    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn xor(self, other: V512) -> V512 {
        V512(_mm512_xor_si512(self.0, other.0))
    }

    /// `a ⊕ b ⊕ c` in one instruction (`VPTERNLOGQ` with truth table `0x96`).
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn xor3(a: V512, b: V512, c: V512) -> V512 {
        V512(_mm512_ternarylogic_epi64::<0x96>(a.0, b.0, c.0))
    }

    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn aesenc(self, round_key: V512) -> V512 {
        V512(_mm512_aesenc_epi128(self.0, round_key.0))
    }

    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn aesenclast(self, round_key: V512) -> V512 {
        V512(_mm512_aesenclast_epi128(self.0, round_key.0))
    }

    /// `VPCLMULQDQ` on each lane, `IMM` as for [`V128::clmul`].
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn clmul<const IMM: i32>(self, other: V512) -> V512 {
        V512(_mm512_clmulepi64_epi128::<IMM>(self.0, other.0))
    }

    /// Each lane shifted left by eight bytes.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn shl8_bytes(self) -> V512 {
        V512(_mm512_bslli_epi128::<8>(self.0))
    }

    /// Each lane shifted right by eight bytes.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn shr8_bytes(self) -> V512 {
        V512(_mm512_bsrli_epi128::<8>(self.0))
    }

    /// Each lane's sixteen bytes reversed (bc-fips's `BSWAP_MASK_512` shuffle).
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn reverse_bytes(self) -> V512 {
        let mask = _mm512_set_epi32(
            0x0001_0203, 0x0405_0607, 0x0809_0a0b, 0x0c0d_0e0f, 0x0001_0203, 0x0405_0607,
            0x0809_0a0b, 0x0c0d_0e0f, 0x0001_0203, 0x0405_0607, 0x0809_0a0b, 0x0c0d_0e0f,
            0x0001_0203, 0x0405_0607, 0x0809_0a0b, 0x0c0d_0e0f,
        );
        V512(_mm512_shuffle_epi8(self.0, mask))
    }

    /// The four lanes XORed together (`reduceWide()`'s first step).
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn fold_lanes(self) -> V128 {
        let y = _mm256_xor_si256(
            _mm512_extracti64x4_epi64::<1>(self.0),
            _mm512_extracti64x4_epi64::<0>(self.0),
        );
        V128::from_raw(_mm256_extracti128_si256::<1>(y))
            .xor(V128::from_raw(_mm256_castsi256_si128(y)))
    }
}

/// Sixteen counter blocks `nonce || [counter + i]_32`, `i` from 0 to 15, as four registers, with
/// `*counter` left past them (bc-fips `spreadCtr()`). Each lane's counter is added as a 32-bit
/// word, so it wraps modulo `2^32`, then its bytes are reversed into the big-endian order of the
/// block's last four bytes and the nonce is ORed over the first twelve.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn counter_blocks(nonce: V512, counter: &mut u32) -> [V512; 4] {
    // Word 3 of each lane holds the counter; the other words are zero.
    let base = V512::broadcast(V128::zero().with_lane3_u32(*counter));
    // Lane `j` of register `k` gets `4k + j`.
    let offsets = |k: i32| {
        V512(_mm512_set_epi32(
            4 * k + 3,
            0,
            0,
            0,
            4 * k + 2,
            0,
            0,
            0,
            4 * k + 1,
            0,
            0,
            0,
            4 * k,
            0,
            0,
            0,
        ))
    };
    // Bytes 12..16 of each lane reversed, the first twelve zeroed (a set top bit selects zero).
    let swap = V512(_mm512_set_epi32(
        0x0c0d_0e0f, -0x7f7f_7f80, -0x7f7f_7f80, -0x7f7f_7f80, 0x0c0d_0e0f, -0x7f7f_7f80,
        -0x7f7f_7f80, -0x7f7f_7f80, 0x0c0d_0e0f, -0x7f7f_7f80, -0x7f7f_7f80, -0x7f7f_7f80,
        0x0c0d_0e0f, -0x7f7f_7f80, -0x7f7f_7f80, -0x7f7f_7f80,
    ));
    let blocks = core::array::from_fn(|k| {
        let counters = V512(_mm512_add_epi32(base.0, offsets(k as i32).0));
        V512(_mm512_or_si512(_mm512_shuffle_epi8(counters.0, swap.0), nonce.0))
    });
    *counter = counter.wrapping_add(16);
    blocks
}

/// `nonce || 0^32` in all four lanes.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn nonce_lanes(nonce: &[u8; NONCE_LEN]) -> V512 {
    let mut block = [0u8; 16];
    let (head, _) = block.split_at_mut(NONCE_LEN);
    head.copy_from_slice(nonce);
    V512::broadcast(V128::from_bytes(&block))
}

/// ADDROUNDKEY() on every register (bc-fips `aes_xor()`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn aes_xor(s: &mut [V512; 4], round_key: &Block) {
    let k = V512::broadcast(V128::from_bytes(round_key));
    for x in s.iter_mut() {
        *x = x.xor(k);
    }
}

/// One full round on every register (bc-fips `aes_enc()`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn aes_enc(s: &mut [V512; 4], round_key: &Block) {
    let k = V512::broadcast(V128::from_bytes(round_key));
    for x in s.iter_mut() {
        *x = x.aesenc(k);
    }
}

/// The last round on every register (bc-fips `aes_enc_last()`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn aes_enc_last(s: &mut [V512; 4], round_key: &Block) {
    let k = V512::broadcast(V128::from_bytes(round_key));
    for x in s.iter_mut() {
        *x = x.aesenclast(k);
    }
}

/// The keystream of sixteen counter blocks with no fold beside it (bc-fips
/// `apply_aes_no_reduction()`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn keystream<const N: usize>(w: &[Block; N], mut s: [V512; 4]) -> [V512; 4] {
    let nr = N - 1;
    aes_xor(&mut s, &w[0]);
    for round_key in w.iter().take(nr).skip(1) {
        aes_enc(&mut s, round_key);
    }
    aes_enc_last(&mut s, &w[nr]);
    s
}

/// The four `VPCLMULQDQ` products of a register of blocks and a register of powers, lane by
/// lane, unreduced: bc-fips's `high`, `low`, `med` and `tee`.
#[derive(Clone, Copy)]
struct Products {
    high: V512,
    low: V512,
    med: V512,
    tee: V512,
}

impl Products {
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn of(x: V512, h: V512) -> Products {
        Products {
            high: x.clmul::<0x11>(h),
            low: x.clmul::<0x00>(h),
            med: x.clmul::<0x01>(h),
            tee: x.clmul::<0x10>(h),
        }
    }

    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn xor(self, other: Products) -> Products {
        Products {
            high: self.high.xor(other.high),
            low: self.low.xor(other.low),
            med: self.med.xor(other.med),
            tee: self.tee.xor(other.tee),
        }
    }

    /// `self ⊕ a ⊕ b`, term by term, with `VPTERNLOGQ`.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn xor3(self, a: Products, b: Products) -> Products {
        Products {
            high: V512::xor3(self.high, a.high, b.high),
            low: V512::xor3(self.low, a.low, b.low),
            med: V512::xor3(self.med, a.med, b.med),
            tee: V512::xor3(self.tee, a.tee, b.tee),
        }
    }

    /// The cross terms folded into both halves, lane by lane, and the four lanes folded into
    /// one: `(low, high)` of the 256-bit sum, bc-fips's `t2` and `t1`.
    #[target_feature(
        enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl"
    )]
    #[inline]
    fn combine(self) -> (V128, V128) {
        let tee = self.tee.xor(self.med);
        let med = tee.shr8_bytes();
        let tee = tee.shl8_bytes();
        let high = self.high.xor(med);
        let tee = tee.xor(self.low);
        (tee.fold_lanes(), high.fold_lanes())
    }
}

/// `(Y ⊕ X1)•H^16 ⊕ ... ⊕ X16•H` for a group whose `x[0]` already holds the running hash
/// (bc-fips `gfmul_multi_reduce()` with its caller's XOR).
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn fold(x: &[V512; 4], h: &[V512; 4]) -> V128 {
    let p = Products::of(x[3], h[3]).xor(Products::of(x[2], h[2]));
    let p = p.xor3(Products::of(x[1], h[1]), Products::of(x[0], h[0]));
    let (low, high) = p.combine();
    super::ghash::reduce(low, high)
}

/// Rounds 0 to 9 of the keystream with the products of `x` by `h` and their combination placed
/// between them, then the start of the reduction's first stage: the common part of bc-fips
/// `apply_aes_with_reduction()` and `apply_aes_with_reduction_dec()` before they diverge.
/// Returns `t2` (the low half, shifted, with its carries in), `t1` (the high half, shifted) and
/// `t1`'s two carries `tmp7`, `tmp8`.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn rounds_with_products<const N: usize>(
    s: &mut [V512; 4],
    w: &[Block; N],
    x: &[V512; 4],
    h: &[V512; 4],
) -> (V128, V128, V128, V128) {
    aes_xor(s, &w[0]);
    let p1 = Products::of(x[3], h[3]);
    aes_enc(s, &w[1]);
    let p2 = Products::of(x[2], h[2]);
    aes_enc(s, &w[2]);
    let p = p1.xor(p2);
    aes_enc(s, &w[3]);
    let p1 = Products::of(x[1], h[1]);
    aes_enc(s, &w[4]);
    let p2 = Products::of(x[0], h[0]);
    aes_enc(s, &w[5]);
    let p = p.xor3(p1, p2);
    aes_enc(s, &w[6]);
    let (t2, t1) = p.combine();
    aes_enc(s, &w[7]);
    aes_enc(s, &w[8]);
    let tmp6 = t2.shr32::<31>();
    let tmp7 = t1.shr32::<31>();
    let t2 = t2.shl32::<1>();
    let t1 = t1.shl32::<1>();
    aes_enc(s, &w[9]);
    let tmp8 = tmp6.shr_bytes::<12>();
    let tmp7 = tmp7.shl_bytes::<4>();
    let tmp6 = tmp6.shl_bytes::<4>();
    let t2 = t2.or(tmp6);
    (t2, t1, tmp7, tmp8)
}

/// Stage 3 of [`super::ghash::reduce`] and the final XOR.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn reduce_stage3(t2: V128, t1: V128, tmp7: V128) -> V128 {
    let mut tmp1 = t2.shr32::<1>();
    let gh = t2.shr32::<2>();
    let t3 = t2.shr32::<7>();
    tmp1 = tmp1.xor(gh);
    tmp1 = tmp1.xor(t3);
    tmp1 = tmp1.xor(tmp7);
    t1.xor(t2.xor(tmp1))
}

/// Stage 2 of [`super::ghash::reduce`]: `t2` with the part that crosses the top folded back,
/// and the carry `tmp7` that stage 3 takes.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn reduce_stage2(t2: V128) -> (V128, V128) {
    let mut tmp6 = t2.shl32::<31>();
    let tmp7 = t2.shl32::<30>();
    let tmp8 = t2.shl32::<25>();
    tmp6 = tmp6.xor(tmp7);
    tmp6 = tmp6.xor(tmp8);
    let tmp7 = tmp6.shr_bytes::<4>();
    tmp6 = tmp6.shl_bytes::<12>();
    (t2.xor(tmp6), tmp7)
}

/// The keystream of the counter blocks `s` and the fold of `x`, the byte-reversed ciphertext of
/// the group before with the running hash in its first block: bc-fips
/// `apply_aes_with_reduction()`. Returns the keystream and the new hash.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn with_reduction<const N: usize>(
    w: &[Block; N],
    mut s: [V512; 4],
    x: &[V512; 4],
    h: &[V512; 4],
) -> ([V512; 4], V128) {
    let (t2, t1, tmp7, tmp8) = rounds_with_products(&mut s, w, x, h);
    let acc = if N == 11 {
        aes_enc_last(&mut s, &w[10]);
        let t1 = t1.or(tmp7).or(tmp8);
        let (t2, tmp7) = reduce_stage2(t2);
        reduce_stage3(t2, t1, tmp7)
    } else if N == 13 {
        aes_enc(&mut s, &w[10]);
        let t1 = t1.or(tmp7).or(tmp8);
        aes_enc(&mut s, &w[11]);
        let (t2, tmp7) = reduce_stage2(t2);
        aes_enc_last(&mut s, &w[N - 1]);
        reduce_stage3(t2, t1, tmp7)
    } else {
        aes_enc(&mut s, &w[10]);
        let t1 = t1.or(tmp7).or(tmp8);
        aes_enc(&mut s, &w[11]);
        let (t2, tmp7) = reduce_stage2(t2);
        aes_enc(&mut s, &w[N - 3]);
        aes_enc(&mut s, &w[N - 2]);
        let acc = reduce_stage3(t2, t1, tmp7);
        aes_enc_last(&mut s, &w[N - 1]);
        acc
    };
    (s, acc)
}

/// [`with_reduction`] for decryption, folding this group's byte-reversed ciphertext `x` (with
/// the running hash in its first block): bc-fips `apply_aes_with_reduction_dec()`.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn with_reduction_dec<const N: usize>(
    w: &[Block; N],
    mut s: [V512; 4],
    x: &[V512; 4],
    h: &[V512; 4],
) -> ([V512; 4], V128) {
    let (t2, t1, tmp7, tmp8) = rounds_with_products(&mut s, w, x, h);
    let t1 = t1.or(tmp7);
    let acc = if N == 11 {
        aes_enc_last(&mut s, &w[10]);
        let t1 = t1.or(tmp8);
        let (t2, tmp7) = reduce_stage2(t2);
        reduce_stage3(t2, t1, tmp7)
    } else if N == 13 {
        aes_enc(&mut s, &w[10]);
        let t1 = t1.or(tmp8);
        aes_enc(&mut s, &w[11]);
        let (t2, tmp7) = reduce_stage2(t2);
        aes_enc_last(&mut s, &w[N - 1]);
        reduce_stage3(t2, t1, tmp7)
    } else {
        aes_enc(&mut s, &w[10]);
        let t1 = t1.or(tmp8);
        aes_enc(&mut s, &w[11]);
        let (t2, tmp7) = reduce_stage2(t2);
        aes_enc(&mut s, &w[N - 3]);
        aes_enc(&mut s, &w[N - 2]);
        let acc = reduce_stage3(t2, t1, tmp7);
        aes_enc_last(&mut s, &w[N - 1]);
        acc
    };
    (s, acc)
}

/// The powers as four registers: `h[k]`'s four elements, byte-reversed, in lanes 0 to 3.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn powers(h: &[[Power; 4]; 4]) -> [V512; 4] {
    core::array::from_fn(|k| V512::join(core::array::from_fn(|i| load_power(&h[k][i]))))
}

/// A group as four registers.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn group_lanes(group: &[Block; 16]) -> [V512; 4] {
    let (quads, _) = group.as_chunks::<4>();
    let mut out = [V512::lane0(V128::zero()); 4];
    for (o, quad) in out.iter_mut().zip(quads) {
        *o = V512::from_quad(quad);
    }
    out
}

/// Writes four registers back over a group.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn store_group(group: &mut [Block; 16], v: [V512; 4]) {
    let (blocks, _) = group.as_chunks_mut::<4>();
    for (quad, r) in blocks.iter_mut().zip(v) {
        for (block, lane) in quad.iter_mut().zip(r.split()) {
            *block = lane.to_bytes();
        }
    }
}

/// GCM encryption of whole sixteen-block groups in place, folding the ciphertext into the GHASH
/// state `y` (bc-fips `process_buffer_enc()`).
///
/// `w` is the AES-128, -192 or -256 schedule, `N` being 11, 13 or 15. The counter blocks are
/// `nonce || [first + i]_32` for `i = 0, 1, ...`, modulo `2^32`. `h` is `[[H^16, H^15, H^14,
/// H^13], [H^12, ..., H^9], [H^8, ..., H^5], [H^4, H^3, H^2, H]]`. On return `y` is GHASH's state
/// after every ciphertext block, in order.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof of the AVX-512 tier, whose existence is
/// the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
pub(crate) fn encrypt16<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 4],
    y: &mut Element,
    groups: &mut [[Block; 16]],
) {
    check_rounds::<N>();
    let hv = powers(h);
    let nonce = nonce_lanes(nonce);
    let mut acc = load(y);
    let mut counter = first;
    // The byte-reversed ciphertext of the group before, still to be folded.
    let mut previous: Option<[V512; 4]> = None;
    for group in groups.iter_mut() {
        let counters = counter_blocks(nonce, &mut counter);
        let ks = match previous {
            Some(mut x) => {
                trace::step(Step::Avx512EncryptNext);
                x[0] = x[0].xor(V512::lane0(acc));
                let (ks, folded) = with_reduction(w, counters, &x, &hv);
                acc = folded;
                ks
            }
            None => {
                trace::step(Step::Avx512EncryptFirst);
                keystream(w, counters)
            }
        };
        let data = group_lanes(group);
        let mut ciphertext = ks;
        for (c, d) in ciphertext.iter_mut().zip(data) {
            *c = c.xor(d);
        }
        store_group(group, ciphertext);
        previous = Some(ciphertext.map(|c| c.reverse_bytes()));
    }
    // The trailing fold of the last group.
    if let Some(mut x) = previous {
        x[0] = x[0].xor(V512::lane0(acc));
        acc = fold(&x, &hv);
    }
    *y = store(acc);
}

/// GCM decryption of whole sixteen-block groups in place, folding the ciphertext into the GHASH
/// state `y` before it is decrypted (bc-fips `process_buffer_dec()`). The arguments are
/// [`encrypt16`]'s.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof of the AVX-512 tier, whose existence is
/// the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
pub(crate) fn decrypt16<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 4],
    y: &mut Element,
    groups: &mut [[Block; 16]],
) {
    check_rounds::<N>();
    let hv = powers(h);
    let nonce = nonce_lanes(nonce);
    let mut acc = load(y);
    let mut counter = first;
    for group in groups.iter_mut() {
        let ciphertext = group_lanes(group);
        let mut x = ciphertext.map(|c| c.reverse_bytes());
        x[0] = x[0].xor(V512::lane0(acc));
        let counters = counter_blocks(nonce, &mut counter);
        let (ks, folded) = with_reduction_dec(w, counters, &x, &hv);
        acc = folded;
        let mut plaintext = ks;
        for (p, c) in plaintext.iter_mut().zip(ciphertext) {
            *p = p.xor(c);
        }
        store_group(group, plaintext);
    }
    *y = store(acc);
}

/// Each 64-bit lane of `a` plus the same lane of `b`, modulo `2^64` (`VPADDQ`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn add_u64(a: V512, b: V512) -> V512 {
    V512(_mm512_add_epi64(a.0, b.0))
}

/// `[j, 0]`, `[j + 1, 0]`, `[j + 2, 0]`, `[j + 3, 0]` as the four lanes' (low, high) 64-bit pairs.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn steps(j: u64) -> V512 {
    V512::join(core::array::from_fn(|i| V128::from_u64x2(j.wrapping_add(i as u64), 0)))
}

/// `G` registers of CTR keystream, four counter blocks to a register, for counters
/// `j .. j + 4G`, XORed into `quads`, which holds `G` groups of four (bc-fips
/// `aes_ctr512_wide()` for `4G` blocks: the reversed counter broadcast to every lane, lane `i`
/// `i` further on (`SPREAD_512`), each later register four further (`INC_CTR_512`)).
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
#[inline]
fn ctr_pass<const N: usize, const G: usize>(
    w: &[Block; N],
    iv_rev: V128,
    j: u64,
    quads: &mut [[Block; 4]],
) {
    let nr = N - 1;
    let c = add_u64(V512::broadcast(iv_rev), steps(j));
    let k = V512::broadcast(V128::from_bytes(&w[0]));
    let mut state: [V512; G] = core::array::from_fn(|g| {
        let step = 4 * g as u64;
        add_u64(c, V512::broadcast(V128::from_u64x2(step, 0))).reverse_bytes().xor(k)
    });
    for round_key in w.iter().take(nr).skip(1) {
        let k = V512::broadcast(V128::from_bytes(round_key));
        for s in state.iter_mut() {
            *s = s.aesenc(k);
        }
    }
    let k = V512::broadcast(V128::from_bytes(&w[nr]));
    for (quad, s) in quads.iter_mut().zip(state) {
        let out = V512::from_quad(quad).xor(s.aesenclast(k));
        for (block, lane) in quad.iter_mut().zip(out.split()) {
            *block = lane.to_bytes();
        }
    }
}

/// [`super::ctr::ctr_xor`] with sixteen blocks to a pass on ZMM registers, then a pass of eight,
/// then the AES-NI passes for the rest (bc-fips `ctr512w.c`'s `ctr_process_bytes()`).
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof of the AVX-512 tier, whose existence is
/// the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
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
        trace::step(Step::Avx512CtrSixteen);
        let (quads, _) = sixteen.as_chunks_mut::<4>();
        ctr_pass::<N, 4>(w, iv_rev, j, quads);
        j = j.wrapping_add(16);
    }
    let (eights, rest) = rest.as_chunks_mut::<8>();
    for eight in eights.iter_mut() {
        trace::step(Step::Avx512CtrEight);
        let (quads, _) = eight.as_chunks_mut::<4>();
        ctr_pass::<N, 2>(w, iv_rev, j, quads);
        j = j.wrapping_add(8);
    }
    super::ctr::xor_from(w, iv_rev, j, rest);
}

/// GHASH (Algorithm 2) over whole blocks with no AES beside it, for the AAD and for GMAC: groups of
/// sixteen folded under one reduction with `H^16..H` (bc-fips `gfmul_multi_reduce()` on ZMM
/// registers), then the AES-NI tier's fours and its fold of the last one to three blocks. `h` is
/// the key's powers, highest first; with fewer than four rows (`H^16`) only the AES-NI fold runs.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof of the AVX-512 tier, whose existence is
/// the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl")]
pub(crate) fn ghash_blocks<const R: usize>(h: &[[Power; 4]; R], y: &mut Element, blocks: &[Block]) {
    const { assert!(R == 2 || R == 4, "the key holds H to H^8 or H to H^16") };
    let mut acc = load(y);
    let rest = if R == 4 {
        let hv: [V512; 4] =
            core::array::from_fn(|k| V512::join(core::array::from_fn(|i| load_power(&h[k][i]))));
        let (sixteens, rest) = blocks.as_chunks::<16>();
        for sixteen in sixteens {
            trace::step(Step::Avx512GhashSixteen);
            let mut x = group_lanes(sixteen).map(|c| c.reverse_bytes());
            x[0] = x[0].xor(V512::lane0(acc));
            acc = fold(&x, &hv);
        }
        rest
    } else {
        blocks
    };
    acc = super::gcm::ghash_fours(&h[R - 1], acc, rest);
    *y = store(acc);
}
