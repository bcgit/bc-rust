//! GCM's bulk loops with the counter-mode AES and the GHASH fold in one pass (NIST SP 800-38D
//! Algorithms 3, 4 and 5), on AES-NI and `PCLMULQDQ`.
//!
//! GCM encrypts the counter blocks `inc32(J0), inc32^2(J0), ...` with the forward cipher, XORs
//! them into the data (GCTR, Algorithm 3), and folds the ciphertext into GHASH (Algorithm 2).
//! These kernels take four blocks at a time and fold them into GHASH under one reduction, Sec
//! 6.4's "In effect, the GHASH function calculates `X1•H^m ⊕ X2•H^(m-1) ⊕ ... ⊕ Xm•H`" taken
//! four blocks at a time, `Y = (Y ⊕ X1)•H^4 ⊕ X2•H^3 ⊕ X3•H^2 ⊕ X4•H`, with the `PCLMULQDQ`
//! products and the reduction written out between the AES rounds so the two chains overlap.
//!
//! A port of bc-fips's 128-bit tier, `process_buffer_enc()` and `process_buffer_dec()`
//! (`native_c/intel/gcm/gcm128w.c`) with `apply_aes_no_reduction()`,
//! `apply_aes_with_reduction()`, `apply_aes_with_reduction_dec()` and `gfmul_multi_reduce()`
//! (`gcmHash128.h`). Encryption hashes ciphertext, so each group's fold is of the group before
//! it, made while the current group's counter blocks are encrypted, and the last group is
//! folded after the loop. Decryption hashes the ciphertext it is given, so each group is folded
//! and decrypted in the same iteration.
//!
//! bc-fips's 128-bit tier has no eight-block loop. The eight-block entry points, which
//! [`super::Aes`] has so that the modes call every back end the same way, run
//! the same four-block loop over the eight-block groups taken four blocks at a time, and use
//! only the `H^4..H` half of the powers they are given; the `_interleaved` forms are the same
//! loop.
//!
//! The departures from bc-fips's source: the counter block is built by inserting
//! `[counter]_32` into `nonce || 0^32` rather than kept byte-swapped and incremented with a
//! vector add; the four blocks and their keystream are arrays walked by iterator rather than
//! four named variables; the round count is the schedule's length `N`, a const, rather than a
//! run-time field.
//!
//! The results are those of GCTR followed by GHASH on the same blocks, block for block: the
//! kernels change the order of the work, not the arithmetic. `tests/gcm_kernel_tests.rs` pins
//! them against [`super::aes::encrypt_blocks`] and [`super::ghash::mul`].

use super::ghash::{load, load_power, mul_no_reduce, reduce, store};
use super::intrinsics::V128;
use super::trace::{self, Step};
use crate::asm::aes_common::check_rounds;
use crate::asm::{Block, Element, Power};

/// GCM's nonce length here: the 96-bit IV of Algorithm 4 step 2, for which `J0 = IV || 0^31 || 1`
/// and the counter blocks are the nonce followed by a 32-bit big-endian counter.
pub(crate) const NONCE_LEN: usize = 12;

/// `nonce || 0^32`, the counter blocks with the counter left out.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn counter_base(nonce: &[u8; NONCE_LEN]) -> V128 {
    let mut block = [0u8; 16];
    let (head, _) = block.split_at_mut(NONCE_LEN);
    head.copy_from_slice(nonce);
    V128::from_bytes(&block)
}

/// Four consecutive counter blocks `base || [*counter + i]_32`, with `*counter` left past them.
/// `inc32` is the increment modulo `2^32` (Sec 6.2), so the counter wraps rather than carrying
/// into the nonce. Lane 3 is bytes 12..16 read little-endian, so the big-endian counter goes in
/// byte-swapped.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn counter_blocks(base: V128, counter: &mut u32) -> [V128; 4] {
    core::array::from_fn(|_| {
        let block = base.with_lane3_u32(counter.swap_bytes());
        *counter = counter.wrapping_add(1);
        block
    })
}

/// ADDROUNDKEY() on every block (bc-fips `aes_xor()`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn aes_xor(s: &mut [V128; 4], round_key: &Block) {
    let k = V128::from_bytes(round_key);
    for x in s.iter_mut() {
        *x = x.xor(k);
    }
}

/// One full round on every block (bc-fips `aes_enc()`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn aes_enc(s: &mut [V128; 4], round_key: &Block) {
    let k = V128::from_bytes(round_key);
    for x in s.iter_mut() {
        *x = x.aesenc(k);
    }
}

/// The last round on every block (bc-fips `aes_enc_last()`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn aes_enc_last(s: &mut [V128; 4], round_key: &Block) {
    let k = V128::from_bytes(round_key);
    for x in s.iter_mut() {
        *x = x.aesenclast(k);
    }
}

/// The keystream of four counter blocks with no fold beside it (bc-fips
/// `apply_aes_no_reduction()`).
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn keystream<const N: usize>(w: &[Block; N], mut s: [V128; 4]) -> [V128; 4] {
    let nr = N - 1;
    aes_xor(&mut s, &w[0]);
    for round_key in &w[1..nr] {
        aes_enc(&mut s, round_key);
    }
    aes_enc_last(&mut s, &w[nr]);
    s
}

/// The four `PCLMULQDQ` products of a block and a power of `H`, unreduced, with the two cross
/// terms kept apart: bc-fips's `high`, `low`, `med` and `tee`.
#[derive(Clone, Copy)]
struct Products {
    high: V128,
    low: V128,
    med: V128,
    tee: V128,
}

impl Products {
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    fn of(x: V128, h: V128) -> Products {
        Products {
            high: x.clmul::<0x11>(h),
            low: x.clmul::<0x00>(h),
            med: x.clmul::<0x01>(h),
            tee: x.clmul::<0x10>(h),
        }
    }

    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    fn xor(self, other: Products) -> Products {
        Products {
            high: self.high.xor(other.high),
            low: self.low.xor(other.low),
            med: self.med.xor(other.med),
            tee: self.tee.xor(other.tee),
        }
    }

    /// The cross terms folded into both halves: `(low, high)` of the 256-bit sum.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    fn combine(self) -> (V128, V128) {
        let tee = self.tee.xor(self.med);
        let med = tee.shr_bytes::<8>();
        let tee = tee.shl_bytes::<8>();
        (tee.xor(self.low), self.high.xor(med))
    }
}

/// `(Y ⊕ x[0])•h[0] ⊕ x[1]•h[1] ⊕ x[2]•h[2] ⊕ x[3]•h[3]` (bc-fips `gfmul_multi_reduce()`, with
/// the XOR of the running hash its caller makes first).
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn fold(acc: V128, x: &[V128; 4], h: &[V128; 4]) -> V128 {
    let (mut low, mut high) = mul_no_reduce(x[0].xor(acc), h[0]);
    for i in 1..4 {
        let (l, hh) = mul_no_reduce(x[i], h[i]);
        low = low.xor(l);
        high = high.xor(hh);
    }
    reduce(low, high)
}

/// Rounds 0 to 9 of the keystream with the products of `x` (byte-reversed, `x[0]` already
/// holding the running hash) by `h` placed between them, then the first half of
/// [`super::ghash::reduce`]'s stage 1: the common part of bc-fips `apply_aes_with_reduction()`
/// and `apply_aes_with_reduction_dec()` before they branch on the round count.
///
/// Returns `tee` (the low half, shifted and with its carries in) and `high`, `tmp7` and `tmp8`
/// (the high half shifted, and its two carries).
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn rounds_with_products<const N: usize>(
    s: &mut [V128; 4],
    w: &[Block; N],
    x: &[V128; 4],
    h: &[V128; 4],
) -> (V128, V128, V128, V128) {
    aes_xor(s, &w[0]);
    let mut p = Products::of(x[3], h[3]);
    aes_enc(s, &w[1]);
    let p2 = Products::of(x[2], h[2]);
    aes_enc(s, &w[2]);
    p = p.xor(p2);
    aes_enc(s, &w[3]);
    let p2 = Products::of(x[1], h[1]);
    aes_enc(s, &w[4]);
    p = p.xor(p2);
    aes_enc(s, &w[5]);
    let p2 = Products::of(x[0], h[0]);
    aes_enc(s, &w[6]);
    p = p.xor(p2);
    aes_enc(s, &w[7]);
    let (tee, high) = p.combine();
    aes_enc(s, &w[8]);
    let tmp6 = tee.shr32::<31>();
    let tmp7 = high.shr32::<31>();
    let tee = tee.shl32::<1>();
    let high = high.shl32::<1>();
    aes_enc(s, &w[9]);
    let tmp8 = tmp6.shr_bytes::<12>();
    let tmp7 = tmp7.shl_bytes::<4>();
    let tmp6 = tmp6.shl_bytes::<4>();
    let tee = tee.or(tmp6);
    (tee, high, tmp7, tmp8)
}

/// Stage 3 of [`super::ghash::reduce`] and the final XOR, given `tee` after stage 2 and its
/// carry `tmp7`.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn reduce_stage3(tee: V128, high: V128, tmp7: V128) -> V128 {
    let mut tmp1 = tee.shr32::<1>();
    let gh = tee.shr32::<2>();
    let t3 = tee.shr32::<7>();
    tmp1 = tmp1.xor(gh);
    tmp1 = tmp1.xor(t3);
    tmp1 = tmp1.xor(tmp7);
    high.xor(tee.xor(tmp1))
}

/// The keystream of the counter blocks `s` and the fold of the byte-reversed ciphertext `x` of
/// the group before, whose `x[0]` already holds the running hash: bc-fips
/// `apply_aes_with_reduction()`, its rounds after the tenth in its order for each round count.
/// Returns the keystream and the new hash.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn with_reduction<const N: usize>(
    w: &[Block; N],
    mut s: [V128; 4],
    x: &[V128; 4],
    h: &[V128; 4],
) -> ([V128; 4], V128) {
    let (mut tee, mut high, tmp7, tmp8) = rounds_with_products(&mut s, w, x, h);
    let acc = if N == 11 {
        aes_enc_last(&mut s, &w[10]);
        high = high.or(tmp7);
        high = high.or(tmp8);
        let mut tmp6 = tee.shl32::<31>();
        let tmp7 = tee.shl32::<30>();
        let tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.xor(tmp7);
        tmp6 = tmp6.xor(tmp8);
        let tmp7 = tmp6.shr_bytes::<4>();
        tmp6 = tmp6.shl_bytes::<12>();
        tee = tee.xor(tmp6);
        reduce_stage3(tee, high, tmp7)
    } else if N == 13 {
        aes_enc(&mut s, &w[10]);
        high = high.or(tmp7);
        high = high.or(tmp8);
        let mut tmp6 = tee.shl32::<31>();
        let tmp7 = tee.shl32::<30>();
        aes_enc(&mut s, &w[11]);
        let tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.xor(tmp7);
        tmp6 = tmp6.xor(tmp8);
        let tmp7 = tmp6.shr_bytes::<4>();
        aes_enc_last(&mut s, &w[N - 1]);
        tmp6 = tmp6.shl_bytes::<12>();
        tee = tee.xor(tmp6);
        reduce_stage3(tee, high, tmp7)
    } else {
        aes_enc(&mut s, &w[10]);
        high = high.or(tmp7);
        high = high.or(tmp8);
        let mut tmp6 = tee.shl32::<31>();
        let tmp7 = tee.shl32::<30>();
        aes_enc(&mut s, &w[11]);
        let tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.xor(tmp7);
        tmp6 = tmp6.xor(tmp8);
        let tmp7 = tmp6.shr_bytes::<4>();
        aes_enc(&mut s, &w[N - 3]);
        tmp6 = tmp6.shl_bytes::<12>();
        tee = tee.xor(tmp6);
        let mut tmp1 = tee.shr32::<1>();
        let gh = tee.shr32::<2>();
        aes_enc(&mut s, &w[N - 2]);
        let t3 = tee.shr32::<7>();
        tmp1 = tmp1.xor(gh);
        tmp1 = tmp1.xor(t3);
        tmp1 = tmp1.xor(tmp7);
        aes_enc_last(&mut s, &w[N - 1]);
        tee = tee.xor(tmp1);
        high.xor(tee)
    };
    (s, acc)
}

/// The keystream of the counter blocks `s` and the fold of this group's byte-reversed
/// ciphertext `x`, whose `x[0]` already holds the running hash: bc-fips
/// `apply_aes_with_reduction_dec()`, its rounds after the tenth in its order for each round
/// count. Returns the keystream and the new hash.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn with_reduction_dec<const N: usize>(
    w: &[Block; N],
    mut s: [V128; 4],
    x: &[V128; 4],
    h: &[V128; 4],
) -> ([V128; 4], V128) {
    let (mut tee, mut high, tmp7, tmp8) = rounds_with_products(&mut s, w, x, h);
    high = high.or(tmp7);
    high = high.or(tmp8);
    let acc = if N == 11 {
        aes_enc_last(&mut s, &w[10]);
        let mut tmp6 = tee.shl32::<31>();
        let tmp7 = tee.shl32::<30>();
        let tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.xor(tmp7);
        tmp6 = tmp6.xor(tmp8);
        let tmp7 = tmp6.shr_bytes::<4>();
        tmp6 = tmp6.shl_bytes::<12>();
        tee = tee.xor(tmp6);
        reduce_stage3(tee, high, tmp7)
    } else if N == 13 {
        aes_enc(&mut s, &w[10]);
        let mut tmp6 = tee.shl32::<31>();
        let tmp7 = tee.shl32::<30>();
        let tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.xor(tmp7);
        aes_enc(&mut s, &w[11]);
        tmp6 = tmp6.xor(tmp8);
        let tmp7 = tmp6.shr_bytes::<4>();
        tmp6 = tmp6.shl_bytes::<12>();
        tee = tee.xor(tmp6);
        aes_enc_last(&mut s, &w[N - 1]);
        reduce_stage3(tee, high, tmp7)
    } else {
        aes_enc(&mut s, &w[10]);
        let mut tmp6 = tee.shl32::<31>();
        let tmp7 = tee.shl32::<30>();
        let tmp8 = tee.shl32::<25>();
        aes_enc(&mut s, &w[11]);
        tmp6 = tmp6.xor(tmp7);
        tmp6 = tmp6.xor(tmp8);
        let tmp7 = tmp6.shr_bytes::<4>();
        tmp6 = tmp6.shl_bytes::<12>();
        aes_enc(&mut s, &w[N - 3]);
        tee = tee.xor(tmp6);
        let mut tmp1 = tee.shr32::<1>();
        let gh = tee.shr32::<2>();
        let t3 = tee.shr32::<7>();
        aes_enc(&mut s, &w[N - 2]);
        tmp1 = tmp1.xor(gh);
        tmp1 = tmp1.xor(t3);
        tmp1 = tmp1.xor(tmp7);
        tee = tee.xor(tmp1);
        aes_enc_last(&mut s, &w[N - 1]);
        high.xor(tee)
    };
    (s, acc)
}

/// The encrypting loop: bc-fips `process_buffer_enc()`'s fast path. The first group's keystream
/// has no fold beside it; each later group's carries the fold of the group before; the last
/// group is folded after the loop.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn encrypt_groups<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[V128; 4],
    y: &mut Element,
    groups: &mut [[Block; 4]],
) {
    let base = counter_base(nonce);
    let mut acc = load(y);
    let mut counter = first;
    // The byte-reversed ciphertext of the group before, still to be folded.
    let mut previous: Option<[V128; 4]> = None;
    for group in groups.iter_mut() {
        let counters = counter_blocks(base, &mut counter);
        let ks = match previous {
            Some(mut x) => {
                trace::step(Step::GcmEncryptNext);
                x[0] = x[0].xor(acc);
                let (ks, folded) = with_reduction(w, counters, &x, h);
                acc = folded;
                ks
            }
            None => {
                trace::step(Step::GcmEncryptFirst);
                keystream(w, counters)
            }
        };
        let mut reversed = [V128::zero(); 4];
        for i in 0..4 {
            let c = V128::from_bytes(&group[i]).xor(ks[i]);
            group[i] = c.to_bytes();
            reversed[i] = c.reverse_bytes();
        }
        previous = Some(reversed);
    }
    // The trailing fold of the last group.
    if let Some(x) = previous {
        acc = fold(acc, &x, h);
    }
    *y = store(acc);
}

/// The decrypting loop: bc-fips `process_buffer_dec()`'s bulk loop.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn decrypt_groups<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[V128; 4],
    y: &mut Element,
    groups: &mut [[Block; 4]],
) {
    let base = counter_base(nonce);
    let mut acc = load(y);
    let mut counter = first;
    for group in groups.iter_mut() {
        let ciphertext: [V128; 4] = core::array::from_fn(|i| V128::from_bytes(&group[i]));
        let mut x: [V128; 4] = core::array::from_fn(|i| ciphertext[i].reverse_bytes());
        x[0] = x[0].xor(acc);
        let counters = counter_blocks(base, &mut counter);
        let (ks, folded) = with_reduction_dec(w, counters, &x, h);
        acc = folded;
        for i in 0..4 {
            group[i] = ciphertext[i].xor(ks[i]).to_bytes();
        }
    }
    *y = store(acc);
}

/// `[H^4, H^3, H^2, H]` from the eight-block entry points' `[[H^8..H^5], [H^4..H]]`.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn low_powers(h: &[[Power; 4]; 2]) -> [V128; 4] {
    core::array::from_fn(|i| load_power(&h[1][i]))
}

/// GCM encryption of whole four-block groups in place, folding the ciphertext into the GHASH
/// state `y` (bc-fips `process_buffer_enc()`).
///
/// `w` is the AES-128, -192 or -256 schedule, `N` being 11, 13 or 15. The counter blocks are
/// `nonce || [first + i]_32` for `i = 0, 1, ...`, modulo `2^32`. `h` is `[H^4, H^3, H^2, H]`.
/// On return `y` is GHASH's state after every ciphertext block, in order.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn encrypt4<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[Power; 4],
    y: &mut Element,
    groups: &mut [[Block; 4]],
) {
    check_rounds::<N>();
    let hv: [V128; 4] = core::array::from_fn(|i| load_power(&h[i]));
    encrypt_groups(w, nonce, first, &hv, y, groups);
}

/// GCM decryption of whole four-block groups in place, folding the ciphertext into the GHASH
/// state `y` before it is decrypted (bc-fips `process_buffer_dec()`). The arguments are
/// [`encrypt4`]'s.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn decrypt4<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[Power; 4],
    y: &mut Element,
    groups: &mut [[Block; 4]],
) {
    check_rounds::<N>();
    let hv: [V128; 4] = core::array::from_fn(|i| load_power(&h[i]));
    decrypt_groups(w, nonce, first, &hv, y, groups);
}

/// [`encrypt4`] over whole eight-block groups, each taken as two four-block groups. `h` is
/// `[[H^8, H^7, H^6, H^5], [H^4, H^3, H^2, H]]`, of which the second half is used.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn encrypt8<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 2],
    y: &mut Element,
    groups: &mut [[Block; 8]],
) {
    check_rounds::<N>();
    // Eight is a multiple of four, so the remainder is empty.
    let (fours, _) = groups.as_flattened_mut().as_chunks_mut::<4>();
    encrypt_groups(w, nonce, first, &low_powers(h), y, fours);
}

/// [`decrypt4`] over whole eight-block groups, each taken as two four-block groups. The
/// arguments are [`encrypt8`]'s.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn decrypt8<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 2],
    y: &mut Element,
    groups: &mut [[Block; 8]],
) {
    check_rounds::<N>();
    // Eight is a multiple of four, so the remainder is empty.
    let (fours, _) = groups.as_flattened_mut().as_chunks_mut::<4>();
    decrypt_groups(w, nonce, first, &low_powers(h), y, fours);
}

/// [`encrypt4`] over whole sixteen-block groups, each taken as four four-block groups: the
/// AES-NI tier's form of the sixteen-block entry point. `h` is `[[H^16, ..., H^13], ..., [H^4,
/// H^3, H^2, H]]`, of which the last row is used.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn encrypt16<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 4],
    y: &mut Element,
    groups: &mut [[Block; 16]],
) {
    check_rounds::<N>();
    let hv: [V128; 4] = core::array::from_fn(|i| load_power(&h[3][i]));
    // Sixteen is a multiple of four, so the remainder is empty.
    let (fours, _) = groups.as_flattened_mut().as_chunks_mut::<4>();
    encrypt_groups(w, nonce, first, &hv, y, fours);
}

/// [`decrypt4`] over whole sixteen-block groups, as [`encrypt16`].
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn decrypt16<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 4],
    y: &mut Element,
    groups: &mut [[Block; 16]],
) {
    check_rounds::<N>();
    let hv: [V128; 4] = core::array::from_fn(|i| load_power(&h[3][i]));
    // Sixteen is a multiple of four, so the remainder is empty.
    let (fours, _) = groups.as_flattened_mut().as_chunks_mut::<4>();
    decrypt_groups(w, nonce, first, &hv, y, fours);
}

/// GHASH (Algorithm 2) over whole blocks with no AES beside it, for the AAD and for GMAC: groups of
/// four folded under one reduction with `H^4..H` (bc-fips `gfmul_multi_reduce()`), then the last
/// one to three blocks under one more with `H^r..H`. `h` is the key's powers, highest first, in
/// rows of four, the last `[H^4, H^3, H^2, H]`. On return `y` is GHASH's state after every block,
/// in order.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn ghash_blocks<const R: usize>(h: &[[Power; 4]; R], y: &mut Element, blocks: &[Block]) {
    const { assert!(R == 2 || R == 4, "the key holds H to H^8 or H to H^16") };
    let mut acc = load(y);
    acc = ghash_fours(&h[R - 1], acc, blocks);
    *y = store(acc);
}

/// [`ghash_blocks`]'s loop from the hash `acc`, with `h4` = `[H^4, H^3, H^2, H]`: the AES-NI
/// tier's fold, which the wider tiers finish their runs with.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
pub(super) fn ghash_fours(h4: &[Power; 4], mut acc: V128, blocks: &[Block]) -> V128 {
    let (fours, rest) = blocks.as_chunks::<4>();
    if !fours.is_empty() {
        let hv: [V128; 4] = core::array::from_fn(|i| load_power(&h4[i]));
        for four in fours {
            trace::step(Step::GhashFour);
            let x: [V128; 4] = core::array::from_fn(|i| V128::from_bytes(&four[i]).reverse_bytes());
            acc = fold(acc, &x, &hv);
        }
    }
    // The last one to three blocks under one reduction, with `H^r .. H`: the sum of their
    // unreduced products, as `fold` makes for four.
    if !rest.is_empty() {
        trace::step(Step::GhashRest);
        let first = 4 - rest.len();
        let (mut low, mut high) = (V128::zero(), V128::zero());
        for (i, (block, h)) in rest.iter().zip(&h4[first..]).enumerate() {
            let mut x = V128::from_bytes(block).reverse_bytes();
            if i == 0 {
                x = x.xor(acc);
            }
            let (l, hh) = mul_no_reduce(x, load_power(h));
            low = low.xor(l);
            high = high.xor(hh);
        }
        acc = reduce(low, high);
    }
    acc
}

/// `(Y ⊕ x[0])•h[0] ⊕ ... ⊕ x[B-1]•h[B-1]` under one reduction, for `B` of 1 to 3.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
fn fold_few<const B: usize>(acc: V128, x: &[V128; B], h: &[V128; B]) -> V128 {
    let (mut low, mut high) = (V128::zero(), V128::zero());
    for i in 0..B {
        let xi = if i == 0 { x[i].xor(acc) } else { x[i] };
        let (l, hh) = mul_no_reduce(xi, h[i]);
        low = low.xor(l);
        high = high.xor(hh);
    }
    reduce(low, high)
}

/// GCM encryption of `B` whole blocks in place, `B` being 1, 2 or 3, folding the ciphertext into
/// the GHASH state `y` under one reduction with `H^B..H`: the remainder a streaming call has
/// after its groups, so it does not leave the fused path. The counter blocks are
/// `nonce || [first + i]_32`, modulo `2^32`; `h` is `[H^4, H^3, H^2, H]`. Every tier runs this
/// form: the four lanes' keystream, of which the first `B` are used, costs the same as one.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn encrypt_tail<const N: usize, const B: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[Power; 4],
    y: &mut Element,
    blocks: &mut [Block; B],
) {
    check_rounds::<N>();
    const { assert!(B >= 1 && B <= 3, "one, two or three blocks") };
    let mut counter = first;
    let ks = keystream(w, counter_blocks(counter_base(nonce), &mut counter));
    let mut reversed = [V128::zero(); B];
    for i in 0..B {
        let c = V128::from_bytes(&blocks[i]).xor(ks[i]);
        blocks[i] = c.to_bytes();
        reversed[i] = c.reverse_bytes();
    }
    let hv: [V128; B] = core::array::from_fn(|i| load_power(&h[4 - B + i]));
    *y = store(fold_few(load(y), &reversed, &hv));
}

/// [`encrypt_tail`] for decryption: the ciphertext is folded before it is decrypted, so the
/// fold does not wait on the keystream.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn decrypt_tail<const N: usize, const B: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[Power; 4],
    y: &mut Element,
    blocks: &mut [Block; B],
) {
    check_rounds::<N>();
    const { assert!(B >= 1 && B <= 3, "one, two or three blocks") };
    let ciphertext: [V128; B] = core::array::from_fn(|i| V128::from_bytes(&blocks[i]));
    let hv: [V128; B] = core::array::from_fn(|i| load_power(&h[4 - B + i]));
    *y = store(fold_few(load(y), &ciphertext.map(|c| c.reverse_bytes()), &hv));
    let mut counter = first;
    let ks = keystream(w, counter_blocks(counter_base(nonce), &mut counter));
    for i in 0..B {
        blocks[i] = ciphertext[i].xor(ks[i]).to_bytes();
    }
}
