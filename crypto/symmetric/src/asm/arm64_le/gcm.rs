//! GCM's bulk loops with the counter-mode AES and the GHASH fold in one pass (NIST SP 800-38D
//! Algorithms 3, 4 and 5), on the Crypto Extensions.
//!
//! GCM encrypts the counter blocks `inc32(J0), inc32^2(J0), ...` with the forward cipher, XORs
//! them into the data (GCTR, Algorithm 3), and folds the ciphertext into GHASH (Algorithm 2).
//! Done one after the other, each block waits on the multiply before it, and the reduction at the
//! end of each GHASH step is serial. These kernels take whole groups of blocks instead and keep
//! the two independent chains in the same loop, so the AES and `PMULL` instructions overlap in
//! the pipeline, and fold a group into GHASH under one reduction: Sec 6.4's "In effect, the GHASH
//! function calculates `X1•H^m ⊕ X2•H^(m-1) ⊕ ... ⊕ Xm•H`", taken a group at a time,
//! `Y = (Y ⊕ X1)•H^G ⊕ X2•H^(G-1) ⊕ ... ⊕ XG•H`.
//!
//! A port of bc-fips `process_buffer_enc()` and `process_buffer_dec()`
//! (`native_c/arm/gcm/gcm_neon.c`): the eight-block loops with `gfmul8()` and
//! `apply_aes8_no_reduction()`, and the four-block loops with `apply_aes_with_reduction()` and
//! `apply_aes_with_reduction_dec()`. Encryption hashes ciphertext, so each group's fold is of the
//! group before it, made while the current group's counter blocks are encrypted, and the last
//! group is folded after the loop. Decryption hashes the ciphertext it is given, so each group is
//! folded and decrypted in the same iteration.
//!
//! Two forms of the eight-block loop. In [`encrypt8`] / [`decrypt8`], and in the four-block
//! loops, the AES chain and the GHASH fold are written one after the other in the loop body and
//! the compiler schedules them. In [`encrypt8_interleaved`] / [`decrypt8_interleaved`] the
//! `PMULL` products and the reduction are written out between the AES rounds by hand
//! ([`interleaved8`]): one block's products per round, then the reduction in the order bc-fips's
//! four-block functions place it. That eight-block order is not a port of bc-fips source, whose
//! eight-block loops are not interleaved. Measured on an Apple M4, the hand-interleaved form is
//! the faster on long messages (5-10% on AES-128 and on decryption) and the slower on short ones,
//! so GCM runs it for streaming and the compiler-scheduled form for its
//! single-shot calls.
//!
//! The GHASH state and the hash-subkey powers are [`Element`]s in the form [`super::ghash`]
//! takes. A ciphertext block enters GHASH byte-reversed, the conversion that module's docs
//! describe, made in registers.
//!
//! The results are those of GCTR followed by GHASH on the same blocks, block for block: the
//! kernels change the order of the work, not the arithmetic. `tests/gcm_kernel_tests.rs` pins
//! them against [`super::aes::encrypt_blocks`] and [`super::ghash::mul`].

use super::ghash::{load, load_power, mul_no_reduce, reduce, store};
use super::intrinsics::V128;
use crate::asm::aes_common::check_rounds;
use crate::asm::{Block, Element, Power};

/// GCM's nonce length here: the 96-bit IV of Algorithm 4 step 2, for which `J0 = IV || 0^31 || 1`
/// and the counter blocks are the nonce followed by a 32-bit big-endian counter.
pub(crate) const NONCE_LEN: usize = 12;

/// The counter block `nonce || [counter]_32` (Sec 6.2's `inc32` acts on the last 32 bits).
#[target_feature(enable = "aes,neon")]
#[inline]
fn counter_block(nonce: &[u8; NONCE_LEN], counter: u32) -> V128 {
    let mut block = [0u8; 16];
    let (head, tail) = block.split_at_mut(NONCE_LEN);
    head.copy_from_slice(nonce);
    tail.copy_from_slice(&counter.to_be_bytes());
    V128::from_bytes(&block)
}

/// `G` consecutive counter blocks from `*counter`, which is left past them. `inc32` is the
/// increment modulo `2^32` (Sec 6.2), so the counter wraps rather than carrying into the nonce.
#[target_feature(enable = "aes,neon")]
#[inline]
fn counter_blocks<const G: usize>(nonce: &[u8; NONCE_LEN], counter: &mut u32) -> [V128; G] {
    core::array::from_fn(|_| {
        let block = counter_block(nonce, *counter);
        *counter = counter.wrapping_add(1);
        block
    })
}

/// CIPHER() (FIPS 197 Algorithm 1) on `G` counter blocks, with the round structure of
/// [`super::aes::encrypt_blocks`]: `AESE` is ADDROUNDKEY() followed by SUBBYTES() and SHIFTROWS(),
/// so the rounds are `aese` then `aesmc` with the next round key, and the last is a plain XOR.
#[target_feature(enable = "aes,neon")]
#[inline]
fn keystream<const N: usize, const G: usize>(w: &[Block; N], mut state: [V128; G]) -> [V128; G] {
    let nr = N - 1;
    let k = V128::from_bytes(&w[0]);
    for s in state.iter_mut() {
        *s = s.aese(k);
    }
    for round_key in w.iter().take(nr).skip(1) {
        let k = V128::from_bytes(round_key);
        for s in state.iter_mut() {
            *s = s.aesmc().aese(k);
        }
    }
    let k = V128::from_bytes(&w[nr]);
    for s in state.iter_mut() {
        *s = s.eor(k);
    }
    state
}

/// A block as GHASH takes it: the sixteen bytes reversed (bc-fips `swap_endian()`).
#[target_feature(enable = "aes,neon")]
#[inline]
fn reversed(block: V128) -> V128 {
    let r = block.rev64();
    r.ext::<8>(r)
}

/// `x[0]•h[0] ⊕ ... ⊕ x[G-1]•h[G-1]` under one reduction: bc-fips `gfmul8()`, and
/// `gfmul_multi_reduce()` at four.
#[target_feature(enable = "aes,neon")]
#[inline]
fn mul_sum<const G: usize>(x: &[V128; G], h: &[V128; G]) -> V128 {
    let (mut low, mut high) = (V128::zero(), V128::zero());
    for (xi, hi) in x.iter().zip(h) {
        let (l, hh) = mul_no_reduce(*xi, *hi);
        low = low.eor(l);
        high = high.eor(hh);
    }
    reduce(low, high)
}

/// Folds one group of byte-reversed ciphertext blocks into the hash `acc`.
#[target_feature(enable = "aes,neon")]
#[inline]
fn fold<const G: usize>(acc: V128, mut x: [V128; G], h: &[V128; G]) -> V128 {
    x[0] = x[0].eor(acc);
    mul_sum(&x, h)
}

/// The encrypting loop over `G`-block groups. See the module docs.
#[target_feature(enable = "aes,neon")]
#[inline]
fn encrypt_groups<const N: usize, const G: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[V128; G],
    y: &mut Element,
    groups: &mut [[Block; G]],
) {
    let mut acc = load(y);
    let mut counter = first;
    // The byte-reversed ciphertext of the group before, still to be folded.
    let mut previous: Option<[V128; G]> = None;
    for group in groups.iter_mut() {
        if let Some(x) = previous {
            acc = fold(acc, x, h);
        }
        let ks = keystream(w, counter_blocks::<G>(nonce, &mut counter));
        let mut ciphertext = [V128::zero(); G];
        for ((c, block), k) in ciphertext.iter_mut().zip(group.iter_mut()).zip(ks) {
            *c = V128::from_bytes(block).eor(k);
            *block = c.to_bytes();
        }
        previous = Some(core::array::from_fn(|i| reversed(ciphertext[i])));
    }
    // The trailing fold of the last group.
    if let Some(x) = previous {
        acc = fold(acc, x, h);
    }
    *y = store(acc);
}

/// The decrypting loop over `G`-block groups. See the module docs.
#[target_feature(enable = "aes,neon")]
#[inline]
fn decrypt_groups<const N: usize, const G: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[V128; G],
    y: &mut Element,
    groups: &mut [[Block; G]],
) {
    let mut acc = load(y);
    let mut counter = first;
    for group in groups.iter_mut() {
        let ciphertext: [V128; G] = core::array::from_fn(|i| V128::from_bytes(&group[i]));
        acc = fold(acc, core::array::from_fn(|i| reversed(ciphertext[i])), h);
        let ks = keystream(w, counter_blocks::<G>(nonce, &mut counter));
        for ((block, c), k) in group.iter_mut().zip(ciphertext).zip(ks) {
            *block = c.eor(k).to_bytes();
        }
    }
    *y = store(acc);
}

/// One full AES round on every block: `AESE` with the round key, then `AESMC` (bc-fips
/// `aes_enc()`).
#[target_feature(enable = "aes,neon")]
#[inline]
fn aes_round<const G: usize>(state: &mut [V128; G], round_key: &Block) {
    let k = V128::from_bytes(round_key);
    for s in state.iter_mut() {
        *s = s.aese(k).aesmc();
    }
}

/// The last round's `AESE`, with no `AESMC` (bc-fips `aes_enc_last()`).
#[target_feature(enable = "aes,neon")]
#[inline]
fn aes_last<const G: usize>(state: &mut [V128; G], round_key: &Block) {
    let k = V128::from_bytes(round_key);
    for s in state.iter_mut() {
        *s = s.aese(k);
    }
}

/// The final ADDROUNDKEY() (bc-fips `aes_xor()`).
#[target_feature(enable = "aes,neon")]
#[inline]
fn aes_xor<const G: usize>(state: &mut [V128; G], round_key: &Block) {
    let k = V128::from_bytes(round_key);
    for s in state.iter_mut() {
        *s = s.eor(k);
    }
}

/// The four `PMULL` products of a block and a power of `H`, unreduced, with the two cross terms
/// kept apart: bc-fips's `high`, `low`, `med` and `tee`. Summed over a group, then combined
/// once by [`Products::combine`].
#[derive(Clone, Copy)]
struct Products {
    high: V128,
    low: V128,
    med: V128,
    tee: V128,
}

impl Products {
    #[target_feature(enable = "aes,neon")]
    #[inline]
    fn of(x: V128, h: V128) -> Products {
        Products { high: x.pmull_hh(h), low: x.pmull_ll(h), med: x.pmull_hl(h), tee: x.pmull_lh(h) }
    }

    #[target_feature(enable = "aes,neon")]
    #[inline]
    fn eor(self, other: Products) -> Products {
        Products {
            high: self.high.eor(other.high),
            low: self.low.eor(other.low),
            med: self.med.eor(other.med),
            tee: self.tee.eor(other.tee),
        }
    }

    /// The cross terms folded into both halves: `(low, high)`, as [`mul_no_reduce`] returns.
    #[target_feature(enable = "aes,neon")]
    #[inline]
    fn combine(self) -> (V128, V128) {
        let zero = V128::zero();
        let tee = self.tee.eor(self.med);
        let med = zero.ext::<8>(tee);
        let tee = tee.ext::<8>(zero);
        (self.low.eor(med), self.high.eor(tee))
    }
}

/// The values [`super::ghash::reduce`] carries out of its first stage, part done: `low` shifted
/// and its carries in, `high` shifted, and `high`'s two carries not yet ORed in.
struct Reducing {
    tee: V128,
    high: V128,
    tmp7: V128,
    tmp8: V128,
}

/// The start of [`super::ghash::reduce`]'s stage 1, to the point bc-fips reaches before it
/// branches on the round count.
#[target_feature(enable = "aes,neon")]
#[inline]
fn reduce_start(low: V128, high: V128) -> Reducing {
    let zero = V128::zero();
    let tmp6 = low.shr32::<31>();
    let tmp7 = high.shr32::<31>();
    let tee = low.shl32::<1>();
    let high = high.shl32::<1>();
    let tmp8 = tmp6.ext::<12>(zero);
    let tmp7 = zero.ext::<12>(tmp7);
    let tmp6 = zero.ext::<12>(tmp6);
    let tee = tee.orr(tmp6);
    Reducing { tee, high, tmp7, tmp8 }
}

/// The last AES rounds with the rest of the reduction placed between them, in bc-fips
/// `apply_aes_with_reduction()`'s order for each round count. Returns the reduced hash.
#[target_feature(enable = "aes,neon")]
#[inline]
fn finish_enc<const N: usize, const G: usize>(
    s: &mut [V128; G],
    w: &[Block; N],
    r: Reducing,
) -> V128 {
    let zero = V128::zero();
    let Reducing { mut tee, mut high, mut tmp7, mut tmp8 } = r;
    if N == 11 {
        aes_last(s, &w[9]);
        high = high.orr(tmp7);
        high = high.orr(tmp8);
        let mut tmp6 = tee.shl32::<31>();
        tmp7 = tee.shl32::<30>();
        tmp8 = tee.shl32::<25>();
        aes_xor(s, &w[10]);
        tmp6 = tmp6.eor(tmp7);
        tmp6 = tmp6.eor(tmp8);
        tmp7 = tmp6.ext::<4>(zero);
        tmp6 = zero.ext::<4>(tmp6);
        tee = tee.eor(tmp6);
        let mut tmp1 = tee.shr32::<1>();
        let gh = tee.shr32::<2>();
        let t3 = tee.shr32::<7>();
        tmp1 = tmp1.eor(gh);
        tmp1 = tmp1.eor(t3);
        tmp1 = tmp1.eor(tmp7);
        tee = tee.eor(tmp1);
        high.eor(tee)
    } else if N == 13 {
        high = high.orr(tmp7);
        high = high.orr(tmp8);
        aes_round(s, &w[9]);
        let mut tmp6 = tee.shl32::<31>();
        tmp7 = tee.shl32::<30>();
        tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.eor(tmp7);
        aes_round(s, &w[10]);
        tmp6 = tmp6.eor(tmp8);
        tmp7 = tmp6.ext::<4>(zero);
        tmp6 = zero.ext::<4>(tmp6);
        tee = tee.eor(tmp6);
        aes_last(s, &w[N - 2]);
        let mut tmp1 = tee.shr32::<1>();
        let gh = tee.shr32::<2>();
        let t3 = tee.shr32::<7>();
        tmp1 = tmp1.eor(gh);
        aes_xor(s, &w[N - 1]);
        tmp1 = tmp1.eor(t3);
        tmp1 = tmp1.eor(tmp7);
        tee = tee.eor(tmp1);
        high.eor(tee)
    } else {
        aes_round(s, &w[9]);
        high = high.orr(tmp7);
        high = high.orr(tmp8);
        let mut tmp6 = tee.shl32::<31>();
        tmp7 = tee.shl32::<30>();
        aes_round(s, &w[10]);
        tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.eor(tmp7);
        tmp6 = tmp6.eor(tmp8);
        tmp7 = tmp6.ext::<4>(zero);
        aes_round(s, &w[N - 4]);
        tmp6 = zero.ext::<4>(tmp6);
        tee = tee.eor(tmp6);
        let mut tmp1 = tee.shr32::<1>();
        let gh = tee.shr32::<2>();
        aes_round(s, &w[N - 3]);
        let t3 = tee.shr32::<7>();
        tmp1 = tmp1.eor(gh);
        tmp1 = tmp1.eor(t3);
        tmp1 = tmp1.eor(tmp7);
        aes_last(s, &w[N - 2]);
        tee = tee.eor(tmp1);
        let result = high.eor(tee);
        aes_xor(s, &w[N - 1]);
        result
    }
}

/// [`finish_enc`] in bc-fips `apply_aes_with_reduction_dec()`'s order.
#[target_feature(enable = "aes,neon")]
#[inline]
fn finish_dec<const N: usize, const G: usize>(
    s: &mut [V128; G],
    w: &[Block; N],
    r: Reducing,
) -> V128 {
    let zero = V128::zero();
    let Reducing { mut tee, mut high, mut tmp7, mut tmp8 } = r;
    high = high.orr(tmp7);
    high = high.orr(tmp8);
    if N == 11 {
        aes_last(s, &w[9]);
        let mut tmp6 = tee.shl32::<31>();
        tmp7 = tee.shl32::<30>();
        tmp8 = tee.shl32::<25>();
        aes_xor(s, &w[10]);
        tmp6 = tmp6.eor(tmp7);
        tmp6 = tmp6.eor(tmp8);
        tmp7 = tmp6.ext::<4>(zero);
        tmp6 = zero.ext::<4>(tmp6);
        tee = tee.eor(tmp6);
        let mut tmp1 = tee.shr32::<1>();
        let gh = tee.shr32::<2>();
        let t3 = tee.shr32::<7>();
        tmp1 = tmp1.eor(gh);
        tmp1 = tmp1.eor(t3);
        tmp1 = tmp1.eor(tmp7);
        tee = tee.eor(tmp1);
        high.eor(tee)
    } else if N == 13 {
        aes_round(s, &w[9]);
        let mut tmp6 = tee.shl32::<31>();
        tmp7 = tee.shl32::<30>();
        tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.eor(tmp7);
        aes_round(s, &w[10]);
        tmp6 = tmp6.eor(tmp8);
        tmp7 = tmp6.ext::<4>(zero);
        tmp6 = zero.ext::<4>(tmp6);
        tee = tee.eor(tmp6);
        aes_last(s, &w[N - 2]);
        let mut tmp1 = tee.shr32::<1>();
        let gh = tee.shr32::<2>();
        let t3 = tee.shr32::<7>();
        tmp1 = tmp1.eor(gh);
        aes_xor(s, &w[N - 1]);
        tmp1 = tmp1.eor(t3);
        tmp1 = tmp1.eor(tmp7);
        tee = tee.eor(tmp1);
        high.eor(tee)
    } else {
        aes_round(s, &w[9]);
        let mut tmp6 = tee.shl32::<31>();
        tmp7 = tee.shl32::<30>();
        tmp8 = tee.shl32::<25>();
        tmp6 = tmp6.eor(tmp7);
        aes_round(s, &w[10]);
        tmp6 = tmp6.eor(tmp8);
        tmp7 = tmp6.ext::<4>(zero);
        tmp6 = zero.ext::<4>(tmp6);
        tee = tee.eor(tmp6);
        aes_round(s, &w[N - 4]);
        let mut tmp1 = tee.shr32::<1>();
        let gh = tee.shr32::<2>();
        let t3 = tee.shr32::<7>();
        tmp1 = tmp1.eor(gh);
        aes_round(s, &w[N - 3]);
        tmp1 = tmp1.eor(t3);
        tmp1 = tmp1.eor(tmp7);
        tee = tee.eor(tmp1);
        let result = high.eor(tee);
        aes_last(s, &w[N - 2]);
        aes_xor(s, &w[N - 1]);
        result
    }
}

/// The keystream of eight counter blocks `s` and the fold of eight ciphertext blocks `c` into
/// `acc`, with the `PMULL` products written out between the AES rounds: one block's products
/// after each of the first eight rounds, the cross terms combined and the reduction started
/// after the ninth, and the rest of the reduction placed between the last rounds in the order
/// bc-fips `apply_aes_with_reduction()` (`DEC`: `apply_aes_with_reduction_dec()`) has it for
/// each round count. bc-fips does not interleave its eight-block loops (`gfmul8()`, then
/// `apply_aes8_no_reduction()`): this order is not a port of its source, but its four-block
/// pattern carried over to eight. Returns the keystream and the new hash.
#[target_feature(enable = "aes,neon")]
#[inline]
fn interleaved8<const N: usize, const DEC: bool>(
    w: &[Block; N],
    mut s: [V128; 8],
    c: [V128; 8],
    acc: V128,
    h: &[V128; 8],
) -> ([V128; 8], V128) {
    aes_round(&mut s, &w[0]);
    let mut p = Products::of(reversed(c[7]), h[7]);
    for i in 1..7 {
        aes_round(&mut s, &w[i]);
        p = p.eor(Products::of(reversed(c[7 - i]), h[7 - i]));
    }
    aes_round(&mut s, &w[7]);
    p = p.eor(Products::of(acc.eor(reversed(c[0])), h[0]));
    aes_round(&mut s, &w[8]);
    let (low, high) = p.combine();
    let r = reduce_start(low, high);
    let acc = if DEC { finish_dec(&mut s, w, r) } else { finish_enc(&mut s, w, r) };
    (s, acc)
}

/// [`encrypt_groups`] on eight-block groups with each group's AES and the previous group's fold
/// in one [`interleaved8`] call.
#[target_feature(enable = "aes,neon")]
#[inline]
fn encrypt_groups_interleaved<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[V128; 8],
    y: &mut Element,
    groups: &mut [[Block; 8]],
) {
    let mut acc = load(y);
    let mut counter = first;
    // The ciphertext of the group before, still to be folded.
    let mut previous: Option<[V128; 8]> = None;
    for group in groups.iter_mut() {
        let counters = counter_blocks::<8>(nonce, &mut counter);
        let ks = match previous {
            Some(c) => {
                let (ks, folded) = interleaved8::<N, false>(w, counters, c, acc, h);
                acc = folded;
                ks
            }
            None => keystream(w, counters),
        };
        let mut ciphertext = [V128::zero(); 8];
        for ((c, block), k) in ciphertext.iter_mut().zip(group.iter_mut()).zip(ks) {
            *c = V128::from_bytes(block).eor(k);
            *block = c.to_bytes();
        }
        previous = Some(ciphertext);
    }
    // The trailing fold of the last group.
    if let Some(c) = previous {
        acc = fold(acc, core::array::from_fn(|i| reversed(c[i])), h);
    }
    *y = store(acc);
}

/// [`decrypt_groups`] on eight-block groups with each group's AES and fold in one
/// [`interleaved8`] call.
#[target_feature(enable = "aes,neon")]
#[inline]
fn decrypt_groups_interleaved<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[V128; 8],
    y: &mut Element,
    groups: &mut [[Block; 8]],
) {
    let mut acc = load(y);
    let mut counter = first;
    for group in groups.iter_mut() {
        let ciphertext: [V128; 8] = core::array::from_fn(|i| V128::from_bytes(&group[i]));
        let counters = counter_blocks::<8>(nonce, &mut counter);
        let (ks, folded) = interleaved8::<N, true>(w, counters, ciphertext, acc, h);
        acc = folded;
        for ((block, c), k) in group.iter_mut().zip(ciphertext).zip(ks) {
            *block = c.eor(k).to_bytes();
        }
    }
    *y = store(acc);
}

/// GCM encryption of whole eight-block groups in place, folding the ciphertext into the GHASH
/// state `y` (bc-fips `process_buffer_enc()`'s eight-block loop).
///
/// `w` is the AES-128, -192 or -256 schedule, `N` being 11, 13 or 15. The counter blocks are
/// `nonce || [first + i]_32` for `i = 0, 1, ...`, modulo `2^32`. `h` is `[[H^8, H^7, H^6, H^5],
/// [H^4, H^3, H^2, H]]`. On return `y` is GHASH's state after every ciphertext block, in order.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
pub(crate) fn encrypt8<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 2],
    y: &mut Element,
    groups: &mut [[Block; 8]],
) {
    check_rounds::<N>();
    let hv: [V128; 8] = core::array::from_fn(|i| load_power(&h[i / 4][i % 4]));
    encrypt_groups(w, nonce, first, &hv, y, groups);
}

/// [`encrypt8`] on four-block groups (bc-fips `process_buffer_enc()`'s four-block loop). `h` is
/// `[H^4, H^3, H^2, H]`.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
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

/// GCM decryption of whole eight-block groups in place, folding the ciphertext into the GHASH
/// state `y` before it is decrypted (bc-fips `process_buffer_dec()`'s eight-block loop). The
/// arguments are [`encrypt8`]'s.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
pub(crate) fn decrypt8<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 2],
    y: &mut Element,
    groups: &mut [[Block; 8]],
) {
    check_rounds::<N>();
    let hv: [V128; 8] = core::array::from_fn(|i| load_power(&h[i / 4][i % 4]));
    decrypt_groups(w, nonce, first, &hv, y, groups);
}

/// [`decrypt8`] on four-block groups (bc-fips `apply_aes_with_reduction_dec()`). `h` is
/// `[H^4, H^3, H^2, H]`.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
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

/// [`encrypt8`] with each group's AES rounds and the `PMULL` fold of the group before
/// interleaved by hand ([`interleaved8`]). The arguments and the result are [`encrypt8`]'s.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
pub(crate) fn encrypt8_interleaved<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 2],
    y: &mut Element,
    groups: &mut [[Block; 8]],
) {
    check_rounds::<N>();
    let hv: [V128; 8] = core::array::from_fn(|i| load_power(&h[i / 4][i % 4]));
    encrypt_groups_interleaved(w, nonce, first, &hv, y, groups);
}

/// [`decrypt8`] with each group's AES rounds and its `PMULL` fold interleaved by hand
/// ([`interleaved8`]). The arguments and the result are [`decrypt8`]'s.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
pub(crate) fn decrypt8_interleaved<const N: usize>(
    w: &[Block; N],
    nonce: &[u8; NONCE_LEN],
    first: u32,
    h: &[[Power; 4]; 2],
    y: &mut Element,
    groups: &mut [[Block; 8]],
) {
    check_rounds::<N>();
    let hv: [V128; 8] = core::array::from_fn(|i| load_power(&h[i / 4][i % 4]));
    decrypt_groups_interleaved(w, nonce, first, &hv, y, groups);
}

/// GHASH (Algorithm 2) over whole blocks with no AES beside it, for the AAD and for GMAC: groups of
/// eight folded under one reduction with `H^8..H` (bc-fips `gfmul8()`), then a group of four with
/// `H^4..H`, then the last one to three blocks under one more with `H^r..H`. `h` is the key's
/// powers, highest first, in rows of four; the last two rows are `[[H^8, ..., H^5], [H^4, ...,
/// H]]`. On return `y` is GHASH's state after every block, in order.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
pub(crate) fn ghash_blocks<const R: usize>(h: &[[Power; 4]; R], y: &mut Element, blocks: &[Block]) {
    const { assert!(R == 2 || R == 4, "the key holds H to H^8 or H to H^16") };
    let mut acc = load(y);
    // The powers are loaded only for the groups that run: a short input, such as the last block
    // and the length block, takes the few it needs.
    let (eights, rest) = blocks.as_chunks::<8>();
    if !eights.is_empty() {
        let h8: [V128; 8] = core::array::from_fn(|i| load_power(&h[R - 2 + i / 4][i % 4]));
        for eight in eights {
            acc = fold(acc, core::array::from_fn(|i| reversed(V128::from_bytes(&eight[i]))), &h8);
        }
    }
    let (fours, rest) = rest.as_chunks::<4>();
    let h4 = &h[R - 1];
    for four in fours {
        let hv: [V128; 4] = core::array::from_fn(|i| load_power(&h4[i]));
        acc = fold(acc, core::array::from_fn(|i| reversed(V128::from_bytes(&four[i]))), &hv);
    }
    // The last one to three blocks under one reduction, with `H^r .. H`.
    match rest {
        [] => {}
        [a] => acc = fold(acc, [reversed(V128::from_bytes(a))], &[load_power(&h4[3])]),
        [a, b] => {
            let x = [a, b].map(|v| reversed(V128::from_bytes(v)));
            acc = fold(acc, x, &[load_power(&h4[2]), load_power(&h4[3])]);
        }
        [a, b, c, ..] => {
            let x = [a, b, c].map(|v| reversed(V128::from_bytes(v)));
            acc = fold(acc, x, &[load_power(&h4[1]), load_power(&h4[2]), load_power(&h4[3])]);
        }
    }
    *y = store(acc);
}

/// GCM encryption of `B` whole blocks in place, `B` being 1, 2 or 3, folding the ciphertext into
/// the GHASH state `y` under one reduction with `H^B..H`: the remainder a streaming call has
/// after its groups, so it does not leave the fused path. The counter blocks are
/// `nonce || [first + i]_32`, modulo `2^32`; `h` is `[H^4, H^3, H^2, H]`.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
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
    let ks = keystream(w, counter_blocks::<B>(nonce, &mut counter));
    let mut ciphertext = [V128::zero(); B];
    for ((c, block), k) in ciphertext.iter_mut().zip(blocks.iter_mut()).zip(ks) {
        *c = V128::from_bytes(block).eor(k);
        *block = c.to_bytes();
    }
    let hv: [V128; B] = core::array::from_fn(|i| load_power(&h[4 - B + i]));
    *y = store(fold(load(y), ciphertext.map(|c| reversed(c)), &hv));
}

/// [`encrypt_tail`] for decryption: the ciphertext is folded before it is decrypted, so the
/// fold does not wait on the keystream.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,neon")]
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
    *y = store(fold(load(y), ciphertext.map(|c| reversed(c)), &hv));
    let mut counter = first;
    let ks = keystream(w, counter_blocks::<B>(nonce, &mut counter));
    for ((block, c), k) in blocks.iter_mut().zip(ciphertext).zip(ks) {
        *block = c.eor(k).to_bytes();
    }
}
