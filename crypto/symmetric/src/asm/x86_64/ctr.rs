//! CTR mode's keystream (NIST SP 800-38A Sec 6.5) XORed into the data, on AES-NI: a port of
//! bc-fips's `aes_ctr128_wide()` and `ctr_process_bytes()` (`native_c/intel/ctr/ctr128w.c`).
//!
//! The counter blocks are made in registers. The caller's initial block `iv` holds the nonce and
//! zeros where the counter goes; reversed, its last eight bytes are the low 64-bit lane, so
//! counter `j` is one 64-bit add (`PADDQ`) and a byte reversal away from `iv` with `[j]` in its
//! trailing bytes, big-endian. Each pass encrypts eight counter blocks and XORs them into eight
//! data blocks in place; the last pass takes four, two or one. Nothing is stored but the data.
//!
//! The caller keeps every counter below the point where the add would carry out of the counter
//! field into the nonce (SP 800-38A Appendix B's `m`-bit counter, no wrap): `first` plus the
//! number of blocks fits in the field. Within that, the results are CIPHER() of the same counter
//! blocks the step-by-step mode builds, block for block; `tests/ctr_kernel_tests.rs` pins them.
//!
//! The departures from bc-fips: the remainder is taken four, two and one blocks at a time rather
//! than by a pass for each count from seven down to one; bc-fips's carry from the low 64 bits into
//! the high (its sixteen-byte IV) is out of scope, since the caller's counter never reaches it;
//! and the blocks are a slice of whole blocks walked in fixed-length chunks.

use super::intrinsics::V128;
use super::trace::{self, Step};
use crate::asm::Block;
use crate::asm::aes_common::check_rounds;

/// `iv` with its bytes reversed: the form whose low 64-bit lane takes the counter by addition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
pub(super) fn iv_reversed(iv: &Block) -> V128 {
    V128::from_bytes(iv).reverse_bytes()
}

/// `B` keystream blocks for counters `j .. j + B` XORed into `blocks` (bc-fips
/// `aes_ctr128_wide()` for `B` blocks).
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
pub(super) fn pass<const N: usize, const B: usize>(
    w: &[Block; N],
    iv_rev: V128,
    j: u64,
    blocks: &mut [Block; B],
) {
    let nr = N - 1;
    let c0 = iv_rev.add_u64(V128::from_u64x2(j, 0));
    let k = V128::from_bytes(&w[0]);
    let mut state: [V128; B] =
        core::array::from_fn(|i| c0.add_u64(V128::from_u64x2(i as u64, 0)).reverse_bytes().xor(k));
    for round_key in w.iter().take(nr).skip(1) {
        let k = V128::from_bytes(round_key);
        for s in state.iter_mut() {
            *s = s.aesenc(k);
        }
    }
    let k = V128::from_bytes(&w[nr]);
    for (block, s) in blocks.iter_mut().zip(state) {
        *block = V128::from_bytes(block).xor(s.aesenclast(k)).to_bytes();
    }
}

/// The passes over `blocks` from counter `first` that this tier and every narrower one share:
/// eights, then a four, a two and a one. Returns nothing; `blocks` is transformed in place.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
#[inline]
pub(super) fn xor_from<const N: usize>(
    w: &[Block; N],
    iv_rev: V128,
    first: u64,
    blocks: &mut [Block],
) {
    let mut j = first;
    let (eights, rest) = blocks.as_chunks_mut::<8>();
    for eight in eights.iter_mut() {
        trace::step(Step::CtrEight);
        pass(w, iv_rev, j, eight);
        j = j.wrapping_add(8);
    }
    let (fours, rest) = rest.as_chunks_mut::<4>();
    for four in fours.iter_mut() {
        trace::step(Step::CtrFour);
        pass(w, iv_rev, j, four);
        j = j.wrapping_add(4);
    }
    let (pairs, rest) = rest.as_chunks_mut::<2>();
    for pair in pairs.iter_mut() {
        trace::step(Step::CtrPair);
        pass(w, iv_rev, j, pair);
        j = j.wrapping_add(2);
    }
    for block in rest.iter_mut() {
        trace::step(Step::CtrOne);
        pass(w, iv_rev, j, core::array::from_mut(block));
        j = j.wrapping_add(1);
    }
}

/// CTR's CIPHER() of the counter blocks `iv + first`, `iv + first + 1`, ... XORed into `blocks`
/// in place, where `iv + j` is `iv` with `[j]` added into its last eight bytes, big-endian.
///
/// `w` is the AES-128, -192 or -256 schedule, `N` being 11, 13 or 15. The caller keeps
/// `first + blocks.len()` within the counter field, so no add carries into the nonce.
///
/// # Safety
///
/// Callable only through an [`Aes`](super::Aes) proof, whose existence is the precondition.
#[target_feature(enable = "aes,pclmulqdq,sse4.1")]
pub(crate) fn ctr_xor<const N: usize>(
    w: &[Block; N],
    iv: &Block,
    first: u64,
    blocks: &mut [Block],
) {
    check_rounds::<N>();
    xor_from(w, iv_reversed(iv), first, blocks);
}
