//! CTR mode's keystream (NIST SP 800-38A Sec 6.5) XORed into the data, on the Crypto Extensions:
//! the counter-in-register design of bc-fips's Intel `aes_ctr128_wide()` (`native_c/intel/ctr/
//! ctr128w.c`), eight blocks to a pass, as `super::gcm`'s eight-block loops are.
//!
//! The caller's initial block `iv` holds the nonce and zeros where the counter goes; reversed, its
//! last eight bytes are the low 64-bit lane, so counter `j` is one 64-bit add and a byte reversal
//! away from `iv` with `[j]` in its trailing bytes, big-endian. Each pass encrypts the counter
//! blocks and XORs them into the data blocks in place; the remainder goes four, two and one at a
//! time. The caller keeps every counter inside the counter field, so no add carries into the
//! nonce. `tests/ctr_kernel_tests.rs` pins the results against CIPHER() of the same counter
//! blocks.

use super::intrinsics::V128;
use crate::asm::Block;
use crate::asm::aes_common::check_rounds;

/// A block's sixteen bytes reversed (bc-fips's `SWAP_ENDIAN_128` shuffle).
#[target_feature(enable = "aes,neon")]
#[inline]
fn reversed(v: V128) -> V128 {
    let r = v.rev64();
    r.ext::<8>(r)
}

/// `B` keystream blocks for counters `j .. j + B` XORed into `blocks`, with the round structure
/// of [`super::aes::encrypt_blocks`].
#[target_feature(enable = "aes,neon")]
#[inline]
fn pass<const N: usize, const B: usize>(
    w: &[Block; N],
    iv_rev: V128,
    j: u64,
    blocks: &mut [Block; B],
) {
    let nr = N - 1;
    let c0 = iv_rev.add_u64(V128::from_u64x2(j, 0));
    let k = V128::from_bytes(&w[0]);
    let mut state: [V128; B] =
        core::array::from_fn(|i| reversed(c0.add_u64(V128::from_u64x2(i as u64, 0))).aese(k));
    for round_key in w.iter().take(nr).skip(1) {
        let k = V128::from_bytes(round_key);
        for s in state.iter_mut() {
            *s = s.aesmc().aese(k);
        }
    }
    let k = V128::from_bytes(&w[nr]);
    for (block, s) in blocks.iter_mut().zip(state) {
        *block = V128::from_bytes(block).eor(s.eor(k)).to_bytes();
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
#[target_feature(enable = "aes,neon")]
pub(crate) fn ctr_xor<const N: usize>(
    w: &[Block; N],
    iv: &Block,
    first: u64,
    blocks: &mut [Block],
) {
    check_rounds::<N>();
    let iv_rev = reversed(V128::from_bytes(iv));
    let mut j = first;
    let (eights, rest) = blocks.as_chunks_mut::<8>();
    for eight in eights.iter_mut() {
        pass(w, iv_rev, j, eight);
        j = j.wrapping_add(8);
    }
    let (fours, rest) = rest.as_chunks_mut::<4>();
    for four in fours.iter_mut() {
        pass(w, iv_rev, j, four);
        j = j.wrapping_add(4);
    }
    let (pairs, rest) = rest.as_chunks_mut::<2>();
    for pair in pairs.iter_mut() {
        pass(w, iv_rev, j, pair);
        j = j.wrapping_add(2);
    }
    for block in rest.iter_mut() {
        pass(w, iv_rev, j, core::array::from_mut(block));
        j = j.wrapping_add(1);
    }
}
