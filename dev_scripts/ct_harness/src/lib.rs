//! One function per straight-line constant-time helper of `bouncycastle_utils::ct`
//! (`Condition`'s constructors, operators and consumers; not the helpers that loop over a
//! list, a slice or an array) and per function of `nat`, each out of
//! line so that it lands in the assembly as one symbol, for `../check_ct_asm.sh` to build for
//! the Cortex-M0 and RISC-V 32 targets and check for a branch. Every argument comes through
//! a reference, so that the optimiser knows nothing of it. The `plain_` functions are the
//! controls: the same identities written in one piece, which the compiler turns back into
//! comparisons and those targets into branches, so that a check that matches nothing is
//! noticed.
#![no_std]
#![forbid(unsafe_code)]

use bouncycastle_utils::ct::Condition;
use bouncycastle_utils::nat;

// ---- Condition<u32> ----------------------------------------------------------------------

#[inline(never)]
pub fn ct_is_zero_u32(a: &u32, x: &u32, y: &u32) -> u32 {
    Condition::<u32>::is_zero(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_not_zero_u32(a: &u32, x: &u32, y: &u32) -> u32 {
    Condition::<u32>::is_not_zero(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_equal_u32(a: &u32, b: &u32, x: &u32, y: &u32) -> u32 {
    Condition::<u32>::is_equal(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_from_lsb_u32(a: &u32, x: &u32, y: &u32) -> u32 {
    Condition::<u32>::from_lsb(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_combined_u32(a: &u32, b: &u32, x: &u32, y: &u32) -> u32 {
    let mask = (Condition::<u32>::is_zero(*a) & !Condition::<u32>::from_lsb(*b))
        | Condition::<u32>::is_equal(*a, *b);
    mask.select(*x, *y)
}

#[inline(never)]
pub fn ct_from_bool_u32(a: &bool, x: &u32, y: &u32) -> u32 {
    Condition::<u32>::from_bool(*a).select(*x, *y)
}

/// The index is public, and a constant here as it is where a scalar's bits are walked.
#[inline(never)]
pub fn ct_is_bit_set_u32(a: &u32, x: &u32, y: &u32) -> u32 {
    Condition::<u32>::is_bit_set(*a, 5).select(*x, *y)
}

#[inline(never)]
pub fn ct_xor_u32(a: &u32, b: &u32, x: &u32, y: &u32) -> u32 {
    (Condition::<u32>::is_zero(*a) ^ Condition::<u32>::from_lsb(*b)).select(*x, *y)
}

#[inline(never)]
pub fn ct_assign_ops_u32(a: &u32, b: &u32, x: &u32, y: &u32) -> u32 {
    let mut mask = Condition::<u32>::is_zero(*a);
    mask &= Condition::<u32>::from_lsb(*b);
    mask |= Condition::<u32>::is_equal(*a, *b);
    mask ^= Condition::<u32>::is_not_zero(*b);
    mask.select(*x, *y)
}

/// The `bool` is the caller's to branch on; making it must not branch.
#[inline(never)]
pub fn ct_to_bool_u32(a: &u32) -> bool {
    Condition::<u32>::is_zero(*a).to_bool()
}

#[inline(never)]
pub fn ct_mov_u32(a: &u32, src: &u32, dst: &mut u32) {
    Condition::<u32>::is_zero(*a).mov(*src, dst);
}

#[inline(never)]
pub fn ct_swap_u32(a: &u32, x: &mut u32, y: &mut u32) {
    (*x, *y) = Condition::<u32>::is_zero(*a).swap(*x, *y);
}

/// A table lookup at a secret index, as the curves' scalar multiplications do it, written
/// out so that the body has no loop counter to branch on.
#[inline(never)]
pub fn ct_lookup_u32(table: &[u32; 4], index: &u32) -> u32 {
    let mut out = 0;
    Condition::<u32>::is_equal(0, *index).mov(table[0], &mut out);
    Condition::<u32>::is_equal(1, *index).mov(table[1], &mut out);
    Condition::<u32>::is_equal(2, *index).mov(table[2], &mut out);
    Condition::<u32>::is_equal(3, *index).mov(table[3], &mut out);
    out
}

// ---- Condition<u64> ----------------------------------------------------------------------

#[inline(never)]
pub fn ct_is_zero_u64(a: &u64, x: &u64, y: &u64) -> u64 {
    Condition::<u64>::is_zero(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_not_zero_u64(a: &u64, x: &u64, y: &u64) -> u64 {
    Condition::<u64>::is_not_zero(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_equal_u64(a: &u64, b: &u64, x: &u64, y: &u64) -> u64 {
    Condition::<u64>::is_equal(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_from_lsb_u64(a: &u64, x: &u64, y: &u64) -> u64 {
    Condition::<u64>::from_lsb(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_combined_u64(a: &u64, b: &u64, x: &u64, y: &u64) -> u64 {
    let mask = (Condition::<u64>::is_zero(*a) & !Condition::<u64>::from_lsb(*b))
        | Condition::<u64>::is_equal(*a, *b);
    mask.select(*x, *y)
}

#[inline(never)]
pub fn ct_from_bool_u64(a: &bool, x: &u64, y: &u64) -> u64 {
    Condition::<u64>::from_bool(*a).select(*x, *y)
}

/// The index is public, and a constant here as it is where a scalar's bits are walked.
#[inline(never)]
pub fn ct_is_bit_set_u64(a: &u64, x: &u64, y: &u64) -> u64 {
    Condition::<u64>::is_bit_set(*a, 5).select(*x, *y)
}

#[inline(never)]
pub fn ct_xor_u64(a: &u64, b: &u64, x: &u64, y: &u64) -> u64 {
    (Condition::<u64>::is_zero(*a) ^ Condition::<u64>::from_lsb(*b)).select(*x, *y)
}

#[inline(never)]
pub fn ct_assign_ops_u64(a: &u64, b: &u64, x: &u64, y: &u64) -> u64 {
    let mut mask = Condition::<u64>::is_zero(*a);
    mask &= Condition::<u64>::from_lsb(*b);
    mask |= Condition::<u64>::is_equal(*a, *b);
    mask ^= Condition::<u64>::is_not_zero(*b);
    mask.select(*x, *y)
}

/// The `bool` is the caller's to branch on; making it must not branch.
#[inline(never)]
pub fn ct_to_bool_u64(a: &u64) -> bool {
    Condition::<u64>::is_zero(*a).to_bool()
}

#[inline(never)]
pub fn ct_mov_u64(a: &u64, src: &u64, dst: &mut u64) {
    Condition::<u64>::is_zero(*a).mov(*src, dst);
}

#[inline(never)]
pub fn ct_swap_u64(a: &u64, x: &mut u64, y: &mut u64) {
    (*x, *y) = Condition::<u64>::is_zero(*a).swap(*x, *y);
}

/// A table lookup at a secret index, as the curves' scalar multiplications do it, written
/// out so that the body has no loop counter to branch on.
#[inline(never)]
pub fn ct_lookup_u64(table: &[u64; 4], index: &u64) -> u64 {
    let mut out = 0;
    Condition::<u64>::is_equal(0, *index).mov(table[0], &mut out);
    Condition::<u64>::is_equal(1, *index).mov(table[1], &mut out);
    Condition::<u64>::is_equal(2, *index).mov(table[2], &mut out);
    Condition::<u64>::is_equal(3, *index).mov(table[3], &mut out);
    out
}

// ---- Condition<i32> ----------------------------------------------------------------------

#[inline(never)]
pub fn ct_is_zero_i32(a: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_zero(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_not_zero_i32(a: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_not_zero(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_equal_i32(a: &i32, b: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_equal(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_from_lsb_i32(a: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::from_lsb(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_combined_i32(a: &i32, b: &i32, x: &i32, y: &i32) -> i32 {
    let mask = (Condition::<i32>::is_zero(*a) & !Condition::<i32>::from_lsb(*b))
        | Condition::<i32>::is_equal(*a, *b);
    mask.select(*x, *y)
}

#[inline(never)]
pub fn ct_from_bool_i32(a: &bool, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::from_bool(*a).select(*x, *y)
}

/// The index is public, and a constant here as it is where a scalar's bits are walked.
#[inline(never)]
pub fn ct_is_bit_set_i32(a: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_bit_set(*a, 5).select(*x, *y)
}

#[inline(never)]
pub fn ct_xor_i32(a: &i32, b: &i32, x: &i32, y: &i32) -> i32 {
    (Condition::<i32>::is_zero(*a) ^ Condition::<i32>::from_lsb(*b)).select(*x, *y)
}

#[inline(never)]
pub fn ct_assign_ops_i32(a: &i32, b: &i32, x: &i32, y: &i32) -> i32 {
    let mut mask = Condition::<i32>::is_zero(*a);
    mask &= Condition::<i32>::from_lsb(*b);
    mask |= Condition::<i32>::is_equal(*a, *b);
    mask ^= Condition::<i32>::is_not_zero(*b);
    mask.select(*x, *y)
}

/// The `bool` is the caller's to branch on; making it must not branch.
#[inline(never)]
pub fn ct_to_bool_i32(a: &i32) -> bool {
    Condition::<i32>::is_zero(*a).to_bool()
}

#[inline(never)]
pub fn ct_mov_i32(a: &i32, src: &i32, dst: &mut i32) {
    Condition::<i32>::is_zero(*a).mov(*src, dst);
}

#[inline(never)]
pub fn ct_swap_i32(a: &i32, x: &mut i32, y: &mut i32) {
    (*x, *y) = Condition::<i32>::is_zero(*a).swap(*x, *y);
}

/// A table lookup at a secret index, as the curves' scalar multiplications do it, written
/// out so that the body has no loop counter to branch on.
#[inline(never)]
pub fn ct_lookup_i32(table: &[i32; 4], index: &i32) -> i32 {
    let mut out = 0;
    Condition::<i32>::is_equal(0, *index).mov(table[0], &mut out);
    Condition::<i32>::is_equal(1, *index).mov(table[1], &mut out);
    Condition::<i32>::is_equal(2, *index).mov(table[2], &mut out);
    Condition::<i32>::is_equal(3, *index).mov(table[3], &mut out);
    out
}

#[inline(never)]
pub fn plain_is_zero_i32(a: &i32, x: &i32, y: &i32) -> i32 {
    let a = *a as u32;
    let mask = (((a | a.wrapping_neg()) >> (i32::BITS - 1)) as i32).wrapping_sub(1);
    (*x & mask) | (*y & !mask)
}

// ---- Condition<i64> ----------------------------------------------------------------------

#[inline(never)]
pub fn ct_is_zero_i64(a: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_zero(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_not_zero_i64(a: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_not_zero(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_equal_i64(a: &i64, b: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_equal(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_from_lsb_i64(a: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::from_lsb(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_combined_i64(a: &i64, b: &i64, x: &i64, y: &i64) -> i64 {
    let mask = (Condition::<i64>::is_zero(*a) & !Condition::<i64>::from_lsb(*b))
        | Condition::<i64>::is_equal(*a, *b);
    mask.select(*x, *y)
}

#[inline(never)]
pub fn ct_from_bool_i64(a: &bool, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::from_bool(*a).select(*x, *y)
}

/// The index is public, and a constant here as it is where a scalar's bits are walked.
#[inline(never)]
pub fn ct_is_bit_set_i64(a: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_bit_set(*a, 5).select(*x, *y)
}

#[inline(never)]
pub fn ct_xor_i64(a: &i64, b: &i64, x: &i64, y: &i64) -> i64 {
    (Condition::<i64>::is_zero(*a) ^ Condition::<i64>::from_lsb(*b)).select(*x, *y)
}

#[inline(never)]
pub fn ct_assign_ops_i64(a: &i64, b: &i64, x: &i64, y: &i64) -> i64 {
    let mut mask = Condition::<i64>::is_zero(*a);
    mask &= Condition::<i64>::from_lsb(*b);
    mask |= Condition::<i64>::is_equal(*a, *b);
    mask ^= Condition::<i64>::is_not_zero(*b);
    mask.select(*x, *y)
}

/// The `bool` is the caller's to branch on; making it must not branch.
#[inline(never)]
pub fn ct_to_bool_i64(a: &i64) -> bool {
    Condition::<i64>::is_zero(*a).to_bool()
}

#[inline(never)]
pub fn ct_mov_i64(a: &i64, src: &i64, dst: &mut i64) {
    Condition::<i64>::is_zero(*a).mov(*src, dst);
}

#[inline(never)]
pub fn ct_swap_i64(a: &i64, x: &mut i64, y: &mut i64) {
    (*x, *y) = Condition::<i64>::is_zero(*a).swap(*x, *y);
}

/// A table lookup at a secret index, as the curves' scalar multiplications do it, written
/// out so that the body has no loop counter to branch on.
#[inline(never)]
pub fn ct_lookup_i64(table: &[i64; 4], index: &i64) -> i64 {
    let mut out = 0;
    Condition::<i64>::is_equal(0, *index).mov(table[0], &mut out);
    Condition::<i64>::is_equal(1, *index).mov(table[1], &mut out);
    Condition::<i64>::is_equal(2, *index).mov(table[2], &mut out);
    Condition::<i64>::is_equal(3, *index).mov(table[3], &mut out);
    out
}

#[inline(never)]
pub fn plain_is_zero_i64(a: &i64, x: &i64, y: &i64) -> i64 {
    let a = *a as u64;
    let mask = (((a | a.wrapping_neg()) >> (i64::BITS - 1)) as i64).wrapping_sub(1);
    (*x & mask) | (*y & !mask)
}

// ---- Condition<i32>, the ordered comparisons ---------------------------------------------

#[inline(never)]
pub fn ct_is_negative_i32(a: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_negative(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_lt_i32(a: &i32, b: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_lt(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_lte_i32(a: &i32, b: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_lte(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_gt_i32(a: &i32, b: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_gt(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_gte_i32(a: &i32, b: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_gte(*a, *b).select(*x, *y)
}

/// Constant bounds, as the Base64 and hex coders and the padding check have them.
#[inline(never)]
pub fn ct_within_const_i32(a: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_within_range(*a, 10, 20).select(*x, *y)
}

#[inline(never)]
pub fn ct_within_i32(a: &i32, min: &i32, max: &i32, x: &i32, y: &i32) -> i32 {
    Condition::<i32>::is_within_range(*a, *min, *max).select(*x, *y)
}

#[inline(never)]
pub fn ct_negate_i32(a: &i32, x: &i32) -> i32 {
    Condition::<i32>::is_zero(*a).negate(*x)
}

// ---- Condition<i64>, the ordered comparisons ---------------------------------------------

#[inline(never)]
pub fn ct_is_negative_i64(a: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_negative(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_lt_i64(a: &i64, b: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_lt(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_lte_i64(a: &i64, b: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_lte(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_gt_i64(a: &i64, b: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_gt(*a, *b).select(*x, *y)
}

#[inline(never)]
pub fn ct_is_gte_i64(a: &i64, b: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_gte(*a, *b).select(*x, *y)
}

/// Constant bounds, as the Base64 and hex coders and the padding check have them.
#[inline(never)]
pub fn ct_within_const_i64(a: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_within_range(*a, 10, 20).select(*x, *y)
}

#[inline(never)]
pub fn ct_within_i64(a: &i64, min: &i64, max: &i64, x: &i64, y: &i64) -> i64 {
    Condition::<i64>::is_within_range(*a, *min, *max).select(*x, *y)
}

#[inline(never)]
pub fn ct_negate_i64(a: &i64, x: &i64) -> i64 {
    Condition::<i64>::is_zero(*a).negate(*x)
}

#[inline(never)]
pub fn ct_from_msb_u32(a: &u32, x: &u32, y: &u32) -> u32 {
    Condition::<u32>::from_msb(*a).select(*x, *y)
}

#[inline(never)]
pub fn ct_from_msb_u64(a: &u64, x: &u64, y: &u64) -> u64 {
    Condition::<u64>::from_msb(*a).select(*x, *y)
}

// ---- nat -------------------------------------------------------------------------------
//
// At four limbs, where each limb takes the carry of the one before, and at one, where a
// build for size has no loop left to branch on.

#[inline(never)]
pub fn nat_add(a: &[u64; 4], b: &[u64; 4], out: &mut [u64; 4]) -> u64 {
    let (sum, carry) = nat::add(a, b);
    *out = sum;
    carry
}

#[inline(never)]
pub fn nat_sub(a: &[u64; 4], b: &[u64; 4], out: &mut [u64; 4]) -> u64 {
    let (difference, borrow) = nat::sub(a, b);
    *out = difference;
    borrow
}

#[inline(never)]
pub fn nat_add_assign(a: &mut [u64; 4], b: &[u64; 4]) -> u64 {
    nat::add_assign(a, b)
}

#[inline(never)]
pub fn nat_sub_assign(a: &mut [u64; 4], b: &[u64; 4]) -> u64 {
    nat::sub_assign(a, b)
}

#[inline(never)]
pub fn nat_is_zero(a: &[u64; 4], x: &u64, y: &u64) -> u64 {
    nat::is_zero(a).select(*x, *y)
}

/// A subtraction and the choice its borrow makes, as a modular reduction has them.
#[inline(never)]
pub fn nat_reduce(a: &mut [u64; 4], modulus: &[u64; 4]) {
    let (difference, borrow) = nat::sub(a, modulus);
    let keep = Condition::<u64>::is_not_zero(borrow);
    *a = [
        keep.select(a[0], difference[0]),
        keep.select(a[1], difference[1]),
        keep.select(a[2], difference[2]),
        keep.select(a[3], difference[3]),
    ];
}

#[inline(never)]
pub fn nat_add_one_limb(a: &[u64; 1], b: &[u64; 1], out: &mut [u64; 1]) -> u64 {
    let (sum, carry) = nat::add(a, b);
    *out = sum;
    carry
}

#[inline(never)]
pub fn nat_sub_one_limb(a: &[u64; 1], b: &[u64; 1], out: &mut [u64; 1]) -> u64 {
    let (difference, borrow) = nat::sub(a, b);
    *out = difference;
    borrow
}

/// The control for the carry: a 64-bit `overflowing_add`, which RISC-V 32 computes with a
/// branch on the high words. Two limbs written out, so that it has no loop to branch on.
#[inline(never)]
pub fn plain_add(a: &[u64; 2], b: &[u64; 2], out: &mut [u64; 2]) -> u64 {
    let (low, c0) = a[0].overflowing_add(b[0]);
    let (s1, c1) = a[1].overflowing_add(b[1]);
    let (high, c2) = s1.overflowing_add(c0 as u64);
    *out = [low, high];
    (c1 as u64) | (c2 as u64)
}

/// The control for the borrow, which Cortex-M0 branches on as well.
#[inline(never)]
pub fn plain_sub(a: &[u64; 2], b: &[u64; 2], out: &mut [u64; 2]) -> u64 {
    let (low, b0) = a[0].overflowing_sub(b[0]);
    let (d1, b1) = a[1].overflowing_sub(b[1]);
    let (high, b2) = d1.overflowing_sub(b0 as u64);
    *out = [low, high];
    (b1 as u64) | (b2 as u64)
}
