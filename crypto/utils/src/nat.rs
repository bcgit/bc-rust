//! Fixed-width, branch-free arithmetic on little-endian `[u64; L]` limb arrays.
//!
//! `L` is chosen by the caller for the bit width of its modulus (`L = 4` for a 256-bit field, as
//! used by P-256). Every primitive here is total, branch-free, and returns a plain carry/borrow
//! (0 or 1) rather than branching on it, so that callers doing modular arithmetic on secret
//! values can chain these without leaking timing through the carry/borrow chain itself.
//! Comparisons belong to the caller's own field module (built from these primitives plus
//! [`crate::ct`]), not here.

/// `a + b + carry` for a `carry` of 0 or 1: the sum and the carry out, 0 or 1.
///
/// On a 64-bit target `overflowing_add` is the processor's add with carry. On a narrower
/// one it is a 64-bit comparison of the sum with an operand, high words and then low,
/// which RISC-V 32 and Cortex-M0 compute with a branch on them: there the carry is read
/// off the top bits by [`adc_bitwise`].
#[inline(always)]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    if cfg!(target_pointer_width = "64") {
        let (s1, c1) = a.overflowing_add(b);
        let (s2, c2) = s1.overflowing_add(carry);
        (s2, (c1 as u64) | (c2 as u64))
    } else {
        adc_bitwise(a, b, carry)
    }
}

/// `a - b - borrow` for a `borrow` of 0 or 1: the difference and the borrow out, 0 or 1,
/// chosen between `overflowing_sub` and [`sbb_bitwise`] as [`adc`] chooses.
#[inline(always)]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    if cfg!(target_pointer_width = "64") {
        let (d1, b1) = a.overflowing_sub(b);
        let (d2, b2) = d1.overflowing_sub(borrow);
        (d2, (b1 as u64) | (b2 as u64))
    } else {
        sbb_bitwise(a, b, borrow)
    }
}

/// [`adc`] with the carry read off the top bits of the operands and the sum: there is one
/// exactly when two of `a`, `b` and the complement of the sum have theirs set.
#[inline(always)]
fn adc_bitwise(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = a.wrapping_add(b).wrapping_add(carry);
    (sum, ((a & b) | ((a | b) & !sum)) >> 63)
}

/// [`sbb`] with the borrow read off the top bits, as [`adc_bitwise`]'s carry is.
#[inline(always)]
fn sbb_bitwise(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let difference = a.wrapping_sub(b).wrapping_sub(borrow);
    (difference, ((!a & b) | ((!a | b) & difference)) >> 63)
}

/// Adds two `L`-limb little-endian numbers. Returns the sum and the carry out of the top limb (0
/// or 1); the true (unwrapped) sum is `result + carry * 2^(64*L)`.
pub fn add<const L: usize>(a: &[u64; L], b: &[u64; L]) -> ([u64; L], u64) {
    let mut result = [0u64; L];
    let mut carry: u64 = 0;
    for i in 0..L {
        (result[i], carry) = adc(a[i], b[i], carry);
    }
    (result, carry)
}

/// Subtracts `b` from `a` over `L` limbs. Returns the difference and the borrow out of the top
/// limb (0 or 1); the true (unwrapped) difference is `result - borrow * 2^(64*L)`.
pub fn sub<const L: usize>(a: &[u64; L], b: &[u64; L]) -> ([u64; L], u64) {
    let mut result = [0u64; L];
    let mut borrow: u64 = 0;
    for i in 0..L {
        (result[i], borrow) = sbb(a[i], b[i], borrow);
    }
    (result, borrow)
}

/// `a += b` in place over `L` limbs. Returns the carry out of the top limb (0 or 1). The
/// in-place form of [`add`], for a sum that must not be staged in a return value: `a` is the
/// caller's `Secret`, and nothing but the carry leaves it.
pub fn add_assign<const L: usize>(a: &mut [u64; L], b: &[u64; L]) -> u64 {
    let mut carry: u64 = 0;
    for i in 0..L {
        (a[i], carry) = adc(a[i], b[i], carry);
    }
    carry
}

/// `a -= b` in place over `L` limbs. Returns the borrow out of the top limb (0 or 1). The
/// in-place form of [`sub`], as [`add_assign`] is of [`add`].
pub fn sub_assign<const L: usize>(a: &mut [u64; L], b: &[u64; L]) -> u64 {
    let mut borrow: u64 = 0;
    for i in 0..L {
        (a[i], borrow) = sbb(a[i], b[i], borrow);
    }
    borrow
}

/// TRUE iff every limb of `a` is zero.
pub fn is_zero<const L: usize>(a: &[u64; L]) -> crate::ct::Condition<u64> {
    let mut acc = 0u64;
    for i in 0..L {
        acc |= a[i];
    }
    crate::ct::Condition::<u64>::is_zero(acc)
}

#[cfg(test)]
mod tests {
    use super::{adc, adc_bitwise, sbb, sbb_bitwise};

    /// The bitwise carry and borrow are what a 64-bit host never runs; they are held here
    /// to the 128-bit answer, over operands at and around every boundary.
    #[test]
    fn carries_and_borrows_match_wide_arithmetic() {
        let edges = [0, 1, 2, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, u64::MAX - 1, u64::MAX];
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut values = edges.to_vec();
        for _ in 0..24 {
            x = x.wrapping_mul(0xD130_2B7B_5A4D_9F4D).rotate_left(29) ^ 0x5851_F42D_4C95_7F2D;
            values.push(x);
        }
        for &a in &values {
            for &b in &values {
                for carry in [0u64, 1] {
                    let sum = a as u128 + b as u128 + carry as u128;
                    let expected = (sum as u64, (sum >> 64) as u64);
                    assert_eq!(adc_bitwise(a, b, carry), expected);
                    assert_eq!(adc(a, b, carry), expected);

                    let difference = (a as u128).wrapping_sub(b as u128 + carry as u128);
                    let expected = (difference as u64, (difference >> 127) as u64);
                    assert_eq!(sbb_bitwise(a, b, carry), expected);
                    assert_eq!(sbb(a, b, carry), expected);
                }
            }
        }
    }
}
