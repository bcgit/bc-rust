//! The arithmetic of GF(2^8) that SAM TSS v1.0 Section 2.1.1 defines, computed rather than looked
//! up.
//!
//! Section 2.1.1 defines GF_MUL and GF_DIV through the EXP and LOG tables of Section 2.3. A table
//! indexed by a byte of the secret, of a coefficient or of a share leaks that byte through which
//! cache line it touches, so the product is computed here by shift-and-add modulo the polynomial,
//! and the inverse as a power. Both agree with the tables on every input; the crate's tests check
//! every product and every inverse against Section 2.3's tables.
//!
//! GF_ADD and GF_SUB (items 1 and 2) are `^` where they are used.

use crate::tss1::TSS1Polynomial;
use bouncycastle_utils::ct::Condition;

/// GF_MUL (Section 2.1.1 item 3): the product of `a` and `b` modulo `P::POLYNOMIAL`.
///
/// Constant time in both operands: eight rounds of shift-and-add whatever the values, with the
/// addend and the reduction each chosen by a one-bit mask through [`Condition::select`], whose
/// barrier keeps the compiler from turning the choice back into a branch (for thumbv6m, the same
/// masks written as plain `0u32.wrapping_sub(bit) & x` compile to conditional branches);
/// `dev_scripts/check_aes_ct_asm.sh` greps the assembly of this function and of [`inv`] for a
/// branch, call or multiply on Cortex-M0 and RISC-V 32I. Item 3's special case for a zero operand
/// needs no code: the sum is then empty.
pub(in crate::tss1) fn mul<P: TSS1Polynomial>(a: u8, b: u8) -> u8 {
    let b = u32::from(b);
    // `a * x^i` for round `i`, reduced: below 2^8 at the top of every round.
    let mut a_xi = u32::from(a);
    let mut product = 0u32;
    for i in 0..8 {
        // Add `a * x^i` if `x^i` is a term of `b`.
        product ^= Condition::<u32>::is_bit_set(b, i).select(a_xi, 0);
        // Multiply by `x`. A term in `x^8` is reduced by adding the polynomial, which clears it.
        a_xi <<= 1;
        a_xi ^= Condition::<u32>::is_bit_set(a_xi, 8).select(P::POLYNOMIAL, 0);
    }
    // Every addend was below 2^8, so their sum is.
    product as u8
}

/// The multiplicative inverse of `a`, for GF_DIV (Section 2.1.1 item 4): `X / Y` is
/// `mul(X, inv(Y))`. It is `a^254`, since the 255 nonzero elements form a group in which
/// `a^255 = 1`; `a = 0` gives 0, which no caller passes.
///
/// Item 4 writes the quotient as `EXP[(255-LOG[X]-LOG[Y]) modulo 255]`, which is `1 / (X * Y)`.
/// Appendix E's Cryptol computes `EXP[(LOG[X] - LOG[Y]) % 255]`, the quotient, and the test
/// vectors of Section 2.4 recombine only with that.
pub(in crate::tss1) fn inv<P: TSS1Polynomial>(a: u8) -> u8 {
    // 254 = 2 + 4 + 8 + 16 + 32 + 64 + 128: square seven times, multiplying each square in.
    let mut square = a;
    let mut power = 1u8;
    for _ in 0..7 {
        square = mul::<P>(square, square);
        power = mul::<P>(power, square);
    }
    power
}
