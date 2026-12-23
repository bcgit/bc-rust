//! Fixed-base comb scalar multiplication: `[k]G` for P-256's base point `G`, with `k` secret.
//!
//! This is the standard fixed-point comb multiplication algorithm, width 6 (the standard choice
//! for fields over 250 bits), without the "offset" that a generic-curve implementation carries.
//!
//! # No offset
//!
//! The comb *does* reach the identity: the accumulator is [`P256JacobianPoint::INFINITY`] going
//! into round 0, and comb digit 0 selects the identity from the table in any later round. A
//! generic-curve comb (bc-java's `FixedPointCombMultiplier`, for one) biases every table entry by
//! `G` so that no entry is the identity and the accumulator is never the identity after round 0,
//! then cancels the accumulated bias with a final offset add. It needs that because its point-add
//! is generic over curves and branches on `isInfinity`; the bias keeps that branch off any
//! secret-dependent path. It does nothing for the same-point and opposite-point cases, which such
//! an add also branches on -- those are left to be negligibly rare.
//!
//! Here the add is complete instead. `P256JacobianPoint::add_affine` computes the generic-add and
//! doubling candidates unconditionally on every call and masks in all four exceptional cases
//! (either operand the identity, same point, opposite point), with the table's identity entry
//! passed as a flag rather than as a `Z = 0` coordinate; see [`crate::hazmat::p256_point`]'s module
//! docs. There is no branch left for an offset to keep the identity away from, so an offset would
//! cost a point addition and a biased table and buy nothing. The accumulator starts at the identity
//! and the algorithm is the plain comb.
//!
//! # The comb
//!
//! For width `w = 6` and the scalar's bit length `BITS = 256` (the P-256 order's bit length, SP
//! 800-186 §3.2.1.3), `D = ceil(BITS / w) = 43` and `FULL_COMB = D * w = 258` (two bits more than
//! `BITS`, zero-padded). `COMB_TABLE_X`/`COMB_TABLE_Y` (in `crate::hazmat::p256_comb_table`)
//! hold, at index `i`, the point `sum_{bit b set in i} 2^(b*D) * G` -- i.e. index `i`'s table entry
//! encodes a width-6 "comb digit" as a subset sum of the doublings `2^(0*D)*G, 2^(1*D)*G, ...,
//! 2^(5*D)*G`.
//!
//! [`comb_multiply_base_point`] processes `D` rounds; round `i` reads the comb digit made of bits
//! `top-i, top-i-D, top-i-2D, ..., top-i-5D` of `k` (`top = FULL_COMB - 1`), doubles the running
//! accumulator, and adds the table entry for that digit. Every one of the `D*w = FULL_COMB` bit
//! positions is read by exactly one (round, digit-position) pair (verified, not checked in, by
//! confirming the six per-round ranges tile `0..FULL_COMB` with no gaps or overlaps), and every
//! step -- bit extraction, the table lookup, the add -- is branch-free in `k`'s value: the *bit
//! positions* read are fixed by the (public) loop structure, and `table_lookup` scans every
//! entry under a mask rather than indexing by the secret digit.
//!
//! The lookup's copy of the selected entry, and the lookup's own working arrays, are zeroized once
//! the loop is done, as QUALITY_AND_STYLE.md asks of a secret-holding local; the accumulator is the
//! returned value, so scrubbing it is the caller's. What that reaches and what it does not is as
//! [`crate::hazmat::p256_mul`]'s docs say.
//!
//! Verified (not checked in) against 200 random `k` plus edge cases (`k = 1, 2, 3, n-1`), each
//! cross-checked against the SP 800-186 Appendix A.1.1 affine group law via repeated doubling and
//! conditional addition (a world apart from the comb, so this isn't just checking the algorithm
//! against itself).

use crate::hazmat::p256::P256FieldElement;
use crate::hazmat::p256_comb_table::{COMB_TABLE_X, COMB_TABLE_Y};
use crate::hazmat::p256_point::P256JacobianPoint;
use crate::hazmat::p256_scalar::P256Scalar;
use bouncycastle_utils::ct;
use bouncycastle_utils::ct::Condition;
use bouncycastle_utils::secret::zeroize_in_place;

const WIDTH: usize = 6;
const BITS: usize = 256;
const D: usize = BITS.div_ceil(WIDTH);
const FULL_COMB: usize = D * WIDTH;
const TABLE_SIZE: usize = 1 << WIDTH;

/// `[k]G`, branch-free in `k`.
///
/// # Panics
/// With the `fips` feature, if the FIPS 140-3 module is [not operational](super#the-fips-feature).
pub fn comb_multiply_base_point(k: &P256Scalar) -> P256JacobianPoint {
    crate::service_gate::require("P-256 scalar multiplication");
    comb_multiply_base_point_ungated(k)
}

/// [`comb_multiply_base_point`] without the module-wide gate, for the services of this crate,
/// which pass a gate of their own first, and for a private key's `Debug`.
pub(crate) fn comb_multiply_base_point_ungated(k: &P256Scalar) -> P256JacobianPoint {
    let limbs = k.limbs();
    let mut r = P256JacobianPoint::INFINITY;
    // The lookup's copy of the selected entry; declared here so one scrub after the loop covers it.
    let mut x = P256FieldElement::ZERO;
    let mut y = P256FieldElement::ZERO;
    let top = (FULL_COMB - 1) as isize;
    for i in 0..D {
        let mut secret_index: usize = 0;
        let mut j = top - i as isize;
        while j >= 0 {
            let bit = if (j as usize) < BITS {
                (limbs[(j as usize) / 64] >> ((j as usize) % 64)) & 1
            } else {
                0
            };
            secret_index = (secret_index << 1) | (bit as usize);
            j -= D as isize;
        }
        r = r.double();
        let is_infinity;
        (x, y, is_infinity) = table_lookup(secret_index);
        r = r.add_affine(&x, &y, is_infinity);
    }
    x.zeroize();
    y.zeroize();
    r
}

/// Looks up comb table entry `secret_index` as affine coordinates plus an is-the-identity flag,
/// scanning every one of the [`TABLE_SIZE`] entries
/// under a mask so the index never steers which memory is read: a cache-safe lookup table.
fn table_lookup(secret_index: usize) -> (P256FieldElement, P256FieldElement, Condition<u64>) {
    let mut x_limbs = [0u64; 4];
    let mut y_limbs = [0u64; 4];
    let mut next_x = [0u64; 4];
    let mut next_y = [0u64; 4];
    for i in 0..TABLE_SIZE {
        let is_this_entry = Condition::<u64>::is_equal(i as u64, secret_index as u64);
        ct::conditional_select(is_this_entry, &COMB_TABLE_X[i], &x_limbs, &mut next_x);
        x_limbs = next_x;
        ct::conditional_select(is_this_entry, &COMB_TABLE_Y[i], &y_limbs, &mut next_y);
        y_limbs = next_y;
    }
    // Entry 0 is the point at infinity; every other entry is affine (Z == 1). The accumulator's
    // `add_affine` takes the identity as a flag rather than as a `Z == 0` coordinate.
    let is_infinity = Condition::<u64>::is_equal(secret_index as u64, 0);
    let entry = (
        P256FieldElement::from_internal_limbs(x_limbs),
        P256FieldElement::from_internal_limbs(y_limbs),
        is_infinity,
    );
    zeroize_in_place(&mut x_limbs);
    zeroize_in_place(&mut y_limbs);
    zeroize_in_place(&mut next_x);
    zeroize_in_place(&mut next_y);
    entry
}
