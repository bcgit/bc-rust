//! Fixed-base comb scalar multiplication: `[k]G` for SM2's base point `G`, with `k` secret.
//! Identical algorithm to [`crate::hazmat::p256_comb`] -- see that module's docs for the full
//! derivation and verification methodology -- with SM2's own 256-bit order giving the same `D =
//! 43`, `FULL_COMB = 258` (zero-padded) shape as P-256's own case, and SM2's types substituted.
//!
//! # The comb
//!
//! For width `w = 6` and the scalar's bit length `BITS = 256` (SM2's order's bit length,
//! `draft-shen-sm2-ecdsa-02` Appendix D), `D = ceil(BITS / w) = 43` and `FULL_COMB = D * w = 258`
//! (two bits more than `BITS`, zero-padded). `COMB_TABLE_X`/`COMB_TABLE_Y` (in
//! `crate::hazmat::sm2_comb_table`) hold, at index `i`, the point `sum_{bit b set in i} 2^(b*D) *
//! G` -- i.e. index `i`'s table entry encodes a width-6 "comb digit" as a subset sum of the
//! doublings `2^(0*D)*G, 2^(1*D)*G, ..., 2^(5*D)*G`.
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
//! Verified (not checked in) against 200 random `k` plus edge cases (`k = 1, 2, 3, n-1`), each
//! cross-checked against the standard affine group law (`a = -3`) via repeated doubling and
//! conditional addition (a world apart from the comb, so this isn't just checking the algorithm
//! against itself).

use crate::hazmat::sm2::SM2FieldElement;
use crate::hazmat::sm2_comb_table::{COMB_TABLE_X, COMB_TABLE_Y};
use crate::hazmat::sm2_point::SM2JacobianPoint;
use crate::hazmat::sm2_scalar::SM2Scalar;
use bouncycastle_utils::ct;
use bouncycastle_utils::ct::Condition;

const WIDTH: usize = 6;
const BITS: usize = 256;
const D: usize = BITS.div_ceil(WIDTH);
const FULL_COMB: usize = D * WIDTH;
const TABLE_SIZE: usize = 1 << WIDTH;

/// `[k]G`, branch-free in `k`.
///
/// # Panics
/// With the `fips` feature, if the FIPS 140-3 module is [not operational](super#the-fips-feature).
pub fn comb_multiply_base_point(k: &SM2Scalar) -> SM2JacobianPoint {
    crate::service_gate::require("SM2 curve scalar multiplication");
    comb_multiply_base_point_ungated(k)
}

/// [`comb_multiply_base_point`] without the module-wide gate, for the services of this crate,
/// which pass a gate of their own first, and for a private key's `Debug`.
pub(crate) fn comb_multiply_base_point_ungated(k: &SM2Scalar) -> SM2JacobianPoint {
    let limbs = k.limbs();
    let mut r = SM2JacobianPoint::INFINITY;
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
        let (x, y, is_infinity) = table_lookup(secret_index);
        r = r.add_affine(&x, &y, is_infinity);
    }
    r
}

/// Looks up comb table entry `secret_index`, scanning every one of the [`TABLE_SIZE`] entries under
/// a mask so the index never steers which memory is read. See
/// [`crate::hazmat::p256_comb::table_lookup`]'s docs for the cache-safe lookup pattern this
/// mirrors.
fn table_lookup(secret_index: usize) -> (SM2FieldElement, SM2FieldElement, Condition<u64>) {
    let mut x_limbs = [0u64; 4];
    let mut y_limbs = [0u64; 4];
    for i in 0..TABLE_SIZE {
        let is_this_entry = Condition::<u64>::is_equal(i as u64, secret_index as u64);
        let mut next_x = [0u64; 4];
        ct::conditional_select(is_this_entry, &COMB_TABLE_X[i], &x_limbs, &mut next_x);
        x_limbs = next_x;
        let mut next_y = [0u64; 4];
        ct::conditional_select(is_this_entry, &COMB_TABLE_Y[i], &y_limbs, &mut next_y);
        y_limbs = next_y;
    }
    // Entry 0 is the point at infinity; every other entry is affine (Z == 1). The accumulator's
    // `add_affine` takes the identity as a flag rather than as a `Z == 0` coordinate.
    let is_infinity = Condition::<u64>::is_equal(secret_index as u64, 0);
    (
        SM2FieldElement::from_internal_limbs(x_limbs),
        SM2FieldElement::from_internal_limbs(y_limbs),
        is_infinity,
    )
}
