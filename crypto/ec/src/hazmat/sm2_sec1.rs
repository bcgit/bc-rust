//! SEC 1 v2.0 (Certicom, May 2009) §2.3.3/§2.3.4 point encoding and decoding for SM2. Identical in
//! shape to [`crate::hazmat::p256_sec1`] -- see that module's docs for the full reasoning -- with
//! SM2's own field type and domain constants substituted. `draft-shen-sm2-ecdsa-02` itself does not
//! specify a byte-level point encoding (it defines the "point compression" notation `y~P` but not
//! the wire format), so this reuses SEC 1's near-universal encoding, the same convention every
//! other curve in this crate follows and the one real-world SM2 implementations interoperate with.
//!
//! # Encodings
//!
//! Field elements are encoded big-endian, fixed-width (SEC 1 §2.3.5/§2.3.7 for `GF(p)`) -- the
//! opposite byte order from this crate's internal little-endian `u64` limbs, so
//! [`limbs_from_be_bytes`] and [`be_bytes_from_limbs`] convert at the boundary.
//!
//! [`encode_uncompressed`] is SEC 1 §2.3.3 case 3 (`04 || X || Y`) and [`encode_compressed`] is
//! case 2 (`02 || X` or `03 || X`, tag selected by `y mod 2`). Both take affine coordinates
//! directly rather than a [`SM2JacobianPoint`], not a `[u8; 1]` "point at infinity" case: SEC 1
//! §2.3.3 case 1 encodes `∅` as a single `0x00` octet, but an SM2 public key -- the only
//! caller -- can never legitimately be `∅`, so pushing the infinity check to the type (a caller
//! must have already gotten `Some(x, y)` out of [`SM2JacobianPoint::to_affine`]) makes encoding
//! infinity a compile error instead of a runtime one.
//!
//! [`decode`] is SEC 1 §2.3.4 cases 2 and 3 (again, no case 1, for the same reason). It performs
//! partial public-key validation as part of decoding, not as a separate step: not-infinity holds
//! by construction (see above), `x`, `y` in `[0, p)` is `limbs_less_than_p`, and on-the-curve is
//! explicit for the uncompressed case and automatic for the compressed case, since its `y` is
//! constructed as an actual square root of `x^3 - 3x + b`. The additional "full validation" step,
//! `nQ = ∅`, is not needed: this curve has cofactor `h = 1` (derived directly from the Hasse bound
//! using `p` and `n` from `draft-shen-sm2-ecdsa-02` Appendix D -- `|n - (p+1)| <= 2*sqrt(p)` holds
//! only for `h = 1`, verified in Python, not assumed by analogy to any other curve), so a point
//! that passes partial validation has order dividing the prime `n` and is not the identity, hence
//! has order exactly `n` -- `nQ = ∅` is implied, not a separate check.
//!
//! # Compressed decoding
//!
//! `p ≡ 3 (mod 4)` (verified directly in this module's tests), so a square root of a residue `α`
//! is `β = α^((p+1)/4) mod p` (`β² = α^((p+1)/2) = α^((p-1)/2) * α = α` when `α` is a residue, by
//! Euler's criterion). `SQRT_EXPONENT` is `(p+1)/4`. [`decode`] verifies `β² == α` and rejects if
//! not: that check is what makes "α has no square root" (SEC 1 §2.3.4 step 2.4.1) detectable, since
//! the exponentiation itself is total and returns *something* whether or not `α` is a residue.
//!
//! Verified (not checked in) before any of this was written: the decompression formula against
//! 300 random points' known `y` (recomputed from `x` and `y`'s parity bit), and that a non-residue
//! `x` is correctly rejected.

use crate::hazmat::sm2::{P_LIMBS, SM2FieldElement};
use crate::hazmat::sm2_domain::B_LIMBS;
use crate::hazmat::sm2_point::SM2JacobianPoint;
use bouncycastle_utils::nat;

/// `(p + 1) / 4`, the exponent [`decode`]'s compressed-point square root raises `α` to.
const SQRT_EXPONENT: [u64; 4] =
    [0x4000000000000000, 0xffffffffc0000000, 0xffffffffffffffff, 0x3fffffffbfffffff];

/// Converts 32 big-endian bytes to little-endian `u64` limbs.
pub fn limbs_from_be_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    limbs_from_be_bytes_into(bytes, &mut limbs);
    limbs
}

/// [`limbs_from_be_bytes`] into `out`: for a secret value, so that no copy of it is staged in
/// a return slot.
pub fn limbs_from_be_bytes_into(bytes: &[u8; 32], out: &mut [u64; 4]) {
    for (i, chunk) in bytes.rchunks(8).enumerate() {
        let mut limb = [0u8; 8];
        limb[8 - chunk.len()..].copy_from_slice(chunk);
        out[i] = u64::from_be_bytes(limb);
    }
}

/// Converts little-endian `u64` limbs to 32 big-endian bytes.
pub fn be_bytes_from_limbs(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    be_bytes_from_limbs_into(limbs, &mut out);
    out
}

/// [`be_bytes_from_limbs`] into `out`: for a secret value, so that no copy of it is staged in
/// a return slot.
pub fn be_bytes_from_limbs_into(limbs: &[u64; 4], out: &mut [u8; 32]) {
    for (i, chunk) in out.rchunks_mut(8).enumerate() {
        let n = chunk.len();
        chunk.copy_from_slice(&limbs[i].to_be_bytes()[8 - n..]);
    }
}

fn limbs_less_than_p(limbs: &[u64; 4]) -> bool {
    let (_, borrow) = nat::sub(limbs, &P_LIMBS);
    borrow == 1
}

/// `true` iff either coordinate is outside `[0, p)` (SP 800-186 Appendix D.1.1.1 step 2).
fn either_out_of_range(x_limbs: &[u64; 4], y_limbs: &[u64; 4]) -> bool {
    !limbs_less_than_p(x_limbs) || !limbs_less_than_p(y_limbs)
}

/// `base^SQRT_EXPONENT mod p`. Plain (not masked) square-and-multiply: `decode`'s only caller,
/// unlike everywhere else in this crate, only ever runs on public data (an incoming encoded
/// point), so there is nothing to protect here.
fn pow_public(base: &SM2FieldElement, exponent_limbs: &[u64; 4]) -> SM2FieldElement {
    let mut result = SM2FieldElement::ONE;
    for limb_idx in (0..4).rev() {
        let limb = exponent_limbs[limb_idx];
        for bit in (0..64).rev() {
            result = result.square();
            if (limb >> bit) & 1 == 1 {
                result = result.mul(base);
            }
        }
    }
    result
}

/// SEC 1 §2.3.3 case 3: `04 || X || Y`, 65 bytes.
pub fn encode_uncompressed(x: &SM2FieldElement, y: &SM2FieldElement) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&be_bytes_from_limbs(&x.to_limbs()));
    out[33..65].copy_from_slice(&be_bytes_from_limbs(&y.to_limbs()));
    out
}

/// SEC 1 §2.3.3 case 2: `02 || X` or `03 || X`, 33 bytes, tag selected by `y mod 2`.
pub fn encode_compressed(x: &SM2FieldElement, y: &SM2FieldElement) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = if y.to_limbs()[0] & 1 == 0 { 0x02 } else { 0x03 };
    out[1..33].copy_from_slice(&be_bytes_from_limbs(&x.to_limbs()));
    out
}

/// Decodes and validates a SEC 1 §2.3.4 point encoding: 33 bytes (compressed, tag `0x02`/`0x03`)
/// or 65 bytes (uncompressed, tag `0x04`). See the module docs for exactly which SP 800-186
/// Appendix D.1.1.1 checks this performs and why it constitutes full (not merely partial)
/// validation for SM2. Returns `None` for anything invalid.
pub fn decode(bytes: &[u8]) -> Option<(SM2FieldElement, SM2FieldElement)> {
    match bytes.len() {
        33 => {
            let y_tilde: u64 = match bytes[0] {
                0x02 => 0,
                0x03 => 1,
                _ => return None,
            };
            let x_bytes: [u8; 32] = bytes[1..33].try_into().ok()?;
            let x_limbs = limbs_from_be_bytes(&x_bytes);
            if !limbs_less_than_p(&x_limbs) {
                return None;
            }
            let x = SM2FieldElement::from_limbs(x_limbs);
            let x_cubed = x.mul(&x).mul(&x);
            let three_x = x.add(&x).add(&x);
            let alpha = x_cubed.sub(&three_x).add(&SM2FieldElement::from_limbs(B_LIMBS));
            let beta = pow_public(&alpha, &SQRT_EXPONENT);
            if beta.mul(&beta) != alpha {
                return None;
            }
            let beta_parity = beta.to_limbs()[0] & 1;
            let y = if beta_parity == y_tilde { beta } else { beta.negate() };
            Some((x, y))
        }
        65 => {
            if bytes[0] != 0x04 {
                return None;
            }
            decode_coordinates(bytes[1..65].try_into().ok()?)
        }
        _ => None,
    }
}

/// `X || Y` as a point: both coordinates below `p` and on the curve (SEC 1 §2.3.4 steps 3.3 to
/// 3.5), whatever the tag in front of them said.
fn decode_coordinates(xy: &[u8; 64]) -> Option<(SM2FieldElement, SM2FieldElement)> {
    let x_limbs = limbs_from_be_bytes(xy[..32].try_into().ok()?);
    let y_limbs = limbs_from_be_bytes(xy[32..].try_into().ok()?);
    if either_out_of_range(&x_limbs, &y_limbs) {
        return None;
    }
    let x = SM2FieldElement::from_limbs(x_limbs);
    let y = SM2FieldElement::from_limbs(y_limbs);
    if !SM2JacobianPoint::is_on_curve(&x, &y) {
        return None;
    }
    Some((x, y))
}

/// Decodes and validates a 65-byte point in the uncompressed form (`04 || X || Y`) or the hybrid
/// form (`06 || X || Y` or `07 || X || Y`) of GB/T 32918.1-2016 Section 4.2.10 (4.2.9 in the
/// English translation of GM/T 0003.1-2012), which SEC 1 does not have. Returns `None` for
/// anything invalid, including a compressed tag.
///
/// The hybrid tag carries `ỹ`, the rightmost bit of `y` (Annex A.5): 4.2.9 d) 3) writes `06` for
/// `ỹ = 0` and `07` for `ỹ = 1`, and 4.2.10 e) reads `y` from `Y` and `ỹ` from the tag and
/// converts `(x, ỹ)` to the point. The two agree only when `y`'s rightmost bit is `ỹ`, so a tag
/// that disagrees with `y` is refused. The point is public, so the parity is tested with a
/// branch.
pub fn decode_uncompressed_or_hybrid(
    bytes: &[u8; 65],
) -> Option<(SM2FieldElement, SM2FieldElement)> {
    let y_tilde: Option<u64> = match bytes[0] {
        0x04 => None,
        0x06 => Some(0),
        0x07 => Some(1),
        _ => return None,
    };
    let (x, y) = decode_coordinates(bytes[1..].try_into().ok()?)?;
    match y_tilde {
        Some(bit) if y.to_limbs()[0] & 1 != bit => None,
        _ => Some((x, y)),
    }
}

/// Decodes and validates an encoded public key (see [`decode`]) directly into a
/// [`SM2JacobianPoint`].
pub fn decode_point(bytes: &[u8]) -> Option<SM2JacobianPoint> {
    let (x, y) = decode(bytes)?;
    Some(SM2JacobianPoint::from_affine(x, y))
}

/// [`decode_uncompressed_or_hybrid`] directly into a [`SM2JacobianPoint`].
pub fn decode_point_uncompressed_or_hybrid(bytes: &[u8; 65]) -> Option<SM2JacobianPoint> {
    let (x, y) = decode_uncompressed_or_hybrid(bytes)?;
    Some(SM2JacobianPoint::from_affine(x, y))
}

// `limbs_less_than_p` and `either_out_of_range` are private. Through `decode` a coordinate at or
// above `p` is rejected before the curve check, and nothing else rejects it when the point is on
// the curve once reduced (`x + p` for a point `(x, y)`): `sm2_sec1_tests.rs` pins that through
// the public API. The boundary itself, `p - 1` against `p`, and the OR over the two coordinates
// are pinned here on the private functions, under the QUALITY_AND_STYLE.md "private function,
// known-answer, can't be reached cleanly from outside the crate" exception. Known answers for
// `limbs_less_than_p`: GB/T 32918.5-2017 (draft Appendix D) gives `p`; 0 and `p - 1` are its immediate neighbours
// inside `[0, p)`, and `p` itself plus a value with only a non-adjacent limb bumped above `p`'s
// are its immediate neighbours outside it. `either_out_of_range` is exercised over all four
// in-range/out-of-range combinations of its two arguments, which is what pins OR against AND.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p_is_3_mod_4() {
        assert_eq!(P_LIMBS[0] & 0b11, 3);
    }

    #[test]
    fn limbs_less_than_p_boundary_cases() {
        assert!(limbs_less_than_p(&[0, 0, 0, 0]));

        let p_minus_1 = [P_LIMBS[0] - 1, P_LIMBS[1], P_LIMBS[2], P_LIMBS[3]];
        assert!(limbs_less_than_p(&p_minus_1));

        assert!(!limbs_less_than_p(&P_LIMBS));

        let p_plus_2_pow_64 = [P_LIMBS[0], P_LIMBS[1] + 1, P_LIMBS[2], P_LIMBS[3]];
        assert!(!limbs_less_than_p(&p_plus_2_pow_64));

        assert!(!limbs_less_than_p(&[u64::MAX; 4]));
    }

    #[test]
    fn either_out_of_range_requires_only_one_coordinate_to_be_out_of_range() {
        let in_range = [0u64, 0, 0, 0];
        let out_of_range = P_LIMBS;

        assert!(!either_out_of_range(&in_range, &in_range));
        assert!(either_out_of_range(&out_of_range, &in_range));
        assert!(either_out_of_range(&in_range, &out_of_range));
        assert!(either_out_of_range(&out_of_range, &out_of_range));
    }
}
