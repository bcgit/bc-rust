//! Key pair generation over the SM2 curve for key agreement: a private scalar in `[1, n-1]` by
//! the extra random bits method and its public point `[d]G`, as [`crate::hazmat::p256_keygen`]
//! does for P-256 (SP 800-56A Rev. 3 Section 5.6.1.2.1, applied to this curve by analogy). An
//! SM2 signing key is not generated here: its range is `[1, n-2]`, and [`crate::sm2`] draws it.

use crate::hazmat::sm2::SM2FieldElement;
use crate::hazmat::sm2_comb::comb_multiply_base_point_ungated;
use crate::hazmat::sm2_scalar::SM2Scalar;
use crate::sm2::extra_bits::reduce_wide_bits_mod_n_minus_1;
use bouncycastle_core::errors::RNGError;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_utils::secret::Secret;

/// The strength the RNG must offer: 128 bits, what SP 800-57 Part 1 Rev. 5 Table 2 gives an
/// order of 256 bits.
pub const RNG_STRENGTH: SecurityStrength = SecurityStrength::_128bit;

/// The most DRBG output [`keygen`] takes, the reduction's bound.
pub const MAX_DRBG_OUTPUT_LEN: usize = 63;

/// A key pair: `d` in `[1, n-1]` from `DRBG_LEN` bytes of `rng`'s output, and `Q = [d]G` in
/// affine form. The DRBG output is scrubbed when this function returns; the returned pair is
/// moved out, which does not wipe where it was built.
///
/// # Errors
/// [`RNGError::SecurityStrengthInsufficientForAlgorithm`] if the RNG is weaker than
/// [`RNG_STRENGTH`], the RNG's own error if it fails to deliver, or
/// [`RNGError::GenericError`] if it writes fewer bytes than asked for.
/// With the `fips` feature, `RNGError::SelfTestNotPassed` if the FIPS 140-3 module is not
/// operational (it is in the error state or, in a program built with
/// `--cfg bouncycastle_fips_integrity`, its software integrity test fails), with nothing drawn.
pub fn keygen<const DRBG_LEN: usize>(
    rng: &mut dyn RNG,
) -> Result<(SM2Scalar, (SM2FieldElement, SM2FieldElement)), RNGError> {
    crate::service_gate::admit_draw()?;
    const {
        assert!(
            DRBG_LEN <= MAX_DRBG_OUTPUT_LEN,
            "the DRBG output must fit the extra-bits reduction"
        )
    };
    if rng.security_strength() < RNG_STRENGTH {
        return Err(RNGError::SecurityStrengthInsufficientForAlgorithm);
    }
    let mut extra_bits = Secret::<[u8; DRBG_LEN]>::new();
    crate::rng_draw::fill_bytes(rng, &mut *extra_bits)?;
    let d = reduce_wide_bits_mod_n_minus_1(&*extra_bits);
    let q = public_point_ungated(&d);
    Ok((d, q))
}

/// `[d]G` in affine form for a `d` in `[1, n-1]`. `G` has prime order `n` (the cofactor is 1),
/// so `[d]G` is never the identity for any such `d`, and the branch on it says nothing of `d`.
///
/// # Panics
/// With the `fips` feature, if the FIPS 140-3 module is [not operational](super#the-fips-feature).
pub fn public_point(d: &SM2Scalar) -> (SM2FieldElement, SM2FieldElement) {
    crate::service_gate::require("SM2 curve key generation");
    public_point_ungated(d)
}

/// [`public_point`] without the module-wide gate, for the services of this crate, which pass a
/// gate of their own first, and for a private key's `Debug`.
pub(crate) fn public_point_ungated(d: &SM2Scalar) -> (SM2FieldElement, SM2FieldElement) {
    let mut q = comb_multiply_base_point_ungated(d);
    let affine = q.to_affine().expect("[d]G is never infinity for d in [1, n-1]");
    // Only the affine pair is public; the projective coordinates are a function of `d`'s bits.
    q.zeroize();
    affine
}
