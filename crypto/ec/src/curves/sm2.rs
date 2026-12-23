//! The [`CurveSM2`] marker and its [`Curve`] routing table into `hazmat::sm2*`.

use crate::curve::{Curve, GeneratedKeyPair, check_lengths, limbs_in_range};
use crate::hazmat::{
    sm2, sm2_comb, sm2_domain, sm2_keygen, sm2_mul, sm2_point, sm2_scalar, sm2_sec1, sm2_wnaf,
};
use crate::sm2::extra_bits as sm2_extra_bits;
use bouncycastle_core::errors::RNGError;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_utils::ct::Condition;

/// The SM2 curve, `curveSM2` of RFC 8998 Section 3.2.1 (GB/T 32918.5-2017's parameter set), as
/// a curve for key agreement: [`ECCDHPrivateKey<CurveSM2>`](crate::eccdh::ECCDHPrivateKey) is
/// the ECDHE of RFC 8998, whose Section 3.4 rules out the SM2 key exchange protocol. Signatures
/// over this curve are [`crate::sm2`]'s; it is not an
/// [`ECDSACurve`](crate::ecdsa::ECDSACurve).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CurveSM2;

impl crate::curve::sealed::Sealed for CurveSM2 {}

impl Curve for CurveSM2 {
    const NAME: &'static str = "curveSM2";
    const STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    const ORDER_BITS: usize = 256;
    const FE_LEN: usize = 32;
    const SCALAR_LEN: usize = 32;
    const PK_UNCOMPRESSED_LEN: usize = 65;
    const PK_COMPRESSED_LEN: usize = 33;
    const SIG_LEN: usize = 64;
    /// 320 bits, the draw [`crate::sm2::extra_bits`] finds the bias bound needs for this order.
    const EXTRA_BITS_DRAW_LEN: usize = 40;

    type Limbs = [u64; 4];
    type FeBytes = [u8; 32];
    type ScalarBytes = [u8; 32];
    type PkUncompressed = [u8; 65];
    type PkCompressed = [u8; 33];
    type Signature = [u8; 64];
    type ExtraBitsDraw = [u8; 40];

    type Fe = sm2::SM2FieldElement;
    type Point = sm2_point::SM2JacobianPoint;
    type Scalar = sm2_scalar::SM2Scalar;
    type ScalarField = sm2_scalar::SM2ScalarField;
    type PublicScalar = sm2_scalar::SM2PublicScalar;

    const N: [u64; 4] = sm2_scalar::N_LIMBS;
    const RNG_STRENGTH: SecurityStrength = sm2_keygen::RNG_STRENGTH;
    const MAX_DRBG_OUTPUT_LEN: usize = sm2_keygen::MAX_DRBG_OUTPUT_LEN;
    // Not a curve of SP 800-186 (cli-fips/APPROVED_MODE.md), so ECC CDH over it is not an
    // approved service and is behind the module-wide gate, not the ECC CDH self-test; it is not
    // an ECDSA curve at all.
    #[cfg(feature = "fips")]
    const FIPS_ECDSA: bool = false;
    #[cfg(feature = "fips")]
    const FIPS_ECC_CDH: bool = false;

    fn base_point() -> Self::Point {
        Self::Point::from_affine(
            Self::Fe::from_limbs(sm2_domain::G_X_LIMBS),
            Self::Fe::from_limbs(sm2_domain::G_Y_LIMBS),
        )
    }

    fn multiply_base_point(k: &Self::Scalar) -> Self::Point {
        sm2_comb::comb_multiply_base_point(k)
    }

    fn multiply_point(k: &Self::Scalar, q: &Self::Point) -> Self::Point {
        sm2_mul::multiply_point(k, q)
    }

    fn shamir_multiply(
        u: &Self::PublicScalar,
        v: &Self::PublicScalar,
        q: &Self::Point,
    ) -> Self::Point {
        sm2_wnaf::shamir_multiply(u, v, q)
    }

    fn reduce_wide_bits_mod_n_minus_1(bytes: &[u8]) -> Self::Scalar {
        sm2_extra_bits::reduce_wide_bits_mod_n_minus_1(bytes)
    }

    fn keygen<const DRBG_LEN: usize>(
        rng: &mut dyn RNG,
    ) -> Result<GeneratedKeyPair<Self>, RNGError> {
        sm2_keygen::keygen::<DRBG_LEN>(rng)
    }

    fn keygen_extra_bits(rng: &mut dyn RNG) -> Result<GeneratedKeyPair<Self>, RNGError> {
        sm2_keygen::keygen::<{ Self::EXTRA_BITS_DRAW_LEN }>(rng)
    }

    fn public_point(d: &Self::Scalar) -> (Self::Fe, Self::Fe) {
        sm2_keygen::public_point(d)
    }

    fn public_point_ungated(
        d: &Self::Scalar,
        _token: crate::curve::sealed::Ungated,
    ) -> (Self::Fe, Self::Fe) {
        sm2_keygen::public_point_ungated(d)
    }

    fn encode_uncompressed(x: &Self::Fe, y: &Self::Fe) -> Self::PkUncompressed {
        sm2_sec1::encode_uncompressed(x, y)
    }

    fn encode_compressed(x: &Self::Fe, y: &Self::Fe) -> Self::PkCompressed {
        sm2_sec1::encode_compressed(x, y)
    }

    fn decode(bytes: &[u8]) -> Option<(Self::Fe, Self::Fe)> {
        sm2_sec1::decode(bytes)
    }

    fn limbs_from_be_bytes(bytes: &Self::ScalarBytes) -> Self::Limbs {
        sm2_sec1::limbs_from_be_bytes(bytes)
    }

    fn limbs_from_be_bytes_into(bytes: &Self::ScalarBytes, out: &mut Self::Limbs) {
        sm2_sec1::limbs_from_be_bytes_into(bytes, out)
    }

    fn be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::ScalarBytes {
        sm2_sec1::be_bytes_from_limbs(limbs)
    }

    fn be_bytes_from_limbs_into(limbs: &Self::Limbs, out: &mut Self::ScalarBytes) {
        sm2_sec1::be_bytes_from_limbs_into(limbs, out)
    }

    fn fe_be_bytes_from_limbs(limbs: &Self::Limbs) -> Self::FeBytes {
        sm2_sec1::be_bytes_from_limbs(limbs)
    }

    fn fe_be_bytes_from_limbs_into(limbs: &Self::Limbs, out: &mut Self::FeBytes) {
        sm2_sec1::be_bytes_from_limbs_into(limbs, out)
    }

    fn scalar_in_range(limbs: &Self::Limbs) -> Condition<u64> {
        limbs_in_range(limbs, &Self::N)
    }
}

const _: () = check_lengths::<CurveSM2>();
