//! Raw primitives whose safe use is the caller's responsibility; see `bouncycastle_core::hazmat`
//! for what the path means and the supported uses.
//!
//! Everything curve-specific lives here, per curve: the base field, the scalar field, Jacobian
//! points with public coordinates, the comb, wNAF and constant-time variable-base multipliers, the
//! SEC 1 codec and the domain parameters. Each is correct on its own and composes nothing: a point
//! is checked against the curve equation only by its curve's `*_sec1::decode_point`, the
//! multipliers take any scalar and `*_mul::multiply_point` any point that passed that check, and
//! the wNAF multiplier and the `*PublicScalar` types are variable-time by design. The signature
//! crates are the intended callers, and the crate docs' Security Considerations apply to every
//! item here. The generic limb arithmetic is not curve-specific and is outside this module:
//! [`crate::barrett`] and [`crate::inverse_vartime`] at the crate root, and
//! [`bouncycastle_utils::nat`] and [`bouncycastle_utils::montgomery`].
//!
//! # The `fips` feature
//!
//! Nothing here is an approved service of the FIPS 140-3 module of `bouncycastle-fips`, on any
//! curve: a key pair or a product from these functions has passed no self-test and no pair-wise
//! consistency test, which [`crate::ecdsa`] and [`crate::eccdh`] carry. The functions are inside
//! the module's boundary all the same, so with the crate's off-by-default `fips` cargo feature
//! those that make a key pair or multiply by a scalar are behind the module-wide gate
//! (`bouncycastle_digest::integrity::module_gate`), on every curve: each curve's
//! `*_keygen::keygen` and `public_point`, `*_comb::comb_multiply_base_point`,
//! `*_mul::multiply_point` and `*_wnaf::shamir_multiply`. They do not run while the module is in
//! the error state nor, in a program built with `--cfg bouncycastle_fips_integrity`, unless the
//! software integrity test has passed, which the first call runs. `keygen` refuses with
//! `RNGError::SelfTestNotPassed`; the others return no `Result` and panic, which
//! `bouncycastle_fips::power_on_self_tests()` at startup reports as an `Err` instead.
//!
//! The field, scalar and point arithmetic, the SEC 1 and limb codecs and the domain parameters
//! have no gate: they are arithmetic on, and encodings of, values the caller already holds.

pub mod bp256r1;
pub mod bp256r1_comb;
pub(crate) mod bp256r1_comb_table;
pub mod bp256r1_domain;
pub mod bp256r1_extra_bits;
pub mod bp256r1_keygen;
pub mod bp256r1_mul;
pub mod bp256r1_point;
pub mod bp256r1_scalar;
pub mod bp256r1_sec1;
pub mod bp256r1_wnaf;
pub(crate) mod bp256r1_wnaf_table;
pub mod bp384r1;
pub mod bp384r1_comb;
pub(crate) mod bp384r1_comb_table;
pub mod bp384r1_domain;
pub mod bp384r1_extra_bits;
pub mod bp384r1_keygen;
pub mod bp384r1_mul;
pub mod bp384r1_point;
pub mod bp384r1_scalar;
pub mod bp384r1_sec1;
pub mod bp384r1_wnaf;
pub(crate) mod bp384r1_wnaf_table;
pub mod bp512r1;
pub mod bp512r1_comb;
pub(crate) mod bp512r1_comb_table;
pub mod bp512r1_domain;
pub mod bp512r1_extra_bits;
pub mod bp512r1_keygen;
pub mod bp512r1_mul;
pub mod bp512r1_point;
pub mod bp512r1_scalar;
pub mod bp512r1_sec1;
pub mod bp512r1_wnaf;
pub(crate) mod bp512r1_wnaf_table;
pub mod p256;
pub mod p256_comb;
pub(crate) mod p256_comb_table;
pub mod p256_domain;
pub mod p256_extra_bits;
pub mod p256_keygen;
pub mod p256_mul;
pub mod p256_point;
pub mod p256_scalar;
pub mod p256_sec1;
pub mod p256_wnaf;
pub(crate) mod p256_wnaf_table;
pub mod p256k1;
pub mod p256k1_comb;
pub(crate) mod p256k1_comb_table;
pub mod p256k1_domain;
pub mod p256k1_extra_bits;
pub mod p256k1_keygen;
pub mod p256k1_mul;
pub mod p256k1_point;
pub mod p256k1_scalar;
pub mod p256k1_sec1;
pub mod p256k1_wnaf;
pub(crate) mod p256k1_wnaf_table;
pub mod p384;
pub mod p384_comb;
pub(crate) mod p384_comb_table;
pub mod p384_domain;
pub mod p384_extra_bits;
pub mod p384_keygen;
pub mod p384_mul;
pub mod p384_point;
pub mod p384_scalar;
pub mod p384_sec1;
pub mod p384_wnaf;
pub(crate) mod p384_wnaf_table;
pub mod p521;
pub mod p521_comb;
pub(crate) mod p521_comb_table;
pub mod p521_domain;
pub mod p521_extra_bits;
pub mod p521_keygen;
pub mod p521_mul;
pub mod p521_point;
pub mod p521_scalar;
pub mod p521_sec1;
pub mod p521_wnaf;
pub(crate) mod p521_wnaf_table;
pub mod sm2;
pub mod sm2_comb;
pub(crate) mod sm2_comb_table;
pub mod sm2_domain;
pub mod sm2_keygen;
pub mod sm2_mul;
pub mod sm2_point;
pub mod sm2_scalar;
pub mod sm2_sec1;
pub mod sm2_wnaf;
pub(crate) mod sm2_wnaf_table;
