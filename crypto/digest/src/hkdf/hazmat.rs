//! HKDF-Expand (RFC 5869 Section 2.3) for a protocol's key schedule: the `info` in parts and
//! the output as bytes. See [`bouncycastle_core::hazmat`] for what the path means.
//!
//! # 🚨 Security Considerations 🚨
//!
//! The output is keying material that nothing types: no [`KeyType`], no strength, and no
//! wipe when its buffer is dropped. A protocol that labels what it derives by its own rule
//! (RFC 9180's `LabeledExpand`, RFC 8446's `HKDF-Expand-Label`) is what this is for; to
//! derive a key, use [`HKDF::expand_out`], or the [`KDF`](bouncycastle_core::traits::KDF)
//! trait.
//!
//! [`KeyType`]: bouncycastle_core::key_material::KeyType

use super::{HKDF, HKDFParams};
use bouncycastle_core::errors::KDFError;
use bouncycastle_core::key_material::KeyMaterialTrait;

/// HKDF-Expand over `H` with `prk` as the PRK and `info` as the parts it is the
/// concatenation of: fills `okm`, whose length is `L`, and returns `L`. The PRK may be of
/// any type, as for [`HKDF::expand_out`].
///
/// # Errors
/// [`KDFError::InvalidLength`] if `L` is zero or more than 255 * HashLen, or `prk` is shorter
/// than HashLen, and what HMAC returns for a PRK it refuses as a key, an all-zero one. `okm`
/// is then left zero. With the `fips` feature, `KDFError::SelfTestNotPassed` over an approved
/// hash until the HKDF self-test has passed.
pub fn expand_bytes_out<H: HKDFParams>(
    prk: &(impl KeyMaterialTrait + ?Sized),
    info: &[&[u8]],
    okm: &mut [u8],
) -> Result<usize, KDFError> {
    HKDF::<H>::expand_bytes_out(prk, info, okm)
}
