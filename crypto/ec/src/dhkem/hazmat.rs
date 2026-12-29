//! `LabeledExtract` and `LabeledExpand` of RFC 9180 Section 4, which are HKDF's Extract and
//! Expand (RFC 5869) over the hash `H` with a labelled input, run by
//! [`bouncycastle_digest::hkdf`]. The `suite_id` is an argument: the DHKEM's is
//! `concat("KEM", I2OSP(kem_id, 2))` (Section 4.1) and HPKE's is `concat("HPKE",
//! I2OSP(kem_id, 2), I2OSP(kdf_id, 2), I2OSP(aead_id, 2))` (Section 5.1). Public for the key
//! schedule of `bouncycastle-hybrid`'s `hpke` module; see [`bouncycastle_core::hazmat`] for
//! what the path means.
//!
//! # 🚨 Security Considerations 🚨
//!
//! These are the KDF steps of a protocol, not a KDF to call: nothing checks that a label, a
//! suite id or an output length is one RFC 9180 defines, the output is bytes that nothing
//! types, and an `L` past 255*Nh or 0xFFFF, like an all-zero PRK (one HMAC output in
//! 2^(8 * Nh)), is a panic. Use HKDF (`bouncycastle_digest::hkdf`) for key derivation.

use bouncycastle_core::errors::KEMError;
#[cfg(feature = "fips")]
use bouncycastle_core::errors::{KDFError, MACError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::HashAlgParams;
use bouncycastle_digest::hkdf::{HKDF, HKDFParams, hazmat as hkdf_hazmat};
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;

/// The version label that RFC 9180 Section 4 puts in every labeled KDF input: at the front of
/// `labeled_ikm`, and after `I2OSP(L, 2)` in `labeled_info`.
const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";

/// The largest Nh among the KDFs of RFC 9180 Section 7.2 (HKDF-SHA512). The PRK buffers are
/// sized to it.
pub const MAX_NH: usize = 64;

/// What the stack wipe overwrites after a labeled extract, in words: 2 KiB. HKDF wipes its
/// own frames; what is left is in this module's, the copy of the salt it is given as a key
/// and what moving HKDF's instance about leaves of the salt's pad states and the IKM.
const EXTRACT_STACK_WORDS: usize = 256;

/// What the stack wipe overwrites after a labeled expand, and after the copy of a PRK out
/// of [`labeled_extract_out`], in words: 512 bytes, for what the call into HKDF stages of the
/// PRK and the output.
const EXPAND_STACK_WORDS: usize = 64;

/// The most parts a `LabeledExpand`'s `info` is given in: a key schedule context is three,
/// and an authenticated DHKEM's `kem_context` is three.
const MAX_INFO_PARTS: usize = 4;

/// `LabeledExtract(salt, label, ikm)` (RFC 9180 Section 4), where `Extract` is HKDF-Extract
/// (RFC 5869 Section 2.2) over `H`, with `ikm` given as the parts it is the concatenation of.
/// The PRK, Nh bytes, is written to `prk` typed [`KeyType::Unknown`] with no strength, HKDF
/// having been given nothing to credit; [`labeled_expand`] takes it as it is, and what is
/// derived from it is typed by the protocol.
///
/// `salt` is at most [`MAX_NH`] bytes: it is empty, or a KEM shared secret of Nsecret bytes.
///
/// `prk` is zeroized first and left so on the error path.
///
/// # Errors
/// Only with the `fips` feature: `KEMError::SelfTestNotPassed`, before anything else is looked
/// at, if the module is in the FIPS 140-3 error state or the software integrity test fails, or
/// if the self-test of HKDF, HMAC or `H`, which the first use runs, does not pass.
///
/// # Panics
/// If `salt` is longer than [`MAX_NH`]. With the `fips` feature, if the module enters the error
/// state, from another thread, while the extract is running.
pub fn labeled_extract_prk_into<H: HKDFParams>(
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[&[u8]],
    prk: &mut KeyMaterial<MAX_NH>,
) -> Result<(), KEMError> {
    prk.zeroize();
    crate::service_gate::admit_kem()?;
    in_wiped_frame_scaled::<u64, 0, EXTRACT_STACK_WORDS, _>(|| {
        // Typed as a salt that HKDF credits nothing for, so that the PRK claims no strength
        // from the salt's length; an empty or all-zero one is typed Zeroized by the buffer,
        // and HKDF takes either.
        let salt = KeyMaterial::<MAX_NH>::from_bytes_as_type(salt, KeyType::CryptographicRandom)
            .expect("a salt of at most MAX_NH bytes");
        let mut hkdf = HKDF::<H>::new();
        // HKDF, HMAC and the hash run their self-tests here on first use, and a failed one is
        // the caller's to hear of. Nothing else can fail, here or below: the calls are in HKDF's
        // order, and the salt is not of unknown type.
        match hkdf.do_extract_init(&salt) {
            Ok(_) => {}
            #[cfg(feature = "fips")]
            Err(MACError::SelfTestNotPassed(status)) => {
                return Err(KEMError::SelfTestNotPassed(status));
            }
            Err(e) => panic!("a salt HKDF takes: {e:?}"),
        }
        // labeled_ikm = concat("HPKE-v1", suite_id, label, ikm)
        // Deviation from the RFC: the parts of labeled_ikm are absorbed by HKDF in order rather
        // than concatenated first.
        for part in [HPKE_VERSION_LABEL, suite_id, label].iter().chain(ikm) {
            hkdf.do_extract_update_bytes(part).expect("HKDF is taking its IKM");
        }
        // return Extract(salt, labeled_ikm)
        hkdf.do_extract_final_out(prk).expect("HKDF has its IKM");
        Ok(())
    })
}

/// [`labeled_extract_prk_into`] with the PRK as bytes, for a value that is not a key
/// (`psk_id_hash`, `info_hash`). Writes the Nh bytes to the front of `out`, the rest of which
/// is left zero, and returns Nh.
///
/// # Errors
/// As [`labeled_extract_prk_into`]; `out` is then all zero.
///
/// # Panics
/// As [`labeled_extract_prk_into`].
pub fn labeled_extract_out<H: HKDFParams>(
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[&[u8]],
    out: &mut [u8; MAX_NH],
) -> Result<usize, KEMError> {
    out.fill(0);
    in_wiped_frame_scaled::<u64, 0, EXPAND_STACK_WORDS, _>(|| {
        let mut prk = KeyMaterial::<MAX_NH>::new();
        labeled_extract_prk_into::<H>(suite_id, salt, label, ikm, &mut prk)?;
        let nh = <H as HashAlgParams>::OUTPUT_LEN;
        out[..nh].copy_from_slice(prk.ref_to_bytes());
        Ok(nh)
    })
}

/// `LabeledExpand(prk, label, info, L)` (RFC 9180 Section 4), where `Expand` is HKDF-Expand (RFC
/// 5869 Section 2.3) over `H`, `L` is `out.len()`, and `info` is given as the parts it is the
/// concatenation of, at most four. Returns the number of bytes written, `L`. `out` is zeroized
/// first and left so on the error path.
///
/// # Errors
/// Only with the `fips` feature: `KEMError::SelfTestNotPassed`, as [`labeled_extract_prk_into`].
///
/// # Panics
/// If `L` is more than 255*Nh or more than 0xFFFF, if `info` is in more than four parts, or
/// if the PRK is one HKDF refuses: shorter than Nh, or all zero. With the `fips` feature, if the
/// module enters the error state, from another thread, while the expand is running.
pub fn labeled_expand<H: HKDFParams>(
    suite_id: &[u8],
    prk: &KeyMaterial<MAX_NH>,
    label: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<usize, KEMError> {
    out.fill(0);
    // FIPS 140-3: asked here, since an `out` of no bytes returns before HKDF and its gate.
    crate::service_gate::admit_kem()?;
    let nh = <H as HashAlgParams>::OUTPUT_LEN;
    // Past these, I2OSP(L, 2) would wrap and HKDF would refuse. Every caller in the workspace
    // is bounded at compile time.
    assert!(out.len() <= 255 * nh && out.len() <= 0xFFFF, "LabeledExpand: L is too long");
    assert!(info.len() <= MAX_INFO_PARTS, "LabeledExpand: info is in too many parts");
    // HKDF-Expand refuses an L of zero, which here is nothing to write.
    if out.is_empty() {
        return Ok(0);
    }
    let l = (out.len() as u16).to_be_bytes();
    // labeled_info = concat(I2OSP(L, 2), "HPKE-v1", suite_id, label, info)
    // Deviation from the RFC: handed to HKDF as its parts rather than concatenated first.
    let mut labeled_info: [&[u8]; 4 + MAX_INFO_PARTS] = [&[]; 4 + MAX_INFO_PARTS];
    labeled_info[..4].copy_from_slice(&[&l, HPKE_VERSION_LABEL, suite_id, label]);
    labeled_info[4..4 + info.len()].copy_from_slice(info);
    // return Expand(prk, labeled_info, L)
    in_wiped_frame_scaled::<u64, 0, EXPAND_STACK_WORDS, _>(|| {
        match hkdf_hazmat::expand_bytes_out::<H>(prk, &labeled_info[..4 + info.len()], out) {
            Ok(written) => Ok(written),
            // HKDF's own refusal, or that of the HMAC it runs.
            #[cfg(feature = "fips")]
            Err(
                KDFError::SelfTestNotPassed(status)
                | KDFError::MACError(MACError::SelfTestNotPassed(status)),
            ) => Err(KEMError::SelfTestNotPassed(status)),
            Err(e) => panic!("a PRK of Nh bytes that is not all zero: {e:?}"),
        }
    })
}
