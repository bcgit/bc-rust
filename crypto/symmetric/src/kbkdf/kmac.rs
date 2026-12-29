//! The KDF Using KMAC, SP 800-108r1 Section 4.4.

use crate::kbkdf::prf::{mac_key_refused, sealed};
use crate::kbkdf::{k_in_into, k_in_len, k_in_strength, mac_key_in_place};
use bouncycastle_core::errors::KDFError;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::hazmat::label_kdf_output;
use bouncycastle_core::kdf_params::KDFDescription;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, Hash, KDF, XOFSqueezer};
use bouncycastle_digest::sha3::KMACXOFInternal;
use bouncycastle_digest::sha3::{SHAKE128Params, SHAKE256Params, SHAKEParams};
use core::marker::PhantomData;

/// The longest key-derivation key, in bytes, the KMAC KDF takes: the key is copied once, into a
/// buffer of this length, to be handed to KMAC as the MAC key it is.
pub const MAX_KMAC_KDK_LEN: usize = 512;

/// The name of the KDF Using KMAC128.
pub const KDF_KMAC128_NAME: &str = "KDF-KMAC128";
/// The name of the KDF Using KMAC256.
pub const KDF_KMAC256_NAME: &str = "KDF-KMAC256";

/// The two KMAC functions of SP 800-185 as the KDF uses them: "KMAC# indicates the use of
/// either KMAC128 or KMAC256" (SP 800-108r1 Section 4.4). Sealed.
pub trait KMACKDFParams: SHAKEParams + sealed::Sealed {
    /// The KDF's name.
    const KDF_ALG_NAME: &'static str;
}

impl sealed::Sealed for SHAKE128Params {}
impl KMACKDFParams for SHAKE128Params {
    const KDF_ALG_NAME: &'static str = KDF_KMAC128_NAME;
}

impl sealed::Sealed for SHAKE256Params {}
impl KMACKDFParams for SHAKE256Params {
    const KDF_ALG_NAME: &'static str = KDF_KMAC256_NAME;
}

/// The KDF Using KMAC (SP 800-108r1 Section 4.4): `K_OUT = KMAC#(K_IN, Context, L, Label)`, one
/// call, with the output length `L` part of what is derived, so outputs at two lengths are
/// unrelated. Named through [`KDF_KMAC128`] and [`KDF_KMAC256`].
///
/// The key-derivation key `K_IN` is the [`KDF`] methods' input key and their `fixed_info` is
/// the Context, KMAC's main input. An instance holds the Label, KMAC's customization string,
/// which it borrows and which may be empty.
#[allow(non_camel_case_types)]
pub struct KDF_KMAC<'l, PARAMS: KMACKDFParams> {
    label: &'l [u8],
    _params: PhantomData<PARAMS>,
}

/// The KDF Using KMAC128.
#[allow(non_camel_case_types)]
pub type KDF_KMAC128<'l> = KDF_KMAC<'l, SHAKE128Params>;
/// The KDF Using KMAC256.
#[allow(non_camel_case_types)]
pub type KDF_KMAC256<'l> = KDF_KMAC<'l, SHAKE256Params>;

// Written out rather than derived: a derive would demand `PARAMS: Copy` of the marker.
impl<PARAMS: KMACKDFParams> Clone for KDF_KMAC<'_, PARAMS> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<PARAMS: KMACKDFParams> Copy for KDF_KMAC<'_, PARAMS> {}

impl<PARAMS: KMACKDFParams> Default for KDF_KMAC<'_, PARAMS> {
    /// The KDF with an empty Label.
    fn default() -> Self {
        Self::new(&[])
    }
}

/// Section 6.2: "KMAC128 and KMAC256 provide security strengths of no more than 128 and 256
/// bits, respectively", which are the strengths of SHAKE128 and SHAKE256.
impl<PARAMS: KMACKDFParams> Algorithm for KDF_KMAC<'_, PARAMS> {
    const ALG_NAME: &'static str = PARAMS::KDF_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

/// The one parameter is a readable field ([`KDF_KMAC::label`]), so the KDF describes itself:
/// the engine is a copy.
impl<PARAMS: KMACKDFParams> KDFDescription for KDF_KMAC<'_, PARAMS> {
    type Engine = Self;

    fn engine(&self) -> Result<Self, KDFError> {
        Ok(*self)
    }
}

impl<'l, PARAMS: KMACKDFParams> KDF_KMAC<'l, PARAMS> {
    /// The KDF with `label` as the Label, "an optional customization bit string; for example,
    /// Label can be an encoding of the characters "KDF" or "KDF4X" in 8-bit ASCII".
    pub fn new(label: &'l [u8]) -> Self {
        Self { label, _params: PhantomData }
    }

    /// The Label.
    pub fn label(&self) -> &'l [u8] {
        self.label
    }

    /// Section 4.4: `L = 8 * len` bits of keying material from `K_IN`, the concatenation of
    /// `keys`, and the Context, written to the front of `dkm`, which is zeroized first.
    fn derive_keys_out<K: KeyMaterialTrait + ?Sized>(
        &self,
        keys: &[&K],
        context: &[u8],
        len: usize,
        dkm: &mut (impl KeyMaterialTrait + ?Sized),
    ) -> Result<usize, KDFError> {
        // The `_out` rule: nothing stale survives, whichever way this returns.
        dkm.zeroize();

        // The FIPS 140-3 gate, before any check of the request: it admits once the KBKDF self-test
        // has passed, running it on first use. KMAC's own comes when it is keyed.
        #[cfg(feature = "fips")]
        crate::kbkdf::self_test::require_passed().map_err(KDFError::SelfTestNotPassed)?;

        if len == 0 {
            return Err(KDFError::InvalidLength("a zero-length derivation is refused"));
        }
        if keys.is_empty() {
            return Err(KDFError::InvalidLength("a derivation from no keys is refused"));
        }
        // Step 1, "If L > 2^1040 - 1, output an error indicator", cannot arise: a length in
        // bytes held in a usize is far below it.
        if len > dkm.capacity() {
            return Err(KDFError::InvalidLength("the output buffer cannot hold L bits"));
        }
        if k_in_len(keys) > MAX_KMAC_KDK_LEN {
            return Err(KDFError::InvalidLength(
                "the key-derivation key is longer than this KDF takes",
            ));
        }

        // KMAC takes one `MACKey`, so K_IN is concatenated into one, typed as the MAC key it is
        // here, at the strength the keys have; a key of any strength derives, and what the
        // output may claim is settled from the keys' own types.
        let mut mac_key = KeyMaterial::<MAX_KMAC_KDK_LEN>::new();
        mac_key_in_place(&mut mac_key, k_in_strength(keys), |buf| k_in_into(keys, buf))?;

        // Step 2: K_OUT = KMAC#(K_IN, Context, L, Label). The length is bound by making the
        // squeezer's only read its final one, which is the fixed-length KMAC of SP 800-185
        // Section 4.3 at that length and not a prefix of the KMACXOF stream, as Section 4.4
        // requires: "KMAC128 or KMAC256 shall be used for the key-derivation function".
        let mut kmac =
            KMACXOFInternal::<PARAMS>::new(&mac_key, self.label, true).map_err(mac_key_refused)?;
        kmac.do_update(context);
        let filled = do_hazardous_operations(dkm, |dkm| {
            let out = dkm.ref_to_bytes_mut()?;
            kmac.finish_squeezer(&finish_token()).do_output_final_out(&mut out[..len]);
            Ok(())
        });
        // The key-derivation key seeds the output when it carries the strength in full-entropy
        // bytes.
        let max_strength = PARAMS::MAX_SECURITY_STRENGTH;
        let seed_len = max_strength.as_int() as usize / 8;
        let labelled =
            filled.and_then(|()| label_kdf_output(keys, len, seed_len, max_strength, dkm));
        if labelled.is_err() {
            dkm.zeroize();
        }
        labelled?;
        Ok(len)
    }
}

impl<PARAMS: KMACKDFParams> KDF for KDF_KMAC<'_, PARAMS> {
    /// Section 4.4 with `K_IN` the key `ikm` and `fixed_info` the Context.
    ///
    /// # Errors
    /// [`KDFError::InvalidLength`] if `len` is zero or exceeds the buffer's capacity, or if
    /// the key is longer than [`MAX_KMAC_KDK_LEN`]; with the `fips` feature,
    /// `KDFError::SelfTestNotPassed` if the KBKDF or the SHA-3 self-test has not passed. The
    /// buffer is left zeroized.
    fn derive_key_out(
        &self,
        ikm: &dyn KeyMaterialTrait,
        fixed_info: &[u8],
        len: usize,
        output_key: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, KDFError> {
        self.derive_keys_out(&[ikm], fixed_info, len, output_key)
    }

    /// [`KDF::derive_key_out`] with `K_IN` the bare concatenation of `ikms`; an empty `ikms` is
    /// [`KDFError::InvalidLength`].
    fn derive_key_from_multiple_out(
        &self,
        ikms: &[&dyn KeyMaterialTrait],
        fixed_info: &[u8],
        len: usize,
        output_key: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, KDFError> {
        self.derive_keys_out(ikms, fixed_info, len, output_key)
    }
}
