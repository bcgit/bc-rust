//! RSASVE with its secret value derived through HKDF, over [`KDFParams`]; described on
//! [`RSASVE_HKDF`].

use crate::rsa::rsasve::{
    RSAKEMPrivateKey, RSAKEMPublicKey, RSASVEDecapsulator, RSASVEEncapsulator,
};
use crate::rsa::service_gate;
use crate::rsa::size::{RSASigningSize, RSASize, min_strength};
#[cfg(feature = "fips")]
use bouncycastle_core::errors::MACError;
use bouncycastle_core::errors::{KDFError, KEMError};
use bouncycastle_core::kdf_params::{KDFDescription, KDFParams};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey, KEMAlgorithm};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, KDF, KEMDecapsulator, KEMEncapsulator, RNG};
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::hkdf::HKDFParams;
use bouncycastle_utils::const_str::ConstStr;
use bouncycastle_utils::stack_wipe::wipe_stack_below_scaled;
use core::marker::PhantomData;

/// RSASVE at the modulus size `K` with the secret value derived through HKDF over `H`: the
/// algorithm the key-establishment keys run when made into a worker from
/// `KDFParams<'p, HKDFDescription<'s, H>, LEN>`. Named `RSASVE-<bits>-HKDF-<hash>`, at the
/// lesser of the size's and the hash's strength (HKDF-SHA256 caps a key at 128 bits, so
/// RSA-2048 with it is 112 and RSA-4096 with it 128).
///
/// Both roles exist at a signing size, RSA-2048 and up; there is no encapsulation toward
/// RSA-1024 or RSA-1536:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::kdf_params::KDFParams;
/// use bouncycastle_core::kem_key::EncapsulatingKey;
/// use bouncycastle_digest::hkdf::HKDFDescription;
/// use bouncycastle_modexp::rsa::RSA1024;
/// use bouncycastle_modexp::rsa::RSAKEMPublicKey;
/// use bouncycastle_digest::sha2::SHA256;
///
/// type Params = KDFParams<'static, HKDFDescription<'static, SHA256>, 32>;
/// fn encapsulates<PK: EncapsulatingKey<Params, N, 32>, const N: usize>() {}
/// encapsulates::<RSAKEMPublicKey<RSA1024>, 128>();
/// ```
///
/// ```
/// use bouncycastle_core::kdf_params::KDFParams;
/// use bouncycastle_core::kem_key::EncapsulatingKey;
/// use bouncycastle_digest::hkdf::HKDFDescription;
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAKEMPublicKey;
/// use bouncycastle_digest::sha2::SHA256;
///
/// type Params = KDFParams<'static, HKDFDescription<'static, SHA256>, 32>;
/// fn encapsulates<PK: EncapsulatingKey<Params, N, 32>, const N: usize>() {}
/// encapsulates::<RSAKEMPublicKey<RSA2048>, 256>();
/// ```
///
/// The derived key is HKDF-Hash(salt, Z, info) over RSASVE's `Z`, the salt the description's
/// ([`HKDFDescription`]), the info and the length the caller's [`KDFParams`], the length from
/// one byte to 255 hash outputs (RFC 5869 Section 2.3), checked at compile time where a worker
/// is made. The length is part of the protocol's agreement as the info is, and it does not
/// separate keys: the key at one length is a prefix of the key at a longer one under the same
/// info, so two keys from one encapsulation take two infos. The ciphertext is not fed into the
/// info: `Z` is what the ciphertext encrypts, so it is bound to the ciphertext already, and the
/// public key is the protocol's to bind through the info if it wants it. The description is
/// readable, so a key held in a token that runs RSASVE and HKDF inside the device can be handed
/// the same parameters; see the `rsa` module's `# Scope`.
#[allow(non_camel_case_types)]
pub struct RSASVE_HKDF<K: RSASize, H: HKDFParams> {
    _params: PhantomData<(K, H)>,
}

impl<K: RSASize, H: HKDFParams> RSASVE_HKDF<K, H> {
    const NAME: ConstStr<32> = ConstStr::concat(&["RSASVE-", K::BITS_NAME, "-", H::HKDF_ALG_NAME]);

    /// The most bytes one derivation produces: 255 hash outputs (RFC 5869 Section 2.3).
    pub const MAX_LEN: usize = 255 * H::OUTPUT_LEN;
}

impl<K: RSASize, H: HKDFParams> Algorithm for RSASVE_HKDF<K, H> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength =
        min_strength(K::STRENGTH, H::MAX_SECURITY_STRENGTH);
}

impl<K: RSASize, H: HKDFParams> KEMAlgorithm for RSASVE_HKDF<K, H> {}

/// The length check, a compile-time error where it is evaluated: `SS_LEN` is from one byte to
/// [`RSASVE_HKDF::MAX_LEN`]. The role impls evaluate it when a worker is made, and `derive`
/// does, so no worker exists at a length no derivation accepts.
const fn len_check<H: HKDFParams, const SS_LEN: usize>() {
    assert!(
        SS_LEN > 0 && SS_LEN <= 255 * H::OUTPUT_LEN,
        "the derived key is from one byte to the KDF's MAX_LEN long"
    );
}

/// HKDF's error as the KEM's: a refusal of the FIPS 140-3 module, its own or that of the HMAC it
/// runs, is this KEM's refusal, and anything else is [`KEMError::KDFError`].
fn kdf_error(error: KDFError) -> KEMError {
    match error {
        #[cfg(feature = "fips")]
        KDFError::SelfTestNotPassed(status)
        | KDFError::MACError(MACError::SelfTestNotPassed(status)) => {
            KEMError::SelfTestNotPassed(status)
        }
        error => KEMError::KDFError(error),
    }
}

/// HKDF(Z, info) into `out`, zeroized first: a key of `SS_LEN` bytes, labelled at no more than
/// the algorithm's strength. The engine is built from the description for this derivation, an
/// HKDF keyed with the salt.
///
/// # Errors
/// [`KEMError::KDFError`] with what HKDF refused, building the engine or deriving;
/// [`KEMError::GenericError`] if it writes anything but `SS_LEN` bytes; with the `fips` feature,
/// `KEMError::SelfTestNotPassed` if the self-test HKDF rests on has failed. `out` is left
/// zeroized.
#[allow(non_snake_case)]
fn derive<K: RSASize, H: HKDFParams, const N: usize, const SS_LEN: usize>(
    params: KDFParams<'_, HKDFDescription<'_, H>, SS_LEN>,
    Z: &KeyMaterial<N>,
    out: &mut KeyMaterial<SS_LEN>,
) -> Result<(), KEMError> {
    const { len_check::<H, SS_LEN>() };
    out.zeroize();
    let kdf = params.kdf().engine().map_err(kdf_error)?;
    // `derive_key_out` zeroizes `out` first and leaves it so on its errors.
    let written = kdf.derive_key_out(Z, params.info(), SS_LEN, out).map_err(kdf_error)?;
    if written != SS_LEN || out.key_len() != SS_LEN {
        out.zeroize();
        return Err(KEMError::GenericError("the KDF derived a key of the wrong length"));
    }
    // The label is the pairing's: HKDF credits a secret salt and would label the key above the
    // modulus's strength, which this algorithm does not claim. Lowering needs no window.
    let strength =
        min_strength(out.security_strength(), RSASVE_HKDF::<K, H>::MAX_SECURITY_STRENGTH);
    if out.set_security_strength(strength).is_err() {
        out.zeroize();
        return Err(KEMError::GenericError("the derived key's strength could not be set"));
    }
    Ok(())
}

/// The encapsulator [`EncapsulatingKey::create_encapsulator`] hands out over [`KDFParams`]: it
/// borrows the key, holds the parameters, and derives the key from each encapsulation's `Z`.
pub struct RSASVEKDFEncapsulator<'k, 'p, 's, K: RSASize, H: HKDFParams, const SS_LEN: usize> {
    pk: &'k RSAKEMPublicKey<K>,
    params: KDFParams<'p, HKDFDescription<'s, H>, SS_LEN>,
}

impl<K: RSASize, H: HKDFParams, const SS_LEN: usize> Algorithm
    for RSASVEKDFEncapsulator<'_, '_, '_, K, H, SS_LEN>
{
    const ALG_NAME: &'static str = RSASVE_HKDF::<K, H>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = RSASVE_HKDF::<K, H>::MAX_SECURITY_STRENGTH;
}

impl<K, H, const N: usize, const SS_LEN: usize> KEMEncapsulator<N, SS_LEN>
    for RSASVEKDFEncapsulator<'_, '_, '_, K, H, SS_LEN>
where
    K: RSASigningSize + RSASize<Modulus = [u8; N]>,
    H: HKDFParams,
{
    /// RSASVE.GENERATE for `Z` and the ciphertext, then HKDF over `Z`. `Z` lives in one local,
    /// zeroized when it drops; a ciphertext for a key the caller never gets is not left in the
    /// buffer.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; N],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        let result = self.derive_in_own_frame(rng, ct, ss);
        // As after decapsulation: HKDF's pseudorandom key is left in the frames of the
        // derivation, on this side as on that one.
        wipe_stack_below_scaled::<K::Limbs, KDF_ENCAPS_STACK_PER_LIMB, KDF_ENCAPS_STACK_FIXED>();
        result
    }
}

/// What [`wipe_stack_below_scaled`] overwrites after encapsulation with HKDF: this many `K::Limbs`
/// values and this many words. Measured in x86-64 release builds (rustc 1.88 and 1.97) with
/// SHA-256, the operation uses 7160 bytes at RSA-2048, 9336 at RSA-3072, 12280 at RSA-4096 and
/// 24056 at RSA-8192; these cover 8320, 11648, 14976 and 28288, the difference being room for
/// a compiler that lays the frames out less tightly.
const KDF_ENCAPS_STACK_PER_LIMB: usize = 26;
const KDF_ENCAPS_STACK_FIXED: usize = 208;

impl<K: RSASigningSize, H: HKDFParams, const SS_LEN: usize>
    RSASVEKDFEncapsulator<'_, '_, '_, K, H, SS_LEN>
{
    /// The work of `encaps_out`. Never inlined, so that what it and the derivation leave lies
    /// below its caller's frame, where [`wipe_stack_below_scaled`] reaches it.
    #[allow(non_snake_case)]
    #[inline(never)]
    fn derive_in_own_frame<const N: usize>(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; N],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        K: RSASize<Modulus = [u8; N]>,
    {
        ss.zeroize();
        ct.fill(0);
        service_gate::check_kem()?;
        let mut Z = KeyMaterial::<N>::new();
        // Made without its gate, which this worker passed when it was made.
        RSASVEEncapsulator { pk: self.pk }.encaps_out(rng, ct, &mut Z)?;
        if let Err(e) = derive::<K, H, N, SS_LEN>(self.params, &Z, ss) {
            ct.fill(0);
            return Err(e);
        }
        Ok(N)
    }
}

/// The decapsulator [`DecapsulatingKey::create_decapsulator`] hands out over [`KDFParams`]: it
/// borrows the key, holds the parameters, and derives the key from each ciphertext's `Z`.
pub struct RSASVEKDFDecapsulator<'k, 'p, 's, K: RSASize, H: HKDFParams, const SS_LEN: usize> {
    sk: &'k RSAKEMPrivateKey<K>,
    params: KDFParams<'p, HKDFDescription<'s, H>, SS_LEN>,
}

impl<K: RSASize, H: HKDFParams, const SS_LEN: usize> Algorithm
    for RSASVEKDFDecapsulator<'_, '_, '_, K, H, SS_LEN>
{
    const ALG_NAME: &'static str = RSASVE_HKDF::<K, H>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = RSASVE_HKDF::<K, H>::MAX_SECURITY_STRENGTH;
}

impl<K, H, const N: usize, const SS_LEN: usize> KEMDecapsulator<N, SS_LEN>
    for RSASVEKDFDecapsulator<'_, '_, '_, K, H, SS_LEN>
where
    K: RSASigningSize + RSASize<Modulus = [u8; N]>,
    H: HKDFParams,
{
    /// RSASVE.RECOVER for `Z`, then HKDF over it; a ciphertext RSASVE refuses is refused here
    /// with the caller's buffer zeroized.
    fn decaps_out(&self, ct: &[u8; N], ss: &mut KeyMaterial<SS_LEN>) -> Result<usize, KEMError> {
        let result = self.derive_in_own_frame(ct, ss);
        // HKDF's pseudorandom key, from which every key under this `Z` follows, is left in
        // the frames of the derivation: the whole operation's stack is overwritten.
        wipe_stack_below_scaled::<K::Limbs, KDF_DECAPS_STACK_PER_LIMB, KDF_DECAPS_STACK_FIXED>();
        result
    }
}

/// What [`wipe_stack_below_scaled`] overwrites after decapsulation with HKDF: this many `K::Limbs`
/// values and this many words. Measured in x86-64 release builds (rustc 1.88 and 1.97) with
/// SHA-256, the operation, RSASVE.RECOVER's own wipe included, uses 12024 bytes at RSA-2048,
/// 16504 at RSA-3072, 20984 at RSA-4096 and 38904 at RSA-8192; these cover 12800, 17408, 22016
/// and 40448.
const KDF_DECAPS_STACK_PER_LIMB: usize = 36;
const KDF_DECAPS_STACK_FIXED: usize = 448;

impl<K: RSASigningSize, H: HKDFParams, const SS_LEN: usize>
    RSASVEKDFDecapsulator<'_, '_, '_, K, H, SS_LEN>
{
    /// The work of `decaps_out`. Never inlined, so that what it and the derivation leave lies
    /// below its caller's frame, where [`wipe_stack_below_scaled`] reaches it.
    #[allow(non_snake_case)]
    #[inline(never)]
    fn derive_in_own_frame<const N: usize>(
        &self,
        ct: &[u8; N],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        K: RSASize<Modulus = [u8; N]>,
    {
        ss.zeroize();
        service_gate::check_kem()?;
        let mut Z = KeyMaterial::<N>::new();
        // Made without its gate, which this worker passed when it was made.
        RSASVEDecapsulator { sk: self.sk }.decaps_out(ct, &mut Z)?;
        derive::<K, H, N, SS_LEN>(self.params, &Z, ss)?;
        Ok(SS_LEN)
    }
}

impl<'p, 's, K, H, const N: usize, const SS_LEN: usize>
    EncapsulatingKey<KDFParams<'p, HKDFDescription<'s, H>, SS_LEN>, N, SS_LEN>
    for RSAKEMPublicKey<K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; N]>,
    H: HKDFParams,
{
    type Algorithm = RSASVE_HKDF<K, H>;
    type Encapsulator<'k>
        = RSASVEKDFEncapsulator<'k, 'p, 's, K, H, SS_LEN>
    where
        Self: 'k;

    /// The length is checked at compile time; the description validated its salt when it was
    /// made, so this fails only where the `fips` feature's gate, the RSA self-test, refuses.
    /// HKDF's own gate is asked by each derivation.
    fn create_encapsulator<'k>(
        &'k self,
        params: KDFParams<'p, HKDFDescription<'s, H>, SS_LEN>,
    ) -> Result<Self::Encapsulator<'k>, KEMError> {
        const { len_check::<H, SS_LEN>() };
        service_gate::admit_kem()?;
        Ok(RSASVEKDFEncapsulator { pk: self, params })
    }
}

impl<'p, 's, K, H, const N: usize, const SS_LEN: usize>
    DecapsulatingKey<KDFParams<'p, HKDFDescription<'s, H>, SS_LEN>, N, SS_LEN>
    for RSAKEMPrivateKey<K>
where
    K: RSASigningSize + RSASize<Modulus = [u8; N]>,
    H: HKDFParams,
{
    type Algorithm = RSASVE_HKDF<K, H>;
    type Decapsulator<'k>
        = RSASVEKDFDecapsulator<'k, 'p, 's, K, H, SS_LEN>
    where
        Self: 'k;

    /// As [`EncapsulatingKey::create_encapsulator`], and fails for a key that was never filled.
    fn create_decapsulator<'k>(
        &'k self,
        params: KDFParams<'p, HKDFDescription<'s, H>, SS_LEN>,
    ) -> Result<Self::Decapsulator<'k>, KEMError> {
        const { len_check::<H, SS_LEN>() };
        service_gate::admit_kem()?;
        self.check_filled()?;
        Ok(RSASVEKDFDecapsulator { sk: self, params })
    }
}
