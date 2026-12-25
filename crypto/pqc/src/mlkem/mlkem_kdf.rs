//! The KEM roles of this module's keys over [`KDFParams`]: ML-KEM with its shared secret derived
//! through a KDF, the algorithms [`MLKEM512_HKDF_SHA256`], [`MLKEM768_HKDF_SHA512`] and
//! [`MLKEM1024_HKDF_SHA512`] of `bouncycastle_pqc::mlkem_common::kdf`, which says what is derived
//! and why the ciphertext is not part of the info. A worker, which that module defines for both
//! ML-KEM modules, borrows the key, plain or expanded, as the plain ML-KEM workers do, runs the
//! key's plain ML-KEM operation and derives from its 𝐾 through the parameter set's
//! [`MLKEMKDFPairing`] with the KDF of the parameters; a key is paired with one KDF, so the
//! parameter type selects the algorithm and names the derived key's length, and a KDF the key is
//! not paired with is a compile error.

use crate::mlkem::mlkem::{MLKEM, MLKEM_SS_LEN};
use crate::mlkem::mlkem_keys::{
    MLKEMPrivateKey, MLKEMPrivateKeyExpanded, MLKEMPublicKey, MLKEMPublicKeyExpanded,
};
use crate::mlkem::params::{CiphertextLen, MLKEMParams};
use crate::mlkem_common::kdf::{
    MLKEMKDFDecapsulator, MLKEMKDFEncapsulator, MLKEMKDFPairing, PairedKDF, PlainDecaps,
    PlainEncaps,
};
use bouncycastle_core::errors::KEMError;
use bouncycastle_core::kdf_params::{KDFDescription, KDFParams};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::traits::{KEMDecapsulator, KEMEncapsulator, RNG};

// Imports needed for docs
#[allow(unused_imports)]
use crate::mlkem_common::kdf::{MLKEM512_HKDF_SHA256, MLKEM768_HKDF_SHA512, MLKEM1024_HKDF_SHA512};
// End imports needed for docs

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize> PlainEncaps<CT_LEN>
    for MLKEMPublicKey<P>
{
    // Inlined so that the encapsulation's frames merge into the worker's one-shot instead of
    // stacking under it; the KDF rows of the ML-KEM stack harness show the difference.
    #[inline(always)]
    fn encaps_K(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        K: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<usize, KEMError> {
        MLKEM::<P>::encaps_with_rng(self, rng, ct, K)
    }
}

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize> PlainEncaps<CT_LEN>
    for MLKEMPublicKeyExpanded<P>
{
    // Inlined so that the encapsulation's frames merge into the worker's one-shot instead of
    // stacking under it; the KDF rows of the ML-KEM stack harness show the difference.
    #[inline(always)]
    fn encaps_K(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        K: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<usize, KEMError> {
        MLKEM::<P>::encaps_with_rng(self, rng, ct, K)
    }
}

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize> PlainDecaps<CT_LEN>
    for MLKEMPrivateKey<P>
{
    fn decaps_K(
        &self,
        ct: &[u8; CT_LEN],
        K: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<usize, KEMError> {
        MLKEM::<P>::decaps_checked(self, ct, K)
    }
}

impl<P: MLKEMParams + CiphertextLen<CT_LEN>, const CT_LEN: usize> PlainDecaps<CT_LEN>
    for MLKEMPrivateKeyExpanded<P>
{
    fn decaps_K(
        &self,
        ct: &[u8; CT_LEN],
        K: &mut KeyMaterial<MLKEM_SS_LEN>,
    ) -> Result<usize, KEMError> {
        MLKEM::<P>::decaps_checked(self, ct, K)
    }
}

impl<'p, P, D, const CT_LEN: usize, const SS_LEN: usize>
    EncapsulatingKey<KDFParams<'p, D, SS_LEN>, CT_LEN, SS_LEN> for MLKEMPublicKey<P>
where
    P: MLKEMParams + CiphertextLen<CT_LEN> + MLKEMKDFPairing<D, SS_LEN>,
    D: KDFDescription + PairedKDF + ?Sized,
{
    type Algorithm = <P as MLKEMKDFPairing<D, SS_LEN>>::Algorithm;
    type Encapsulator<'k>
        = MLKEMKDFEncapsulator<'k, 'p, P, D, Self, SS_LEN>
    where
        P: 'k;

    /// The length is checked at compile time; a KDF validated what it was made from, and
    /// refuses at the derivation an instance that has since absorbed input.
    fn create_encapsulator<'k>(
        &'k self,
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<Self::Encapsulator<'k>, KEMError> {
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::require_passed()?;
        Ok(MLKEMKDFEncapsulator::new(self, params))
    }

    // The one-shots go to the wiped entry points, whose bodies ask the gate, and not through
    // `create_encapsulator`: with the `fips` feature its refusal would give each of them a frame
    // between its caller and the wipe.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        params: KDFParams<'p, D, SS_LEN>,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        let worker: Self::Encapsulator<'_> = MLKEMKDFEncapsulator::new(self, params);
        KEMEncapsulator::<CT_LEN, SS_LEN>::encaps_out(&worker, rng, ct, ss)
    }

    fn encaps(
        &self,
        rng: &mut dyn RNG,
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        let worker: Self::Encapsulator<'_> = MLKEMKDFEncapsulator::new(self, params);
        KEMEncapsulator::<CT_LEN, SS_LEN>::encaps(&worker, rng)
    }
}

impl<'p, P, D, const CT_LEN: usize, const SS_LEN: usize>
    EncapsulatingKey<KDFParams<'p, D, SS_LEN>, CT_LEN, SS_LEN> for MLKEMPublicKeyExpanded<P>
where
    P: MLKEMParams + CiphertextLen<CT_LEN> + MLKEMKDFPairing<D, SS_LEN>,
    D: KDFDescription + PairedKDF + ?Sized,
{
    type Algorithm = <P as MLKEMKDFPairing<D, SS_LEN>>::Algorithm;
    type Encapsulator<'k>
        = MLKEMKDFEncapsulator<'k, 'p, P, D, Self, SS_LEN>
    where
        P: 'k;

    /// The length is checked at compile time; a KDF validated what it was made from, and
    /// refuses at the derivation an instance that has since absorbed input.
    fn create_encapsulator<'k>(
        &'k self,
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<Self::Encapsulator<'k>, KEMError> {
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::require_passed()?;
        Ok(MLKEMKDFEncapsulator::new(self, params))
    }

    // The one-shots go to the wiped entry points, whose bodies ask the gate, and not through
    // `create_encapsulator`: with the `fips` feature its refusal would give each of them a frame
    // between its caller and the wipe.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        params: KDFParams<'p, D, SS_LEN>,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        let worker: Self::Encapsulator<'_> = MLKEMKDFEncapsulator::new(self, params);
        KEMEncapsulator::<CT_LEN, SS_LEN>::encaps_out(&worker, rng, ct, ss)
    }

    fn encaps(
        &self,
        rng: &mut dyn RNG,
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        let worker: Self::Encapsulator<'_> = MLKEMKDFEncapsulator::new(self, params);
        KEMEncapsulator::<CT_LEN, SS_LEN>::encaps(&worker, rng)
    }
}

impl<'p, P, D, const CT_LEN: usize, const SS_LEN: usize>
    DecapsulatingKey<KDFParams<'p, D, SS_LEN>, CT_LEN, SS_LEN> for MLKEMPrivateKey<P>
where
    P: MLKEMParams + CiphertextLen<CT_LEN> + MLKEMKDFPairing<D, SS_LEN>,
    D: KDFDescription + PairedKDF + ?Sized,
{
    type Algorithm = <P as MLKEMKDFPairing<D, SS_LEN>>::Algorithm;
    type Decapsulator<'k>
        = MLKEMKDFDecapsulator<'k, 'p, P, D, Self, SS_LEN>
    where
        P: 'k;

    /// The length is checked at compile time; a KDF validated what it was made from, and
    /// refuses at the derivation an instance that has since absorbed input.
    fn create_decapsulator<'k>(
        &'k self,
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<Self::Decapsulator<'k>, KEMError> {
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::require_passed()?;
        Ok(MLKEMKDFDecapsulator::new(self, params))
    }

    // The one-shots go to the wiped entry points, whose bodies ask the gate, and not through
    // `create_decapsulator`: with the `fips` feature its refusal would give each of them a frame
    // between its caller and the wipe.
    fn decaps_out(
        &self,
        ct: &[u8; CT_LEN],
        params: KDFParams<'p, D, SS_LEN>,
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        let worker: Self::Decapsulator<'_> = MLKEMKDFDecapsulator::new(self, params);
        KEMDecapsulator::<CT_LEN, SS_LEN>::decaps_out(&worker, ct, ss)
    }

    fn decaps(
        &self,
        ct: &[u8; CT_LEN],
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        let worker: Self::Decapsulator<'_> = MLKEMKDFDecapsulator::new(self, params);
        KEMDecapsulator::<CT_LEN, SS_LEN>::decaps(&worker, ct)
    }
}

impl<'p, P, D, const CT_LEN: usize, const SS_LEN: usize>
    DecapsulatingKey<KDFParams<'p, D, SS_LEN>, CT_LEN, SS_LEN> for MLKEMPrivateKeyExpanded<P>
where
    P: MLKEMParams + CiphertextLen<CT_LEN> + MLKEMKDFPairing<D, SS_LEN>,
    D: KDFDescription + PairedKDF + ?Sized,
{
    type Algorithm = <P as MLKEMKDFPairing<D, SS_LEN>>::Algorithm;
    type Decapsulator<'k>
        = MLKEMKDFDecapsulator<'k, 'p, P, D, Self, SS_LEN>
    where
        P: 'k;

    /// The length is checked at compile time; a KDF validated what it was made from, and
    /// refuses at the derivation an instance that has since absorbed input.
    fn create_decapsulator<'k>(
        &'k self,
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<Self::Decapsulator<'k>, KEMError> {
        #[cfg(feature = "fips")]
        crate::mlkem::self_test::require_passed()?;
        Ok(MLKEMKDFDecapsulator::new(self, params))
    }

    // The one-shots go to the wiped entry points, whose bodies ask the gate, and not through
    // `create_decapsulator`: with the `fips` feature its refusal would give each of them a frame
    // between its caller and the wipe.
    fn decaps_out(
        &self,
        ct: &[u8; CT_LEN],
        params: KDFParams<'p, D, SS_LEN>,
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        let worker: Self::Decapsulator<'_> = MLKEMKDFDecapsulator::new(self, params);
        KEMDecapsulator::<CT_LEN, SS_LEN>::decaps_out(&worker, ct, ss)
    }

    fn decaps(
        &self,
        ct: &[u8; CT_LEN],
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        let worker: Self::Decapsulator<'_> = MLKEMKDFDecapsulator::new(self, params);
        KEMDecapsulator::<CT_LEN, SS_LEN>::decaps(&worker, ct)
    }
}
