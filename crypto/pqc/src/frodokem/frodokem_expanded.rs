//! The expanded FrodoKEM keys, which hold the whole public matrix A beside the key, generated
//! once from 𝑠𝑒𝑒𝑑A, so that every operation reads its rows rather than generating them.

use crate::frodokem::frodokem::{
    DecapsulatorKey, EXPANDED_COPY_WIPE_ROWS, EXPANDED_COPY_WIPE_WORDS, EncapsulatorKey, FrodoKEM,
    FrodoKEMDecapsulator, FrodoKEMEncapsulator, expand_a,
};
use crate::frodokem::frodokem_keys::{FrodoKEMPrivateKey, FrodoKEMPublicKey};
use crate::frodokem::params::{
    CiphertextLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams,
    FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen,
    SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};
use crate::frodokem_common::{WipeGuard, service_gate};
use crate::key_id::fmt_private_key;
use alloc::boxed::Box;
use alloc::vec;
use bouncycastle_core::errors::{KEMError, KeyDecodingError};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey, RNG};
use core::fmt;
use core::fmt::{Debug, Display, Formatter};
use core::marker::PhantomData;

/// FrodoKEM-976-SHAKE expanded public key.
pub type FrodoKEM976SHAKEPublicKeyExpanded = FrodoKEMPublicKeyExpanded<FrodoKEM976SHAKEParams>;
/// FrodoKEM-976-SHAKE expanded private key.
pub type FrodoKEM976SHAKEPrivateKeyExpanded = FrodoKEMPrivateKeyExpanded<FrodoKEM976SHAKEParams>;
/// FrodoKEM-1344-SHAKE expanded public key.
pub type FrodoKEM1344SHAKEPublicKeyExpanded = FrodoKEMPublicKeyExpanded<FrodoKEM1344SHAKEParams>;
/// FrodoKEM-1344-SHAKE expanded private key.
pub type FrodoKEM1344SHAKEPrivateKeyExpanded = FrodoKEMPrivateKeyExpanded<FrodoKEM1344SHAKEParams>;
/// eFrodoKEM-976-SHAKE expanded public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976SHAKEPublicKeyExpanded = FrodoKEMPublicKeyExpanded<eFrodoKEM976SHAKEParams>;
/// eFrodoKEM-976-SHAKE expanded private key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976SHAKEPrivateKeyExpanded = FrodoKEMPrivateKeyExpanded<eFrodoKEM976SHAKEParams>;
/// eFrodoKEM-1344-SHAKE expanded public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344SHAKEPublicKeyExpanded = FrodoKEMPublicKeyExpanded<eFrodoKEM1344SHAKEParams>;
/// eFrodoKEM-1344-SHAKE expanded private key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344SHAKEPrivateKeyExpanded =
    FrodoKEMPrivateKeyExpanded<eFrodoKEM1344SHAKEParams>;

/// FrodoKEM-976-AES expanded public key.
pub type FrodoKEM976AESPublicKeyExpanded = FrodoKEMPublicKeyExpanded<FrodoKEM976AESParams>;
/// FrodoKEM-976-AES expanded private key.
pub type FrodoKEM976AESPrivateKeyExpanded = FrodoKEMPrivateKeyExpanded<FrodoKEM976AESParams>;
/// FrodoKEM-1344-AES expanded public key.
pub type FrodoKEM1344AESPublicKeyExpanded = FrodoKEMPublicKeyExpanded<FrodoKEM1344AESParams>;
/// FrodoKEM-1344-AES expanded private key.
pub type FrodoKEM1344AESPrivateKeyExpanded = FrodoKEMPrivateKeyExpanded<FrodoKEM1344AESParams>;
/// eFrodoKEM-976-AES expanded public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976AESPublicKeyExpanded = FrodoKEMPublicKeyExpanded<eFrodoKEM976AESParams>;
/// eFrodoKEM-976-AES expanded private key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976AESPrivateKeyExpanded = FrodoKEMPrivateKeyExpanded<eFrodoKEM976AESParams>;
/// eFrodoKEM-1344-AES expanded public key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344AESPublicKeyExpanded = FrodoKEMPublicKeyExpanded<eFrodoKEM1344AESParams>;
/// eFrodoKEM-1344-AES expanded private key.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344AESPrivateKeyExpanded = FrodoKEMPrivateKeyExpanded<eFrodoKEM1344AESParams>;

/// A, all zero: 𝑛² coefficients, on the heap.
fn zeroed_a<P: FrodoKEMParams>() -> Box<[u16]> {
    vec![0u16; const { P::n * P::n }].into_boxed_slice()
}

/// A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A) for the key `pk`, on the heap.
fn expanded_a<P: FrodoKEMParams>(pk: &FrodoKEMPublicKey<P>) -> Box<[u16]> {
    let mut a = zeroed_a::<P>();
    expand_a::<P>(&pk.inner.seed_A, &mut a);
    a
}

/// A FrodoKEM public key with the public matrix A it determines held beside it, so that an
/// encapsulation reads A rather than generating it. It encodes, compares and encapsulates as
/// [`FrodoKEMPublicKey`] does, and gives the same ciphertexts and shared secrets.
///
/// A is 2𝑛² bytes on the heap: 1,905,152 for FrodoKEM-976 and 3,612,672 for FrodoKEM-1344,
/// generated when the key is made.
pub struct FrodoKEMPublicKeyExpanded<P: FrodoKEMParams> {
    pk: FrodoKEMPublicKey<P>,
    /// A, 𝑛 × 𝑛 row-major. Public, as 𝑠𝑒𝑒𝑑A is.
    pub(in crate::frodokem) A: Box<[u16]>,
}

impl<P: FrodoKEMParams> FrodoKEMPublicKeyExpanded<P> {
    /// The public key this key expands.
    pub fn pk(&self) -> &FrodoKEMPublicKey<P> {
        &self.pk
    }
}

impl<P: FrodoKEMParams> From<&FrodoKEMPublicKey<P>> for FrodoKEMPublicKeyExpanded<P> {
    /// A copy of `pk` with A generated from its 𝑠𝑒𝑒𝑑A.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    fn from(pk: &FrodoKEMPublicKey<P>) -> Self {
        service_gate::require();
        Self { pk: pk.clone(), A: expanded_a(pk) }
    }
}

impl<P: FrodoKEMParams> Clone for FrodoKEMPublicKeyExpanded<P> {
    fn clone(&self) -> Self {
        Self { pk: self.pk.clone(), A: self.A.clone() }
    }
}

impl<P: FrodoKEMParams + PublicKeyLen<PK_LEN>, const PK_LEN: usize> PublicKey<PK_LEN>
    for FrodoKEMPublicKeyExpanded<P>
{
    fn encode(&self) -> [u8; PK_LEN] {
        self.pk.encode()
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        self.pk.encode_out(out)
    }

    /// Decodes as [`FrodoKEMPublicKey`] does, then generates A.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        service_gate::admit_decoding()?;
        Ok(Self::from(&FrodoKEMPublicKey::from_bytes(bytes)?))
    }
}

impl<P: FrodoKEMParams> PartialEq for FrodoKEMPublicKeyExpanded<P> {
    /// A is determined by the key, so the keys alone are compared.
    fn eq(&self, other: &Self) -> bool {
        self.pk == other.pk
    }
}

impl<P: FrodoKEMParams> Eq for FrodoKEMPublicKeyExpanded<P> {}

/// The key's type and the identifier [`FrodoKEMPublicKey`] shows.
impl<P: FrodoKEMParams> Debug for FrodoKEMPublicKeyExpanded<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.pk.inner.fmt_debug(f, "FrodoKEMPublicKeyExpanded")
    }
}

impl<P: FrodoKEMParams> Display for FrodoKEMPublicKeyExpanded<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

/// A FrodoKEM private key with the public matrix A held beside it, so that decapsulation's
/// re-encryption reads A rather than generating it. It encodes, compares and decapsulates as
/// [`FrodoKEMPrivateKey`] does, and gives the same shared secrets; key generation into it
/// generates A once and reads it from there.
///
/// The key and A are on the heap: A is 2𝑛² bytes, 1,905,152 for FrodoKEM-976 and 3,612,672 for
/// FrodoKEM-1344, and the key the size of [`FrodoKEMPrivateKey`]. The private key is zeroized
/// when dropped, as [`FrodoKEMPrivateKey`] is; A is public and is not.
pub struct FrodoKEMPrivateKeyExpanded<P: FrodoKEMParams> {
    /// Boxed, so that a move of this key moves no secret.
    sk: Box<FrodoKEMPrivateKey<P>>,
    /// A, 𝑛 × 𝑛 row-major.
    A: Box<[u16]>,
}

impl<P: FrodoKEMParams> FrodoKEMPrivateKeyExpanded<P> {
    /// The all-zero key, with A all zero, for [`generate_out`](bouncycastle_core::traits::KeyPairGenerator::generate_out) and
    /// [`from_seed_out`](bouncycastle_core::traits::KeyPairFromSeed::from_seed_out) to fill; see [`FrodoKEMPrivateKey::zeroized`].
    pub fn zeroized() -> Self {
        Self { sk: Box::new(FrodoKEMPrivateKey::zeroized()), A: zeroed_a::<P>() }
    }

    /// The public key this private key holds; refused for a key never filled, as
    /// [`FrodoKEMPrivateKey::pk`] is.
    pub fn pk(&self) -> Result<&FrodoKEMPublicKey<P>, KEMError> {
        self.sk.pk()
    }

    /// A copy of `sk`, written into a key on the heap field by field under a wipe of the stack
    /// the copying and the allocation used.
    fn boxed_copy(sk: &FrodoKEMPrivateKey<P>) -> Box<FrodoKEMPrivateKey<P>> {
        let _wipe = WipeGuard::<P::Row, EXPANDED_COPY_WIPE_ROWS, EXPANDED_COPY_WIPE_WORDS>::new();
        Self::boxed_copy_body(sk)
    }

    /// [`Self::boxed_copy`]'s body. Never inlined, so that what it leaves lies below the entry
    /// point's frame, which wipes it.
    #[inline(never)]
    fn boxed_copy_body(sk: &FrodoKEMPrivateKey<P>) -> Box<FrodoKEMPrivateKey<P>> {
        let mut copy = Box::new(FrodoKEMPrivateKey::<P>::zeroized());
        copy.s.as_mut().copy_from_slice(sk.s.as_ref());
        copy.pk.inner.copy_from(&sk.pk.inner);
        copy.S_T.as_mut().copy_from_slice(sk.S_T.as_ref());
        // 𝑝𝑘ℎ marks the key filled, so it is written last.
        copy.pkh = sk.pkh;
        copy
    }

    /// [`Clone::clone`]'s body, the key and A copied under its entry point's wipe; never inlined,
    /// as [`Self::boxed_copy_body`] is.
    #[inline(never)]
    fn clone_body(&self) -> Self {
        Self { sk: Self::boxed_copy_body(&self.sk), A: self.A.clone() }
    }
}

impl<P: FrodoKEMParams> From<&FrodoKEMPrivateKey<P>> for FrodoKEMPrivateKeyExpanded<P> {
    /// A copy of `sk` with A generated from its 𝑠𝑒𝑒𝑑A.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    fn from(sk: &FrodoKEMPrivateKey<P>) -> Self {
        service_gate::require();
        Self { sk: Self::boxed_copy(sk), A: expanded_a(&sk.pk) }
    }
}

/// A copy of the key and of A, made where the copy lives.
impl<P: FrodoKEMParams> Clone for FrodoKEMPrivateKeyExpanded<P> {
    fn clone(&self) -> Self {
        let _wipe = WipeGuard::<P::Row, EXPANDED_COPY_WIPE_ROWS, EXPANDED_COPY_WIPE_WORDS>::new();
        self.clone_body()
    }
}

impl<P: FrodoKEMParams + PrivateKeyLen<SK_LEN>, const SK_LEN: usize> PrivateKey<SK_LEN>
    for FrodoKEMPrivateKeyExpanded<P>
{
    /// As [`FrodoKEMPrivateKey`]'s `encode`.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    fn encode(&self) -> [u8; SK_LEN] {
        self.sk.encode()
    }

    /// As [`FrodoKEMPrivateKey`]'s `encode_out`.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational:
    /// `bouncycastle-fips`'s `power_on_self_tests()`, called first, reports that as an `Err`.
    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        self.sk.encode_out(out)
    }

    /// Decodes as [`FrodoKEMPrivateKey::from_bytes_out`] does, into the key on the heap, then
    /// generates A.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let mut sk = Box::new(FrodoKEMPrivateKey::zeroized());
        FrodoKEMPrivateKey::from_bytes_out(bytes, &mut sk)?;
        let A = expanded_a(&sk.pk);
        Ok(Self { sk, A })
    }
}

impl<P: FrodoKEMParams> PartialEq for FrodoKEMPrivateKeyExpanded<P> {
    /// As [`FrodoKEMPrivateKey`]'s, in constant time; A is determined by the key.
    fn eq(&self, other: &Self) -> bool {
        *self.sk == *other.sk
    }
}

impl<P: FrodoKEMParams> Eq for FrodoKEMPrivateKeyExpanded<P> {}

/// The key's type and an identifier of its public key (a 20-byte XOR fold of 𝑝𝑘ℎ), or
/// `no key` for a key never filled; nothing of the private key.
impl<P: FrodoKEMParams> Debug for FrodoKEMPrivateKeyExpanded<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_private_key(
            f,
            format_args!("FrodoKEMPrivateKeyExpanded<{}>", P::ALG_NAME),
            self.sk.pkh.as_ref(),
        )
    }
}

/// The same as `Debug`.
impl<P: FrodoKEMParams> Display for FrodoKEMPrivateKeyExpanded<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

/// Generation fills the key and A in place, A generated once and read from there; the public key
/// is a copy of the one the key holds, not expanded.
impl<P: FrodoKEMParams> KeyPairGenerator for FrodoKEMPrivateKeyExpanded<P> {
    type PublicKey = FrodoKEMPublicKey<P>;
    type Error = KEMError;

    fn zeroized() -> Self {
        Self::zeroized()
    }

    /// As [`KeyPairGenerator::generate_out`](bouncycastle_core::traits::KeyPairGenerator::generate_out).
    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KEMError> {
        FrodoKEM::<P>::keygen_out_expanded(rng, &mut sk.sk, &mut sk.A)
    }

    fn pub_key(&self) -> Result<FrodoKEMPublicKey<P>, KEMError> {
        self.pk().cloned()
    }
}

/// The seed is 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧, as for [`FrodoKEMPrivateKey`].
impl<P: KeyGenRandomnessLen<SEED_LEN>, const SEED_LEN: usize> KeyPairFromSeed<SEED_LEN>
    for FrodoKEMPrivateKeyExpanded<P>
{
    fn from_seed_out(seed: &KeyMaterial<SEED_LEN>, sk: &mut Self) -> Result<(), KEMError> {
        FrodoKEM::<P>::keygen_from_seed_out_expanded(seed, &mut sk.sk, &mut sk.A)
    }
}

impl<P: FrodoKEMParams> EncapsulatorKey<P> for FrodoKEMPublicKeyExpanded<P> {
    fn encaps_out_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        FrodoKEM::<P>::encaps_with_rng_cached(&self.pk, &self.A, rng, ct, ss)
    }

    fn encaps_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        FrodoKEM::<P>::encaps_pair_cached(&self.pk, &self.A, rng)
    }
}

impl<P: FrodoKEMParams> DecapsulatorKey<P> for FrodoKEMPrivateKeyExpanded<P> {
    fn decaps_out_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        ct: &[u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        FrodoKEM::<P>::decaps_checked_cached(&self.sk, &self.A, ct, ss)
    }

    fn decaps_wiped<const CT_LEN: usize, const SS_LEN: usize>(
        &self,
        ct: &[u8; CT_LEN],
    ) -> Result<KeyMaterial<SS_LEN>, KEMError>
    where
        P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
    {
        FrodoKEM::<P>::decaps_pair_cached(&self.sk, &self.A, ct)
    }
}

impl<P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>, const CT_LEN: usize, const SS_LEN: usize>
    EncapsulatingKey<(), CT_LEN, SS_LEN> for FrodoKEMPublicKeyExpanded<P>
{
    type Algorithm = FrodoKEM<P>;
    type Encapsulator<'k>
        = FrodoKEMEncapsulator<'k, P, Self>
    where
        P: 'k;

    fn create_encapsulator<'k>(&'k self, _params: ()) -> Result<Self::Encapsulator<'k>, KEMError> {
        service_gate::admit()?;
        Ok(FrodoKEMEncapsulator { pk: self, _params: PhantomData })
    }

    // To the wiped entry point and not through `create_encapsulator`, as [`FrodoKEMPublicKey`]'s.
    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        _params: (),
        ct: &mut [u8; CT_LEN],
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        self.encaps_out_wiped(rng, ct, ss)
    }

    /// The pair built under the wipe and returned to the caller's slot.
    fn encaps(
        &self,
        rng: &mut dyn RNG,
        _params: (),
    ) -> Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> {
        self.encaps_wiped(rng)
    }
}

impl<P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>, const CT_LEN: usize, const SS_LEN: usize>
    DecapsulatingKey<(), CT_LEN, SS_LEN> for FrodoKEMPrivateKeyExpanded<P>
{
    type Algorithm = FrodoKEM<P>;
    type Decapsulator<'k>
        = FrodoKEMDecapsulator<'k, P, Self>
    where
        P: 'k;

    /// A key never filled is refused when it decapsulates, as [`FrodoKEMPrivateKey`]'s is.
    fn create_decapsulator<'k>(&'k self, _params: ()) -> Result<Self::Decapsulator<'k>, KEMError> {
        service_gate::admit()?;
        Ok(FrodoKEMDecapsulator { sk: self, _params: PhantomData })
    }

    // To the wiped entry point and not through `create_decapsulator`, as [`FrodoKEMPrivateKey`]'s.
    fn decaps_out(
        &self,
        ct: &[u8; CT_LEN],
        _params: (),
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KEMError> {
        self.decaps_out_wiped(ct, ss)
    }

    /// The shared secret built under the wipe and returned to the caller's slot.
    fn decaps(&self, ct: &[u8; CT_LEN], _params: ()) -> Result<KeyMaterial<SS_LEN>, KEMError> {
        self.decaps_wiped(ct)
    }
}

#[cfg(test)]
// Test code: a panic is how a test reports failure, and its indices, casts and arithmetic are on
// fixed values.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use super::*;
    use crate::frodokem_common::SEED_A_LEN;
    use crate::frodokem_common::aux_functions::generator;
    use crate::frodokem_common::matrix_gen::MatrixGenerator;
    use bouncycastle_core::key_material::KeyType;

    /// Every row of `a` against the row generator's row of the A that `seed_A` determines.
    #[allow(non_snake_case)]
    fn assert_rows<P: FrodoKEMParams>(a: &[u16], seed_A: &[u8; SEED_A_LEN], what: &str) {
        assert_eq!(a.len(), P::n * P::n, "{}: {what}: length", P::ALG_NAME);
        let generator = generator::<P>(seed_A);
        let mut row = vec![0u16; P::n];
        for (k, cached) in a.chunks_exact(P::n).enumerate() {
            generator.row_out(k, &mut row);
            assert_eq!(cached, &row[..], "{}: {what}: row {k}", P::ALG_NAME);
        }
    }

    /// The A of an expanded key made by each constructor, against the row generator.
    #[allow(non_snake_case)]
    fn check<P: KeyGenRandomnessLen<SEED_LEN>, const SEED_LEN: usize>() {
        let bytes: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(53) ^ 0x6e);
        let seed = KeyMaterial::<SEED_LEN>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap();
        let (pk, sk) = FrodoKEMPrivateKeyExpanded::<P>::from_seed(&seed).unwrap();
        let seed_A = pk.inner.seed_A;
        assert_rows::<P>(&sk.A, &seed_A, "key generation");
        assert_rows::<P>(&FrodoKEMPublicKeyExpanded::from(&pk).A, &seed_A, "public key");
        assert_rows::<P>(&FrodoKEMPrivateKeyExpanded::from(&*sk.sk).A, &seed_A, "private key");
        assert_rows::<P>(&sk.clone().A, &seed_A, "clone");
    }

    #[test]
    fn every_cached_row_is_the_generators() {
        check::<FrodoKEM976SHAKEParams, 88>();
        check::<FrodoKEM1344SHAKEParams, 112>();
        check::<eFrodoKEM976SHAKEParams, 64>();
        check::<eFrodoKEM1344SHAKEParams, 80>();
        check::<FrodoKEM976AESParams, 88>();
        check::<FrodoKEM1344AESParams, 112>();
        check::<eFrodoKEM976AESParams, 64>();
        check::<eFrodoKEM1344AESParams, 80>();
    }
}
