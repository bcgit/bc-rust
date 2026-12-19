//! The eight FrodoKEM parameter sets, as a sealed trait with one type per set, shared by the
//! FrodoKEM modules.
//!
//! [`FrodoKEMParams`] holds the values of the specification's Table A.1 and Table A.2 for each set
//! and the algorithm metadata; its crate-private supertrait holds the buffer types whose lengths
//! the set fixes, the distribution table and the generator of the public matrix A. The sizes of
//! Tables A.5 and A.6 are each a function of those values, so they are written once as defaulted
//! associated consts; `params::tests` checks every derivation against the tabulated figures.

use crate::frodokem_common::matrix_gen::{
    AES128MatrixGenerator, MatrixGenerator, SHAKE128MatrixGenerator,
};
use crate::frodokem_common::{D, NBAR, SEED_A_LEN};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_utils::secret::ZeroizablePrimitive;

/// A fixed-size byte buffer whose length depends on the parameter set.
///
/// [`ZeroizablePrimitive`] rather than [`Default`] supplies the all-zero value, because `Default`
/// for arrays stops at 32 elements and most buffers here are longer than that.
// Used only as a bound on `FrodoKEMParamsInternal`'s associated types below. rustc 1.88's
// dead-code pass does not count that as a use in a crate-private module (1.100 does).
#[allow(dead_code)]
pub trait ByteBuffer: ZeroizablePrimitive + AsRef<[u8]> + AsMut<[u8]> {}
impl<const N: usize> ByteBuffer for [u8; N] {}

/// A fixed-size buffer of matrix coefficients whose length depends on the parameter set.
// Used only as a bound on `FrodoKEMParamsInternal`'s associated types below. rustc 1.88's
// dead-code pass does not count that as a use in a crate-private module (1.100 does).
#[allow(dead_code)]
pub trait CoeffBuffer<T>: ZeroizablePrimitive + AsRef<[T]> + AsMut<[T]> {}
impl<const N: usize> CoeffBuffer<i8> for [i8; N] {}
impl<const N: usize> CoeffBuffer<i16> for [i16; N] {}
impl<const N: usize> CoeffBuffer<u16> for [u16; N] {}

/// What the implementation reads from a parameter set beyond its public values: the generator of A,
/// the distribution table and the buffer types whose lengths the set fixes.
///
/// Crate-private, so a caller cannot name these items or depend on them; as the supertrait of
/// [`FrodoKEMParams`] it also seals that trait, so the four marker types of this module are the
/// only implementations.
#[allow(non_upper_case_globals)]
pub(crate) trait FrodoKEMParamsInternal {
    /// 𝑇𝜒, the distribution table of Table A.4, all 𝑑 + 1 entries.
    const T_chi: &'static [u16];

    /// The generator of the public matrix A (Section 7.7), one row at a time.
    type Gen: MatrixGenerator;
    /// A packed 𝑛 × 𝑛̅ (or 𝑛̅ × 𝑛) matrix: 𝑏 in a public key, 𝑐1 in a ciphertext.
    type PackedMatrix: ByteBuffer;
    /// One 𝑙𝑒𝑛𝑠𝑒𝑐 value: 𝑠, 𝑝𝑘ℎ, 𝑢, 𝑘, 𝑠𝑠.
    type Sec: ByteBuffer;
    /// 𝑠𝑒𝑒𝑑𝑆𝐸.
    type SeedSE: ByteBuffer;
    /// One row of A, 𝑛 coefficients; also the unit the stack wipes are scaled in.
    type Row: CoeffBuffer<u16> + ZeroizablePrimitive;
    /// An 𝑛̅ × 𝑛 matrix of signed 16-bit coefficients: S^T in a private key, which is decoded as
    /// the specification encodes it (Section 8.1, step 10).
    type SmallMatrix: CoeffBuffer<i16>;
    /// An 𝑛̅ × 𝑛 matrix of samples this library draws itself (S′, Sections 8.2 and 8.3): each is
    /// in [−𝑑, 𝑑], 𝑑 = 10 or 6 (Table A.1), so it fits an `i8`.
    type SampledMatrix: CoeffBuffer<i8>;
    /// An 𝑛̅ × 𝑛 matrix modulo 𝑞: the accumulator in which B′ (or B′′) is built.
    type WideMatrix: CoeffBuffer<u16>;
    /// 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧, as drawn from an RNG for key generation.
    type KeyGenRandomness: ByteBuffer;
    /// 𝑢 ‖ 𝑠𝑎𝑙𝑡, as drawn from an RNG for encapsulation.
    type EncapsRandomness: ByteBuffer;

    /// The length of a packed 𝑛 × 𝑛̅ matrix, 𝐷𝑛𝑛̅ bits: the length of its buffer type, which
    /// `params::tests` checks against 𝑛.
    const PACKED_LEN: usize = size_of::<Self::PackedMatrix>();
    /// The length of 𝑐2, a packed 𝑛̅ × 𝑛̅ matrix: 𝐷𝑛̅² bits.
    const C2_LEN: usize = D * NBAR * NBAR / 8;
}

/// One FrodoKEM parameter set: the values of Tables A.1 and A.2, and the sizes of Tables A.5 and
/// A.6.
///
/// Sealed, so the four marker types of this module are the only implementations.
#[allow(non_upper_case_globals)]
pub trait FrodoKEMParams: FrodoKEMParamsInternal {
    /* Table A.1 and Table A.2: the values assigned by each parameter set. */

    /// 𝑛, the dimension of the public matrix A.
    const n: usize;
    /// 𝐵, the number of bits encoded in each coefficient of 𝐸𝑛𝑐𝑜𝑑𝑒's output.
    const B: usize;
    /// 𝑙𝑒𝑛𝑠𝑒𝑐 in bytes: the length of 𝑠, 𝑝𝑘ℎ, 𝑢, 𝑘 and the shared secret.
    const SEC_LEN: usize;
    /// 𝑙𝑒𝑛𝑆𝐸 in bytes: the length of 𝑠𝑒𝑒𝑑𝑆𝐸 (Table A.2).
    const SEED_SE_LEN: usize;
    /// 𝑙𝑒𝑛𝑠𝑎𝑙𝑡 in bytes: the length of the salt carried in the ciphertext, zero for eFrodoKEM
    /// (Table A.2).
    const SALT_LEN: usize;

    /* Algorithm meta-data */

    /// The algorithm name, as the specification writes it.
    const ALG_NAME: &'static str;
    /// The strength claimed for this parameter set: Level 3 (AES192) for 976, Level 5 (AES256)
    /// for 1344 (Introduction).
    const MAX_SECURITY_STRENGTH: SecurityStrength;
    /// The OID in component form, as reported by `AlgorithmOID::OID`.
    const OID: &'static [u32];
    /// The DER encoding of [`FrodoKEMParams::OID`], as reported by `AlgorithmOID::OID_DER`.
    const OID_DER: &'static [u8];

    /* Derived. Never written out per parameter set -- see the module docs. */

    /// Public keys have bitlength 𝑙𝑒𝑛A + 𝐷𝑛𝑛̅ (Section 8).
    const PK_LEN: usize = SEED_A_LEN + Self::PACKED_LEN;
    /// Secret keys have bitlength 2 ∙ 𝑙𝑒𝑛𝑠𝑒𝑐 + 𝑙𝑒𝑛A + 𝐷𝑛𝑛̅ + 16𝑛𝑛̅ (Section 8).
    const SK_LEN: usize = 2 * Self::SEC_LEN + SEED_A_LEN + Self::PACKED_LEN + 2 * Self::n * NBAR;
    /// Ciphertexts have bitlength 𝐷𝑛𝑛̅ + 𝐷𝑛̅² + 𝑙𝑒𝑛𝑠𝑎𝑙𝑡 (Section 8).
    const CT_LEN: usize = Self::PACKED_LEN + Self::C2_LEN + Self::SALT_LEN;
    /// Shared secrets have bitlength 𝑙𝑒𝑛𝑠𝑒𝑐 (Section 8).
    const SS_LEN: usize = Self::SEC_LEN;
    /// The randomness key generation draws, 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧 (Section 8.1, step 1), in one piece.
    const KEYGEN_RND_LEN: usize = Self::SEC_LEN + Self::SEED_SE_LEN + SEED_A_LEN;
    /// The randomness encapsulation draws, 𝑢 ‖ 𝑠𝑎𝑙𝑡 (Section 8.2, step 1), in one piece.
    const ENCAPS_RND_LEN: usize = Self::SEC_LEN + Self::SALT_LEN;
}

/// A parameter set's public-key length as a const generic: `P: PublicKeyLen<N>` has exactly one
/// solution per parameter set, so an impl or method generic over `N` and bound on it infers `N`
/// from `P`. The other length traits are the same for the other arrays a caller hands over.
pub trait PublicKeyLen<const N: usize>: FrodoKEMParams {}
/// See [`PublicKeyLen`].
pub trait PrivateKeyLen<const N: usize>: FrodoKEMParams {}
/// See [`PublicKeyLen`].
pub trait CiphertextLen<const N: usize>: FrodoKEMParams {}
/// See [`PublicKeyLen`].
pub trait SharedSecretLen<const N: usize>: FrodoKEMParams {}
/// See [`PublicKeyLen`]: the length of 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧.
pub trait KeyGenRandomnessLen<const N: usize>: FrodoKEMParams {}
/// See [`PublicKeyLen`]: the length of 𝑢 ‖ 𝑠𝑎𝑙𝑡.
pub trait EncapsRandomnessLen<const N: usize>: FrodoKEMParams {}

/// FrodoKEM-976-SHAKE: salted, A generated with SHAKE128.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrodoKEM976SHAKEParams;
/// FrodoKEM-1344-SHAKE: salted, A generated with SHAKE128.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrodoKEM1344SHAKEParams;
/// eFrodoKEM-976-SHAKE: ephemeral (no salt), A generated with SHAKE128.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct eFrodoKEM976SHAKEParams;
/// eFrodoKEM-1344-SHAKE: ephemeral (no salt), A generated with SHAKE128.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct eFrodoKEM1344SHAKEParams;

/// 𝑇𝜒 for FrodoKEM-976 (Table A.4).
const T_CHI_976: [u16; 11] =
    [5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767];
/// 𝑇𝜒 for FrodoKEM-1344 (Table A.4).
const T_CHI_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

const N_976: usize = 976;
const N_1344: usize = 1344;

/// FrodoKEM-976-AES: salted, A generated with AES128.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrodoKEM976AESParams;
/// FrodoKEM-1344-AES: salted, A generated with AES128.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrodoKEM1344AESParams;
/// eFrodoKEM-976-AES: ephemeral (no salt), A generated with AES128.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct eFrodoKEM976AESParams;
/// eFrodoKEM-1344-AES: ephemeral (no salt), A generated with AES128.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct eFrodoKEM1344AESParams;

impl FrodoKEMParamsInternal for FrodoKEM976SHAKEParams {
    const T_chi: &'static [u16] = &T_CHI_976;
    type Gen = SHAKE128MatrixGenerator<N_976>;
    type PackedMatrix = [u8; 2 * N_976 * NBAR];
    type Sec = [u8; 24];
    type SeedSE = [u8; 48];
    type Row = [u16; N_976];
    type SmallMatrix = [i16; N_976 * NBAR];
    type SampledMatrix = [i8; N_976 * NBAR];
    type WideMatrix = [u16; N_976 * NBAR];
    type KeyGenRandomness = [u8; 88];
    type EncapsRandomness = [u8; 72];
}

impl FrodoKEMParams for FrodoKEM976SHAKEParams {
    const n: usize = N_976;
    const B: usize = 3;
    const SEC_LEN: usize = 24;
    const SEED_SE_LEN: usize = 48;
    const SALT_LEN: usize = 48;
    const ALG_NAME: &'static str = "FrodoKEM-976-SHAKE";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// { id-kem-frodokem 1 }, bc-java's `ISOIECObjectIdentifiers.frodokem976_shake`.
    const OID: &'static [u32] = &[1, 0, 18033, 2, 2, 7, 1];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x01];
}

impl FrodoKEMParamsInternal for FrodoKEM1344SHAKEParams {
    const T_chi: &'static [u16] = &T_CHI_1344;
    type Gen = SHAKE128MatrixGenerator<N_1344>;
    type PackedMatrix = [u8; 2 * N_1344 * NBAR];
    type Sec = [u8; 32];
    type SeedSE = [u8; 64];
    type Row = [u16; N_1344];
    type SmallMatrix = [i16; N_1344 * NBAR];
    type SampledMatrix = [i8; N_1344 * NBAR];
    type WideMatrix = [u16; N_1344 * NBAR];
    type KeyGenRandomness = [u8; 112];
    type EncapsRandomness = [u8; 96];
}

impl FrodoKEMParams for FrodoKEM1344SHAKEParams {
    const n: usize = N_1344;
    const B: usize = 4;
    const SEC_LEN: usize = 32;
    const SEED_SE_LEN: usize = 64;
    const SALT_LEN: usize = 64;
    const ALG_NAME: &'static str = "FrodoKEM-1344-SHAKE";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// { id-kem-frodokem 2 }, bc-java's `ISOIECObjectIdentifiers.frodokem1344_shake`.
    const OID: &'static [u32] = &[1, 0, 18033, 2, 2, 7, 2];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x02];
}

impl FrodoKEMParamsInternal for eFrodoKEM976SHAKEParams {
    const T_chi: &'static [u16] = &T_CHI_976;
    type Gen = SHAKE128MatrixGenerator<N_976>;
    type PackedMatrix = [u8; 2 * N_976 * NBAR];
    type Sec = [u8; 24];
    type SeedSE = [u8; 24];
    type Row = [u16; N_976];
    type SmallMatrix = [i16; N_976 * NBAR];
    type SampledMatrix = [i8; N_976 * NBAR];
    type WideMatrix = [u16; N_976 * NBAR];
    type KeyGenRandomness = [u8; 64];
    type EncapsRandomness = [u8; 24];
}

impl FrodoKEMParams for eFrodoKEM976SHAKEParams {
    const n: usize = N_976;
    const B: usize = 3;
    const SEC_LEN: usize = 24;
    const SEED_SE_LEN: usize = 24;
    const SALT_LEN: usize = 0;
    const ALG_NAME: &'static str = "eFrodoKEM-976-SHAKE";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// { id-kem-frodokem 3 }, bc-java's `ISOIECObjectIdentifiers.efrodokem976_shake`.
    const OID: &'static [u32] = &[1, 0, 18033, 2, 2, 7, 3];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x03];
}

impl FrodoKEMParamsInternal for eFrodoKEM1344SHAKEParams {
    const T_chi: &'static [u16] = &T_CHI_1344;
    type Gen = SHAKE128MatrixGenerator<N_1344>;
    type PackedMatrix = [u8; 2 * N_1344 * NBAR];
    type Sec = [u8; 32];
    type SeedSE = [u8; 32];
    type Row = [u16; N_1344];
    type SmallMatrix = [i16; N_1344 * NBAR];
    type SampledMatrix = [i8; N_1344 * NBAR];
    type WideMatrix = [u16; N_1344 * NBAR];
    type KeyGenRandomness = [u8; 80];
    type EncapsRandomness = [u8; 32];
}

impl FrodoKEMParams for eFrodoKEM1344SHAKEParams {
    const n: usize = N_1344;
    const B: usize = 4;
    const SEC_LEN: usize = 32;
    const SEED_SE_LEN: usize = 32;
    const SALT_LEN: usize = 0;
    const ALG_NAME: &'static str = "eFrodoKEM-1344-SHAKE";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// { id-kem-frodokem 4 }, bc-java's `ISOIECObjectIdentifiers.efrodokem1344_shake`.
    const OID: &'static [u32] = &[1, 0, 18033, 2, 2, 7, 4];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x04];
}

impl PublicKeyLen<{ FrodoKEM976SHAKEParams::PK_LEN }> for FrodoKEM976SHAKEParams {}
impl PrivateKeyLen<{ FrodoKEM976SHAKEParams::SK_LEN }> for FrodoKEM976SHAKEParams {}
impl CiphertextLen<{ FrodoKEM976SHAKEParams::CT_LEN }> for FrodoKEM976SHAKEParams {}
impl SharedSecretLen<{ FrodoKEM976SHAKEParams::SS_LEN }> for FrodoKEM976SHAKEParams {}
impl KeyGenRandomnessLen<{ FrodoKEM976SHAKEParams::KEYGEN_RND_LEN }> for FrodoKEM976SHAKEParams {}
impl EncapsRandomnessLen<{ FrodoKEM976SHAKEParams::ENCAPS_RND_LEN }> for FrodoKEM976SHAKEParams {}

impl PublicKeyLen<{ FrodoKEM1344SHAKEParams::PK_LEN }> for FrodoKEM1344SHAKEParams {}
impl PrivateKeyLen<{ FrodoKEM1344SHAKEParams::SK_LEN }> for FrodoKEM1344SHAKEParams {}
impl CiphertextLen<{ FrodoKEM1344SHAKEParams::CT_LEN }> for FrodoKEM1344SHAKEParams {}
impl SharedSecretLen<{ FrodoKEM1344SHAKEParams::SS_LEN }> for FrodoKEM1344SHAKEParams {}
impl KeyGenRandomnessLen<{ FrodoKEM1344SHAKEParams::KEYGEN_RND_LEN }> for FrodoKEM1344SHAKEParams {}
impl EncapsRandomnessLen<{ FrodoKEM1344SHAKEParams::ENCAPS_RND_LEN }> for FrodoKEM1344SHAKEParams {}

impl PublicKeyLen<{ eFrodoKEM976SHAKEParams::PK_LEN }> for eFrodoKEM976SHAKEParams {}
impl PrivateKeyLen<{ eFrodoKEM976SHAKEParams::SK_LEN }> for eFrodoKEM976SHAKEParams {}
impl CiphertextLen<{ eFrodoKEM976SHAKEParams::CT_LEN }> for eFrodoKEM976SHAKEParams {}
impl SharedSecretLen<{ eFrodoKEM976SHAKEParams::SS_LEN }> for eFrodoKEM976SHAKEParams {}
impl KeyGenRandomnessLen<{ eFrodoKEM976SHAKEParams::KEYGEN_RND_LEN }> for eFrodoKEM976SHAKEParams {}
impl EncapsRandomnessLen<{ eFrodoKEM976SHAKEParams::ENCAPS_RND_LEN }> for eFrodoKEM976SHAKEParams {}

impl PublicKeyLen<{ eFrodoKEM1344SHAKEParams::PK_LEN }> for eFrodoKEM1344SHAKEParams {}
impl PrivateKeyLen<{ eFrodoKEM1344SHAKEParams::SK_LEN }> for eFrodoKEM1344SHAKEParams {}
impl CiphertextLen<{ eFrodoKEM1344SHAKEParams::CT_LEN }> for eFrodoKEM1344SHAKEParams {}
impl SharedSecretLen<{ eFrodoKEM1344SHAKEParams::SS_LEN }> for eFrodoKEM1344SHAKEParams {}
impl KeyGenRandomnessLen<{ eFrodoKEM1344SHAKEParams::KEYGEN_RND_LEN }>
    for eFrodoKEM1344SHAKEParams
{
}
impl EncapsRandomnessLen<{ eFrodoKEM1344SHAKEParams::ENCAPS_RND_LEN }>
    for eFrodoKEM1344SHAKEParams
{
}

impl FrodoKEMParamsInternal for FrodoKEM976AESParams {
    const T_chi: &'static [u16] = &T_CHI_976;
    type Gen = AES128MatrixGenerator<N_976>;
    type PackedMatrix = [u8; 2 * N_976 * NBAR];
    type Sec = [u8; 24];
    type SeedSE = [u8; 48];
    type Row = [u16; N_976];
    type SmallMatrix = [i16; N_976 * NBAR];
    type SampledMatrix = [i8; N_976 * NBAR];
    type WideMatrix = [u16; N_976 * NBAR];
    type KeyGenRandomness = [u8; 88];
    type EncapsRandomness = [u8; 72];
}
impl FrodoKEMParams for FrodoKEM976AESParams {
    const n: usize = N_976;
    const B: usize = 3;
    const SEC_LEN: usize = 24;
    const SEED_SE_LEN: usize = 48;
    const SALT_LEN: usize = 48;
    const ALG_NAME: &'static str = "FrodoKEM-976-AES";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// { id-kem-frodokem 5 }, bc-java's `ISOIECObjectIdentifiers.frodokem976_aes`.
    const OID: &'static [u32] = &[1, 0, 18033, 2, 2, 7, 5];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x05];
}
impl PublicKeyLen<{ FrodoKEM976AESParams::PK_LEN }> for FrodoKEM976AESParams {}
impl PrivateKeyLen<{ FrodoKEM976AESParams::SK_LEN }> for FrodoKEM976AESParams {}
impl CiphertextLen<{ FrodoKEM976AESParams::CT_LEN }> for FrodoKEM976AESParams {}
impl SharedSecretLen<{ FrodoKEM976AESParams::SS_LEN }> for FrodoKEM976AESParams {}
impl KeyGenRandomnessLen<{ FrodoKEM976AESParams::KEYGEN_RND_LEN }> for FrodoKEM976AESParams {}
impl EncapsRandomnessLen<{ FrodoKEM976AESParams::ENCAPS_RND_LEN }> for FrodoKEM976AESParams {}

impl FrodoKEMParamsInternal for FrodoKEM1344AESParams {
    const T_chi: &'static [u16] = &T_CHI_1344;
    type Gen = AES128MatrixGenerator<N_1344>;
    type PackedMatrix = [u8; 2 * N_1344 * NBAR];
    type Sec = [u8; 32];
    type SeedSE = [u8; 64];
    type Row = [u16; N_1344];
    type SmallMatrix = [i16; N_1344 * NBAR];
    type SampledMatrix = [i8; N_1344 * NBAR];
    type WideMatrix = [u16; N_1344 * NBAR];
    type KeyGenRandomness = [u8; 112];
    type EncapsRandomness = [u8; 96];
}
impl FrodoKEMParams for FrodoKEM1344AESParams {
    const n: usize = N_1344;
    const B: usize = 4;
    const SEC_LEN: usize = 32;
    const SEED_SE_LEN: usize = 64;
    const SALT_LEN: usize = 64;
    const ALG_NAME: &'static str = "FrodoKEM-1344-AES";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// { id-kem-frodokem 6 }, bc-java's `ISOIECObjectIdentifiers.frodokem1344_aes`.
    const OID: &'static [u32] = &[1, 0, 18033, 2, 2, 7, 6];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x06];
}
impl PublicKeyLen<{ FrodoKEM1344AESParams::PK_LEN }> for FrodoKEM1344AESParams {}
impl PrivateKeyLen<{ FrodoKEM1344AESParams::SK_LEN }> for FrodoKEM1344AESParams {}
impl CiphertextLen<{ FrodoKEM1344AESParams::CT_LEN }> for FrodoKEM1344AESParams {}
impl SharedSecretLen<{ FrodoKEM1344AESParams::SS_LEN }> for FrodoKEM1344AESParams {}
impl KeyGenRandomnessLen<{ FrodoKEM1344AESParams::KEYGEN_RND_LEN }> for FrodoKEM1344AESParams {}
impl EncapsRandomnessLen<{ FrodoKEM1344AESParams::ENCAPS_RND_LEN }> for FrodoKEM1344AESParams {}

impl FrodoKEMParamsInternal for eFrodoKEM976AESParams {
    const T_chi: &'static [u16] = &T_CHI_976;
    type Gen = AES128MatrixGenerator<N_976>;
    type PackedMatrix = [u8; 2 * N_976 * NBAR];
    type Sec = [u8; 24];
    type SeedSE = [u8; 24];
    type Row = [u16; N_976];
    type SmallMatrix = [i16; N_976 * NBAR];
    type SampledMatrix = [i8; N_976 * NBAR];
    type WideMatrix = [u16; N_976 * NBAR];
    type KeyGenRandomness = [u8; 64];
    type EncapsRandomness = [u8; 24];
}
impl FrodoKEMParams for eFrodoKEM976AESParams {
    const n: usize = N_976;
    const B: usize = 3;
    const SEC_LEN: usize = 24;
    const SEED_SE_LEN: usize = 24;
    const SALT_LEN: usize = 0;
    const ALG_NAME: &'static str = "eFrodoKEM-976-AES";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// { id-kem-frodokem 7 }, bc-java's `ISOIECObjectIdentifiers.efrodokem976_aes`.
    const OID: &'static [u32] = &[1, 0, 18033, 2, 2, 7, 7];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x07];
}
impl PublicKeyLen<{ eFrodoKEM976AESParams::PK_LEN }> for eFrodoKEM976AESParams {}
impl PrivateKeyLen<{ eFrodoKEM976AESParams::SK_LEN }> for eFrodoKEM976AESParams {}
impl CiphertextLen<{ eFrodoKEM976AESParams::CT_LEN }> for eFrodoKEM976AESParams {}
impl SharedSecretLen<{ eFrodoKEM976AESParams::SS_LEN }> for eFrodoKEM976AESParams {}
impl KeyGenRandomnessLen<{ eFrodoKEM976AESParams::KEYGEN_RND_LEN }> for eFrodoKEM976AESParams {}
impl EncapsRandomnessLen<{ eFrodoKEM976AESParams::ENCAPS_RND_LEN }> for eFrodoKEM976AESParams {}

impl FrodoKEMParamsInternal for eFrodoKEM1344AESParams {
    const T_chi: &'static [u16] = &T_CHI_1344;
    type Gen = AES128MatrixGenerator<N_1344>;
    type PackedMatrix = [u8; 2 * N_1344 * NBAR];
    type Sec = [u8; 32];
    type SeedSE = [u8; 32];
    type Row = [u16; N_1344];
    type SmallMatrix = [i16; N_1344 * NBAR];
    type SampledMatrix = [i8; N_1344 * NBAR];
    type WideMatrix = [u16; N_1344 * NBAR];
    type KeyGenRandomness = [u8; 80];
    type EncapsRandomness = [u8; 32];
}
impl FrodoKEMParams for eFrodoKEM1344AESParams {
    const n: usize = N_1344;
    const B: usize = 4;
    const SEC_LEN: usize = 32;
    const SEED_SE_LEN: usize = 32;
    const SALT_LEN: usize = 0;
    const ALG_NAME: &'static str = "eFrodoKEM-1344-AES";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// { id-kem-frodokem 8 }, bc-java's `ISOIECObjectIdentifiers.efrodokem1344_aes`.
    const OID: &'static [u32] = &[1, 0, 18033, 2, 2, 7, 8];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x08];
}
impl PublicKeyLen<{ eFrodoKEM1344AESParams::PK_LEN }> for eFrodoKEM1344AESParams {}
impl PrivateKeyLen<{ eFrodoKEM1344AESParams::SK_LEN }> for eFrodoKEM1344AESParams {}
impl CiphertextLen<{ eFrodoKEM1344AESParams::CT_LEN }> for eFrodoKEM1344AESParams {}
impl SharedSecretLen<{ eFrodoKEM1344AESParams::SS_LEN }> for eFrodoKEM1344AESParams {}
impl KeyGenRandomnessLen<{ eFrodoKEM1344AESParams::KEYGEN_RND_LEN }> for eFrodoKEM1344AESParams {}
impl EncapsRandomnessLen<{ eFrodoKEM1344AESParams::ENCAPS_RND_LEN }> for eFrodoKEM1344AESParams {}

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
    use crate::frodokem_common::matrix_gen::MatrixGenerator;

    /// Tables A.5 and A.6, row by row, in bytes: `(sk, pk, ct, ss)`.
    const TABLE_A5_976: (usize, usize, usize, usize) = (31_296, 15_632, 15_792, 24);
    const TABLE_A5_1344: (usize, usize, usize, usize) = (43_088, 21_520, 21_696, 32);
    const TABLE_A6_976: (usize, usize, usize, usize) = (31_296, 15_632, 15_744, 24);
    const TABLE_A6_1344: (usize, usize, usize, usize) = (43_088, 21_520, 21_632, 32);

    fn check<P: FrodoKEMParams>(row: (usize, usize, usize, usize), kg: usize, enc: usize) {
        let (sk, pk, ct, ss) = row;
        assert_eq!(P::SK_LEN, sk, "{}: sk", P::ALG_NAME);
        assert_eq!(P::PK_LEN, pk, "{}: pk", P::ALG_NAME);
        assert_eq!(P::CT_LEN, ct, "{}: ct", P::ALG_NAME);
        assert_eq!(P::SS_LEN, ss, "{}: ss", P::ALG_NAME);
        assert_eq!(P::KEYGEN_RND_LEN, kg, "{}: keygen randomness", P::ALG_NAME);
        assert_eq!(P::ENCAPS_RND_LEN, enc, "{}: encaps randomness", P::ALG_NAME);
        // The associated types are written out by hand per set: check them against the consts.
        assert_eq!(P::PACKED_LEN, D * P::n * NBAR / 8, "{}", P::ALG_NAME);
        assert_eq!(size_of::<P::Sec>(), P::SEC_LEN, "{}", P::ALG_NAME);
        assert_eq!(size_of::<P::SeedSE>(), P::SEED_SE_LEN, "{}", P::ALG_NAME);
        assert_eq!(size_of::<P::Row>(), 2 * P::n, "{}", P::ALG_NAME);
        assert_eq!(size_of::<P::SmallMatrix>(), 2 * P::n * NBAR, "{}", P::ALG_NAME);
        assert_eq!(size_of::<P::SampledMatrix>(), P::n * NBAR, "{}", P::ALG_NAME);
        // Every sample fits an `i8`: |𝑒| ≤ 𝑑 = |𝑇𝜒| − 1 (Section 7.5).
        assert!(P::T_chi.len() - 1 <= i8::MAX as usize, "{}", P::ALG_NAME);
        assert_eq!(size_of::<P::WideMatrix>(), 2 * P::n * NBAR, "{}", P::ALG_NAME);
        assert_eq!(<P::Gen as MatrixGenerator>::N, P::n, "{}", P::ALG_NAME);
        assert_eq!(size_of::<P::KeyGenRandomness>(), P::KEYGEN_RND_LEN, "{}", P::ALG_NAME);
        assert_eq!(size_of::<P::EncapsRandomness>(), P::ENCAPS_RND_LEN, "{}", P::ALG_NAME);
        // 𝐵 ∙ 𝑛̅² = 𝑙𝑒𝑛𝑠𝑒𝑐 (Section 7.3: 𝐸𝑛𝑐𝑜𝑑𝑒 takes 𝑙𝑒𝑛𝑠𝑒𝑐 bits).
        assert_eq!(P::B * NBAR * NBAR, 8 * P::SEC_LEN, "{}", P::ALG_NAME);
    }

    #[test]
    fn test_sizes_match_tables_a5_and_a6() {
        check::<FrodoKEM976SHAKEParams>(TABLE_A5_976, 88, 72);
        check::<FrodoKEM1344SHAKEParams>(TABLE_A5_1344, 112, 96);
        check::<eFrodoKEM976SHAKEParams>(TABLE_A6_976, 64, 24);
        check::<eFrodoKEM1344SHAKEParams>(TABLE_A6_1344, 80, 32);
        check::<FrodoKEM976AESParams>(TABLE_A5_976, 88, 72);
        check::<FrodoKEM1344AESParams>(TABLE_A5_1344, 112, 96);
        check::<eFrodoKEM976AESParams>(TABLE_A6_976, 64, 24);
        check::<eFrodoKEM1344AESParams>(TABLE_A6_1344, 80, 32);
    }

    #[test]
    fn test_t_chi_lengths_match_table_a1_d() {
        // Table A.1: 𝑑 = 10 for 976 and 6 for 1344; 𝑇𝜒 has 𝑑 + 1 entries.
        assert_eq!(FrodoKEM976SHAKEParams::T_chi.len(), 11);
        assert_eq!(FrodoKEM1344SHAKEParams::T_chi.len(), 7);
    }
}
