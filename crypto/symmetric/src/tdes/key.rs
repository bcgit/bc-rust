//! The TDEA key objects: a key bundle checked and expanded once, under a mode, handing out that
//! mode's workers through the role traits. The docs are on [`TDESKey`], which the module root
//! re-exports.

use crate::framework::{KEY_WIPED_STACK_WORDS, STRENGTH_PAD, field};
use crate::tdes::hazmat::{TDES2Internal, TDESInternal};
use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::{
    BlockDecryptMode, BlockEncryptMode, ECBDecryptMode, ECBDecryptionKey, ECBEncryptMode,
    ECBEncryptionKey, KeyExpansion, KeyUnwrapMode, KeyWrapMode, Mode, SymmetricDecryptMode,
    SymmetricEncryptMode,
};
use bouncycastle_core::hazmat::{
    BlockIVEncryptionKey, NonceInitMode, SymmetricIVEncryptionKey, UnpredictableIVMode,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::SymmetricNonceEncryptionKey;
use bouncycastle_core::symmetric_key::{
    BlockDecryptionKey, BlockEncryptionKey, FromKeyMaterial, KeyStrength, KeyUnwrappingKey,
    KeyWrappingKey, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::{Algorithm, RNG};
use bouncycastle_utils::stack_wipe::in_wiped_frame;

mod sealed {
    pub trait Sealed {}
}

/// The engines a [`TDESKey`] can be built over: [`TDESInternal`] and [`TDES2Internal`]. Sealed,
/// since the key's constructors are written per engine.
pub trait TDESEngine: sealed::Sealed {}

impl sealed::Sealed for TDESInternal {}
impl TDESEngine for TDESInternal {}
impl sealed::Sealed for TDES2Internal {}
impl TDESEngine for TDES2Internal {}

/// A TDEA key bundle under the mode `M`, over the engine `P`; see the module docs.
///
/// Built once by [`FromKeyMaterial::from_key_material`], which runs every check the bundle must
/// pass (the key type, length and strength of the material, then the distinct-component and
/// weak-key rules of SP 800-67r2 Sec 3.1 and 3.3.2, as [`TDESInternal::new`] documents) and
/// expands the schedules. Every worker the key hands out afterwards borrows the result.
///
/// [`TDESKey<P, M>`] is generic over the engine `P` -- the three-key [`TDESInternal`] or the
/// decryption-only two-key [`TDES2Internal`] -- and the mode `M`, exactly as `AESKey<P, M>` is in
/// `bouncycastle_symmetric::aes`. [`TDES3Key<M>`] and [`TDES2Key<M>`] name the two engines. The key holds
/// the mode's key state (for every TDEA mode, the keyed permutation itself) and its workers borrow
/// it, so `create_encryptor` and `create_decryptor` copy no schedule.
///
/// Which roles a key carries is decided by its mode: `CBC<Blocks>` puts it on the block role pair,
/// `CBC<PKCS7>` on the symmetric pair, `ECB<Blocks>` on the ECB pair under `hazmat`, and `CFB`,
/// `CFB8`, `OFB` and `CTR<6, 8>` on the symmetric pair with stream-cipher workers. A `TDES2Key`
/// carries the same roles, but every encrypting worker over it is a compile error: the modes check
/// [`BlockPermutation::DECRYPT_ONLY`](bouncycastle_core::hazmat::BlockPermutation::DECRYPT_ONLY)
/// wherever they make one, and two-key TDEA is disallowed for encryption. See [`TDES2Internal`].
pub struct TDESKey<P: TDESEngine, M: Mode<P>> {
    state: M::KeyState,
    /// The strength of the material the key was made from, capped at the engine's.
    strength: SecurityStrength,
    /// Zero bytes where the layout would have padding after `strength`, as
    /// [`BlockCipherKey`](crate::BlockCipherKey) has them.
    _pad: [u8; STRENGTH_PAD],
}

impl<P: TDESEngine, M: Mode<P>> TDESKey<P, M> {
    /// That this key type has no padding of its own, after its state: a field left out, the
    /// pad removed and a pad too short each fail it. Evaluated where a key is made, so for
    /// every mode, which fails a build that makes one and not `cargo check` or a build of
    /// this library alone; the list below fails the library's.
    const NO_PADDING: () = assert!(
        size_of::<Self>()
            == field(|s: &Self| &s.state)
                + field(|s: &Self| &s.strength)
                + field(|s: &Self| &s._pad),
        "TDESKey has padding"
    );
}

// Every TDEA mode's state is the engine itself, so one mode of each engine stands for all.
const _: () = {
    let () = TDES3Key::<crate::modes::CFB>::NO_PADDING;
    let () = TDES2Key::<crate::modes::CFB>::NO_PADDING;
};

impl<P: TDESEngine, M: Mode<P>> KeyStrength for TDESKey<P, M> {
    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

/// A three-key TDEA key bundle (24 bytes, `Key1 || Key2 || Key3`) under the mode `M`.
#[allow(non_camel_case_types)]
pub type TDES3Key<M> = TDESKey<TDESInternal, M>;

/// A two-key TDEA key bundle (16 bytes, `Key1 || Key2`, with `Key3 = Key1`) under the mode `M`,
/// **for decryption only**: `create_encryptor` over it does not compile. See [`TDES2Internal`].
#[allow(non_camel_case_types)]
pub type TDES2Key<M> = TDESKey<TDES2Internal, M>;

// Written out rather than derived so that `M`, a marker type, need not be `Clone`.
impl<P: TDESEngine, M: Mode<P>> Clone for TDESKey<P, M> {
    fn clone(&self) -> Self {
        Self { state: self.state.clone(), strength: self.strength, _pad: [0; STRENGTH_PAD] }
    }
}

// Likewise for equality: two keys are equal when their mode states are, which every state over
// the engine decides in constant time, so the comparison follows the material without exposing it.
// The strength takes no part: two keys with the same schedules are the same key.
impl<P: TDESEngine, M: Mode<P>> PartialEq for TDESKey<P, M>
where
    M::KeyState: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.state == other.state
    }
}

impl<P: TDESEngine, M: Mode<P>> Eq for TDESKey<P, M> where M::KeyState: Eq {}

/// The key-type check the mode asks for (`Mode::KEY_TYPE`), ahead of the engine's own
/// validation.
fn check_key_type(
    key: &dyn KeyMaterialTrait,
    expected: KeyType,
) -> Result<(), SymmetricCipherError> {
    if key.key_type() != expected {
        return Err(KeyMaterialError::InvalidKeyType(
            "The key is not of the KeyType this mode requires.",
        )
        .into());
    }
    Ok(())
}

/// The strength a key over the engine `P` operates at: the material's, capped at the engine's.
fn capped<P: Algorithm>(key: &dyn KeyMaterialTrait) -> SecurityStrength {
    SecurityStrength::weaker_of(key.security_strength(), P::MAX_SECURITY_STRENGTH)
}

// The constructors are per engine rather than once over `P`, because stable Rust cannot name
// `KeyMaterial<{ P::KEY_LEN }>` in a generic signature; the fixed-capacity argument is what makes
// a wrong-length bundle a compile error rather than a runtime one.
impl<M: Mode<TDESInternal>> FromKeyMaterial<{ crate::tdes::KEY_LEN }> for TDES3Key<M> {
    const KEY_TYPE: KeyType = M::KEY_TYPE;

    /// Checks and expands a 24-byte `Key1 || Key2 || Key3` bundle: the key type the mode asks
    /// for, then the engine's own checks. Every mode with a role here asks for a
    /// `SymmetricCipherKey`, so under a MAC mode, which asks for a `MACKey`, no material passes
    /// both.
    ///
    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not of [`Self::KEY_TYPE`], or not a
    ///   `SymmetricCipherKey`.
    /// * [`KeyMaterialError::SecurityStrength`] if the key carries a strength below 112 bits.
    /// * [`KeyMaterialError::WeakKey`] if the three components are not pairwise distinct, or any
    ///   of them is a weak, semi-weak or possibly weak DEA key; see [`TDESInternal::new`].
    fn from_key_material(
        key: &KeyMaterial<{ crate::tdes::KEY_LEN }>,
    ) -> Result<Self, SymmetricCipherError> {
        const { Self::NO_PADDING };
        // FIPS 140-3: the module-wide gate, before any check of the key; the TDEA self-test's
        // gate is in `TDESInternal::new`.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| {
            check_key_type(key, M::KEY_TYPE)?;
            let strength = capped::<TDESInternal>(key);
            Ok(Self {
                state: M::key_state(TDESInternal::new(key)?, strength),
                strength,
                _pad: [0; STRENGTH_PAD],
            })
        })
    }

    /// As [`from_key_material`](Self::from_key_material) but for the strength: the key is
    /// taken at the strength it carries, which [`KeyStrength::security_strength`] then reports.
    /// "Weak" here is the strength alone; a weak DEA key is refused as it is there.
    ///
    /// # Errors
    /// [`KeyMaterialError::InvalidKeyType`] and [`KeyMaterialError::WeakKey`], as there.
    fn from_key_material_allow_weak(
        key: &KeyMaterial<{ crate::tdes::KEY_LEN }>,
    ) -> Result<Self, SymmetricCipherError> {
        const { Self::NO_PADDING };
        // The gate of `from_key_material`.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| {
            check_key_type(key, M::KEY_TYPE)?;
            let strength = capped::<TDESInternal>(key);
            Ok(Self {
                state: M::key_state(TDESInternal::new_allow_weak(key)?, strength),
                strength,
                _pad: [0; STRENGTH_PAD],
            })
        })
    }
}

impl<M: Mode<TDES2Internal>> FromKeyMaterial<{ crate::tdes::KEY_LEN_2KEY }> for TDES2Key<M> {
    const KEY_TYPE: KeyType = M::KEY_TYPE;

    /// Checks and expands a 16-byte `Key1 || Key2` bundle; the checks are the three-key form's,
    /// less the strength.
    ///
    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not of [`Self::KEY_TYPE`], or not a
    ///   `SymmetricCipherKey`.
    /// * [`KeyMaterialError::WeakKey`] if `Key1 = Key2`, or either component is a weak, semi-weak
    ///   or possibly weak DEA key; see [`TDES2Internal::new`]. No strength is too low for two-key
    ///   TDEA, whose own rating is below the lowest level modelled.
    /// * With the `fips` cargo feature, `SymmetricCipherError::SelfTestNotPassed`, before any
    ///   check of the key, if the module is in the FIPS 140-3 error state or the software
    ///   integrity test of a program built with it fails. Two-key TDEA has no self-test.
    fn from_key_material(
        key: &KeyMaterial<{ crate::tdes::KEY_LEN_2KEY }>,
    ) -> Result<Self, SymmetricCipherError> {
        const { Self::NO_PADDING };
        // FIPS 140-3: the module-wide gate, before any check of the key. `TDES2Internal::new`
        // passes it again, for an engine made on its own.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| {
            check_key_type(key, M::KEY_TYPE)?;
            let strength = capped::<TDES2Internal>(key);
            Ok(Self {
                state: M::key_state(TDES2Internal::new(key)?, strength),
                strength,
                _pad: [0; STRENGTH_PAD],
            })
        })
    }

    /// [`from_key_material`](Self::from_key_material) itself, which asks no strength of a key.
    fn from_key_material_allow_weak(
        key: &KeyMaterial<{ crate::tdes::KEY_LEN_2KEY }>,
    ) -> Result<Self, SymmetricCipherError> {
        Self::from_key_material(key)
    }
}

// The role impls forward to whichever mode traits `M` implements over this engine, so which
// roles a key type carries is decided by its mode, as for `AESKey`.
impl<P, M, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const FINAL_LEN: usize>
    SymmetricEncryptionKey<KEY_LEN, INIT_DATA_LEN, FINAL_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: SymmetricEncryptMode<P, KEY_LEN, INIT_DATA_LEN, FINAL_LEN>,
{
    type Encryptor<'k>
        = M::Encryptor<'k>
    where
        Self: 'k;

    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; INIT_DATA_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        M::encrypt_init(&self.state, rng)
    }
}

impl<P, M, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const FINAL_LEN: usize>
    SymmetricDecryptionKey<KEY_LEN, INIT_DATA_LEN, FINAL_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: SymmetricDecryptMode<P, KEY_LEN, INIT_DATA_LEN, FINAL_LEN>,
{
    type Decryptor<'k>
        = M::Decryptor<'k>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self, init_data: &[u8; INIT_DATA_LEN]) -> Self::Decryptor<'k> {
        M::decrypt_init(&self.state, init_data)
    }
}

impl<P, M, const KEY_LEN: usize, const NONCE_LEN: usize, const FINAL_LEN: usize>
    SymmetricNonceEncryptionKey<KEY_LEN, NONCE_LEN, FINAL_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: SymmetricEncryptMode<P, KEY_LEN, NONCE_LEN, FINAL_LEN> + NonceInitMode,
{
    fn create_encryptor_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Encryptor<'k> {
        M::encrypt_init_nonce(&self.state, nonce)
    }
}

impl<P, M, const KEY_LEN: usize, const IV_LEN: usize, const FINAL_LEN: usize>
    SymmetricIVEncryptionKey<KEY_LEN, IV_LEN, FINAL_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: SymmetricEncryptMode<P, KEY_LEN, IV_LEN, FINAL_LEN> + UnpredictableIVMode,
{
    fn create_encryptor_iv<'k>(&'k self, iv: &[u8; IV_LEN]) -> Self::Encryptor<'k> {
        M::encrypt_init_nonce(&self.state, iv)
    }
}

impl<P, M, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    BlockEncryptionKey<KEY_LEN, INIT_DATA_LEN, BLOCK_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: BlockEncryptMode<P, KEY_LEN, INIT_DATA_LEN, BLOCK_LEN>,
{
    type Encryptor<'k>
        = M::Encryptor<'k>
    where
        Self: 'k;

    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; INIT_DATA_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        M::encrypt_init(&self.state, rng)
    }

    /// The provided one-shot, behind the gate a worker is made through: it answers data that
    /// is not whole blocks before it makes one.
    #[cfg(feature = "fips")]
    fn encrypt_inplace(
        &self,
        rng: &mut dyn RNG,
        data: &mut [u8],
    ) -> Result<([u8; INIT_DATA_LEN], usize), SymmetricCipherError> {
        crate::service_gate::require(<M as Mode<P>>::ALG_NAME);
        BlockEncryptionKey::encrypt_inplace(&crate::framework::ProvidedOneShots(self), rng, data)
    }
}

impl<P, M, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    BlockDecryptionKey<KEY_LEN, INIT_DATA_LEN, BLOCK_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: BlockDecryptMode<P, KEY_LEN, INIT_DATA_LEN, BLOCK_LEN>,
{
    type Decryptor<'k>
        = M::Decryptor<'k>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self, init_data: &[u8; INIT_DATA_LEN]) -> Self::Decryptor<'k> {
        M::decrypt_init(&self.state, init_data)
    }

    /// The provided one-shot, behind the gate a worker is made through: it answers data that
    /// is not whole blocks before it makes one.
    #[cfg(feature = "fips")]
    fn decrypt_inplace(
        &self,
        init_data: &[u8; INIT_DATA_LEN],
        data: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        crate::service_gate::require(<M as Mode<P>>::ALG_NAME);
        BlockDecryptionKey::decrypt_inplace(
            &crate::framework::ProvidedOneShots(self),
            init_data,
            data,
        )
    }
}

impl<P, M, const KEY_LEN: usize, const IV_LEN: usize, const BLOCK_LEN: usize>
    BlockIVEncryptionKey<KEY_LEN, IV_LEN, BLOCK_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: BlockEncryptMode<P, KEY_LEN, IV_LEN, BLOCK_LEN> + UnpredictableIVMode,
{
    fn create_encryptor_iv<'k>(&'k self, iv: &[u8; IV_LEN]) -> Self::Encryptor<'k> {
        M::encrypt_init_nonce(&self.state, iv)
    }

    /// The provided one-shot, behind the gate a worker is made through: it answers data that
    /// is not whole blocks before it makes one.
    #[cfg(feature = "fips")]
    fn encrypt_inplace_iv(
        &self,
        iv: &[u8; IV_LEN],
        data: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        crate::service_gate::require(<M as Mode<P>>::ALG_NAME);
        BlockIVEncryptionKey::encrypt_inplace_iv(
            &crate::framework::ProvidedOneShots(self),
            iv,
            data,
        )
    }
}

impl<P, M, const KEY_LEN: usize, const BLOCK_LEN: usize> ECBEncryptionKey<KEY_LEN, BLOCK_LEN>
    for TDESKey<P, M>
where
    P: TDESEngine,
    M: ECBEncryptMode<P, KEY_LEN, BLOCK_LEN>,
{
    type Encryptor<'k>
        = M::Encryptor<'k>
    where
        Self: 'k;

    fn create_encryptor<'k>(&'k self) -> Self::Encryptor<'k> {
        M::encrypt_init(&self.state)
    }

    /// The provided one-shot, behind the gate a worker is made through: it answers data that
    /// is not whole blocks before it makes one.
    #[cfg(feature = "fips")]
    fn encrypt_inplace(&self, data: &mut [u8]) -> Result<usize, SymmetricCipherError> {
        crate::service_gate::require(<M as Mode<P>>::ALG_NAME);
        ECBEncryptionKey::encrypt_inplace(&crate::framework::ProvidedOneShots(self), data)
    }
}

impl<P, M, const KEY_LEN: usize, const BLOCK_LEN: usize> ECBDecryptionKey<KEY_LEN, BLOCK_LEN>
    for TDESKey<P, M>
where
    P: TDESEngine,
    M: ECBDecryptMode<P, KEY_LEN, BLOCK_LEN>,
{
    type Decryptor<'k>
        = M::Decryptor<'k>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self) -> Self::Decryptor<'k> {
        M::decrypt_init(&self.state)
    }

    /// The provided one-shot, behind the gate a worker is made through: it answers data that
    /// is not whole blocks before it makes one.
    #[cfg(feature = "fips")]
    fn decrypt_inplace(&self, data: &mut [u8]) -> Result<usize, SymmetricCipherError> {
        crate::service_gate::require(<M as Mode<P>>::ALG_NAME);
        ECBDecryptionKey::decrypt_inplace(&crate::framework::ProvidedOneShots(self), data)
    }
}

impl<P, M, const KEK_LEN: usize> KeyWrappingKey<KEK_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: KeyWrapMode<P, KEK_LEN>,
{
    type Wrapper<'k>
        = M::Wrapper<'k>
    where
        Self: 'k;

    fn create_wrapper<'k>(&'k self) -> Self::Wrapper<'k> {
        M::wrap_init(&self.state)
    }

    /// The provided one-shot, behind the gate a wrapper is made through: it answers a
    /// zeroized key before it makes one.
    #[cfg(feature = "fips")]
    fn wrap_key_out<const CT_LEN: usize>(
        &self,
        key: &dyn KeyMaterialTrait,
        ciphertext: &mut [u8; CT_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        ciphertext.fill(0);
        drop(self.create_wrapper());
        crate::framework::ProvidedOneShots(self).wrap_key_out(key, ciphertext)
    }
}

impl<P, M, const KEK_LEN: usize> KeyUnwrappingKey<KEK_LEN> for TDESKey<P, M>
where
    P: TDESEngine,
    M: KeyUnwrapMode<P, KEK_LEN>,
{
    type Unwrapper<'k>
        = M::Unwrapper<'k>
    where
        Self: 'k;

    fn create_unwrapper<'k>(&'k self) -> Self::Unwrapper<'k> {
        M::unwrap_init(&self.state)
    }
}
