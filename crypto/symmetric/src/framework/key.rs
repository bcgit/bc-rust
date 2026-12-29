//! The key object every block cipher module aliases: a key bound to one permutation and one mode,
//! validated and expanded once, from which the mode's workers are made. The docs are on
//! [`BlockCipherKey`], which the crate root re-exports.

use bouncycastle_core::errors::{KeyMaterialError, MACError, SymmetricCipherError};
use bouncycastle_core::hazmat::{
    AEADDeclaredDecryptMode, AEADDeclaredEncryptMode, AEADDecryptMode, AEADEncryptMode,
    AEADInPlaceDecryptMode, AEADInPlaceEncryptMode, BlockDecryptMode, BlockEncryptMode,
    ECBDecryptMode, ECBDecryptionKey, ECBEncryptMode, ECBEncryptionKey, KeyExpansion,
    KeyUnwrapMode, KeyWrapMode, MACMode, Mode, NonceMACMode, SymmetricDecryptMode,
    SymmetricEncryptMode, do_hazardous_operations,
};
use bouncycastle_core::hazmat::{
    BlockIVEncryptionKey, NonceInitMode, SymmetricIVEncryptionKey, UnpredictableIVMode,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::SymmetricNonceEncryptionKey;
use bouncycastle_core::symmetric_key::{
    AEADDeclaredDecryptionKey, AEADDeclaredEncryptionKey, AEADDecryptionKey, AEADEncryptionKey,
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, BlockDecryptionKey, BlockEncryptionKey,
    FromKeyMaterial, KeyStrength, KeyUnwrappingKey, KeyWrappingKey, MACGenerationKey,
    MACVerificationKey, NonceMACGenerationKey, NonceMACVerificationKey, SymmetricDecryptionKey,
    SymmetricEncryptionKey,
};
use bouncycastle_core::traits::{Algorithm, RNG};
use bouncycastle_utils::stack_wipe::in_wiped_frame;

/// A block cipher key for the permutation `P` under the mode `M`: one type per cipher, key
/// length and mode, so a key is bound to all three by the Rust type rather than by the length of
/// a byte buffer and the call site. The cipher modules alias it per key length, `AES128Key<M>`,
/// `ARIA256Key<M>`, `SM4Key<M>` and so on, and those aliases are what a caller names.
///
/// Validation and key expansion happen once, in [`from_key_material`](FromKeyMaterial), and every
/// message under the key starts from the stored schedule, which the workers borrow rather than
/// copy; the mode may keep more per key (GCM and GMAC the hash subkey, CMAC its subkeys). Using
/// one key under two modes is two constructions on two key types; the accidental version does
/// not compile. A MAC mode's key takes `KeyType::MACKey` material, a cipher mode's
/// `KeyType::SymmetricCipherKey`.
///
/// Which workers a key hands out is decided by its mode, through the mode traits `M` implements
/// over `P` in [`bouncycastle_core::hazmat`]: the symmetric pair for the stream modes, the
/// padded block modes (`CFB`, `CFB8`, `OFB`, `CTR<N>` at any nonce length, `CBC<PKCS7>`,
/// `CBC<NoPadding>`, `ECB<PKCS7>`, `ECB<NoPadding>`) and ciphertext stealing (`CBC_CS1`,
/// `CBC_CS2`, `CBC_CS3`, and `CTS`, which is `CBC_CS3`), the block pair for `CBC<Blocks>`, the
/// `hazmat` ECB pair for `ECB<Blocks>`, the AEAD pairs for `GCM`, `CCM` and `CCM_Packet` (each
/// its streaming pair and the in-place pair) and the in-place pair alone for `GCM_SIV`, the MAC
/// pair for `CMAC`, the key-wrap pair for `KW`, `KWP`, `KW_INV` and `KWP_INV`, and for `GMAC`,
/// whose tag is nonce-bound, the inherent
/// [`create_generator`](Self::create_generator) / [`create_verifier`](Self::create_verifier)
/// pair. A permutation that implements a mode's traits carries that mode's roles: the key
/// wraps, their inverse-cipher forms and ciphertext stealing each ask for the permutation's
/// names for them (`KWNames`, `KWInvNames`, `CBCCSNames`), and `GCM_SIV` exists over AES-128
/// and AES-256 alone.
///
/// The only secret state is the mode's per-key state, which holds the expanded schedule in a
/// `Secret` and so is zeroized on drop; the key has no `Debug` and no way to read the material
/// back. A caller who needs the bytes again keeps the `KeyMaterial`. Two keys compare equal in
/// constant time when their mode state does, which the permutations implement over the
/// schedule. Beside the state the key keeps the strength of its material, which [`KeyStrength`]
/// reports.
///
/// # Usage Examples
///
/// The key has no permutation of its own, so the examples are on the aliases: `AES128Key` in
/// `bouncycastle_symmetric::aes` shows GCM, `ARIA256Key` in `bouncycastle_symmetric::aria` CBC with padding, and the
/// `*_GMAC_128` aliases the nonce-bound MAC pair. The shape is always
///
/// ```text
/// let key = AES256Key::<GCM>::from_key_material(&material)?;   // once
/// let (nonce, mut enc) = key.create_encryptor(&mut rng)?;      // per message
/// ```
///
/// # Memory Usage
///
/// A key is its mode's per-key state and the strength it reports: the expanded schedule, whose
/// size each cipher module states on its alias, plus what the mode keeps per key. The cost is
/// paid per key, not per message. Making a key ends in a stack wipe, whose frame is 3.6 kB
/// whatever the cipher, the mode and the target.
///
/// The strength is kept in eight bytes, so a permutation or mode state of alignment over 8
/// cannot be keyed: code that makes such a key does not build ("BlockCipherKey has padding").
pub struct BlockCipherKey<P, M: Mode<P>> {
    state: M::KeyState,
    /// The strength of the material the key was made from, capped at the permutation's.
    strength: SecurityStrength,
    /// Zero bytes where the layout would have padding after `strength`, which is not written
    /// when a key is made and so carries what its memory held before into every copy. With
    /// the strength they come to eight bytes, a multiple of every state's alignment (4 or
    /// less, and 8 for Camellia's).
    _pad: [u8; KEY_PAD],
}

/// How much stack making a block cipher or Triple-DES key wipes below itself, in 64-bit words:
/// the construction expands the schedule in the permutation's frames, derives what the mode
/// keeps from it (H, CMAC's subkeys) and moves the result through others. One size for every
/// cipher, key length and mode, the deepest's: the least that leaves nothing, by
/// `dev_scripts/check_symmetric_stack.sh` with the wipe's margin taken out, was 232 words in the
/// x86-64 release build on rustc 1.88, 1.100 and 1.97-nightly, for a Triple-DES key under
/// `CMAC` (224 for an ARIA-256 key under `CMAC`, 176 at most for an AES-256 key, 128 for an SM4
/// key). On arm64 Linux it was 235 on rustc 1.88, for an ARIA-256 key under `CMAC`, and 212 on
/// 1.100, for a Triple-DES key under `CMAC`. A least is of one binary, and has moved by a few
/// words with what else the harness holds, and by more with the compiler: on x86-64 under rustc
/// 1.101 it was 331, for an AES-256 key under `CMAC` on the portable engine. This is a quarter
/// more than that.
///
/// The wipe's frame is of this size on every target, so making a key takes 3.6 kB of stack
/// where AES's key expansion alone takes 312 B.
pub(crate) const KEY_WIPED_STACK_WORDS: usize = 416;

/// What fills [`BlockCipherKey`]'s strength out to eight bytes.
const KEY_PAD: usize = 8 - size_of::<SecurityStrength>();

/// What fills a strength out to four bytes, in the key types and key states of this crate that
/// keep one after a state of alignment 4 or less.
pub(crate) const STRENGTH_PAD: usize = 4 - size_of::<SecurityStrength>();

/// The size of the field `_` borrows from an `S`, for an assertion that names every field.
pub(crate) const fn field<S, T>(_: fn(&S) -> &T) -> usize {
    size_of::<T>()
}

impl<P, M: Mode<P>> BlockCipherKey<P, M> {
    /// That this key type has no padding of its own, after its state: a field left out, the
    /// pad removed and a pad too short each fail it. Padding inside the state is the
    /// state's, and is not seen here. Evaluated where a key is made (`checked`), so for
    /// every permutation and mode, a caller's own included, but only where `checked` is
    /// monomorphised: a build that makes such a key fails, and `cargo check` or a build of
    /// this library alone does not. The cipher modules' lists are what fail the library's.
    pub(crate) const NO_PADDING: () = assert!(
        size_of::<Self>()
            == field(|s: &Self| &s.state)
                + field(|s: &Self| &s.strength)
                + field(|s: &Self| &s._pad),
        "BlockCipherKey has padding"
    );
}

/// A key is for one algorithm, the mode's over the permutation, and reports its name and the
/// most the permutation can give; what this key gives is [`KeyStrength::security_strength`].
/// This is where a mode with no worker, such as `GCM_SIV`, is named.
impl<P: Algorithm, M: Mode<P>> Algorithm for BlockCipherKey<P, M> {
    const ALG_NAME: &'static str = M::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<P, M: Mode<P>> KeyStrength for BlockCipherKey<P, M> {
    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

impl<P, M: Mode<P>> Clone for BlockCipherKey<P, M> {
    fn clone(&self) -> Self {
        Self { state: self.state.clone(), strength: self.strength, _pad: [0; KEY_PAD] }
    }
}

// The strength takes no part: two keys with the same schedule are the same key.
impl<P, M: Mode<P>> PartialEq for BlockCipherKey<P, M>
where
    M::KeyState: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.state == other.state
    }
}

impl<P, M: Mode<P>> Eq for BlockCipherKey<P, M> where M::KeyState: Eq {}

/// The key-type check the mode asks for (`Mode::KEY_TYPE`), ahead of the permutation's own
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

/// The permutation accepts only a `SymmetricCipherKey`, so a MAC mode's key -- already checked to
/// be the `MACKey` the mode asks for -- is handed to it as a copy retagged at the same strength,
/// used for nothing else, and written into `cipher_key`, the caller's, so that no other copy is
/// made on the way. The copy has the key's strength, so the permutation's constructor checks, or
/// in its weak form skips, the strength of the key itself. Inside the
/// hazardous block all-zero material keeps the type asked for, so a MAC key deliberately made all
/// zeros is not refused by the permutation as `Zeroized`.
fn as_cipher_key<const N: usize>(
    key: &KeyMaterial<N>,
    cipher_key: &mut KeyMaterial<N>,
) -> Result<(), SymmetricCipherError> {
    do_hazardous_operations(cipher_key, |k| {
        k.set_bytes_as_type(key.ref_to_bytes(), KeyType::SymmetricCipherKey)?;
        k.set_security_strength(key.security_strength())
    })?;
    Ok(())
}

impl<P, M: Mode<P>> BlockCipherKey<P, M> {
    /// The checks and the expansion of both constructors: the mode's key type, then the
    /// permutation's own, with its strength check skipped if `allow_weak`.
    /// The mode's state, for a mode's unit tests to read what the key gave it.
    #[cfg(test)]
    pub(in crate::framework) fn state(&self) -> &M::KeyState {
        &self.state
    }

    fn checked<const KEY_LEN: usize>(
        key: &KeyMaterial<KEY_LEN>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError>
    where
        P: KeyExpansion<KEY_LEN> + Algorithm,
    {
        const { Self::NO_PADDING };
        check_key_type(key, M::KEY_TYPE)?;
        let expand = |k: &KeyMaterial<KEY_LEN>| {
            if allow_weak { P::new_allow_weak(k) } else { P::new(k) }
        };
        let perm = match M::KEY_TYPE {
            KeyType::SymmetricCipherKey => expand(key)?,
            _ => {
                let mut cipher_key = KeyMaterial::<KEY_LEN>::new();
                as_cipher_key(key, &mut cipher_key)?;
                expand(&cipher_key)?
            }
        };
        let strength =
            SecurityStrength::weaker_of(key.security_strength(), P::MAX_SECURITY_STRENGTH);
        Ok(Self { state: M::key_state(perm, strength), strength, _pad: [0; KEY_PAD] })
    }
}

impl<P, M, const KEY_LEN: usize> FromKeyMaterial<KEY_LEN> for BlockCipherKey<P, M>
where
    P: KeyExpansion<KEY_LEN> + Algorithm,
    M: Mode<P>,
{
    const KEY_TYPE: KeyType = M::KEY_TYPE;

    /// Validates and expands a `KEY_LEN`-byte key.
    ///
    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not of [`Self::KEY_TYPE`]: the
    ///   `SymmetricCipherKey` a cipher mode asks for, or the `MACKey` a MAC mode does.
    /// * [`KeyMaterialError::SecurityStrength`] if the key carries a strength below the
    ///   permutation's.
    /// * With the `fips` cargo feature, `SymmetricCipherError::SelfTestNotPassed`, before any
    ///   check of the key, if the module is in the FIPS 140-3 error state or the software
    ///   integrity test of a program built with it fails, and from the permutation's own gate if
    ///   it has a self-test that has not passed. This holds for a permutation from outside the
    ///   crate too: the mode is the module's.
    fn from_key_material(key: &KeyMaterial<KEY_LEN>) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: a mode's key is a service of the module whatever permutation it is over,
        // one from outside the crate included, so the module-wide gate comes before any check of
        // the key. A permutation with a self-test of its own has its gate in its `KeyExpansion`.
        // The workers of the key stop through `BlockPermutation::assert_operational`.
        // It is asked above the wiped frame.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| Self::checked(key, false))
    }

    /// As [`from_key_material`](Self::from_key_material) but for the strength: the key is
    /// taken at the strength it carries, which [`KeyStrength::security_strength`] then reports.
    ///
    /// # Errors
    /// [`KeyMaterialError::InvalidKeyType`], as there, the permutation's own key checks, and
    /// with the `fips` cargo feature `SymmetricCipherError::SelfTestNotPassed`, as there.
    fn from_key_material_allow_weak(
        key: &KeyMaterial<KEY_LEN>,
    ) -> Result<Self, SymmetricCipherError> {
        // The gate of `from_key_material`, above the wiped frame.
        crate::service_gate::admit_key()?;
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| Self::checked(key, true))
    }
}

// The role impls forward to whichever mode traits `M` implements over `P`, so which roles a key
// type carries is decided by its mode and its permutation together.

impl<
    P,
    M,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
> AEADEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN> for BlockCipherKey<P, M>
where
    M: AEADEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN>,
{
    type Encryptor<'k>
        = M::Encryptor<'k>
    where
        Self: 'k;

    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        M::encrypt_init(&self.state, rng)
    }

    fn create_encryptor_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Encryptor<'k> {
        M::encrypt_init_nonce(&self.state, nonce)
    }
}

impl<
    P,
    M,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
> AEADDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN> for BlockCipherKey<P, M>
where
    M: AEADDecryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN>,
{
    type Decryptor<'k>
        = M::Decryptor<'k>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Decryptor<'k> {
        M::decrypt_init(&self.state, nonce)
    }
}

impl<
    P,
    M,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
> AEADDeclaredEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN> for BlockCipherKey<P, M>
where
    M: AEADDeclaredEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN>,
{
    type Encryptor<'k>
        = M::Encryptor<'k>
    where
        Self: 'k;

    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
        aad_len: usize,
        payload_len: usize,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        M::encrypt_init(&self.state, rng, aad_len, payload_len)
    }

    fn create_encryptor_nonce<'k>(
        &'k self,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Encryptor<'k>, SymmetricCipherError> {
        M::encrypt_init_nonce(&self.state, nonce, aad_len, payload_len)
    }
}

impl<
    P,
    M,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
> AEADDeclaredDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN> for BlockCipherKey<P, M>
where
    M: AEADDeclaredDecryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN>,
{
    type Decryptor<'k>
        = M::Decryptor<'k>
    where
        Self: 'k;

    fn create_decryptor<'k>(
        &'k self,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Decryptor<'k>, SymmetricCipherError> {
        M::decrypt_init(&self.state, nonce, aad_len, payload_len)
    }

    /// The provided one-shot, behind the gate a decryptor is made through: it answers a
    /// ciphertext too short for a tag before it makes one.
    #[cfg(feature = "fips")]
    fn decrypt_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        crate::service_gate::require(<M as Mode<P>>::ALG_NAME);
        ProvidedOneShots(self).decrypt_out(nonce, aad, ciphertext, plaintext)
    }
}

/// A key through the one-shots its role trait provides, for a key that overrides one to ask
/// the FIPS 140-3 gate first: the workers are the key's own.
#[cfg(feature = "fips")]
pub(crate) struct ProvidedOneShots<'a, K>(pub(crate) &'a K);

#[cfg(feature = "fips")]
impl<
    'a,
    K,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
> AEADDeclaredDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN> for ProvidedOneShots<'a, K>
where
    K: AEADDeclaredDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, FINAL_LEN>,
{
    type Decryptor<'k>
        = K::Decryptor<'a>
    where
        Self: 'k;

    fn create_decryptor<'k>(
        &'k self,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Decryptor<'k>, SymmetricCipherError> {
        self.0.create_decryptor(nonce, aad_len, payload_len)
    }
}

#[cfg(feature = "fips")]
impl<'a, K: KeyWrappingKey<KEK_LEN>, const KEK_LEN: usize> KeyWrappingKey<KEK_LEN>
    for ProvidedOneShots<'a, K>
{
    type Wrapper<'k>
        = K::Wrapper<'a>
    where
        Self: 'k;

    fn create_wrapper<'k>(&'k self) -> Self::Wrapper<'k> {
        self.0.create_wrapper()
    }
}

// One impl of each in-place role, over the in-place mode traits: every AEAD mode implements
// those, whichever streaming pair it has, so the plain and declared-length keys share it.

impl<P, M, const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    AEADInPlaceEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN> for BlockCipherKey<P, M>
where
    M: AEADInPlaceEncryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN>,
{
    fn encrypt_detached_inplace(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError> {
        M::encrypt_detached_inplace(&self.state, rng, aad, buf)
    }

    fn encrypt_detached_inplace_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        M::encrypt_detached_inplace_nonce(&self.state, nonce, aad, buf)
    }
}

impl<P, M, const KEY_LEN: usize, const NONCE_LEN: usize, const TAG_LEN: usize>
    AEADInPlaceDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN> for BlockCipherKey<P, M>
where
    M: AEADInPlaceDecryptMode<P, KEY_LEN, NONCE_LEN, TAG_LEN>,
{
    fn decrypt_detached_inplace(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        M::decrypt_detached_inplace(&self.state, nonce, aad, buf, tag)
    }
}

impl<P, M, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const FINAL_LEN: usize>
    SymmetricEncryptionKey<KEY_LEN, INIT_DATA_LEN, FINAL_LEN> for BlockCipherKey<P, M>
where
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
    SymmetricDecryptionKey<KEY_LEN, INIT_DATA_LEN, FINAL_LEN> for BlockCipherKey<P, M>
where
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
    SymmetricNonceEncryptionKey<KEY_LEN, NONCE_LEN, FINAL_LEN> for BlockCipherKey<P, M>
where
    M: SymmetricEncryptMode<P, KEY_LEN, NONCE_LEN, FINAL_LEN> + NonceInitMode,
{
    fn create_encryptor_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Encryptor<'k> {
        M::encrypt_init_nonce(&self.state, nonce)
    }
}

impl<P, M, const KEY_LEN: usize, const IV_LEN: usize, const FINAL_LEN: usize>
    SymmetricIVEncryptionKey<KEY_LEN, IV_LEN, FINAL_LEN> for BlockCipherKey<P, M>
where
    M: SymmetricEncryptMode<P, KEY_LEN, IV_LEN, FINAL_LEN> + UnpredictableIVMode,
{
    fn create_encryptor_iv<'k>(&'k self, iv: &[u8; IV_LEN]) -> Self::Encryptor<'k> {
        M::encrypt_init_nonce(&self.state, iv)
    }
}

impl<P, M, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    BlockEncryptionKey<KEY_LEN, INIT_DATA_LEN, BLOCK_LEN> for BlockCipherKey<P, M>
where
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
        BlockEncryptionKey::encrypt_inplace(&ProvidedOneShots(self), rng, data)
    }
}

impl<P, M, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    BlockDecryptionKey<KEY_LEN, INIT_DATA_LEN, BLOCK_LEN> for BlockCipherKey<P, M>
where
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
        BlockDecryptionKey::decrypt_inplace(&ProvidedOneShots(self), init_data, data)
    }
}

impl<P, M, const KEY_LEN: usize, const IV_LEN: usize, const BLOCK_LEN: usize>
    BlockIVEncryptionKey<KEY_LEN, IV_LEN, BLOCK_LEN> for BlockCipherKey<P, M>
where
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
        BlockIVEncryptionKey::encrypt_inplace_iv(&ProvidedOneShots(self), iv, data)
    }
}

impl<P, M, const KEY_LEN: usize, const BLOCK_LEN: usize> ECBEncryptionKey<KEY_LEN, BLOCK_LEN>
    for BlockCipherKey<P, M>
where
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
        ECBEncryptionKey::encrypt_inplace(&ProvidedOneShots(self), data)
    }
}

impl<P, M, const KEY_LEN: usize, const BLOCK_LEN: usize> ECBDecryptionKey<KEY_LEN, BLOCK_LEN>
    for BlockCipherKey<P, M>
where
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
        ECBDecryptionKey::decrypt_inplace(&ProvidedOneShots(self), data)
    }
}

impl<P, M, const MAC_LEN: usize> MACGenerationKey<MAC_LEN> for BlockCipherKey<P, M>
where
    M: MACMode<P, MAC_LEN>,
{
    type Generator<'k>
        = M::Generator<'k>
    where
        Self: 'k;

    fn create_generator<'k>(&'k self) -> Self::Generator<'k> {
        M::generate_init(&self.state)
    }
}

impl<P, M, const MAC_LEN: usize> MACVerificationKey<MAC_LEN> for BlockCipherKey<P, M>
where
    M: MACMode<P, MAC_LEN>,
{
    type Verifier<'k>
        = M::Verifier<'k>
    where
        Self: 'k;

    fn create_verifier<'k>(&'k self) -> Self::Verifier<'k> {
        M::verify_init(&self.state)
    }
}

impl<P, M, const NONCE_LEN: usize, const MAC_LEN: usize> NonceMACGenerationKey<NONCE_LEN, MAC_LEN>
    for BlockCipherKey<P, M>
where
    M: NonceMACMode<P, NONCE_LEN, MAC_LEN>,
{
    type Generator<'k>
        = M::Generator<'k>
    where
        Self: 'k;

    fn create_generator<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Generator<'k>), MACError> {
        M::generate_init(&self.state, rng)
    }

    fn create_generator_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Generator<'k> {
        M::generate_init_nonce(&self.state, nonce)
    }
}

impl<P, M, const NONCE_LEN: usize, const MAC_LEN: usize> NonceMACVerificationKey<NONCE_LEN, MAC_LEN>
    for BlockCipherKey<P, M>
where
    M: NonceMACMode<P, NONCE_LEN, MAC_LEN>,
{
    type Verifier<'k>
        = M::Verifier<'k>
    where
        Self: 'k;

    fn create_verifier<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Verifier<'k> {
        M::verify_init(&self.state, nonce)
    }
}

impl<P, M, const KEK_LEN: usize> KeyWrappingKey<KEK_LEN> for BlockCipherKey<P, M>
where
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
        ProvidedOneShots(self).wrap_key_out(key, ciphertext)
    }
}

impl<P, M, const KEK_LEN: usize> KeyUnwrappingKey<KEK_LEN> for BlockCipherKey<P, M>
where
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

#[cfg(feature = "fips")]
impl<'a, K, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    BlockEncryptionKey<KEY_LEN, INIT_DATA_LEN, BLOCK_LEN> for ProvidedOneShots<'a, K>
where
    K: BlockEncryptionKey<KEY_LEN, INIT_DATA_LEN, BLOCK_LEN>,
{
    type Encryptor<'k>
        = K::Encryptor<'a>
    where
        Self: 'k;

    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; INIT_DATA_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        self.0.create_encryptor(rng)
    }
}

#[cfg(feature = "fips")]
impl<'a, K, const KEY_LEN: usize, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>
    BlockDecryptionKey<KEY_LEN, INIT_DATA_LEN, BLOCK_LEN> for ProvidedOneShots<'a, K>
where
    K: BlockDecryptionKey<KEY_LEN, INIT_DATA_LEN, BLOCK_LEN>,
{
    type Decryptor<'k>
        = K::Decryptor<'a>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self, init_data: &[u8; INIT_DATA_LEN]) -> Self::Decryptor<'k> {
        self.0.create_decryptor(init_data)
    }
}

#[cfg(feature = "fips")]
impl<'a, K, const KEY_LEN: usize, const IV_LEN: usize, const BLOCK_LEN: usize>
    BlockIVEncryptionKey<KEY_LEN, IV_LEN, BLOCK_LEN> for ProvidedOneShots<'a, K>
where
    K: BlockIVEncryptionKey<KEY_LEN, IV_LEN, BLOCK_LEN>,
{
    fn create_encryptor_iv<'k>(&'k self, iv: &[u8; IV_LEN]) -> Self::Encryptor<'k> {
        self.0.create_encryptor_iv(iv)
    }
}

#[cfg(feature = "fips")]
impl<'a, K, const KEY_LEN: usize, const BLOCK_LEN: usize> ECBEncryptionKey<KEY_LEN, BLOCK_LEN>
    for ProvidedOneShots<'a, K>
where
    K: ECBEncryptionKey<KEY_LEN, BLOCK_LEN>,
{
    type Encryptor<'k>
        = K::Encryptor<'a>
    where
        Self: 'k;

    fn create_encryptor<'k>(&'k self) -> Self::Encryptor<'k> {
        self.0.create_encryptor()
    }
}

#[cfg(feature = "fips")]
impl<'a, K, const KEY_LEN: usize, const BLOCK_LEN: usize> ECBDecryptionKey<KEY_LEN, BLOCK_LEN>
    for ProvidedOneShots<'a, K>
where
    K: ECBDecryptionKey<KEY_LEN, BLOCK_LEN>,
{
    type Decryptor<'k>
        = K::Decryptor<'a>
    where
        Self: 'k;

    fn create_decryptor<'k>(&'k self) -> Self::Decryptor<'k> {
        self.0.create_decryptor()
    }
}
