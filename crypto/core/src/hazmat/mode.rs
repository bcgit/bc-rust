//! The mode traits: how a mode turns a keyed permutation into a key state, and a key state into
//! an encryptor or decryptor. These are what a mode type such as `GCM` implements, and what the
//! role traits in [`crate::symmetric_key`] forward to. They take a bare key state, which is why
//! they are hazmat: the safe route to an encryptor is `key.create_encryptor(rng)`.
//!
//! There are two shapes of constructor. [`AEADEncryptMode`] / [`AEADDecryptMode`] are handed a
//! nonce and nothing else, which is every mode that can take its message as it comes. A mode that
//! must commit to the lengths before its first byte -- CCM, whose `B0` carries the payload length
//! and whose AAD is length-prefixed -- implements [`AEADDeclaredEncryptMode`] /
//! [`AEADDeclaredDecryptMode`] instead, whose constructors take the AAD and payload lengths and
//! whose workers then need no buffer for either. Both kinds also implement
//! [`AEADInPlaceEncryptMode`] / [`AEADInPlaceDecryptMode`], the whole-message in-place one-shots,
//! which name no worker and so are all a mode that cannot stream implements.
//!
//! The unauthenticated modes have the same two shapes
//! with no tag: [`SymmetricEncryptMode`] / [`SymmetricDecryptMode`] for a mode that takes data of
//! any length (padded CBC, CFB, CFB8, OFB, CTR), [`BlockEncryptMode`] / [`BlockDecryptMode`] for
//! one that takes whole blocks (CBC with no padding layer), and [`ECBEncryptMode`] /
//! [`ECBDecryptMode`] for ECB, which has no init data and so takes no RNG. Every other encrypting
//! mode has a drawing constructor and a `_nonce` one that takes the caller's value, as the AEAD
//! modes do. A MAC mode -- CMAC -- implements [`MACMode`], whose generator and verifier take no
//! nonce; a nonce-based MAC -- GMAC -- implements [`NonceMACMode`], whose generator and verifier
//! are made as an AEAD mode's workers are. A key-wrap mode -- KW, KWP -- implements [`KeyWrapMode`]
//! / [`KeyUnwrapMode`], whose workers are one-shot and take no nonce either.
//!
//! Every worker borrows the key state it is made from, for the lifetime `'k` on the mode's
//! associated worker type: the schedule stays in the key and is read through the reference, so
//! making a worker copies nothing but the per-message state, and a worker cannot outlive its
//! key.

use crate::errors::{MACError, SymmetricCipherError};
use crate::key_material::KeyType;
use crate::security_strength::SecurityStrength;
use crate::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, BlockCipherDecryptor, BlockCipherEncryptor,
    KeyUnwrapper, KeyWrapper, MACGenerator, MACVerifier, RNG, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor,
};

/// A mode's per-key state over the permutation `P`.
///
/// Implemented by a mode type for every permutation it can run over. The key object stores
/// `KeyState` beside its strength, so a mode that derives something from the key once -- GCM's
/// hash subkey -- keeps it here and pays for it per key rather than per message.
pub trait Mode<P> {
    /// What the mode keeps per key: the permutation plus anything derived from it once. A mode
    /// with nothing to derive sets `type KeyState = P`. Sensitive, and held so that it is zeroized
    /// on drop as the schedule it contains is. A state that implements `PartialEq`, which gives the
    /// key object its equality, must compare in constant time for the same reason.
    type KeyState: Clone;

    /// The [`KeyType`] a key for this mode must carry: [`KeyType::SymmetricCipherKey`] for a
    /// cipher mode, [`KeyType::MACKey`] for a MAC mode. The key's constructor checks it.
    const KEY_TYPE: KeyType;

    /// The name of the algorithm this mode is over `P`, which a key bound to the mode reports
    /// and which is also the name its workers carry.
    const ALG_NAME: &'static str;

    /// Builds the per-key state from an already-keyed permutation and `strength`, the strength
    /// of the key it was keyed with: the least of the material's and the permutation's. A mode
    /// that derives keys of its own from the key gives them that strength; most have no use
    /// for it.
    fn key_state(perm: P, strength: SecurityStrength) -> Self::KeyState;
}

// `KEY_LEN` is on these traits as the tie between a key's length and its permutation's: a mode
// impl bounds `P: ElectronicCodeBook<KEY_LEN, ..>`, which only the permutation's own key length
// satisfies, so a key object's role impls, which take `KEY_LEN` from here, exist for that one
// length. The workers themselves never see it; `Mode<P>` and `MACMode<P>` bound on
// `BlockPermutation` alone.

/// The encryption side of an AEAD mode over `P`: the mode's own constructor for its encryptor.
pub trait AEADEncryptMode<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
>: Mode<P>
{
    /// The streaming encryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Encryptor<'k>: AEADCipherEncryptor<NONCE_LEN, TAG_LEN, FINAL_LEN>
    where
        P: 'k;

    /// Begins an encryption from `state` under a nonce drawn from `rng`.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails; nothing else can.
    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError>;

    /// Begins an encryption from `state` under a nonce the caller supplies. Infallible, as
    /// [`AEADDecryptMode::decrypt_init`] is: the state is keyed and the nonce length is in the
    /// type. The caller takes on the obligation [`encrypt_init`](Self::encrypt_init) discharges
    /// for it: the nonce must never repeat under this key.
    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; NONCE_LEN],
    ) -> Self::Encryptor<'k>;
}

/// The decryption side of an AEAD mode over `P`: the mode's own constructor for its decryptor.
pub trait AEADDecryptMode<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
>: Mode<P>
{
    /// The streaming decryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Decryptor<'k>: AEADCipherDecryptor<NONCE_LEN, TAG_LEN, FINAL_LEN>
    where
        P: 'k;

    /// Begins the decryption of a message encrypted under `nonce` from `state`. Infallible: the
    /// state is already keyed and the nonce length is in the type.
    fn decrypt_init<'k>(state: &'k Self::KeyState, nonce: &[u8; NONCE_LEN]) -> Self::Decryptor<'k>;
}

/// The encryption side of an AEAD mode over `P` whose worker must know the AAD and payload
/// lengths before its first byte. The constructors take both; the worker then accepts exactly
/// that much of each, in any chunking, and holds nothing back.
pub trait AEADDeclaredEncryptMode<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
>: Mode<P>
{
    /// The streaming encryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Encryptor<'k>: AEADCipherEncryptor<NONCE_LEN, TAG_LEN, FINAL_LEN>
    where
        P: 'k;

    /// Begins an encryption of `payload_len` bytes under `aad_len` bytes of AAD, from `state`
    /// under a nonce drawn from `rng`.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails, or the mode's own refusal of
    /// a length it cannot encode.
    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
        aad_len: usize,
        payload_len: usize,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError>;

    /// As [`encrypt_init`](Self::encrypt_init) under a nonce the caller supplies, who takes on
    /// the obligation that it never repeat under this key.
    ///
    /// # Errors
    /// The mode's own refusal of a length it cannot encode.
    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Encryptor<'k>, SymmetricCipherError>;
}

/// The decryption side of an AEAD mode over `P` whose worker must know the AAD and payload
/// lengths before its first byte; see [`AEADDeclaredEncryptMode`].
pub trait AEADDeclaredDecryptMode<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
>: Mode<P>
{
    /// The streaming decryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Decryptor<'k>: AEADCipherDecryptor<NONCE_LEN, TAG_LEN, FINAL_LEN>
    where
        P: 'k;

    /// Begins the decryption of `payload_len` bytes of ciphertext under `aad_len` bytes of AAD,
    /// encrypted under `nonce`, from `state`.
    ///
    /// # Errors
    /// The mode's own refusal of a length it cannot encode.
    fn decrypt_init<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Decryptor<'k>, SymmetricCipherError>;
}

/// The encryption side of an AEAD mode over `P` for a whole message in its own buffer, tag
/// detached: what [`crate::symmetric_key::AEADInPlaceEncryptionKey`] forwards to. Every AEAD mode
/// implements it, beside its streaming pair if it has one; a mode with a streaming worker can
/// write it over [`encrypt_detached_inplace`](crate::symmetric_key::encrypt_detached_inplace).
pub trait AEADInPlaceEncryptMode<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
>: Mode<P>
{
    /// Encrypts `buf` in place from `state` under `aad` and a nonce drawn from `rng`, returning
    /// the nonce, the number of bytes written (the length of `buf`) and the detached tag.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails, which leaves `buf` untouched,
    /// or the mode's own refusal of a length it cannot take, after which the contents of `buf`
    /// are unspecified.
    fn encrypt_detached_inplace(
        state: &Self::KeyState,
        rng: &mut dyn RNG,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError>;

    /// As [`encrypt_detached_inplace`](Self::encrypt_detached_inplace) under a nonce the caller
    /// supplies, who takes on the obligation that it never repeat under this key.
    ///
    /// # Errors
    /// The mode's own refusal of a length it cannot take. After an error the contents of `buf`
    /// are unspecified.
    fn encrypt_detached_inplace_nonce(
        state: &Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError>;
}

/// The decryption side of an AEAD mode over `P` for a whole message in its own buffer; see
/// [`AEADInPlaceEncryptMode`].
pub trait AEADInPlaceDecryptMode<
    P,
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
>: Mode<P>
{
    /// Decrypts `buf` in place from `state` under `nonce` and `aad`, checks `tag`, and returns
    /// the number of bytes written, the length of `buf`. A failure
    /// never leaves unauthenticated plaintext in `buf`: it is zeroized, or untouched if the
    /// message was refused for its length before any of it was processed.
    ///
    /// # Errors
    /// [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify, or the mode's own
    /// refusal of a length it cannot take.
    fn decrypt_detached_inplace(
        state: &Self::KeyState,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError>;
}

/// The encryption side of an unauthenticated mode over `P` that takes data of any length: the
/// mode's own constructor for its [`SymmetricCipherEncryptor`].
pub trait SymmetricEncryptMode<
    P,
    const KEY_LEN: usize,
    const INIT_DATA_LEN: usize,
    const FINAL_LEN: usize,
>: Mode<P>
{
    /// The streaming encryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Encryptor<'k>: SymmetricCipherEncryptor<INIT_DATA_LEN, FINAL_LEN>
    where
        P: 'k;

    /// Begins an encryption from `state` under init data drawn from `rng`.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the draw fails; nothing else can.
    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
    ) -> Result<([u8; INIT_DATA_LEN], Self::Encryptor<'k>), SymmetricCipherError>;

    /// Begins an encryption from `state` under init data the caller supplies. Infallible, as
    /// [`SymmetricDecryptMode::decrypt_init`] is; the obligation on the value is the caller's,
    /// and [`NonceInitMode`] or [`UnpredictableIVMode`] says which it is.
    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        init_data: &[u8; INIT_DATA_LEN],
    ) -> Self::Encryptor<'k>;
}

/// Marks an unauthenticated mode whose supplied init data need only be unique under a key (CTR,
/// OFB), or which takes none: a key of such a mode has the `_nonce` forms of
/// [`crate::symmetric_key::SymmetricNonceEncryptionKey`]. A mode carries this or
/// [`UnpredictableIVMode`], never both; one with neither has no supplied-init form.
pub trait NonceInitMode {}

/// Marks an unauthenticated mode whose IV must be unpredictable (CBC, CFB, CFB8): a key of such a
/// mode takes a caller's IV only through [`crate::hazmat::SymmetricIVEncryptionKey`].
pub trait UnpredictableIVMode {}

/// The decryption side of an unauthenticated mode over `P` that takes data of any length.
pub trait SymmetricDecryptMode<
    P,
    const KEY_LEN: usize,
    const INIT_DATA_LEN: usize,
    const FINAL_LEN: usize,
>: Mode<P>
{
    /// The streaming decryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Decryptor<'k>: SymmetricCipherDecryptor<INIT_DATA_LEN, FINAL_LEN>
    where
        P: 'k;

    /// Begins the decryption of a message encrypted under `init_data` from `state`. Infallible:
    /// the state is already keyed and the init data length is in the type.
    fn decrypt_init<'k>(
        state: &'k Self::KeyState,
        init_data: &[u8; INIT_DATA_LEN],
    ) -> Self::Decryptor<'k>;
}

/// The encryption side of a whole-block mode over `P`: the mode's own constructor for its
/// [`BlockCipherEncryptor`].
pub trait BlockEncryptMode<
    P,
    const KEY_LEN: usize,
    const INIT_DATA_LEN: usize,
    const BLOCK_LEN: usize,
>: Mode<P>
{
    /// The streaming encryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Encryptor<'k>: BlockCipherEncryptor<INIT_DATA_LEN, BLOCK_LEN>
    where
        P: 'k;

    /// Begins an encryption from `state` under init data drawn from `rng`.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the draw fails; nothing else can.
    fn encrypt_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
    ) -> Result<([u8; INIT_DATA_LEN], Self::Encryptor<'k>), SymmetricCipherError>;

    /// Begins an encryption from `state` under init data the caller supplies. Infallible, as
    /// [`BlockDecryptMode::decrypt_init`] is.
    fn encrypt_init_nonce<'k>(
        state: &'k Self::KeyState,
        init_data: &[u8; INIT_DATA_LEN],
    ) -> Self::Encryptor<'k>;
}

/// The decryption side of a whole-block mode over `P`.
pub trait BlockDecryptMode<
    P,
    const KEY_LEN: usize,
    const INIT_DATA_LEN: usize,
    const BLOCK_LEN: usize,
>: Mode<P>
{
    /// The streaming decryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Decryptor<'k>: BlockCipherDecryptor<INIT_DATA_LEN, BLOCK_LEN>
    where
        P: 'k;

    /// Begins the decryption of a message encrypted under `init_data` from `state`. Infallible.
    fn decrypt_init<'k>(
        state: &'k Self::KeyState,
        init_data: &[u8; INIT_DATA_LEN],
    ) -> Self::Decryptor<'k>;
}

/// The encryption side of ECB over `P`: a whole-block mode with no init data, so its constructor
/// takes no RNG and cannot fail. Its own pair rather than [`BlockEncryptMode`] with
/// `INIT_DATA_LEN = 0`, so that nothing is handed an RNG it has no use for.
pub trait ECBEncryptMode<P, const KEY_LEN: usize, const BLOCK_LEN: usize>: Mode<P> {
    /// The streaming encryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Encryptor<'k>: BlockCipherEncryptor<0, BLOCK_LEN>
    where
        P: 'k;

    /// Begins an encryption from `state`.
    fn encrypt_init<'k>(state: &'k Self::KeyState) -> Self::Encryptor<'k>;
}

/// The decryption side of ECB over `P`; see [`ECBEncryptMode`].
pub trait ECBDecryptMode<P, const KEY_LEN: usize, const BLOCK_LEN: usize>: Mode<P> {
    /// The streaming decryptor this mode produces over `P`, borrowing the key state for `'k`.
    type Decryptor<'k>: BlockCipherDecryptor<0, BLOCK_LEN>
    where
        P: 'k;

    /// Begins a decryption from `state`.
    fn decrypt_init<'k>(state: &'k Self::KeyState) -> Self::Decryptor<'k>;
}

/// A MAC mode over `P` -- CMAC -- whose tag is bound to no nonce: the mode's own constructors for
/// its generator and verifier, which the role traits [`crate::symmetric_key::MACGenerationKey`]
/// and [`crate::symmetric_key::MACVerificationKey`] forward to. `MAC_LEN` is the tag length.
pub trait MACMode<P, const MAC_LEN: usize>: Mode<P> {
    /// The streaming generator this mode produces over `P`. It borrows the key state it was made
    /// from for `'k`: the schedule is read through the reference, never copied into the worker,
    /// and the worker cannot outlive the state.
    type Generator<'k>: MACGenerator<MAC_LEN>
    where
        P: 'k;

    /// The streaming verifier this mode produces over `P`, borrowing the key state as
    /// [`Generator`](Self::Generator) does.
    type Verifier<'k>: MACVerifier<MAC_LEN>
    where
        P: 'k;

    /// Begins a tag over a new message from `state`. Infallible: the state is keyed and there is
    /// nothing to draw.
    fn generate_init<'k>(state: &'k Self::KeyState) -> Self::Generator<'k>;

    /// Begins the verification of a tag over a new message from `state`. Infallible.
    fn verify_init<'k>(state: &'k Self::KeyState) -> Self::Verifier<'k>;
}

/// The wrapping side of a key-wrap mode over `P`: the mode's own constructor for its
/// [`KeyWrapper`], which the role trait [`crate::symmetric_key::KeyWrappingKey`] forwards to.
/// `KEK_LEN` ties the key's length to the permutation's, as `KEY_LEN` does on the cipher modes.
pub trait KeyWrapMode<P, const KEK_LEN: usize>: Mode<P> {
    /// The one-shot wrapper this mode produces over `P`. It borrows the key state it was made
    /// from for `'k`: the schedule is read through the reference, never copied into the worker,
    /// and the worker cannot outlive the state.
    type Wrapper<'k>: KeyWrapper
    where
        P: 'k;

    /// A wrapper over `state`. Infallible: the state is keyed and there is nothing to draw.
    fn wrap_init<'k>(state: &'k Self::KeyState) -> Self::Wrapper<'k>;
}

/// The unwrapping side of a key-wrap mode over `P`; see [`KeyWrapMode`]. The role trait
/// [`crate::symmetric_key::KeyUnwrappingKey`] forwards to it.
pub trait KeyUnwrapMode<P, const KEK_LEN: usize>: Mode<P> {
    /// The one-shot unwrapper this mode produces over `P`, borrowing the key state for `'k` as
    /// [`KeyWrapMode::Wrapper`] does.
    type Unwrapper<'k>: KeyUnwrapper
    where
        P: 'k;

    /// An unwrapper over `state`. Infallible.
    fn unwrap_init<'k>(state: &'k Self::KeyState) -> Self::Unwrapper<'k>;
}

/// A nonce-based MAC mode over `P` -- GMAC -- whose tag is bound to a nonce, so its two sides are
/// made as an AEAD mode's workers are: the generator under a nonce drawn from an RNG or supplied
/// by the caller, the verifier under the nonce the tag was made under. The role traits
/// [`crate::symmetric_key::NonceMACGenerationKey`] and
/// [`crate::symmetric_key::NonceMACVerificationKey`] forward to it.
pub trait NonceMACMode<P, const NONCE_LEN: usize, const MAC_LEN: usize>: Mode<P> {
    /// The streaming generator this mode produces over `P`, borrowing the key state for `'k`.
    type Generator<'k>: MACGenerator<MAC_LEN>
    where
        P: 'k;

    /// The streaming verifier this mode produces over `P`, borrowing the key state for `'k`.
    type Verifier<'k>: MACVerifier<MAC_LEN>
    where
        P: 'k;

    /// Begins a tag from `state` under a nonce drawn from `rng`, which is returned with the
    /// generator.
    ///
    /// # Errors
    /// [`MACError::RNGError`] if the nonce draw fails; nothing else can.
    fn generate_init<'k>(
        state: &'k Self::KeyState,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Generator<'k>), MACError>;

    /// Begins a tag from `state` under a nonce the caller supplies, who takes on the obligation
    /// that it never repeat under this key.
    fn generate_init_nonce<'k>(
        state: &'k Self::KeyState,
        nonce: &[u8; NONCE_LEN],
    ) -> Self::Generator<'k>;

    /// Begins the verification of a tag made under `nonce` from `state`. Infallible: the state
    /// is keyed and the nonce length is in the type.
    fn verify_init<'k>(state: &'k Self::KeyState, nonce: &[u8; NONCE_LEN]) -> Self::Verifier<'k>;
}
