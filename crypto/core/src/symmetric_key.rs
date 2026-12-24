//! Key objects for symmetric ciphers and MACs: how a key is made, and what it can produce.
//!
//! A key object is bound to one algorithm and, for a cipher, one mode -- `AES128Key<GCM>`,
//! `HMACKey<SHA256>` -- and is validated once, when it is made. It holds whatever the construction
//! keeps per key (an expanded schedule, HMAC's two pad states) and hands out one worker per
//! message: an encryptor, a decryptor, a MAC generator or a MAC verifier. The worker traits in
//! [`crate::traits`] then describe only an object that already exists. A worker borrows the key
//! it came from: the schedule is never copied into it, and it cannot outlive the key.
//!
//! Two kinds of trait live here:
//!
//! * **Construction**, for keys the process holds: [`FromKeyMaterial`] for a key of exactly
//!   `KEY_LEN` bytes, [`FromAnyKeyMaterial`] for a construction that accepts any byte string.
//!   A key that lives in a hardware token implements neither; it has its own way in.
//!   [`KeyStrength`] is the strength the key then operates at, its material's.
//! * **Roles**, one trait per direction: [`AEADEncryptionKey`] / [`AEADDecryptionKey`], their
//!   declared-length forms [`AEADDeclaredEncryptionKey`] / [`AEADDeclaredDecryptionKey`] for a mode that must
//!   know the lengths up front, [`AEADInPlaceEncryptionKey`] / [`AEADInPlaceDecryptionKey`] for a
//!   whole message in its own buffer, which every AEAD key implements,
//!   [`SymmetricEncryptionKey`] / [`SymmetricDecryptionKey`] for the
//!   unauthenticated modes that take data of any length (padded CBC, CFB, CFB8, OFB, CTR), with
//!   [`SymmetricNonceEncryptionKey`] for the ones that take a nonce from the caller,
//!   [`BlockEncryptionKey`] / [`BlockDecryptionKey`] for the whole-block modes, the ECB pair in
//!   [`crate::hazmat`], [`MACGenerationKey`] / [`MACVerificationKey`], their nonce-bound forms
//!   [`NonceMACGenerationKey`] / [`NonceMACVerificationKey`] for a MAC whose tag is bound to a
//!   nonce (GMAC), and [`KeyWrappingKey`] / [`KeyUnwrappingKey`] for the key-wrap modes. A key type
//!   implements the sides it is allowed to use, so a decrypt-only or verify-only key refuses the
//!   other side at compile time. The one-shots are provided methods over `create_*` and the
//!   worker's streaming methods, the cipher traits in [`crate::traits`]; the in-place AEAD
//!   role names no worker, so its methods are the implementor's.
//!
//! Which role a cipher key carries is decided by its mode type through the mode traits in
//! [`crate::hazmat`] ([`Mode`], [`AEADEncryptMode`], [`AEADDecryptMode`] and their declared-length,
//! in-place, symmetric, block and ECB forms); the permutation crate connects the two with a
//! forwarding impl per role. A mode implements exactly one pair with a `create_encryptor`, so
//! `key.create_encryptor(..)` on a key bound to it is never ambiguous.
//!
//! ```text
//! let key = AES128Key::<GCM>::generate(&mut rng)?;
//! let (nonce, mut enc) = key.create_encryptor(&mut rng)?;    // Result for the nonce draw only
//! let mut dec = key.create_decryptor(&nonce);                // infallible
//!
//! let key = HMACKey::<SHA256>::generate(&mut rng)?;
//! let mut gen = key.create_generator();                      // infallible, any number of times
//! ```
//!
//! Nothing here instantiates a DRBG for the caller: a method that draws randomness takes
//! `&mut dyn RNG`. The caller holds one RNG across operations.
//!
//! [`Mode`]: crate::hazmat::Mode
//! [`AEADEncryptMode`]: crate::hazmat::AEADEncryptMode
//! [`AEADDecryptMode`]: crate::hazmat::AEADDecryptMode

use crate::errors::{KeyMaterialError, MACError, SymmetricCipherError};
// The in-place AEAD one-shot bodies over a streaming worker, for a key or mode that has one to
// implement `AEADInPlaceEncryptionKey` / `AEADInPlaceDecryptionKey` with.
#[cfg(feature = "alloc")]
use crate::key_material::SecretVec;
use crate::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
pub use crate::provided::{decrypt_detached_inplace, encrypt_detached_inplace};
use crate::security_strength::SecurityStrength;
#[cfg(feature = "alloc")]
use crate::traits::AEADEncryptedTuple;
use crate::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, BlockCipherDecryptor, BlockCipherEncryptor,
    FinishToken, KeyUnwrapper, KeyWrapper, MACGenerator, MACVerifier, RNG, StreamCipherDecryptor,
    StreamCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
use bouncycastle_utils::secret::Secret;

/// Construction of a key object from exactly `KEY_LEN` bytes of key material.
///
/// Implemented per concrete key length (`AES128Key<M>` implements `FromKeyMaterial<16>`), because
/// a `KeyMaterial<N>` argument cannot be sized from an associated constant on stable Rust; the
/// fixed-capacity argument is what makes a wrong-length key a compile error.
pub trait FromKeyMaterial<const KEY_LEN: usize>: Sized + KeyStrength {
    /// The [`KeyType`] the material must carry: [`KeyType::SymmetricCipherKey`] for a cipher key,
    /// [`KeyType::MACKey`] for a MAC built on a cipher. A mode-bound key takes it from its mode.
    const KEY_TYPE: KeyType;

    /// Validates `key` and does the construction's per-key work (schedule expansion and whatever
    /// the mode derives from it) once.
    ///
    /// # Errors
    /// [`SymmetricCipherError::KeyMaterialError`] if the key is not of type
    /// [`Self::KEY_TYPE`], carries a security strength below the key length, or fails the
    /// algorithm's own key checks.
    fn from_key_material(key: &KeyMaterial<KEY_LEN>) -> Result<Self, SymmetricCipherError>;

    /// As [`from_key_material`](Self::from_key_material) without the strength check, for a
    /// protocol whose key is as strong as what it was derived from and not as its length: a
    /// TLS 1.3 traffic key of 256 bits under a key exchange of 128. Every implementor has it,
    /// a MAC mode's key (CMAC, GMAC) and a key-wrap key included. The key is taken at the
    /// strength it has, and that, never the algorithm's, is what the key object reports
    /// ([`KeyStrength`]). The key type and the algorithm's own key checks hold as they do there.
    ///
    /// # Errors
    /// [`SymmetricCipherError::KeyMaterialError`] if the key is not of type
    /// [`Self::KEY_TYPE`] or fails the algorithm's own key checks.
    fn from_key_material_allow_weak(
        key: &KeyMaterial<KEY_LEN>,
    ) -> Result<Self, SymmetricCipherError>;

    /// Draws `KEY_LEN` bytes from `rng`, tags them [`Self::KEY_TYPE`] and constructs the key. The
    /// material carries the RNG's security strength, so an RNG instantiated below the key's
    /// strength is refused by [`from_key_material`](Self::from_key_material).
    ///
    /// # Errors
    /// [`SymmetricCipherError::KeyMaterialError`] if the RNG fails or its strength is too low;
    /// with the `fips` feature, `SymmetricCipherError::SelfTestNotPassed`, before anything is
    /// drawn, if the module is in the FIPS 140-3 error state or, in a validated build, has had
    /// no start-up call.
    fn generate(rng: &mut dyn RNG) -> Result<Self, SymmetricCipherError> {
        // FIPS 140-3: nothing is drawn in the error state, nor before a validated build's
        // start-up call. The constructor below has the key's own gate; this is ahead of the
        // draw.
        #[cfg(feature = "fips")]
        crate::fips::check_started().map_err(SymmetricCipherError::SelfTestNotPassed)?;
        // The material is used in the `Result` it was drawn into, and zeroized there when that
        // is dropped: taken out with `?` it would be copied to a second place in this frame,
        // which no drop reaches and which lies above any stack the constructor wipes.
        match KeyMaterial::<KEY_LEN>::from_rng(rng) {
            Ok(ref mut key) => {
                key.set_key_type(Self::KEY_TYPE)?;
                Self::from_key_material(key)
            }
            Err(error) => Err(error.into()),
        }
    }
}

/// Construction of a key object from key material of any length: HMAC and KMAC accept any byte
/// string as a key, so [`FromKeyMaterial`] does not fit them.
///
/// Its weak-key form takes a key of any strength and of any length; [`FromKeyMaterial`]'s takes
/// one of any strength, at the cipher's length and under the cipher's own key checks. Either
/// way the key object operates at the strength of its material ([`KeyStrength`]).
pub trait FromAnyKeyMaterial: Sized + KeyStrength {
    /// Checks the key type and that the key's security strength meets the construction's, then
    /// does the construction's per-key work once.
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] if the key type is wrong or the strength is too low.
    fn from_key_material(key: &dyn KeyMaterialTrait) -> Result<Self, MACError>;

    /// As [`from_key_material`](Self::from_key_material) without the strength check, for a
    /// protocol that calls for a weak or all-zero key such as an absent HKDF salt. The key is
    /// taken at the strength it has, and that, never the algorithm's, is what the key object
    /// reports ([`KeyStrength`]).
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] if the key type is wrong.
    fn from_key_material_allow_weak(key: &dyn KeyMaterialTrait) -> Result<Self, MACError>;

    /// Draws a key of the length the construction recommends from `rng`, tagged
    /// [`KeyType::MACKey`], and constructs the key object from it.
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] if the RNG fails or its strength is below the
    /// construction's.
    fn generate(rng: &mut dyn RNG) -> Result<Self, MACError>;
}

/// The security strength a key object operates at: that of the material it was made from,
/// capped by its algorithm's maximum. A key made by `from_key_material` reports the algorithm's
/// maximum; one made by `from_key_material_allow_weak` from weaker material reports the
/// material's, which may be [`SecurityStrength::None`].
pub trait KeyStrength {
    /// The strength this key operates at.
    fn security_strength(&self) -> SecurityStrength;
}

// The lengths are const generics on the role traits rather than associated constants, because
// stable Rust can neither pass an associated constant as a const-generic argument (the worker
// bound) nor size an array from one (the returned nonce). `KEY_LEN` is here, and not on the
// cipher traits, because it is the key's: the worker never sees the material.

/// A key that can begin an authenticated encryption: the encryption half of an AEAD key.
///
/// The encryptor is the mode's ordinary worker; this trait adds where it comes from. The
/// one-shots are provided over [`create_encryptor`](Self::create_encryptor) and the worker's
/// streaming methods, and return the same bytes as streaming the message by hand.
///
/// # The nonce is drawn by default
///
/// Every form without `_nonce` in its name draws the nonce from the RNG it is given and returns
/// it. The `_nonce` forms take the nonce instead, for a protocol whose nonce is a counter or
/// another value it manages itself; the caller then takes on the obligation the drawing forms
/// discharge for it, that the nonce never repeats under this key.
pub trait AEADEncryptionKey<
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
>
{
    /// The streaming encryptor this key produces, borrowing the key for `'k`.
    type Encryptor<'k>: AEADCipherEncryptor<NONCE_LEN, TAG_LEN, FINAL_LEN>
    where
        Self: 'k;

    /// Begins an encryption under a nonce drawn from `rng`. The nonce is returned alongside the
    /// encryptor and must reach the recipient, who passes it to
    /// [`AEADDecryptionKey::create_decryptor`].
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails; nothing else can.
    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError>;

    /// Begins an encryption under a nonce the caller supplies. Infallible, as
    /// [`AEADDecryptionKey::create_decryptor`] is.
    fn create_encryptor_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Encryptor<'k>;

    /// One-shot with the tag inline: encrypts `plaintext` under `aad` into `ciphertext`, which
    /// needs `encrypt_out_len(plaintext.len())` bytes of the encryptor type, and returns the
    /// generated nonce and the number of bytes written. The entire output buffer is zeroized before
    /// the ciphertext is written.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is too short, or any error
    /// of [`create_encryptor`](Self::create_encryptor) and the encryptor's streaming methods.
    fn encrypt_out(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize), SymmetricCipherError> {
        ciphertext.fill(0);
        let (nonce, enc) = self.create_encryptor(rng)?;
        let written = crate::provided::encrypt_inline(enc, aad, plaintext, ciphertext)?;
        Ok((nonce, written))
    }

    /// As [`encrypt_out`](Self::encrypt_out), allocating the ciphertext.
    ///
    /// # Errors
    /// As [`encrypt_out`](Self::encrypt_out).
    #[cfg(feature = "alloc")]
    fn encrypt(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as SymmetricCipherEncryptor<
                NONCE_LEN,
                FINAL_LEN,
            >>::encrypt_out_len(plaintext.len())
        ];
        let (nonce, written) = self.encrypt_out(rng, aad, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok((nonce, ciphertext))
    }

    /// One-shot with the tag detached: as [`encrypt_out`](Self::encrypt_out),
    /// with `ciphertext` needing only `encrypt_detached_out_len(plaintext.len())` bytes and the tag
    /// returned separately.
    ///
    /// # Errors
    /// As [`encrypt_out`](Self::encrypt_out).
    fn encrypt_detached_out(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError> {
        ciphertext.fill(0);
        let (nonce, enc) = self.create_encryptor(rng)?;
        let (written, tag) = crate::provided::encrypt_detached(enc, aad, plaintext, ciphertext)?;
        Ok((nonce, written, tag))
    }

    /// As [`encrypt_detached_out`](Self::encrypt_detached_out), allocating the ciphertext.
    ///
    /// # Errors
    /// As [`encrypt_detached_out`](Self::encrypt_detached_out).
    #[cfg(feature = "alloc")]
    fn encrypt_detached(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AEADEncryptedTuple<NONCE_LEN, TAG_LEN>, SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as AEADCipherEncryptor<
                NONCE_LEN,
                TAG_LEN,
                FINAL_LEN,
            >>::encrypt_detached_out_len(plaintext.len())
        ];
        let (nonce, written, tag) =
            self.encrypt_detached_out(rng, aad, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok((nonce, ciphertext, tag))
    }

    /// [`encrypt_out`](Self::encrypt_out) under a nonce the caller supplies;
    /// returns the number of bytes written.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is too short, or any error
    /// of the encryptor's streaming methods.
    fn encrypt_nonce_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        crate::provided::encrypt_inline(
            self.create_encryptor_nonce(nonce),
            aad,
            plaintext,
            ciphertext,
        )
    }

    /// As [`encrypt_nonce_out`](Self::encrypt_nonce_out), allocating the
    /// ciphertext.
    ///
    /// # Errors
    /// As [`encrypt_nonce_out`](Self::encrypt_nonce_out).
    #[cfg(feature = "alloc")]
    fn encrypt_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as SymmetricCipherEncryptor<
                NONCE_LEN,
                FINAL_LEN,
            >>::encrypt_out_len(plaintext.len())
        ];
        let written = self.encrypt_nonce_out(nonce, aad, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok(ciphertext)
    }

    /// [`encrypt_detached_out`](Self::encrypt_detached_out) under a nonce the caller supplies;
    /// returns the number of bytes written and the tag.
    ///
    /// # Errors
    /// As [`encrypt_nonce_out`](Self::encrypt_nonce_out).
    fn encrypt_detached_nonce_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        crate::provided::encrypt_detached(
            self.create_encryptor_nonce(nonce),
            aad,
            plaintext,
            ciphertext,
        )
    }

    /// As [`encrypt_detached_nonce_out`](Self::encrypt_detached_nonce_out), allocating the
    /// ciphertext.
    ///
    /// # Errors
    /// As [`encrypt_detached_nonce_out`](Self::encrypt_detached_nonce_out).
    #[cfg(feature = "alloc")]
    fn encrypt_detached_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; TAG_LEN]), SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as AEADCipherEncryptor<
                NONCE_LEN,
                TAG_LEN,
                FINAL_LEN,
            >>::encrypt_detached_out_len(plaintext.len())
        ];
        let (written, tag) =
            self.encrypt_detached_nonce_out(nonce, aad, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok((ciphertext, tag))
    }
}

/// A key that can begin an authenticated decryption: the decryption half of an AEAD key.
///
/// Separate from [`AEADEncryptionKey`] so that a key type can carry one side and not the other.
/// Construction is infallible: the key is already validated and the nonce length is in the type.
pub trait AEADDecryptionKey<
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
>
{
    /// The streaming decryptor this key produces, borrowing the key for `'k`.
    type Decryptor<'k>: AEADCipherDecryptor<NONCE_LEN, TAG_LEN, FINAL_LEN>
    where
        Self: 'k;

    /// Begins the decryption of a message whose encryptor returned `nonce`.
    fn create_decryptor<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Decryptor<'k>;

    /// One-shot with the tag inline: decrypts `ciphertext` under `nonce` and `aad` into
    /// `plaintext`, which needs `decrypt_out_len(ciphertext.len())` bytes of the decryptor type,
    /// and returns the number of plaintext bytes written. The entire output buffer is zeroized
    /// before anything is written, and the plaintext released before a failed tag check is
    /// zeroized again, so a caller who ignores the `Result` is left with zeros rather than
    /// unauthenticated plaintext.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `plaintext` is too short,
    /// [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify, or any error of
    /// the decryptor's streaming methods.
    fn decrypt_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        crate::provided::decrypt_inline(self.create_decryptor(nonce), aad, ciphertext, plaintext)
    }

    /// As [`decrypt_out`](Self::decrypt_out), allocating the plaintext.
    ///
    /// # Errors
    /// As [`decrypt_out`](Self::decrypt_out).
    #[cfg(feature = "alloc")]
    fn decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut plaintext = vec![
            0u8;
            <Self::Decryptor<'_> as SymmetricCipherDecryptor<
                NONCE_LEN,
                FINAL_LEN,
            >>::decrypt_out_len(ciphertext.len())
        ];
        let written = self.decrypt_out(nonce, aad, ciphertext, &mut plaintext)?;
        plaintext.truncate(written);
        Ok(plaintext)
    }

    /// One-shot with the tag detached: as [`decrypt_out`](Self::decrypt_out),
    /// with `plaintext` needing `decrypt_detached_out_len(ciphertext.len())` bytes and the tag
    /// supplied separately.
    ///
    /// # Errors
    /// As [`decrypt_out`](Self::decrypt_out).
    fn decrypt_detached_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; TAG_LEN],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        crate::provided::decrypt_detached(
            self.create_decryptor(nonce),
            aad,
            ciphertext,
            tag,
            plaintext,
        )
    }

    /// As [`decrypt_detached_out`](Self::decrypt_detached_out), allocating the plaintext.
    ///
    /// # Errors
    /// As [`decrypt_detached_out`](Self::decrypt_detached_out).
    #[cfg(feature = "alloc")]
    fn decrypt_detached(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut plaintext = vec![
            0u8;
            <Self::Decryptor<'_> as AEADCipherDecryptor<
                NONCE_LEN,
                TAG_LEN,
                FINAL_LEN,
            >>::decrypt_detached_out_len(ciphertext.len())
        ];
        let written = self.decrypt_detached_out(nonce, aad, ciphertext, tag, &mut plaintext)?;
        plaintext.truncate(written);
        Ok(plaintext)
    }
}

/// The encryption half of an AEAD key whose mode must know the AAD and payload lengths before
/// its first byte: CCM. The constructors take both, and the worker then needs no buffer for
/// either and holds nothing back. The one-shots have the lengths in hand, so they are provided
/// exactly as [`AEADEncryptionKey`]'s are and behave the same.
pub trait AEADDeclaredEncryptionKey<
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
>
{
    /// The streaming encryptor this key produces, borrowing the key for `'k`.
    type Encryptor<'k>: AEADCipherEncryptor<NONCE_LEN, TAG_LEN, FINAL_LEN>
    where
        Self: 'k;

    /// Begins an encryption of `payload_len` bytes under `aad_len` bytes of AAD and a nonce
    /// drawn from `rng`, which is returned. The worker then takes exactly those amounts.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails, or the mode's refusal of a
    /// length it cannot encode.
    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
        aad_len: usize,
        payload_len: usize,
    ) -> Result<([u8; NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError>;

    /// As [`create_encryptor`](Self::create_encryptor) under a nonce the caller supplies, who
    /// takes on the obligation that it never repeat under this key.
    ///
    /// # Errors
    /// The mode's refusal of a length it cannot encode.
    fn create_encryptor_nonce<'k>(
        &'k self,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Encryptor<'k>, SymmetricCipherError>;

    /// As [`AEADEncryptionKey::encrypt_out`].
    ///
    /// # Errors
    /// As [`create_encryptor`](Self::create_encryptor), or
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is too short.
    fn encrypt_out(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize), SymmetricCipherError> {
        ciphertext.fill(0);
        let (nonce, enc) = self.create_encryptor(rng, aad.len(), plaintext.len())?;
        let written = crate::provided::encrypt_inline(enc, aad, plaintext, ciphertext)?;
        Ok((nonce, written))
    }

    /// As [`AEADEncryptionKey::encrypt`].
    ///
    /// # Errors
    /// As [`encrypt_out`](Self::encrypt_out).
    #[cfg(feature = "alloc")]
    fn encrypt(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as SymmetricCipherEncryptor<
                NONCE_LEN,
                FINAL_LEN,
            >>::encrypt_out_len(plaintext.len())
        ];
        let (nonce, written) = self.encrypt_out(rng, aad, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok((nonce, ciphertext))
    }

    /// As [`AEADEncryptionKey::encrypt_detached_out`].
    ///
    /// # Errors
    /// As [`encrypt_out`](Self::encrypt_out).
    fn encrypt_detached_out(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError> {
        ciphertext.fill(0);
        let (nonce, enc) = self.create_encryptor(rng, aad.len(), plaintext.len())?;
        let (written, tag) = crate::provided::encrypt_detached(enc, aad, plaintext, ciphertext)?;
        Ok((nonce, written, tag))
    }

    /// As [`AEADEncryptionKey::encrypt_detached`].
    ///
    /// # Errors
    /// As [`encrypt_detached_out`](Self::encrypt_detached_out).
    #[cfg(feature = "alloc")]
    fn encrypt_detached(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AEADEncryptedTuple<NONCE_LEN, TAG_LEN>, SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as AEADCipherEncryptor<
                NONCE_LEN,
                TAG_LEN,
                FINAL_LEN,
            >>::encrypt_detached_out_len(plaintext.len())
        ];
        let (nonce, written, tag) =
            self.encrypt_detached_out(rng, aad, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok((nonce, ciphertext, tag))
    }

    /// As [`AEADEncryptionKey::encrypt_nonce_out`].
    ///
    /// # Errors
    /// As [`create_encryptor_nonce`](Self::create_encryptor_nonce), or
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is too short.
    fn encrypt_nonce_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        ciphertext.fill(0);
        let enc = self.create_encryptor_nonce(nonce, aad.len(), plaintext.len())?;
        crate::provided::encrypt_inline(enc, aad, plaintext, ciphertext)
    }

    /// As [`AEADEncryptionKey::encrypt_nonce`].
    ///
    /// # Errors
    /// As [`encrypt_nonce_out`](Self::encrypt_nonce_out).
    #[cfg(feature = "alloc")]
    fn encrypt_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as SymmetricCipherEncryptor<
                NONCE_LEN,
                FINAL_LEN,
            >>::encrypt_out_len(plaintext.len())
        ];
        let written = self.encrypt_nonce_out(nonce, aad, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok(ciphertext)
    }

    /// As [`AEADEncryptionKey::encrypt_detached_nonce_out`].
    ///
    /// # Errors
    /// As [`encrypt_nonce_out`](Self::encrypt_nonce_out).
    fn encrypt_detached_nonce_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError> {
        ciphertext.fill(0);
        let enc = self.create_encryptor_nonce(nonce, aad.len(), plaintext.len())?;
        crate::provided::encrypt_detached(enc, aad, plaintext, ciphertext)
    }

    /// As [`AEADEncryptionKey::encrypt_detached_nonce`].
    ///
    /// # Errors
    /// As [`encrypt_detached_nonce_out`](Self::encrypt_detached_nonce_out).
    #[cfg(feature = "alloc")]
    fn encrypt_detached_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; TAG_LEN]), SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as AEADCipherEncryptor<
                NONCE_LEN,
                TAG_LEN,
                FINAL_LEN,
            >>::encrypt_detached_out_len(plaintext.len())
        ];
        let (written, tag) =
            self.encrypt_detached_nonce_out(nonce, aad, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok((ciphertext, tag))
    }
}

/// The decryption half of an AEAD key whose mode must know the lengths up front; see
/// [`AEADDeclaredEncryptionKey`]. For the inline layout the payload length is the ciphertext less
/// its tag, and a ciphertext too short for a tag is malformed.
pub trait AEADDeclaredDecryptionKey<
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
    const FINAL_LEN: usize,
>
{
    /// The streaming decryptor this key produces, borrowing the key for `'k`.
    type Decryptor<'k>: AEADCipherDecryptor<NONCE_LEN, TAG_LEN, FINAL_LEN>
    where
        Self: 'k;

    /// Begins the decryption of `payload_len` bytes of ciphertext under `aad_len` bytes of AAD,
    /// encrypted under `nonce`.
    ///
    /// # Errors
    /// The mode's refusal of a length it cannot encode.
    fn create_decryptor<'k>(
        &'k self,
        nonce: &[u8; NONCE_LEN],
        aad_len: usize,
        payload_len: usize,
    ) -> Result<Self::Decryptor<'k>, SymmetricCipherError>;

    /// As [`AEADDecryptionKey::decrypt_out`].
    ///
    /// # Errors
    /// As [`AEADDecryptionKey::decrypt_out`], and
    /// [`SymmetricCipherError::DecryptionFailed`] if `ciphertext` is too short for a tag.
    fn decrypt_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        plaintext.fill(0);
        let payload_len = crate::provided::inline_payload_len::<TAG_LEN>(ciphertext.len())?;
        let dec = self.create_decryptor(nonce, aad.len(), payload_len)?;
        crate::provided::decrypt_inline(dec, aad, ciphertext, plaintext)
    }

    /// As [`AEADDecryptionKey::decrypt`].
    ///
    /// # Errors
    /// As [`decrypt_out`](Self::decrypt_out).
    #[cfg(feature = "alloc")]
    fn decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut plaintext = vec![
            0u8;
            <Self::Decryptor<'_> as SymmetricCipherDecryptor<
                NONCE_LEN,
                FINAL_LEN,
            >>::decrypt_out_len(ciphertext.len())
        ];
        let written = self.decrypt_out(nonce, aad, ciphertext, &mut plaintext)?;
        plaintext.truncate(written);
        Ok(plaintext)
    }

    /// As [`AEADDecryptionKey::decrypt_detached_out`].
    ///
    /// # Errors
    /// As [`AEADDecryptionKey::decrypt_detached_out`], or
    /// [`create_decryptor`](Self::create_decryptor)'s.
    fn decrypt_detached_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; TAG_LEN],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        plaintext.fill(0);
        let dec = self.create_decryptor(nonce, aad.len(), ciphertext.len())?;
        crate::provided::decrypt_detached(dec, aad, ciphertext, tag, plaintext)
    }

    /// As [`AEADDecryptionKey::decrypt_detached`].
    ///
    /// # Errors
    /// As [`decrypt_detached_out`](Self::decrypt_detached_out).
    #[cfg(feature = "alloc")]
    fn decrypt_detached(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut plaintext = vec![
            0u8;
            <Self::Decryptor<'_> as AEADCipherDecryptor<
                NONCE_LEN,
                TAG_LEN,
                FINAL_LEN,
            >>::decrypt_detached_out_len(ciphertext.len())
        ];
        let written = self.decrypt_detached_out(nonce, aad, ciphertext, tag, &mut plaintext)?;
        plaintext.truncate(written);
        Ok(plaintext)
    }
}

/// A key that can encrypt a whole message in its own buffer, with the tag detached: the role
/// every AEAD key implements, whatever the shape of its streaming constructors, and the only AEAD
/// role of a mode that cannot take its message in pieces. For a message already in a buffer the
/// caller owns, this needs no second buffer the size of the message.
///
/// The nonce is drawn by [`encrypt_detached_inplace`](Self::encrypt_detached_inplace) and taken
/// from the caller by the `_nonce` form, who then takes on the obligation that it never repeat
/// under this key.
pub trait AEADInPlaceEncryptionKey<
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
>
{
    /// Encrypts `buf` in place under `aad` and a nonce drawn from `rng`, and returns the nonce,
    /// the number of bytes written and the tag. The ciphertext is the same length as the
    /// plaintext it replaces, so the count is that of `buf`.
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails, which leaves `buf` untouched,
    /// or the mode's refusal of a length it cannot take, after which the contents of `buf` are
    /// unspecified.
    fn encrypt_detached_inplace(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], usize, [u8; TAG_LEN]), SymmetricCipherError>;

    /// As [`encrypt_detached_inplace`](Self::encrypt_detached_inplace) under a nonce the caller
    /// supplies; returns the number of bytes written and the tag.
    ///
    /// # Errors
    /// The mode's refusal of a length it cannot take. After an error the contents of `buf` are
    /// unspecified.
    fn encrypt_detached_inplace_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(usize, [u8; TAG_LEN]), SymmetricCipherError>;
}

/// A key that can decrypt a whole message in its own buffer, with the tag detached; see
/// [`AEADInPlaceEncryptionKey`]. Separate from it so that a key type can carry one side and not
/// the other.
pub trait AEADInPlaceDecryptionKey<
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const TAG_LEN: usize,
>
{
    /// Decrypts `buf` in place under `nonce` and `aad`, checks `tag`, and returns the number of
    /// bytes written, which is the length of `buf`. A failure never leaves
    /// unauthenticated plaintext in `buf`: it is zeroized, or untouched if the message was
    /// refused for its length before any of it was processed.
    ///
    /// # Errors
    /// [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify, or the mode's
    /// refusal of a length it cannot take.
    fn decrypt_detached_inplace(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<usize, SymmetricCipherError>;
}

/// A key that can begin an unauthenticated encryption of data of any length: the encryption half of
/// a key for padded CBC, CFB, CFB8, OFB or CTR. The encryptor is the mode's ordinary worker, a
/// [`SymmetricCipherEncryptor`]; this trait adds where it comes from, and the one-shots are
/// provided over [`create_encryptor`](Self::create_encryptor) and the worker's streaming methods.
///
/// # The init data is drawn
///
/// Every method here draws the init data (an IV for CBC, CFB, CFB8 and OFB, a nonce for CTR and
/// a stream cipher) from the RNG it is given and returns it. A protocol that supplies its own
/// takes on an obligation that differs by mode, so the forms that take it are on two other
/// traits: [`SymmetricNonceEncryptionKey`] where the value need only be unique, and
/// [`crate::hazmat::SymmetricIVEncryptionKey`] where it must be unpredictable.
pub trait SymmetricEncryptionKey<
    const KEY_LEN: usize,
    const INIT_DATA_LEN: usize,
    const FINAL_LEN: usize,
>
{
    /// The streaming encryptor this key produces, borrowing the key for `'k`.
    type Encryptor<'k>: SymmetricCipherEncryptor<INIT_DATA_LEN, FINAL_LEN>
    where
        Self: 'k;

    /// Begins an encryption under init data drawn from `rng`, which is returned alongside the
    /// encryptor and must reach the recipient, who passes it to
    /// [`SymmetricDecryptionKey::create_decryptor`].
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the draw fails; nothing else can.
    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; INIT_DATA_LEN], Self::Encryptor<'k>), SymmetricCipherError>;

    /// One-shot: encrypts `plaintext` into `ciphertext`, which needs `encrypt_out_len` bytes of
    /// the encryptor type, and returns the generated init data and the number of bytes written.
    /// The entire output buffer is zeroized before the ciphertext is written.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is too short, or any error
    /// of [`create_encryptor`](Self::create_encryptor) and the encryptor's streaming methods.
    fn encrypt_out(
        &self,
        rng: &mut dyn RNG,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<([u8; INIT_DATA_LEN], usize), SymmetricCipherError> {
        ciphertext.fill(0);
        let (init_data, enc) = self.create_encryptor(rng)?;
        let written = crate::provided::symmetric_encrypt_out(enc, plaintext, ciphertext)?;
        Ok((init_data, written))
    }

    /// As [`encrypt_out`](Self::encrypt_out), allocating the ciphertext.
    ///
    /// # Errors
    /// As [`encrypt_out`](Self::encrypt_out).
    #[cfg(feature = "alloc")]
    fn encrypt(
        &self,
        rng: &mut dyn RNG,
        plaintext: &[u8],
    ) -> Result<([u8; INIT_DATA_LEN], Vec<u8>), SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as SymmetricCipherEncryptor<
                INIT_DATA_LEN,
                FINAL_LEN,
            >>::encrypt_out_len(plaintext.len())
        ];
        let (init_data, written) = self.encrypt_out(rng, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok((init_data, ciphertext))
    }

    /// One-shot in place, for a mode whose encryptor is a stream cipher: encrypts `data` in its
    /// own buffer under init data drawn from `rng`, and returns the init data and the number of
    /// bytes written.
    ///
    /// # Errors
    /// As [`create_encryptor`](Self::create_encryptor), or
    /// [`StreamCipherEncryptor::do_encrypt_inplace`]'s.
    fn encrypt_inplace<'k>(
        &'k self,
        rng: &mut dyn RNG,
        data: &mut [u8],
    ) -> Result<([u8; INIT_DATA_LEN], usize), SymmetricCipherError>
    where
        Self::Encryptor<'k>: StreamCipherEncryptor<INIT_DATA_LEN>,
    {
        let (init_data, mut enc) = self.create_encryptor(rng)?;
        let written = StreamCipherEncryptor::do_encrypt_inplace(&mut enc, data)?;
        Ok((init_data, written))
    }
}

/// The forms of [`SymmetricEncryptionKey`] that take the nonce from the caller, for a mode whose
/// init data need only be unique: CTR, OFB and a stream cipher. A protocol whose nonce is a
/// counter, or whose format carries it, uses these; the nonce is not returned.
///
/// The caller takes on the obligation the drawing forms discharge, that no nonce repeats under
/// a key. For OFB, "the IV need not be unpredictable, but it must be a nonce that is unique to
/// each execution of the encryption operation" (SP 800-38A Appendix C). For CTR, Appendix B
/// requires "a unique counter block for each plaintext block that is ever encrypted under a
/// given key, across all messages", which a per-message nonce in the leading bits of the counter
/// block provides (Appendix B.2). For ChaCha20 the nonce "MUST not be repeated for the same key"
/// (RFC 8439 Section 2.4).
///
/// A CBC or CFB key does not have these: its IV must be unpredictable, and the forms that take
/// one are [`crate::hazmat::SymmetricIVEncryptionKey`]'s.
pub trait SymmetricNonceEncryptionKey<
    const KEY_LEN: usize,
    const NONCE_LEN: usize,
    const FINAL_LEN: usize,
>: SymmetricEncryptionKey<KEY_LEN, NONCE_LEN, FINAL_LEN>
{
    /// Begins an encryption under a nonce the caller supplies. Infallible, as
    /// [`SymmetricDecryptionKey::create_decryptor`] is.
    fn create_encryptor_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Encryptor<'k>;

    /// As [`SymmetricEncryptionKey::encrypt_out`] under a nonce the caller supplies. The entire
    /// output buffer is zeroized before the ciphertext is written.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is too short, or any error
    /// of the encryptor's streaming methods.
    fn encrypt_nonce_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        let enc = self.create_encryptor_nonce(nonce);
        crate::provided::symmetric_encrypt_out(enc, plaintext, ciphertext)
    }

    /// As [`encrypt_nonce_out`](Self::encrypt_nonce_out), allocating the ciphertext.
    ///
    /// # Errors
    /// As [`encrypt_nonce_out`](Self::encrypt_nonce_out).
    #[cfg(feature = "alloc")]
    fn encrypt_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as SymmetricCipherEncryptor<
                NONCE_LEN,
                FINAL_LEN,
            >>::encrypt_out_len(plaintext.len())
        ];
        let written = self.encrypt_nonce_out(nonce, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok(ciphertext)
    }

    /// As [`SymmetricEncryptionKey::encrypt_inplace`] under a nonce the caller supplies.
    ///
    /// # Errors
    /// [`StreamCipherEncryptor::do_encrypt_inplace`]'s.
    fn encrypt_inplace_nonce<'k>(
        &'k self,
        nonce: &[u8; NONCE_LEN],
        data: &mut [u8],
    ) -> Result<usize, SymmetricCipherError>
    where
        Self::Encryptor<'k>: StreamCipherEncryptor<NONCE_LEN>,
    {
        let mut enc = self.create_encryptor_nonce(nonce);
        StreamCipherEncryptor::do_encrypt_inplace(&mut enc, data)
    }
}

/// A key that can begin an unauthenticated decryption of data of any length; see
/// [`SymmetricEncryptionKey`]. Construction is infallible: the key is already validated and the
/// init data length is in the type.
pub trait SymmetricDecryptionKey<
    const KEY_LEN: usize,
    const INIT_DATA_LEN: usize,
    const FINAL_LEN: usize,
>
{
    /// The streaming decryptor this key produces, borrowing the key for `'k`.
    type Decryptor<'k>: SymmetricCipherDecryptor<INIT_DATA_LEN, FINAL_LEN>
    where
        Self: 'k;

    /// Begins the decryption of a message whose encryptor returned `init_data`.
    fn create_decryptor<'k>(&'k self, init_data: &[u8; INIT_DATA_LEN]) -> Self::Decryptor<'k>;

    /// One-shot: decrypts `ciphertext` under `init_data` into `plaintext`, which needs
    /// `decrypt_out_len(ciphertext.len())` bytes of the decryptor type, and returns the number
    /// of plaintext bytes written. The entire output buffer is zeroized before anything is
    /// written, and the plaintext released before a failed final is zeroized again.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `plaintext` is too short, or any error
    /// of the decryptor's streaming methods: a malformed ciphertext or bad padding.
    fn decrypt_out(
        &self,
        init_data: &[u8; INIT_DATA_LEN],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        crate::provided::symmetric_decrypt_out(
            self.create_decryptor(init_data),
            ciphertext,
            plaintext,
        )
    }

    /// As [`decrypt_out`](Self::decrypt_out), allocating the plaintext.
    ///
    /// # Errors
    /// As [`decrypt_out`](Self::decrypt_out).
    #[cfg(feature = "alloc")]
    fn decrypt(
        &self,
        init_data: &[u8; INIT_DATA_LEN],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut plaintext = vec![
            0u8;
            <Self::Decryptor<'_> as SymmetricCipherDecryptor<
                INIT_DATA_LEN,
                FINAL_LEN,
            >>::decrypt_out_len(ciphertext.len())
        ];
        let written = self.decrypt_out(init_data, ciphertext, &mut plaintext)?;
        plaintext.truncate(written);
        Ok(plaintext)
    }

    /// One-shot in place, for a mode whose decryptor is a stream cipher: decrypts `data` in its
    /// own buffer under `init_data`, and returns the number of bytes written.
    ///
    /// # Errors
    /// [`StreamCipherDecryptor::do_decrypt_inplace`]'s.
    fn decrypt_inplace<'k>(
        &'k self,
        init_data: &[u8; INIT_DATA_LEN],
        data: &mut [u8],
    ) -> Result<usize, SymmetricCipherError>
    where
        Self::Decryptor<'k>: StreamCipherDecryptor<INIT_DATA_LEN>,
    {
        let mut dec = self.create_decryptor(init_data);
        StreamCipherDecryptor::do_decrypt_inplace(&mut dec, data)
    }
}

/// A key that can begin a whole-block encryption: the encryption half of a key for CBC without
/// a padding layer. The encryptor is a [`BlockCipherEncryptor`], whose buffers are
/// block-aligned arrays checked at compile time; data of arbitrary length goes through a padded
/// mode and [`SymmetricEncryptionKey`] instead. The IV is drawn; the forms that take one from
/// the caller, who must then see that it is unpredictable, are
/// [`crate::hazmat::BlockIVEncryptionKey`]'s.
pub trait BlockEncryptionKey<
    const KEY_LEN: usize,
    const INIT_DATA_LEN: usize,
    const BLOCK_LEN: usize,
>
{
    /// The streaming encryptor this key produces, borrowing the key for `'k`.
    type Encryptor<'k>: BlockCipherEncryptor<INIT_DATA_LEN, BLOCK_LEN>
    where
        Self: 'k;

    /// Begins an encryption under init data drawn from `rng`, which is returned alongside the
    /// encryptor and must reach the recipient, who passes it to
    /// [`BlockDecryptionKey::create_decryptor`].
    ///
    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the draw fails; nothing else can.
    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; INIT_DATA_LEN], Self::Encryptor<'k>), SymmetricCipherError>;

    /// One-shot: encrypts `data`, which must be a whole number of blocks, in place under init
    /// data drawn from `rng`, and returns the init data and the number of bytes written.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DataNotBlockAligned`] if `data.len()` is not a multiple of
    /// `BLOCK_LEN`; otherwise as [`create_encryptor`](Self::create_encryptor), or the encryptor's
    /// own refusals.
    fn encrypt_inplace(
        &self,
        rng: &mut dyn RNG,
        data: &mut [u8],
    ) -> Result<([u8; INIT_DATA_LEN], usize), SymmetricCipherError> {
        let (blocks, []) = data.as_chunks_mut::<BLOCK_LEN>() else {
            return Err(SymmetricCipherError::DataNotBlockAligned);
        };
        let (init_data, mut enc) = self.create_encryptor(rng)?;
        let written = enc.do_encrypt_blocks_inplace(blocks)?;
        Ok((init_data, written))
    }
}

/// A key that can begin a whole-block decryption; see [`BlockEncryptionKey`]. Construction is
/// infallible: the key is already validated and the init data length is in the type.
pub trait BlockDecryptionKey<
    const KEY_LEN: usize,
    const INIT_DATA_LEN: usize,
    const BLOCK_LEN: usize,
>
{
    /// The streaming decryptor this key produces, borrowing the key for `'k`.
    type Decryptor<'k>: BlockCipherDecryptor<INIT_DATA_LEN, BLOCK_LEN>
    where
        Self: 'k;

    /// Begins the decryption of a message whose encryptor returned `init_data`.
    fn create_decryptor<'k>(&'k self, init_data: &[u8; INIT_DATA_LEN]) -> Self::Decryptor<'k>;

    /// One-shot: decrypts `data`, which must be a whole number of blocks, in place under
    /// `init_data`, and returns the number of bytes written.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DataNotBlockAligned`] if `data.len()` is not a multiple of
    /// `BLOCK_LEN`; otherwise the decryptor's own refusals.
    fn decrypt_inplace(
        &self,
        init_data: &[u8; INIT_DATA_LEN],
        data: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        let (blocks, []) = data.as_chunks_mut::<BLOCK_LEN>() else {
            return Err(SymmetricCipherError::DataNotBlockAligned);
        };
        self.create_decryptor(init_data).do_decrypt_blocks_inplace(blocks)
    }
}

/// A key that can generate MACs. Each call to [`create_generator`](Self::create_generator) starts
/// a fresh worker over the key's per-key state, so any number of generators can be in flight from
/// one key and finish in any order; the key is never changed by use. `MAC_LEN` is the tag length,
/// the construction's full output: the hash's output length for HMAC, the block length for CMAC,
/// the length a KMAC key was made for.
pub trait MACGenerationKey<const MAC_LEN: usize> {
    /// The streaming generator this key produces, borrowing the key for `'k`.
    type Generator<'k>: MACGenerator<MAC_LEN>
    where
        Self: 'k;

    /// Begins a MAC over a new message. Infallible: there is nothing to draw and nothing left to
    /// check.
    fn create_generator<'k>(&'k self) -> Self::Generator<'k>;

    /// One-shot: the tag of `data` into `out`, written in full; returns the number of bytes
    /// written, always `MAC_LEN`.
    fn mac_out(&self, data: &[u8], out: &mut [u8; MAC_LEN]) -> usize {
        let mut generator = self.create_generator();
        generator.do_update(data);
        generator.finish_mac_into(&FinishToken::new(), out)
    }

    /// One-shot: the tag of `data`.
    fn mac(&self, data: &[u8]) -> [u8; MAC_LEN] {
        let mut out = [0u8; MAC_LEN];
        self.mac_out(data, &mut out);
        out
    }
}

/// A key that can verify MACs; see [`MACGenerationKey`] for the lifetime of the workers. A key
/// may implement this and not [`MACGenerationKey`], which is what a verify-only token key is.
pub trait MACVerificationKey<const MAC_LEN: usize> {
    /// The streaming verifier this key produces, borrowing the key for `'k`.
    type Verifier<'k>: MACVerifier<MAC_LEN>
    where
        Self: 'k;

    /// Begins the verification of a new message. Infallible.
    fn create_verifier<'k>(&'k self) -> Self::Verifier<'k>;

    /// One-shot: checks `mac` against `data`, in constant time.
    ///
    /// # Errors
    /// [`MACError::VerificationFailed`] if `mac` is not the tag of `data` under this key.
    fn verify(&self, data: &[u8], mac: &[u8; MAC_LEN]) -> Result<(), MACError> {
        let mut verifier = self.create_verifier();
        verifier.do_update(data);
        verifier.finish_mac_verify(&FinishToken::new(), mac)
    }
}

/// A key that generates MACs bound to a nonce: GMAC (SP 800-38D Sec 5.2). The shape is
/// [`AEADEncryptionKey`]'s with no ciphertext: every form without `_nonce` in its name draws the
/// nonce from the RNG it is given and returns it, and the `_nonce` forms take the nonce from a
/// caller who manages its own, who then takes on the obligation that it never repeat under this
/// key. The verifier takes the nonce the tag was made under.
pub trait NonceMACGenerationKey<const NONCE_LEN: usize, const MAC_LEN: usize> {
    /// The streaming generator this key produces, borrowing the key for `'k`.
    type Generator<'k>: MACGenerator<MAC_LEN>
    where
        Self: 'k;

    /// Begins a tag under a nonce drawn from `rng`, which is returned alongside the generator and
    /// must reach the verifier.
    ///
    /// # Errors
    /// [`MACError::RNGError`] if the nonce draw fails; nothing else can.
    fn create_generator<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; NONCE_LEN], Self::Generator<'k>), MACError>;

    /// Begins a tag under a nonce the caller supplies. Infallible.
    fn create_generator_nonce<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Generator<'k>;

    /// One-shot: the tag of `data` under a nonce drawn from `rng`, into `out`, written in full;
    /// returns the nonce and the number of bytes written, always `MAC_LEN`.
    ///
    /// # Errors
    /// As [`create_generator`](Self::create_generator).
    fn mac_out(
        &self,
        rng: &mut dyn RNG,
        data: &[u8],
        out: &mut [u8; MAC_LEN],
    ) -> Result<([u8; NONCE_LEN], usize), MACError> {
        out.fill(0);
        let (nonce, mut generator) = self.create_generator(rng)?;
        generator.do_update(data);
        Ok((nonce, generator.finish_mac_into(&FinishToken::new(), out)))
    }

    /// One-shot: the nonce drawn from `rng` and the tag of `data` under it, in that order, as
    /// they travel.
    ///
    /// # Errors
    /// As [`create_generator`](Self::create_generator).
    fn mac(
        &self,
        rng: &mut dyn RNG,
        data: &[u8],
    ) -> Result<([u8; NONCE_LEN], [u8; MAC_LEN]), MACError> {
        let mut out = [0u8; MAC_LEN];
        let (nonce, _) = self.mac_out(rng, data, &mut out)?;
        Ok((nonce, out))
    }

    /// One-shot: the tag of `data` under `nonce` into `out`, written in full; returns the number
    /// of bytes written, always `MAC_LEN`.
    fn mac_nonce_out(
        &self,
        nonce: &[u8; NONCE_LEN],
        data: &[u8],
        out: &mut [u8; MAC_LEN],
    ) -> usize {
        let mut generator = self.create_generator_nonce(nonce);
        generator.do_update(data);
        generator.finish_mac_into(&FinishToken::new(), out)
    }

    /// One-shot: the tag of `data` under `nonce`.
    fn mac_nonce(&self, nonce: &[u8; NONCE_LEN], data: &[u8]) -> [u8; MAC_LEN] {
        let mut out = [0u8; MAC_LEN];
        self.mac_nonce_out(nonce, data, &mut out);
        out
    }
}

/// A key that verifies MACs bound to a nonce; the counterpart of [`NonceMACGenerationKey`]. A key
/// may implement this and not the generating trait, which is what a verify-only key is.
pub trait NonceMACVerificationKey<const NONCE_LEN: usize, const MAC_LEN: usize> {
    /// The streaming verifier this key produces, borrowing the key for `'k`.
    type Verifier<'k>: MACVerifier<MAC_LEN>
    where
        Self: 'k;

    /// Begins the verification of a tag made under `nonce`. Infallible.
    fn create_verifier<'k>(&'k self, nonce: &[u8; NONCE_LEN]) -> Self::Verifier<'k>;

    /// One-shot: checks `mac` against `data` under `nonce`, in constant time.
    ///
    /// # Errors
    /// [`MACError::VerificationFailed`] if `mac` is not the tag of `data` under `nonce` and this
    /// key.
    fn verify(
        &self,
        nonce: &[u8; NONCE_LEN],
        data: &[u8],
        mac: &[u8; MAC_LEN],
    ) -> Result<(), MACError> {
        let mut verifier = self.create_verifier(nonce);
        verifier.do_update(data);
        verifier.finish_mac_verify(&FinishToken::new(), mac)
    }
}

/// A key that can wrap keys: a key encryption key (KEK) bound to a key-wrap mode such as KW or
/// KWP (NIST SP 800-38F). The worker is a [`KeyWrapper`] borrowing the key for `'k`. Key wrap is
/// one-shot, so the provided methods here are the API in practice; the worker is there for the
/// trait pair's sake and for a caller that wants to hold the borrow. A key may implement
/// [`KeyUnwrappingKey`] and not this, which is what an unwrap-only key is.
///
/// The KEK's type and strength were checked when the key was made, so the only errors left are
/// the lengths, a key to wrap that is zeroized and, on unwrapping, authenticity; see [`KeyWrapper`] and [`KeyUnwrapper`].
pub trait KeyWrappingKey<const KEK_LEN: usize> {
    /// The one-shot worker this key produces for wrapping, borrowing the key for `'k`.
    type Wrapper<'k>: KeyWrapper
    where
        Self: 'k;

    /// A wrapper over this key. Infallible: there is nothing to draw and nothing left to check.
    fn create_wrapper<'k>(&'k self) -> Self::Wrapper<'k>;

    /// One-shot: wraps `key`, returning the ciphertext, whose length `CT_LEN` must be the
    /// wrapped length of the key ([`wrap_out_len`](Self::wrap_out_len) of its length).
    ///
    /// The key is taken as key material, which wrapping strips of its type and strength: what
    /// comes back from [`KeyUnwrappingKey::unwrap_key`] is bytes. Data that is not a key goes
    /// through [`wrap_out`](Self::wrap_out).
    ///
    /// # Errors
    /// As [`wrap_key_out`](Self::wrap_key_out).
    fn wrap_key<const CT_LEN: usize>(
        &self,
        key: &dyn KeyMaterialTrait,
    ) -> Result<[u8; CT_LEN], SymmetricCipherError> {
        let mut ciphertext = [0u8; CT_LEN];
        self.wrap_key_out(key, &mut ciphertext)?;
        Ok(ciphertext)
    }

    /// One-shot: as [`wrap_key`](Self::wrap_key), into `ciphertext`, which is zeroized first
    /// and left so on an error; returns the number of bytes written, always `CT_LEN`.
    ///
    /// # Errors
    /// * [`SymmetricCipherError::KeyMaterialError`] if `key` is zeroized, which is how key
    ///   material types an all-zero key of any length: such bytes go through
    ///   [`wrap_out`](Self::wrap_out).
    /// * [`SymmetricCipherError::InvalidInputLength`] if the mode is not defined on the key's
    ///   length, or `CT_LEN` is not its wrapped length.
    fn wrap_key_out<const CT_LEN: usize>(
        &self,
        key: &dyn KeyMaterialTrait,
        ciphertext: &mut [u8; CT_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        ciphertext.fill(0);
        if key.key_type() == KeyType::Zeroized {
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        let wrapper = self.create_wrapper();
        // The run-time form reports a short buffer, and would leave a long one part filled.
        if wrapper.wrap_out_len(key.key_len()) != CT_LEN {
            return Err(SymmetricCipherError::InvalidInputLength(
                "the ciphertext is not the wrapped length of the key",
            ));
        }
        wrapper.wrap_out(key.ref_to_bytes(), ciphertext)
    }

    /// The exact ciphertext length for a plaintext of `plaintext_len` bytes: what
    /// [`wrap_out`](Self::wrap_out) needs. See [`KeyWrapper::wrap_out_len`].
    fn wrap_out_len(&self, plaintext_len: usize) -> usize {
        self.create_wrapper().wrap_out_len(plaintext_len)
    }

    /// One-shot: wraps `plaintext`, whose length is only known at run time, into `ciphertext`;
    /// returns the number of bytes written.
    ///
    /// # Errors
    /// As [`KeyWrapper::wrap_out`].
    fn wrap_out(
        &self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.create_wrapper().wrap_out(plaintext, ciphertext)
    }

    /// As [`wrap_out`](Self::wrap_out), allocating the ciphertext.
    ///
    /// # Errors
    /// As [`wrap_out`](Self::wrap_out).
    #[cfg(feature = "alloc")]
    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, SymmetricCipherError> {
        let wrapper = self.create_wrapper();
        let mut ciphertext = vec![0u8; wrapper.wrap_out_len(plaintext.len())];
        let written = wrapper.wrap_out(plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok(ciphertext)
    }
}

/// A key that can unwrap keys; see [`KeyWrappingKey`] for the shape and the lifetime of the
/// worker, and [`KeyUnwrapper`] for the `Secret` output and the single authenticity error.
pub trait KeyUnwrappingKey<const KEK_LEN: usize> {
    /// The one-shot worker this key produces for unwrapping, borrowing the key for `'k`.
    type Unwrapper<'k>: KeyUnwrapper
    where
        Self: 'k;

    /// An unwrapper over this key. Infallible.
    fn create_unwrapper<'k>(&'k self) -> Self::Unwrapper<'k>;

    /// One-shot: unwraps `ciphertext`, whose length is fixed at compile time, into a fresh
    /// `Secret`. `(KEY_LEN, CT_LEN)` must be a pair the mode defines.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DecryptionFailed`] for any authenticity failure.
    fn unwrap_key<const KEY_LEN: usize, const CT_LEN: usize>(
        &self,
        ciphertext: &[u8; CT_LEN],
    ) -> Result<Secret<[u8; KEY_LEN]>, SymmetricCipherError> {
        self.create_unwrapper().unwrap_key(ciphertext)
    }

    /// One-shot: as [`unwrap_key`](Self::unwrap_key), into `key`; returns the number of bytes
    /// written, always `KEY_LEN`. `key` is zeroized on error.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DecryptionFailed`] for any authenticity failure.
    fn unwrap_key_out<const KEY_LEN: usize, const CT_LEN: usize>(
        &self,
        ciphertext: &[u8; CT_LEN],
        key: &mut Secret<[u8; KEY_LEN]>,
    ) -> Result<usize, SymmetricCipherError> {
        key.zeroize();
        self.create_unwrapper().unwrap_key_out(ciphertext, key)
    }

    /// An upper bound on the plaintext length of a `ciphertext_len`-byte ciphertext: what
    /// [`unwrap_out`](Self::unwrap_out) needs. See [`KeyUnwrapper::unwrap_out_max_len`].
    fn unwrap_out_max_len(&self, ciphertext_len: usize) -> usize {
        self.create_unwrapper().unwrap_out_max_len(ciphertext_len)
    }

    /// One-shot: unwraps `ciphertext`, whose length is only known at run time, into `plaintext`;
    /// returns the number of plaintext bytes written. The whole buffer is zeroized on error.
    ///
    /// # Errors
    /// As [`KeyUnwrapper::unwrap_out`].
    fn unwrap_out(
        &self,
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        self.create_unwrapper().unwrap_out(ciphertext, plaintext)
    }

    /// As [`unwrap_out`](Self::unwrap_out), allocating the plaintext, sized to what was recovered,
    /// in a [`SecretVec`], which is zeroized on drop: untyped bytes, as from
    /// [`unwrap_key`](Self::unwrap_key), which is the form to prefer when the length is known at
    /// compile time.
    ///
    /// # Errors
    /// As [`unwrap_out`](Self::unwrap_out).
    #[cfg(feature = "alloc")]
    fn unwrap(&self, ciphertext: &[u8]) -> Result<SecretVec, SymmetricCipherError> {
        let unwrapper = self.create_unwrapper();
        let mut plaintext = SecretVec::new(unwrapper.unwrap_out_max_len(ciphertext.len()));
        let written = unwrapper.unwrap_out(ciphertext, &mut plaintext)?;
        plaintext.truncate(written);
        Ok(plaintext)
    }
}
