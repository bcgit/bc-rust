//! The operators a CMS enveloped-data is encrypted and opened with: an [`OutputEncryptor`]
//! encrypts the content under a key it made, a [`KeyWrapper`] encrypts that key for one
//! recipient, and on the other side a [`KeyUnwrapper`] recovers it and an
//! [`InputDecryptorProvider`] hands out the [`InputDecryptor`] for the algorithm the message
//! names.

#[cfg(any(feature = "ecdh", feature = "kem"))]
use bouncycastle_core::errors::KDFError;
use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
#[cfg(any(feature = "ecdh", feature = "kem"))]
use bouncycastle_core::key_material::{KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::RNG;
use bouncycastle_utils::ct::ct_eq_zero_bytes;

use crate::PKIXError;
use crate::x509::AlgorithmIdentifier;

/// Refuses a shared secret that is none: empty, or all zero, as what a device returned without
/// writing it is. No agreement or encapsulation gives one but by a chance of one in the number
/// of secrets, and X25519 and X448 refuse it themselves (RFC 8418 Section 2).
#[cfg(any(feature = "ecdh", feature = "kem"))]
pub(in crate::operator) fn check_shared_secret(
    secret: &dyn KeyMaterialTrait,
) -> Result<(), PKIXError> {
    if secret.key_type() == KeyType::Zeroized || ct_eq_zero_bytes(secret.ref_to_bytes()) {
        return Err(KDFError::from(KeyMaterialError::ActingOnZeroizedKey).into());
    }
    Ok(())
}

/// Refuses a symmetric key that is none: empty, or all zero, as what a device returned without
/// writing it is, and no generated key is but by a chance of one in the number of keys.
pub(crate) fn check_key(key: &[u8]) -> Result<(), PKIXError> {
    if ct_eq_zero_bytes(key) {
        return Err(SymmetricCipherError::from(KeyMaterialError::ActingOnZeroizedKey).into());
    }
    Ok(())
}

/// A content encryptor for one message: it holds the content-encryption key it generated
/// and whatever the algorithm's parameters carry (an IV), and reports both before it
/// encrypts, since the recipients' wrapped keys and the identifier are written first.
pub trait OutputEncryptor {
    /// The content-encryption algorithm's identifier, with its parameters.
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'_>;

    /// The content-encryption key, for a [`KeyWrapper`] to encrypt for each recipient (RFC
    /// 5652 Section 6.4: the input "is just the 'value' of the content-encryption key"). A
    /// builder adds no recipient of one that is empty or all zero.
    fn key(&self) -> &[u8];

    /// The length of the encryption of `plaintext_len` octets, padding included.
    fn encrypted_len(&self, plaintext_len: usize) -> usize;

    /// Encrypts `plaintext` into the front of `out` and returns the length written.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `out` is shorter than
    /// [`encrypted_len`](Self::encrypted_len) or the cipher refuses.
    fn encrypt_out(self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;

    /// The cipher under this encryptor's key and parameters, for content encrypted a piece
    /// at a time.
    type StreamKey: EncryptStreamKey;

    /// The cipher [`EncryptStreamKey::encrypt_stream`] makes the one worker of: a second
    /// would repeat the IV.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if the key is not the cipher's.
    fn stream_key(&self) -> Result<Self::StreamKey, PKIXError>;
}

/// A content decryptor for one message, made by an [`InputDecryptorProvider`].
pub trait InputDecryptor {
    /// Decrypts `ciphertext` into the front of `out`, which must be at least as long as
    /// `ciphertext`, and returns the length of the content.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if the ciphertext is not one of this algorithm (a length that
    /// is not whole blocks, padding that is not there) or `out` is too short.
    fn decrypt_out(self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;
}

/// The content-encryption algorithms a recipient accepts: given the identifier a message
/// names and the content-encryption key recovered for it, the decryptor, or a refusal.
pub trait InputDecryptorProvider {
    /// The decryptor handed out.
    type Decryptor<'k>: InputDecryptor
    where
        Self: 'k;

    /// A decryptor for `algorithm` under `key`.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if `algorithm` is not one this provider serves or
    /// its parameters are not the algorithm's, and [`PKIXError::Cipher`] if `key` is not a
    /// key of it.
    fn get<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &'k [u8],
    ) -> Result<Self::Decryptor<'k>, PKIXError>;

    /// The cipher [`get`](Self::get) would decrypt with, for content decrypted a piece at
    /// a time.
    type StreamKey: DecryptStreamKey;

    /// The cipher for `algorithm` under `key`, which it keeps no reference to.
    ///
    /// # Errors
    /// As [`get`](Self::get).
    fn stream_key(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<Self::StreamKey, PKIXError>;
}

/// The most a stream's `finish_out` writes: a padded block, or what an authenticated
/// cipher held back.
pub const MAX_STREAM_FINAL_LEN: usize = 16;

/// A content cipher that hands out an encrypting worker, which borrows it.
pub trait EncryptStreamKey {
    /// The worker.
    type Stream<'k>: EncryptStream
    where
        Self: 'k;

    /// A worker at the start of the content.
    fn encrypt_stream(&self) -> Self::Stream<'_>;
}

/// Content encryption a piece at a time.
pub trait EncryptStream {
    /// What the next [`update_out`](Self::update_out) writes for `len` more octets.
    fn update_out_len(&self, len: usize) -> usize;

    /// Encrypts `plaintext` into the front of `out`, as much as can be produced yet, and
    /// returns its length.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `out` is shorter than
    /// [`update_out_len`](Self::update_out_len), and the cipher's own.
    fn update_out(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;

    /// Writes the end of the ciphertext, at most [`MAX_STREAM_FINAL_LEN`] octets, into the
    /// front of `out` and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `out` is too short, and the cipher's own.
    fn finish_out(self, out: &mut [u8]) -> Result<usize, PKIXError>;
}

/// A content cipher that hands out a decrypting worker, which borrows it.
pub trait DecryptStreamKey {
    /// The worker.
    type Stream<'k>: DecryptStream
    where
        Self: 'k;

    /// A worker at the start of the content.
    fn decrypt_stream(&self) -> Self::Stream<'_>;
}

/// Content decryption a piece at a time. A worker may hold back the end of what it has
/// seen (the block that carries the padding) until [`finish_out`](Self::finish_out).
pub trait DecryptStream {
    /// What the next [`update_out`](Self::update_out) writes for `len` more octets.
    fn update_out_len(&self, len: usize) -> usize;

    /// Decrypts `ciphertext` into the front of `out`, as much as can be released yet, and
    /// returns its length.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `out` is shorter than
    /// [`update_out_len`](Self::update_out_len), and the cipher's own.
    fn update_out(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;

    /// Writes the end of the plaintext, at most [`MAX_STREAM_FINAL_LEN`] octets, into the
    /// front of `out` and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if the ciphertext was not one the cipher produced (its
    /// length, its padding) or `out` is too short.
    fn finish_out(self, out: &mut [u8]) -> Result<usize, PKIXError>;
}

/// An authenticated content cipher that hands out an encrypting worker, which borrows it.
pub trait AEADEncryptStreamKey {
    /// The worker.
    type Stream<'k>: AEADEncryptStream
    where
        Self: 'k;

    /// A worker at the start of the content.
    fn encrypt_stream(&self) -> Self::Stream<'_>;
}

/// Authenticated content encryption a piece at a time: the additional authenticated data,
/// then the content, then the tag.
pub trait AEADEncryptStream {
    /// Takes `aad` as more of the additional authenticated data.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] once content has been encrypted.
    fn update_aad(&mut self, aad: &[u8]) -> Result<(), PKIXError>;

    /// What the next [`update_out`](Self::update_out) writes for `len` more octets.
    fn update_out_len(&self, len: usize) -> usize;

    /// Encrypts `plaintext` into the front of `out` and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `out` is shorter than
    /// [`update_out_len`](Self::update_out_len), and the cipher's own.
    fn update_out(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;

    /// Writes the end of the ciphertext, at most [`MAX_STREAM_FINAL_LEN`] octets, into the
    /// front of `out` and the tag into the front of `mac`, and returns the two lengths.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if either buffer is too short, and the cipher's own.
    fn finish_out(self, out: &mut [u8], mac: &mut [u8]) -> Result<(usize, usize), PKIXError>;
}

/// An authenticated content cipher that hands out a decrypting worker, which borrows it.
pub trait AEADDecryptStreamKey {
    /// The worker.
    type Stream<'k>: AEADDecryptStream
    where
        Self: 'k;

    /// A worker at the start of the content.
    fn decrypt_stream(&self) -> Self::Stream<'_>;
}

/// Authenticated content decryption a piece at a time. What
/// [`update_out`](Self::update_out) releases is not authenticated until
/// [`finish_out`](Self::finish_out) returns `Ok`: it is for holding, not for acting on
/// (RFC 5083 Section 2.2).
pub trait AEADDecryptStream {
    /// What the next [`update_out`](Self::update_out) writes for `len` more octets.
    fn update_out_len(&self, len: usize) -> usize;

    /// Decrypts `ciphertext` into the front of `out`, as much as is released yet, and
    /// returns its length.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `out` is shorter than
    /// [`update_out_len`](Self::update_out_len), and the cipher's own.
    fn update_out(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;

    /// Checks `mac` over `aad`, all of the additional authenticated data, and the content,
    /// and writes the end of the plaintext, at most [`MAX_STREAM_FINAL_LEN`] octets, into
    /// the front of `out`, returning its length. The data comes last because a message's
    /// authenticated attributes follow its content (RFC 5083 Section 2.1).
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if the tag does not verify, when nothing released for this
    /// content is to be used; `out` is left zeroized.
    fn finish_out(self, aad: &[u8], mac: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;
}

/// Encrypts a content-encryption key for one recipient, under a key-encryption key or the
/// recipient's public key.
pub trait KeyWrapper {
    /// The key-encryption algorithm's identifier.
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static>;

    /// The length of the encryption of a `key_len`-octet key.
    fn wrapped_len(&self, key_len: usize) -> usize;

    /// Writes the encrypted `key` into the front of `out` and returns its length. What
    /// the algorithm draws comes from `rng`; one that draws nothing does not use it.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] or [`PKIXError::KeyTransport`] if the algorithm cannot wrap a
    /// key of that length or `rng` fails, and the first or [`PKIXError::ASN1`] if `out`
    /// is shorter than [`wrapped_len`](Self::wrapped_len).
    fn wrap_out(&self, rng: &mut dyn RNG, key: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;
}

/// Recovers a content-encryption key encrypted for this recipient.
pub trait KeyUnwrapper {
    /// Decrypts `wrapped`, encrypted under `algorithm`, into the front of `out`, which must
    /// be at least as long as `wrapped`, and returns the key's length. An `Ok` says that the key
    /// was written: a message's reader refuses one that is empty or all zero, and does not notice
    /// one that is written in part. The other unwrappers' keys are held to the same.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if `algorithm` is not this unwrapper's, and
    /// [`PKIXError::Cipher`] or [`PKIXError::KeyTransport`] if `wrapped` was not encrypted
    /// under its key.
    fn unwrap_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        wrapped: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError>;
}

/// A content encryptor for one authenticated-enveloped-data message (RFC 5083): as an
/// [`OutputEncryptor`], with an authentication tag over the content and the additional
/// authenticated data.
pub trait OutputAEADEncryptor {
    /// The content-authenticated-encryption algorithm's identifier, with its parameters.
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'_>;

    /// The content-authenticated-encryption key, for a [`KeyWrapper`] to encrypt for each
    /// recipient. A builder adds no recipient of one that is empty or all zero.
    fn key(&self) -> &[u8];

    /// The length of the encryption of `plaintext_len` octets.
    fn encrypted_len(&self, plaintext_len: usize) -> usize;

    /// The authentication tag's length.
    fn mac_len(&self) -> usize;

    /// Encrypts `plaintext` into the front of `out` and writes the tag over it and the
    /// parts of `aad`, taken in order as one string, into the front of `mac`. Returns the
    /// ciphertext's length.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `out` is shorter than
    /// [`encrypted_len`](Self::encrypted_len), `mac` than [`mac_len`](Self::mac_len), or
    /// the cipher refuses.
    fn encrypt_out(
        self,
        aad: &[&[u8]],
        plaintext: &[u8],
        out: &mut [u8],
        mac: &mut [u8],
    ) -> Result<usize, PKIXError>;

    /// The cipher under this encryptor's key and parameters, for content encrypted a piece
    /// at a time.
    type StreamKey: AEADEncryptStreamKey;

    /// The cipher [`AEADEncryptStreamKey::encrypt_stream`] makes the one worker of: a
    /// second would repeat the nonce.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if the key is not the cipher's.
    fn stream_key(&self) -> Result<Self::StreamKey, PKIXError>;
}

/// A content decryptor for one authenticated-enveloped-data message, made by an
/// [`InputAEADDecryptorProvider`].
pub trait InputAEADDecryptor {
    /// Decrypts `ciphertext` into the front of `out`, which must be at least as long, and
    /// checks `mac` over it and the parts of `aad`. Returns the content's length; on an
    /// error nothing that was decrypted is left in `out`.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if `mac` is not the length the algorithm's
    /// parameters state, and [`PKIXError::Cipher`] if the tag does not verify or `out` is
    /// too short.
    fn decrypt_out(
        self,
        aad: &[&[u8]],
        ciphertext: &[u8],
        mac: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError>;
}

/// The content-authenticated-encryption algorithms a recipient accepts.
pub trait InputAEADDecryptorProvider {
    /// The decryptor handed out.
    type Decryptor<'k>: InputAEADDecryptor
    where
        Self: 'k;

    /// A decryptor for `algorithm` under `key`.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if `algorithm` is not one this provider serves or
    /// its parameters are not the algorithm's, [`PKIXError::NotAcceptedByPolicy`] if they
    /// are ones the provider was told to refuse, and [`PKIXError::Cipher`] if `key` is not
    /// a key of it.
    fn get<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &'k [u8],
    ) -> Result<Self::Decryptor<'k>, PKIXError>;

    /// Whether a message whose tag does not verify over the DER form of authenticated
    /// attributes that were read in another encoding is also tried over the attributes as
    /// they were read. Not unless the provider says so;
    /// [`AcceptAsRead`](crate::operator::AcceptAsRead) makes any provider say so. A message
    /// read a piece at a time is checked over the DER form alone.
    fn accepts_aad_as_read(&self) -> bool {
        false
    }

    /// The cipher [`get`](Self::get) would decrypt with, for content decrypted a piece at
    /// a time.
    type StreamKey: AEADDecryptStreamKey;

    /// The cipher for `algorithm` under `key`, which it keeps no reference to.
    ///
    /// # Errors
    /// As [`get`](Self::get).
    fn stream_key(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<Self::StreamKey, PKIXError>;
}

/// Encrypts a content-encryption key for a KEM recipient (RFC 9629): it encapsulates to
/// the recipient's public key, derives a key-encryption key from the shared secret with
/// its KDF, and wraps the key under that. What it returns the identifiers and lengths of
/// is what a `KEMRecipientInfo` carries.
pub trait KEMKeyWrapper {
    /// `kem`: the KEM algorithm.
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// `kdf`: the key derivation function.
    fn kdf_algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// `wrap`: the key-encryption algorithm.
    fn wrap_algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// `kekLength`: the key-encryption key's length in octets.
    fn kek_len(&self) -> u16;

    /// `ukm`: the user keying material that goes into the derivation, if any.
    fn ukm(&self) -> Option<&[u8]>;

    /// The KEM ciphertext's length.
    fn ciphertext_len(&self) -> usize;

    /// The length of the encrypted form of a key of `key_len` octets.
    fn wrapped_len(&self, key_len: usize) -> usize;

    /// Encapsulates with `rng`, and writes the KEM ciphertext into the front of `kemct` and
    /// the encrypted `key` into the front of `out`, returning the two lengths in that
    /// order.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a buffer is shorter than
    /// [`ciphertext_len`](Self::ciphertext_len) or [`wrapped_len`](Self::wrapped_len), and
    /// the KEM's, the KDF's and the key wrap's own.
    fn wrap_out(
        &self,
        rng: &mut dyn RNG,
        key: &[u8],
        kemct: &mut [u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), PKIXError>;
}

/// What a KEM recipient is sent: the fields of a `KEMRecipientInfo` (RFC 9629 Section 3)
/// that the key is recovered from.
#[derive(Clone, Copy, Debug)]
pub struct KEMEncryptedKey<'a> {
    /// `kem`: the KEM algorithm.
    pub kem: &'a AlgorithmIdentifier<'a>,
    /// `kemct`: the KEM ciphertext.
    pub kemct: &'a [u8],
    /// `kdf`: the key derivation function.
    pub kdf: &'a AlgorithmIdentifier<'a>,
    /// `kekLength`: the key-encryption key's length in octets.
    pub kek_len: u16,
    /// `ukm`: the user keying material.
    pub ukm: Option<&'a [u8]>,
    /// `wrap`: the key-encryption algorithm.
    pub wrap: &'a AlgorithmIdentifier<'a>,
    /// `encryptedKey`: the content-encryption key under the key-encryption key.
    pub encrypted_key: &'a [u8],
}

/// Recovers a content-encryption key as a KEM recipient (RFC 9629).
pub trait KEMKeyUnwrapper {
    /// Writes the key `encrypted` carries into the front of `out`, which is at least as
    /// long as the encrypted key, and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if an algorithm is not this unwrapper's or
    /// `kekLength` is not its key wrap's ("Implementations MUST confirm that the value
    /// provided is consistent with the key-encryption algorithm"), and the KEM's, the
    /// KDF's and the key wrap's own; a ciphertext for another key shows as a key that does
    /// not unwrap.
    fn unwrap_out(
        &self,
        encrypted: &KEMEncryptedKey<'_>,
        out: &mut [u8],
    ) -> Result<usize, PKIXError>;
}

/// Encrypts a content-encryption key for a key agreement recipient (RFC 5652 Section
/// 6.2.2): the pairwise key-encryption key comes of an originator's key generated for the
/// key being wrapped and the recipient's public key, and wraps the content-encryption key.
/// One wrapper serves one recipient.
pub trait KeyAgreeKeyWrapper {
    /// The algorithm of the originator's public key, as `OriginatorPublicKey.algorithm`
    /// carries it.
    fn originator_algorithm(&self) -> AlgorithmIdentifier<'_>;

    /// The length of the originator's public key. The CMS builders add a recipient with
    /// one of up to 133 octets, an uncompressed P-521 point.
    fn originator_public_key_len(&self) -> usize;

    /// The user keying material, if the derivation is given any.
    fn ukm(&self) -> Option<&[u8]>;

    /// The key agreement algorithm, with the key wrap as its parameters.
    fn key_encryption_algorithm(&self) -> AlgorithmIdentifier<'_>;

    /// The length of the encryption of a `key_len`-octet key.
    fn wrapped_len(&self, key_len: usize) -> usize;

    /// Generates the originator's key with `rng`, agrees and derives the key-encryption
    /// key, and writes the originator's public key, the content of
    /// `OriginatorPublicKey.publicKey`, into the front of `originator` and the encryption
    /// of `key` into the front of `out`, returning the two lengths in that order.
    ///
    /// # Errors
    /// The key generation's, the agreement's, the derivation's and the key wrap's own,
    /// [`PKIXError::ASN1`] if `originator` is shorter than
    /// [`originator_public_key_len`](Self::originator_public_key_len), and
    /// [`PKIXError::Cipher`] if `out` is shorter than [`wrapped_len`](Self::wrapped_len).
    fn wrap_out(
        &self,
        rng: &mut dyn RNG,
        key: &[u8],
        originator: &mut [u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), PKIXError>;
}

/// What a key agreement recipient is given to recover the content-encryption key from: the
/// fields of its `KeyAgreeRecipientInfo` (RFC 5652 Section 6.2.2) with an originator key in
/// the message, and its own encrypted key.
#[derive(Clone, Copy, Debug)]
pub struct KeyAgreeEncryptedKey<'a> {
    /// The algorithm of the originator's public key.
    pub originator_algorithm: &'a AlgorithmIdentifier<'a>,
    /// The originator's public key.
    pub originator_public_key: &'a [u8],
    /// The user keying material.
    pub ukm: Option<&'a [u8]>,
    /// The key agreement algorithm, with the key wrap as its parameters.
    pub key_encryption_algorithm: &'a AlgorithmIdentifier<'a>,
    /// The content-encryption key, encrypted.
    pub encrypted_key: &'a [u8],
}

/// Recovers a content-encryption key as a key agreement recipient.
pub trait KeyAgreeKeyUnwrapper {
    /// Agrees with the originator's key, derives the key-encryption key and writes the
    /// content-encryption key into the front of `out`, which must be at least as long as
    /// the encrypted key. Returns the key's length.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if the originator's key, the key agreement or the
    /// key wrap is not one this unwrapper supports, [`PKIXError::NotAcceptedByPolicy`] if
    /// one is not accepted, and the agreement's, the derivation's and the key wrap's own.
    fn unwrap_out(
        &self,
        encrypted: &KeyAgreeEncryptedKey<'_>,
        out: &mut [u8],
    ) -> Result<usize, PKIXError>;
}

/// An encryptor of one value under a password.
///
/// `'s` is the lifetime of the identifier's parameters, which the encryptor borrows from
/// where they were encoded.
pub trait PasswordEncryptor<'s> {
    /// The encryption algorithm's identifier, with the parameters a decryptor needs.
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'s>;

    /// The length of the encryption of `plaintext_len` octets, padding included.
    fn encrypted_len(&self, plaintext_len: usize) -> usize;

    /// Encrypts `plaintext` into the front of `out`, zeroized first and left so on every
    /// error, and returns the length written.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `out` is shorter than
    /// [`encrypted_len`](Self::encrypted_len) or the cipher refuses.
    fn encrypt_out(self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;
}

/// A decryptor under a password, for the algorithm a structure names.
pub trait PasswordDecryptor {
    /// Decrypts `ciphertext` under `algorithm` into the front of `out`, which must be at
    /// least as long as `ciphertext`; `out` is zeroized first and left so on every error.
    /// Returns the length of the plaintext.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if this decryptor does not serve `algorithm` or its
    /// parameters, [`PKIXError::NotAcceptedByPolicy`] if it refuses them, and
    /// [`PKIXError::Cipher`] if the ciphertext is not one of the algorithm under this
    /// password: a wrong password is most often reported so.
    fn decrypt_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError>;
}
