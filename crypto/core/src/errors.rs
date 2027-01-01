//! Core error types to be used in Result return types.
//! Errors defined in this module are typically one-to-one with traits defined in [`crate::traits`].
//!
//! Most errors are self-explanatory, but additional description is available on some.
//!
//! All error enums exported from this crate are tagged `#[non_exhaustive]` to indicate that they
//! are highly likely to gain more branches in the future; therefore, the compiler is to treat it as
//! an error if a caller matches exhaustively against the current set of variants.
//!
//! Every error type here implements [`Display`](core::fmt::Display) and [`core::error::Error`].

use core::error::Error;
use core::fmt;

/// Errors of the hash and XOF traits ([`crate::traits::Hash`], [`crate::traits::XOF`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashError {
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),
    /// A length given at run time is not one the function accepts, such as an output buffer of
    /// the wrong size or a bit count outside its range.
    InvalidLength(&'static str),
    /// The call is not allowed in the instance's present state, such as absorbing after output
    /// has begun.
    InvalidState(&'static str),
    /// An argument is outside what the function is defined on.
    InvalidInput(&'static str),
    /// The key material involved was refused; the inner error says why.
    KeyMaterialError(KeyMaterialError),
    /// The hash's FIPS 140-3 self-test has not passed, or the module is in the error state, so
    /// the hash may not be used; the status says where it stands, and is never `Passed`.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors of [`KeyMaterial`](crate::key_material::KeyMaterial) and of the checks algorithms make
/// on it.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyMaterialError {
    /// The key material is zeroized or was never filled. Also returned, as a warning, by a call
    /// that was given all-zero bytes; that call's docs say what state the object is left in.
    ActingOnZeroizedKey,
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),
    /// The operation goes around the key material's tracking of its bytes, length, type or
    /// strength, and was not made inside
    /// [`do_hazardous_operations`](crate::hazmat::do_hazardous_operations).
    HazardousOperationNotPermitted,
    /// The bytes offered are longer than the key material can hold.
    InputDataLongerThanKeyCapacity,
    /// The key material's type is not one the operation accepts.
    InvalidKeyType(&'static str),
    /// The key material's length is not one the operation accepts.
    InvalidLength,
    /// The key material's security strength is below what the operation requires, or the
    /// strength asked for is more than the material can have. The DRBG also reports a seed or
    /// nonce of the wrong size this way.
    SecurityStrength(&'static str),
    /// The key is one the algorithm's specification says to avoid: a weak or semi-weak key, or a
    /// key bundle whose components are not distinct (e.g. a TDEA bundle that collapses to single DES).
    WeakKey(&'static str),
}

/// Errors of the KDF trait ([`crate::traits::KDF`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KDFError {
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),
    /// The hash underneath the KDF failed.
    HashError(HashError),
    /// A length or cost parameter given at run time is not one the KDF accepts, such as more
    /// output than it can derive.
    InvalidLength(&'static str),
    /// The key material involved was refused; the inner error says why.
    KeyMaterialError(KeyMaterialError),
    /// The MAC underneath the KDF failed.
    MACError(MACError),
    /// The KDF's FIPS 140-3 self-test has not passed, so it may not be used; the status says
    /// where it stands. The KDF gates run a self-test that has not run, so they report only
    /// `Failed`.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors of the KEM roles ([`crate::kem_key`]) and workers.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KEMError {
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),
    /// The public and private key of a pair do not belong together.
    ConsistencyCheckFailed(&'static str),
    /// A value could not be encoded.
    EncodingError(&'static str),
    /// The ciphertext did not decapsulate, for a KEM that rejects explicitly.
    DecapsulationFailed,
    /// An encoded key was not of the expected length or form, or failed the validation its
    /// decoding carries.
    DecodingError(&'static str),
    /// The public key given to encapsulation is unusable, for example a point of small order.
    InvalidPublicKey(&'static str),
    /// Key generation failed, the seed or input keying material given to it is unusable, or a
    /// key rebuilt from its seed does not match the encoding it came with.
    KeyGenError(&'static str),
    /// The key material involved was refused; the inner error says why.
    KeyMaterialError(KeyMaterialError),
    /// The RNG refused or failed to deliver, or is weaker than the algorithm requires.
    RNGError(RNGError),
    /// The KDF an algorithm derives its output through refused the derivation.
    KDFError(KDFError),
    /// The FIPS 140-3 self-test of an algorithm the KEM runs has not passed, so it may not be
    /// used; the status says where it stands. The ECC CDH gate the DHKEM over P-256, P-384 and
    /// P-521 goes through runs a self-test that has not run, so it reports only `Failed`.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors of the key-transport roles ([`crate::key_transport_key`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyTransportError {
    /// The key is longer than the algorithm can carry under these parameters.
    KeyTooLong,
    /// The ciphertext did not decrypt to a key, for whatever reason: the one error a recipient
    /// reports, so that the causes cannot be told apart.
    DecryptionFailed,
    /// The key to transport is not usable, or the private key is unfilled.
    KeyMaterialError(KeyMaterialError),
    /// The RNG refused or failed to deliver, or is weaker than the algorithm requires.
    RNGError(RNGError),
    /// The FIPS 140-3 module the algorithm belongs to is not operational, so it may not be used;
    /// the status says where the refusing self-test stands. For RSAES-OAEP that is
    /// the RSA self-test: `Failed` if it failed, in the error state or after a failed software
    /// integrity test.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors of public-key message encryption: a scheme that encrypts a message the caller supplies
/// under a public key, such as SM2 encryption in `bouncycastle-ec`.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKeyEncryptionError {
    /// The ciphertext did not decrypt, for whatever reason: the one error a recipient reports,
    /// so that the causes cannot be told apart.
    DecryptionFailed,
    /// Encryption produced no ciphertext within the attempts the algorithm allows itself. The
    /// algorithm's docs say how likely that is.
    EncryptionFailed,
    /// The length of the message or ciphertext is outside the range the algorithm is defined
    /// on.
    InvalidInputLength(&'static str),
    /// The caller's output buffer is too small. The usize is the minimum length the buffer
    /// needs for the same call to succeed.
    OutputBufferTooSmall(usize),
    /// The key is not usable: a private key that was never filled, say.
    KeyMaterialError(KeyMaterialError),
    /// The RNG refused or failed to deliver, or is weaker than the algorithm requires.
    RNGError(RNGError),
    /// The FIPS 140-3 module the scheme belongs to is not operational, so it may not be used;
    /// the status says where the refusing self-test stands. SM2 encryption has no self-test of
    /// its own and reports the module-wide gate's refusal: `Failed` in the error state or after
    /// a failed software integrity test.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors of the key-agreement traits ([`crate::agreement_key`], [`crate::traits::KeyAgreement`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAgreementError {
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),
    /// The primitive produced no shared secret: for ECC CDH, SP 800-56Ar3 Section 5.7.1.2
    /// step 2, the computed point is the point at infinity.
    AgreementFailed,
    /// The public and private key of a pair do not belong together.
    ConsistencyCheckFailed,
    /// An encoded key was not of the expected length or form, or failed the validation its
    /// decoding carries (a public key off the curve, a private key outside `[1, n - 1]`). The
    /// length is part of the form: there is no separate length variant.
    DecodingError(&'static str),
    /// The shared secret or derived key could not be typed or labelled as the algorithm asks.
    KeyMaterialError(KeyMaterialError),
    /// The RNG refused or failed to deliver, or is weaker than the algorithm requires.
    RNGError(RNGError),
    /// The KDF an algorithm derives its output through refused the derivation.
    KDFError(KDFError),
    /// The algorithm's FIPS 140-3 self-test has not passed, so it may not be used; the status says
    /// where it stands. The ECC CDH gate runs a self-test that has not run, so it reports only
    /// `Failed`.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors of the MAC key roles and workers ([`crate::traits::MACGenerator`],
/// [`crate::traits::MACVerifier`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MACError {
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),
    /// The hash underneath the MAC failed.
    HashError(HashError),
    /// A run-time-length buffer or tag that is not the construction's length: an output buffer
    /// shorter than the tag, or a tag offered for verification at another length.
    InvalidLength(&'static str),
    /// The call is not allowed in the instance's present state.
    InvalidState(&'static str),
    /// The key material involved was refused; the inner error says why.
    KeyMaterialError(KeyMaterialError),
    /// The RNG a nonce was to be drawn from failed or is too weak.
    RNGError(RNGError),
    /// The tag is not the MAC of the message under the key.
    VerificationFailed,
    /// The MAC's FIPS 140-3 self-test has not passed, so it may not be used; the status says
    /// where it stands. The HMAC gate runs a self-test that has not run, so it reports only
    /// `Failed`.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors of a source of entropy a DRBG is seeded from (`EntropySource` in `bouncycastle-rng`).
///
/// The first two are the statuses SP 800-90A Rev. 1 Section 9 gives the source's answer to a
/// request: "a status of ERROR_FLAG to indicate that entropy is currently unavailable", and
/// "CATASTROPHIC_ERROR_FLAG to indicate that an entropy source failed". Every error is of one of
/// those two classes, which [`Self::is_catastrophic`] tells.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntropySourceError {
    /// The source has no entropy to give now, and may have later.
    Unavailable,
    /// The source has failed, a health test of its own included; the message is the source's.
    Failed(&'static str),
    /// The buffer cannot hold as many bytes as the source needs for the entropy asked for. The
    /// usize is the length the buffer needs for the same request to succeed.
    OutputBufferTooSmall(usize),
    /// The source reported success, and what it says it supplied is less entropy than it was
    /// asked for, or cannot be so: more bytes than the buffer holds, more than 8 bits of entropy
    /// a byte, or bytes that are all zero. Reported by the DRBG.
    Insufficient,
    /// The source does not claim what this use of it needs: entropy that is fresh at every
    /// request, or full entropy. Reported by the DRBG, which has drawn nothing.
    Unsuitable(&'static str),
}

impl EntropySourceError {
    /// Whether the error is of SP 800-90A Rev. 1's CATASTROPHIC_ERROR_FLAG class, after which a
    /// DRBG "shall not perform any instantiate, generate or reseed operations" and "shall be
    /// re-instantiated" (Section 11.4.2, which Section 11.4.1 applies to normal operation), or of
    /// its ERROR_FLAG class, after which the request may be made again.
    ///
    /// * [`Self::Failed`] is the former by name.
    /// * [`Self::Insufficient`] is too. The source reported success, which Section 9 has mean "at
    ///   least min_entropy bits of entropy", without giving that: it has neither said that it has
    ///   none now nor been asked for what it does not do, so what is left is that it does not
    ///   work.
    /// * [`Self::Unavailable`] is the latter, "the current unavailability of entropy" of Section
    ///   11.4.1.
    /// * [`Self::OutputBufferTooSmall`] and [`Self::Unsuitable`] are too: that section's "improper
    ///   DRBG request", a buffer or a use that the application chose and the source does not fit.
    ///   Section 9.1 step 2 has ERROR_FLAG for prediction resistance that is not supported.
    pub const fn is_catastrophic(&self) -> bool {
        match self {
            Self::Failed(_) | Self::Insufficient => true,
            Self::Unavailable | Self::OutputBufferTooSmall(_) | Self::Unsuitable(_) => false,
        }
    }
}

/// Errors of the RNG trait ([`crate::traits::RNG`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RNGError {
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),

    /// Attempting to extract output before the RNG has been seeded.
    Uninitialized,

    /// The RNG has been seeded, but not sufficiently to support the requested generation operation.
    /// This includes uses in SP 800-90A mode where more output is requested than the security strength
    /// to which the RNG has been initialized.
    InsufficientSeedEntropy,

    /// Indicates that the RNG cannot produce any more output until it has been reseeded with fresh entropy.
    ReseedRequired,

    /// Thrown my algorithms attempting to use an RNG instance, for example for key generation or
    /// other randomness required by the algorithm, but the provided RNG is at a lower security strength
    /// than the algorithm requires.
    SecurityStrengthInsufficientForAlgorithm,

    /// The seed, nonce or output key material was refused; the inner error says why.
    KeyMaterialError(KeyMaterialError),

    /// The entropy source a DRBG seeds itself from did not supply what the request needed; the
    /// inner error says why. The DRBG gave no output for the request.
    EntropySourceError(EntropySourceError),
    /// The FIPS 140-3 module is not operational, so nothing was drawn; the status says where the
    /// refusing self-test stands. Reported by a function that draws a key through the RNG and
    /// has this error to report with, the key generation of `bouncycastle_ec::curve::Curve`
    /// say: `Failed` in the error state or after a failed software integrity test.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors from [`Suspendable`](crate::traits::Suspendable). Defined in `bouncycastle-utils` next
/// to the version-header helpers that raise it, and re-exported here with the other error types.
pub use bouncycastle_utils::suspendable_state::SuspendableError;

/// Errors of the signature roles ([`crate::signature_key`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureError {
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),
    /// The public and private key of a pair do not belong together.
    ConsistencyCheckFailed,
    /// The algorithm bounds its rejection-sampling loop (FIPS 204 Section 6.2 allows ML-DSA to)
    /// and the bound was reached without a signature; nothing was written. The hedged variant
    /// draws fresh randomness on a retry; the deterministic variant fails the same way again.
    RejectionLimitExceeded,
    /// The pre-hash is weaker than the parameter set (FIPS 204 Section 5.4 for HashML-DSA).
    PreHashTooWeak,
    /// A value the algorithm computed failed the check the algorithm makes on its own results
    /// before releasing them, such as a point that is not on the curve, or an RSA result that
    /// the public exponent does not take back to its input. No message causes it: it means a
    /// fault in the computation, or a private key whose parts do not belong together, and
    /// nothing was written.
    ComputationFault,
    /// A value could not be encoded under these parameters.
    EncodingError(&'static str),
    /// An encoded key or signature was not of the expected form, or a value in it is out of
    /// range or fails the validation its decoding carries. A signature of the wrong length is
    /// a [`LengthError`](Self::LengthError).
    DecodingError(&'static str),
    /// Key generation failed, the seed given to it is unusable, or a key rebuilt from its seed
    /// does not match the encoding it came with.
    KeyGenError(&'static str),
    /// The key material involved was refused; the inner error says why.
    KeyMaterialError(KeyMaterialError),
    /// A length given at run time is not one the algorithm accepts: a signature or pre-hash
    /// of the wrong length, a context that is too long, an output buffer that is too short.
    LengthError(&'static str),
    /// The signature is not a signature of the message under the key.
    SignatureVerificationFailed,
    /// The RNG refused or failed to deliver, or is weaker than the algorithm requires.
    RNGError(RNGError),
    /// The algorithm's FIPS 140-3 self-test has not passed, so it may not be used; the status says
    /// where it stands. The ECDSA gate runs a self-test that has not run, so it reports only
    /// `Failed`.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
}

/// Errors of the symmetric cipher roles and workers ([`crate::symmetric_key`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SymmetricCipherError {
    /// A failure the other variants do not describe, with a message.
    GenericError(&'static str),
    /// The tag is not the tag of the ciphertext and associated data under the key. No
    /// plaintext is to be used.
    AEADTagCheckFailed,
    /// The ciphertext did not decrypt, for a reason other than an AEAD tag: it is too short to
    /// be one, or its integrity check failed.
    DecryptionFailed,
    /// The caller's output buffer is too small for what this call would write. The usize is the
    /// minimum length the buffer needs for the same call to succeed on a retry; the call consumed
    /// no input and left the cipher's state untouched, so retrying with a buffer at least that
    /// long produces exactly what the refused call would have.
    OutputBufferTooSmall(usize),
    /// The cipher has no keystream or counter space left under its current init data: this call
    /// would need more than remains, and continuing would repeat keystream. The call consumed no
    /// input and left the cipher's state untouched, so the bytes that still fit can be processed
    /// in a shorter call; the rest needs a fresh encryption under new init data.
    DataLimitExceeded,
    /// The data is not a whole number of blocks, for a block cipher operation that takes only
    /// whole blocks: a misaligned block-cipher ciphertext is malformed. Nothing was processed.
    DataNotBlockAligned,
    /// The length of the input is outside the range of lengths the algorithm is defined on, for
    /// example a key-wrap plaintext or ciphertext that is too short. Only returned by APIs that
    /// take variable-length input; lengths fixed at compile time are validated at compile time.
    InvalidInputLength(&'static str),
    /// The key material involved was refused; the inner error says why.
    KeyMaterialError(KeyMaterialError),
    /// The padding could not be applied or removed.
    PaddingError(PaddingError),
    /// The RNG refused or failed to deliver, or is weaker than the algorithm requires.
    RNGError(RNGError),
    /// The call is not allowed in the worker's present state, such as associated data after
    /// the message has begun.
    StateError(&'static str),
    /// The algorithm's FIPS 140-3 self-test has not passed, so it may not be used; the status says
    /// where it stands. The AES and Triple-DES gates run a self-test that has not run, so they
    /// report only `Failed`.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(crate::fips::SelfTestStatus),
    /// The process was told to run the cipher on an implementation it cannot run, so it makes
    /// no key of the cipher. The cipher's module says what configures it and how to ask why.
    EngineUnavailable,
    /// The key was asked for on an implementation of the cipher other than the one this process
    /// runs, which is the only one the cipher's FIPS 140-3 self-test has run.
    #[cfg(feature = "fips")]
    EngineNotSelfTested,
}

/// Errors from a [`crate::traits::BlockCipherPadding`] scheme.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaddingError {
    /// `pad()` was asked to pad more data than fits in a block alongside at least one byte of padding.
    /// The usize is the maximum permitted data length (`BLOCK_LEN - 1`).
    DataLengthTooLong(usize),
    /// `unpad()` found the block does not carry well-formed padding. Deliberately carries no detail
    /// about *how* the padding was malformed.
    InvalidPadding,
    /// `pad()` was asked to add padding by a scheme that adds none (`NoPadding`): the data was not
    /// a whole number of blocks, and the caller must align it.
    PaddingNotPermitted,
}

/*** Promotion functions ***/
impl From<PaddingError> for SymmetricCipherError {
    fn from(e: PaddingError) -> SymmetricCipherError {
        Self::PaddingError(e)
    }
}

impl From<KeyMaterialError> for SymmetricCipherError {
    fn from(e: KeyMaterialError) -> SymmetricCipherError {
        Self::KeyMaterialError(e)
    }
}

impl From<RNGError> for SymmetricCipherError {
    fn from(e: RNGError) -> SymmetricCipherError {
        Self::RNGError(e)
    }
}

impl From<RNGError> for PublicKeyEncryptionError {
    fn from(e: RNGError) -> PublicKeyEncryptionError {
        Self::RNGError(e)
    }
}

impl From<KeyMaterialError> for HashError {
    fn from(e: KeyMaterialError) -> HashError {
        Self::KeyMaterialError(e)
    }
}

impl From<HashError> for KDFError {
    fn from(e: HashError) -> KDFError {
        Self::HashError(e)
    }
}

impl From<MACError> for KDFError {
    fn from(e: MACError) -> KDFError {
        Self::MACError(e)
    }
}

impl From<KeyMaterialError> for KDFError {
    fn from(e: KeyMaterialError) -> KDFError {
        Self::KeyMaterialError(e)
    }
}

/// An encoded key was refused by [`PrivateKey::from_bytes`](crate::traits::PrivateKey::from_bytes)
/// or [`PublicKey::from_bytes`](crate::traits::PublicKey::from_bytes): it was not of the expected
/// length or form, or failed the validation its decoding carries (a public key off the curve, a
/// private key outside `[1, n - 1]`). The length is part of the form. The message says which.
///
/// It converts into each role's error as that error's `DecodingError`, so a function that
/// returns [`KEMError`], [`KeyAgreementError`] or [`SignatureError`] decodes a key with `?`.
#[derive(Debug, PartialEq, Eq)]
pub struct KeyDecodingError(pub &'static str);

impl From<KeyDecodingError> for KEMError {
    fn from(e: KeyDecodingError) -> Self {
        Self::DecodingError(e.0)
    }
}

impl From<KeyDecodingError> for KeyAgreementError {
    fn from(e: KeyDecodingError) -> Self {
        Self::DecodingError(e.0)
    }
}

impl From<KeyDecodingError> for SignatureError {
    fn from(e: KeyDecodingError) -> Self {
        Self::DecodingError(e.0)
    }
}

impl From<KeyMaterialError> for KEMError {
    fn from(e: KeyMaterialError) -> KEMError {
        Self::KeyMaterialError(e)
    }
}

impl From<RNGError> for KEMError {
    fn from(e: RNGError) -> KEMError {
        Self::RNGError(e)
    }
}

impl From<KDFError> for KEMError {
    fn from(e: KDFError) -> KEMError {
        Self::KDFError(e)
    }
}

impl From<KeyMaterialError> for KeyAgreementError {
    fn from(e: KeyMaterialError) -> KeyAgreementError {
        Self::KeyMaterialError(e)
    }
}

impl From<RNGError> for KeyAgreementError {
    fn from(e: RNGError) -> KeyAgreementError {
        Self::RNGError(e)
    }
}

impl From<KDFError> for KeyAgreementError {
    fn from(e: KDFError) -> KeyAgreementError {
        Self::KDFError(e)
    }
}

impl From<KeyMaterialError> for MACError {
    fn from(e: KeyMaterialError) -> MACError {
        Self::KeyMaterialError(e)
    }
}

impl From<HashError> for MACError {
    fn from(e: HashError) -> MACError {
        Self::HashError(e)
    }
}

impl From<RNGError> for MACError {
    fn from(e: RNGError) -> MACError {
        Self::RNGError(e)
    }
}

impl From<KeyMaterialError> for RNGError {
    fn from(e: KeyMaterialError) -> RNGError {
        Self::KeyMaterialError(e)
    }
}

impl From<EntropySourceError> for RNGError {
    fn from(e: EntropySourceError) -> RNGError {
        Self::EntropySourceError(e)
    }
}

impl From<KeyMaterialError> for SignatureError {
    fn from(e: KeyMaterialError) -> SignatureError {
        Self::KeyMaterialError(e)
    }
}

impl From<RNGError> for SignatureError {
    fn from(e: RNGError) -> SignatureError {
        Self::RNGError(e)
    }
}

impl From<KeyMaterialError> for PublicKeyEncryptionError {
    fn from(e: KeyMaterialError) -> Self {
        Self::KeyMaterialError(e)
    }
}

impl From<KeyMaterialError> for KeyTransportError {
    fn from(e: KeyMaterialError) -> Self {
        Self::KeyMaterialError(e)
    }
}

impl From<RNGError> for KeyTransportError {
    fn from(e: RNGError) -> Self {
        Self::RNGError(e)
    }
}

/*** Display and Error ***/
// Each message is fixed text plus, at most, the variant's `&'static str`, so no message carries
// anything derived from a key, a plaintext or a secret input. A wrapping variant names itself and
// leaves the inner error to `source()`.

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericError(m) => f.write_str(m),
            Self::InvalidLength(m) => write!(f, "invalid length: {m}"),
            Self::InvalidState(m) => write!(f, "invalid state: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for HashError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyMaterialError(e) => Some(e),
            Self::GenericError(_)
            | Self::InvalidLength(_)
            | Self::InvalidState(_)
            | Self::InvalidInput(_) => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for KeyMaterialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ActingOnZeroizedKey => f.write_str("operation on a zeroized key"),
            Self::GenericError(m) => f.write_str(m),
            Self::HazardousOperationNotPermitted => {
                f.write_str("hazardous operation not permitted")
            }
            Self::InputDataLongerThanKeyCapacity => {
                f.write_str("input data longer than the key capacity")
            }
            Self::InvalidKeyType(m) => write!(f, "invalid key type: {m}"),
            Self::InvalidLength => f.write_str("invalid key length"),
            Self::SecurityStrength(m) => write!(f, "insufficient security strength: {m}"),
            Self::WeakKey(m) => write!(f, "weak key: {m}"),
        }
    }
}

impl Error for KeyMaterialError {}

impl fmt::Display for KDFError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericError(m) => f.write_str(m),
            Self::HashError(_) => f.write_str("hash error"),
            Self::InvalidLength(m) => write!(f, "invalid length: {m}"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::MACError(_) => f.write_str("MAC error"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for KDFError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::HashError(e) => Some(e),
            Self::KeyMaterialError(e) => Some(e),
            Self::MACError(e) => Some(e),
            Self::GenericError(_) | Self::InvalidLength(_) => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for KEMError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericError(m) => f.write_str(m),
            Self::ConsistencyCheckFailed(m) => {
                write!(f, "key pair consistency check failed: {m}")
            }
            Self::EncodingError(m) => write!(f, "encoding error: {m}"),
            Self::DecapsulationFailed => f.write_str("decapsulation failed"),
            Self::DecodingError(m) => write!(f, "decoding error: {m}"),
            Self::InvalidPublicKey(m) => write!(f, "invalid public key: {m}"),
            Self::KeyGenError(m) => write!(f, "key generation failed: {m}"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::RNGError(_) => f.write_str("RNG error"),
            Self::KDFError(_) => f.write_str("KDF error"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for KEMError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyMaterialError(e) => Some(e),
            Self::RNGError(e) => Some(e),
            Self::KDFError(e) => Some(e),
            Self::GenericError(_)
            | Self::ConsistencyCheckFailed(_)
            | Self::EncodingError(_)
            | Self::DecapsulationFailed
            | Self::DecodingError(_)
            | Self::InvalidPublicKey(_)
            | Self::KeyGenError(_) => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for KeyTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyTooLong => f.write_str("key too long for the algorithm"),
            Self::DecryptionFailed => f.write_str("decryption failed"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::RNGError(_) => f.write_str("RNG error"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for KeyTransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyMaterialError(e) => Some(e),
            Self::RNGError(e) => Some(e),
            Self::KeyTooLong | Self::DecryptionFailed => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for PublicKeyEncryptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecryptionFailed => f.write_str("decryption failed"),
            Self::EncryptionFailed => f.write_str("encryption failed"),
            Self::InvalidInputLength(m) => write!(f, "invalid input length: {m}"),
            Self::OutputBufferTooSmall(_) => f.write_str("output buffer too small"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::RNGError(_) => f.write_str("RNG error"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for PublicKeyEncryptionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyMaterialError(e) => Some(e),
            Self::RNGError(e) => Some(e),
            Self::DecryptionFailed
            | Self::EncryptionFailed
            | Self::InvalidInputLength(_)
            | Self::OutputBufferTooSmall(_) => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for KeyAgreementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericError(m) => f.write_str(m),
            Self::AgreementFailed => f.write_str("key agreement produced no shared secret"),
            Self::ConsistencyCheckFailed => f.write_str("key pair consistency check failed"),
            Self::DecodingError(m) => write!(f, "decoding error: {m}"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::RNGError(_) => f.write_str("RNG error"),
            Self::KDFError(_) => f.write_str("KDF error"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for KeyAgreementError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyMaterialError(e) => Some(e),
            Self::RNGError(e) => Some(e),
            Self::KDFError(e) => Some(e),
            Self::GenericError(_)
            | Self::AgreementFailed
            | Self::ConsistencyCheckFailed
            | Self::DecodingError(_) => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for MACError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericError(m) => f.write_str(m),
            Self::HashError(_) => f.write_str("hash error"),
            Self::InvalidLength(m) => write!(f, "invalid length: {m}"),
            Self::InvalidState(m) => write!(f, "invalid state: {m}"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::RNGError(_) => f.write_str("RNG error"),
            Self::VerificationFailed => f.write_str("MAC verification failed"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for MACError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::HashError(e) => Some(e),
            Self::KeyMaterialError(e) => Some(e),
            Self::RNGError(e) => Some(e),
            Self::GenericError(_)
            | Self::InvalidLength(_)
            | Self::InvalidState(_)
            | Self::VerificationFailed => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for EntropySourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("entropy currently unavailable"),
            Self::Failed(m) => write!(f, "entropy source failed: {m}"),
            Self::OutputBufferTooSmall(_) => {
                f.write_str("buffer too small for the entropy asked for")
            }
            Self::Insufficient => f.write_str("entropy source supplied too little entropy"),
            Self::Unsuitable(m) => write!(f, "entropy source unsuitable: {m}"),
        }
    }
}

impl Error for EntropySourceError {}

impl fmt::Display for RNGError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericError(m) => f.write_str(m),
            Self::Uninitialized => f.write_str("RNG not seeded"),
            Self::InsufficientSeedEntropy => {
                f.write_str("RNG seeded with insufficient entropy for the request")
            }
            Self::ReseedRequired => f.write_str("RNG reseed required"),
            Self::SecurityStrengthInsufficientForAlgorithm => {
                f.write_str("RNG security strength insufficient for the algorithm")
            }
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::EntropySourceError(_) => f.write_str("entropy source error"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for RNGError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyMaterialError(e) => Some(e),
            Self::EntropySourceError(e) => Some(e),
            Self::GenericError(_)
            | Self::Uninitialized
            | Self::InsufficientSeedEntropy
            | Self::ReseedRequired
            | Self::SecurityStrengthInsufficientForAlgorithm => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericError(m) => f.write_str(m),
            Self::ConsistencyCheckFailed => f.write_str("key pair consistency check failed"),
            Self::RejectionLimitExceeded => f.write_str("signing rejection limit exceeded"),
            Self::PreHashTooWeak => f.write_str("pre-hash too weak for the parameter set"),
            Self::ComputationFault => f.write_str("computation fault detected"),
            Self::EncodingError(m) => write!(f, "encoding error: {m}"),
            Self::DecodingError(m) => write!(f, "decoding error: {m}"),
            Self::KeyGenError(m) => write!(f, "key generation failed: {m}"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::LengthError(m) => write!(f, "invalid length: {m}"),
            Self::SignatureVerificationFailed => f.write_str("signature verification failed"),
            Self::RNGError(_) => f.write_str("RNG error"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl Error for SignatureError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyMaterialError(e) => Some(e),
            Self::RNGError(e) => Some(e),
            Self::GenericError(_)
            | Self::ConsistencyCheckFailed
            | Self::RejectionLimitExceeded
            | Self::PreHashTooWeak
            | Self::ComputationFault
            | Self::EncodingError(_)
            | Self::DecodingError(_)
            | Self::KeyGenError(_)
            | Self::LengthError(_)
            | Self::SignatureVerificationFailed => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) => None,
        }
    }
}

impl fmt::Display for SymmetricCipherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericError(m) => f.write_str(m),
            Self::AEADTagCheckFailed => f.write_str("AEAD tag check failed"),
            Self::DecryptionFailed => f.write_str("decryption failed"),
            // The length is left out: on a padded decryption it depends on the plaintext.
            Self::OutputBufferTooSmall(_) => f.write_str("output buffer too small"),
            Self::DataLimitExceeded => {
                f.write_str("data limit exceeded under the current init data")
            }
            Self::DataNotBlockAligned => f.write_str("data not a whole number of blocks"),
            Self::InvalidInputLength(m) => write!(f, "invalid input length: {m}"),
            Self::KeyMaterialError(_) => f.write_str("key material error"),
            Self::PaddingError(_) => f.write_str("padding error"),
            Self::RNGError(_) => f.write_str("RNG error"),
            Self::StateError(m) => write!(f, "invalid state: {m}"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
            Self::EngineUnavailable => f.write_str(
                "the cipher's implementation is unavailable: the process was configured for \
                 one it cannot run",
            ),
            #[cfg(feature = "fips")]
            Self::EngineNotSelfTested => f.write_str(
                "the key names an implementation of the cipher that this process does not run \
                 and its FIPS 140-3 self-test has not run",
            ),
        }
    }
}

impl Error for SymmetricCipherError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyMaterialError(e) => Some(e),
            Self::PaddingError(e) => Some(e),
            Self::RNGError(e) => Some(e),
            Self::GenericError(_)
            | Self::AEADTagCheckFailed
            | Self::DecryptionFailed
            | Self::OutputBufferTooSmall(_)
            | Self::DataLimitExceeded
            | Self::DataNotBlockAligned
            | Self::InvalidInputLength(_)
            | Self::EngineUnavailable
            | Self::StateError(_) => None,
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(_) | Self::EngineNotSelfTested => None,
        }
    }
}

impl fmt::Display for PaddingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DataLengthTooLong(max) => {
                write!(f, "data too long to pad: at most {max} bytes")
            }
            Self::InvalidPadding => f.write_str("invalid padding"),
            Self::PaddingNotPermitted => {
                f.write_str("data not a whole number of blocks and the scheme adds no padding")
            }
        }
    }
}

impl Error for PaddingError {}

impl fmt::Display for KeyDecodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key decoding failed: {}", self.0)
    }
}

impl Error for KeyDecodingError {}
