//! The operators a certificate or CMS structure is signed and verified with: a
//! [`ContentSigner`] takes the bytes to sign and hands back the encoded signature value with
//! the identifiers that go beside it, and a [`ContentVerifierProvider`] hands out a
//! [`ContentVerifier`] for the algorithm a structure names. [`KeySigner`],
//! [`DeterministicKeySigner`] and [`KeyVerifierProvider`] are the ones over `core`'s keys; a
//! key held elsewhere (a token, a service) implements the traits itself.
//!
//! Which to use:
//!
//! - To verify with the key a certificate or a `SubjectPublicKeyInfo` holds, of whichever
//!   algorithm it is: `AnyKeyVerifierProvider`.
//! - With a key of a known type: [`KeySigner`] and [`KeyVerifierProvider`], or
//!   [`DeterministicKeySigner`] to sign without drawing. Ed25519 and Ed448 sign a whole
//!   message and not a digest of it, so theirs are [`OneShotKeySigner`], which gathers what
//!   is signed, and `OneShotKeyVerifierProvider`.
//!   SLH-DSA signs a whole message too, drawing as it does: [`RandomizedOneShotKeySigner`],
//!   or [`OneShotKeySigner`] for its deterministic variant, and `SLHDSAKeyVerifierProvider`.
//!   LMS and HSS signatures are verified and not made: `HSSKeyVerifierProvider`.
//!   A key whose signatures vary in length signs through [`VariableLengthKeySigner`] and
//!   verifies through [`VariableLengthKeyVerifierProvider`].
//! - With a key in a store or on a token: [`HandleSigner`] over its [`PrivateKeyHandle`].
//!   With a key in a `PrivateKeyInfo` and nowhere to keep it: `OwnedKeySigner` (feature
//!   `alloc`), which holds the key it signs with.
//! - For an ECDH key, which cannot sign, in a certification request to a CA or an RA with an ECDH
//!   certificate: `ecdh_pop` (features `ecdh` and `mac`), whose proof is no signature.

#[cfg(feature = "aes")]
pub mod aes;
mod algorithm;
pub mod algorithms;
#[cfg(any(
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]
mod any_key;
#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
mod any_private_key;
mod credential;
#[cfg(feature = "ecdh")]
pub mod ecdh;
#[cfg(all(feature = "ecdh", feature = "mac"))]
pub mod ecdh_pop;
#[cfg(feature = "eddsa")]
pub mod eddsa;
mod encryption;
#[cfg(feature = "kem")]
pub mod kem;
#[cfg(feature = "ecdh")]
pub mod key_agree;
#[cfg(feature = "lms")]
pub mod lms;
#[cfg(feature = "mac")]
pub mod mac;
mod named_signature;
mod no_signature;
pub mod oid;
#[cfg(all(
    feature = "alloc",
    any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa")
))]
mod owned_key_signer;
#[cfg(feature = "mac")]
mod password;
#[cfg(feature = "pbe")]
pub mod pbe;
#[cfg(feature = "rsa")]
pub mod rsa_oaep;
mod signer;
#[cfg(feature = "slhdsa")]
pub mod slhdsa;
#[cfg(feature = "sm2")]
pub mod sm2;
mod verifier;
#[cfg(feature = "ecdh")]
pub mod xdh;

pub use algorithm::{PKIXSignatureAlgorithm, PKIXVariableLengthSignatureAlgorithm};
#[cfg(any(
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]
pub use any_key::{AnyKeyOnePassVerifier, AnyKeyVerifier, AnyKeyVerifierProvider, VerifierPolicy};
#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
pub use any_private_key::{AnyKeySigner, AnyPrivateKey};
pub use credential::{
    Credential, CredentialStore, HandleSigner, PrivateKeyHandle, StreamingPrivateKeyHandle,
    default_signature_algorithm,
};
#[cfg(feature = "eddsa")]
pub use eddsa::{OneShotKeyVerifier, OneShotKeyVerifierProvider};
pub(crate) use encryption::check_key;
#[cfg(any(feature = "ecdh", feature = "kem"))]
pub(crate) use encryption::check_shared_secret;
pub use encryption::{
    AEADDecryptStream, AEADDecryptStreamKey, AEADEncryptStream, AEADEncryptStreamKey,
    DecryptStream, DecryptStreamKey, EncryptStream, EncryptStreamKey, InputAEADDecryptor,
    InputAEADDecryptorProvider, InputDecryptor, InputDecryptorProvider, KEMEncryptedKey,
    KEMKeyUnwrapper, KEMKeyWrapper, KeyAgreeEncryptedKey, KeyAgreeKeyUnwrapper, KeyAgreeKeyWrapper,
    KeyUnwrapper, KeyWrapper, MAX_STREAM_FINAL_LEN, OutputAEADEncryptor, OutputEncryptor,
    PasswordDecryptor, PasswordEncryptor,
};
#[cfg(feature = "digest")]
pub(crate) use no_signature::NoSignatureSigner;
pub(crate) use no_signature::is_no_signature;
#[cfg(all(
    feature = "alloc",
    any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa")
))]
pub use owned_key_signer::OwnedKeySigner;
#[cfg(feature = "mac")]
pub use password::{MAX_PASSWORD_LEN, Password};
pub(crate) use signer::digest_written;
pub use signer::{
    ContentSigner, DeterministicKeySigner, KeySigner, OneShotKeySigner, RandomizedOneShotKeySigner,
    VariableLengthKeySigner, WithDigest, digest_identifier, digest_out, sign_encoded,
    zeroized_on_error,
};
#[cfg(feature = "alloc")]
pub(crate) use signer::{signed_capacity, written};
pub use verifier::{
    AcceptAsRead, ContentVerifier, ContentVerifierProvider, KeyOnePassVerifier, KeyVerifier,
    KeyVerifierProvider, MAX_DIGEST_LEN, OnePassVerifier, OnePassVerifierProvider,
    VariableLengthKeyOnePassVerifier, VariableLengthKeyVerifier, VariableLengthKeyVerifierProvider,
    digest_as,
};
pub(crate) use verifier::{verify_pieces, verify_signed};
