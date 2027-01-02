//! The Cryptographic Message Syntax (RFC 5652): a parser for the signed-data content type on
//! [`crate::asn1`] and [`crate::x509`], with verification of a signer through
//! `core`'s signature roles.
//!
//! A [`ContentInfo`] is decoded from BER, its content read as [`SignedData`], and each
//! [`SignerInfo`] verified through a [`ContentVerifierProvider`] over a key
//! the caller trusts, found for instance through [`SignedData::find_certificate`] and a path
//! validation this module does not do. Nothing allocates: every type borrows the message it
//! was read from, and the sets of signers, certificates and attributes are read lazily, as
//! they are asked for. [`SignedDataBuilder`]
//! creates a message with any number of signers, each a [`ContentSigner`]
//! (a key through `KeySigner`, which fixes the algorithm and its default digest, or the
//! caller's own over a key held elsewhere), into buffers the caller owns; [`sign_data_out`] is
//! the one-signer shortcut.
//!
//! Enveloped-data (Section 6) is read as [`EnvelopedData`] and opened with
//! [`EnvelopedData::decrypt_with_out`], or with `decrypt_out` over the `aes` feature's
//! ciphers, and written by [`EnvelopedDataBuilder`], through the
//! encryption operators of [`crate::operator`]: key transport, key agreement,
//! key-encryption-key and password recipients are typed, an `ori` recipient as far as its
//! type and value, from which the KEM recipient (RFC 9629) is read, and any other
//! alternative is kept as encoded. A password recipient (Section 6.2.4) is written and
//! read with the `pbe` feature's operators, shown below. Enveloped-data authenticates
//! nothing; see `decrypt_with_out`.
//!
//! Encrypted-data (Section 8), content under a key the two sides already share, is
//! [`EncryptedData`], read and written with the password operators.
//!
//! Authenticated-data (Section 9), content under a MAC whose key goes to the recipients
//! enveloped-data has, is read as [`AuthenticatedData`]. With the `mac` feature it is
//! verified with `AuthenticatedData::verify` under HMAC with SHA-224, SHA-256, SHA-384,
//! SHA-512 or SHA3-512 and written by `AuthenticatedDataBuilder`, whose
//! `AuthenticatedAttributes` add the authenticated attributes, with the algorithm
//! protection attribute of RFC 6211 among them. HMAC with SHA-1 is never written, and is
//! verified, for the messages of older peers, only by a provider told to
//! (`HMACInputVerifierProvider::allow_hmac_with_sha1`).
//!
//! # Usage Examples
//!
//! Reading a signed-data message and verifying its one signer with an ML-DSA-65 key the
//! application holds (a real relying party takes the key from a certificate it trusts):
//!
//! ```no_run
//! use bouncycastle_pkix::cms::{ContentInfo, oid};
//! use bouncycastle_pqc::mldsa::MLDSA65PublicKey;
//! use bouncycastle_digest::sha2::SHA512;
//! use bouncycastle_pkix::operator::KeyVerifierProvider;
//!
//! # fn trusted_key() -> MLDSA65PublicKey { unimplemented!() }
//! # let message: &[u8] = &[];
//! let info = ContentInfo::from_ber(message, &mut [])?;
//! let signed = info.signed_data()?;
//! let content = signed.content().expect("the content is encapsulated");
//! let signer = signed.signers().next().expect("one signer")?;
//! let pk: MLDSA65PublicKey = trusted_key();
//! signer.verify::<SHA512, _>(
//!     &signed.encap_content_info.e_content_type,
//!     content,
//!     &KeyVerifierProvider::new(&pk),
//! )?;
//! # Ok::<(), bouncycastle_pkix::cms::CMSError>(())
//! ```
//!
//! Signing with a signing time and the ESS signing-certificate attribute beside the two
//! attributes every signer has ([`SignedDataBuilder::with_content_type`] gives the content
//! a type other than `id-data`):
//!
//! ```no_run
//! use bouncycastle_pkix::cms::{SignedDataBuilder, SignerAttributes, SignerIdentifier};
//! use bouncycastle_pkix::operator::ContentSigner;
//! use bouncycastle_pkix::x509::{Certificate, Time};
//!
//! # fn sign(signer: impl ContentSigner, certificate: &Certificate<'_>) -> Result<usize, bouncycastle_pkix::cms::CMSError> {
//! # let (mut scratch, mut out) = ([0u8; 4096], [0u8; 4096]);
//! let attributes = SignerAttributes::new()
//!     .with_signing_time(Time::new(2026, 12, 14, 9, 0, 0)?)
//!     .with_signing_certificate(certificate);
//! let mut builder = SignedDataBuilder::new(b"content", &mut scratch);
//! let sid = SignerIdentifier::from_certificate(certificate);
//! builder.add_signer_with_attributes(&sid, signer, &attributes)?;
//! let len = builder.finish_out(&mut out)?;
//! # Ok(len) }
//! ```
//!
//! Enveloped-data for a recipient who holds a password, and its opening. The key is under
//! `id-alg-PWRI-KEK`, which other implementations read; `PBKDF2_AESKeyWrapper` writes the
//! AES key wrap in its place.
//!
//! ```
//! use bouncycastle_digest::sha2::SHA256;
//! use bouncycastle_pkix::cms::{ContentInfo, EnvelopedDataBuilder};
//! use bouncycastle_pkix::operator::Password;
//! use bouncycastle_pkix::operator::aes::{AES256OutputEncryptor, AESMode};
//! use bouncycastle_pkix::operator::pbe::{PBKDF2_PWRI_KEK_AES256KeyWrapper, PBKDF2KeyUnwrapper};
//! use bouncycastle_rng::DefaultRNG;
//!
//! let password = Password::new("correct horse battery staple")?;
//! let salt = [0x5A; 16]; // drawn from an RNG
//! let mut rng = DefaultRNG::default();
//! let encryptor = AES256OutputEncryptor::new(AESMode::CBC, &mut rng)?;
//! let (mut parameters, mut scratch, mut message) = ([0u8; 64], [0u8; 512], [0u8; 512]);
//! let wrapper = PBKDF2_PWRI_KEK_AES256KeyWrapper::<SHA256>::new(
//!     &password, &salt, 10_000, &mut parameters,
//! )?;
//! let mut builder = EnvelopedDataBuilder::new(&mut scratch, encryptor);
//! builder.add_password_recipient(&wrapper, &mut rng)?;
//! let len = builder.finish_out(b"content", &mut message)?;
//!
//! let info = ContentInfo::from_ber(&message[..len], &mut [])?;
//! let enveloped = info.enveloped_data()?;
//! let recipient = enveloped.password_recipients().next().expect("a password recipient")?;
//! let unwrapper = PBKDF2KeyUnwrapper::new(&password);
//! let mut content = [0u8; 512];
//! let len = enveloped.decrypt_out(&recipient, &unwrapper, &mut content)?;
//! assert_eq!(&content[..len], b"content");
//! # Ok::<(), bouncycastle_pkix::cms::CMSError>(())
//! ```
//!
//! # Memory Usage
//!
//! Nothing allocates. Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `SignerInfo` | 488 |
//! | `SignedData` | 360 |
//! | `SignedAttributes` | 112 |
//! | `Attribute` | 96 |
//! | `ContentInfo` | 88 |
//!
//! Verification streams the signed attributes through the provider's verifier and
//! recomputes the content digest into a 64-byte buffer; its peak stack is the verifier's and
//! the hash's.
//!
//! # Large messages
//!
//! The functions above take a whole message in one buffer. For content that does not
//! fit one, each content type has a writer and a reader that work a piece at a time, with
//! no buffer of their own beyond a scratch for the header: [`SignedDataStreamBuilder`] and
//! [`SignedDataStreamReader`], `EnvelopedDataBuilder::start_stream_out` and
//! [`EnvelopedDataStreamReader`], `AuthEnvelopedDataBuilder::start_stream_out` and
//! [`AuthEnvelopedDataStreamReader`], `AuthenticatedDataBuilder::start_stream_out` and
//! `AuthenticatedDataStreamReader`. The writers produce BER (indefinite lengths, the
//! content as a constructed OCTET STRING), which [`ContentInfo::from_ber`] reads through
//! its scratch; the readers take BER or DER. The reader does no I/O: the caller hands
//! `step` what has arrived and acts on the [`StreamEvent`] it returns.
//!
//! What a stream reader releases before the end is unverified. Signed content has been
//! checked only when a signer's `verify_digest` returns, authenticated-enveloped
//! plaintext only when `finish_out` does, and authenticated content only when the
//! reader's `finish` does: hold what was read until then, or be able to discard it.
//!
//! # 🚨 Security Considerations 🚨
//!
//! A signature that verifies proves that the holder of the key signed the attributes, or the
//! content; it says nothing about who holds the key. Choosing the key is the application's:
//! RFC 5652 Section 5.6 says the key "MAY be based on certification path validation", which
//! this module does not do, and [`SignedData::find_certificate`] only finds the certificate
//! the signer points at, which the message itself supplied.
//!
//! The message-digest attribute is recomputed from the content and compared, never trusted
//! (Section 5.6); the digest algorithm is the one the caller names, checked against the
//! signer's `digestAlgorithm`, so a signer cannot choose a weaker one.
//!
//! Only the content type, message digest and the verification itself are checked. A signing
//! time, a countersignature and the other attributes are the application's to read, as is
//! whether the digest and signature algorithms are strong enough for it (RFC 9882 Section
//! 3.3's table for ML-DSA).
//!
//! A MAC that verifies proves that a holder of the MAC key made the message, and every
//! recipient holds it: authenticated-data shows a recipient that the content came from
//! the originator or from another recipient, and shows a third party nothing. Its
//! originator is not named by the message; a recipient knows it by the key or password
//! the MAC key was recovered with.
//!
//! The `SignedData` version and the other content types are not interpreted:
//! digested-data is not decoded by this module, and a `ContentInfo` of another type is
//! reported as such.
//!
//! [`ContentVerifierProvider`]: crate::operator::ContentVerifierProvider
//! [`ContentSigner`]: crate::operator::ContentSigner

mod auth_enveloped_data;
mod auth_enveloped_data_stream;
mod authenticated_data;
#[cfg(feature = "mac")]
mod authenticated_data_stream;
#[cfg(feature = "digest")]
mod content_digest;
mod create;
mod encrypted_data;
mod enveloped_data;
mod enveloped_data_stream;
mod error;
pub mod oid;
mod pkcs1;
mod recipient;
mod signed_data;
mod signed_data_stream;
mod stream;
#[cfg(feature = "std")]
mod stream_input;
#[cfg(feature = "std")]
mod stream_output;
mod verify;

pub use auth_enveloped_data::{AuthEnvelopedData, AuthEnvelopedDataBuilder};
pub use auth_enveloped_data_stream::{
    AuthEnvelopedDataHeader, AuthEnvelopedDataStreamReader, AuthEnvelopedDataStreamWriter,
};
pub use authenticated_data::AuthenticatedData;
#[cfg(feature = "mac")]
pub use authenticated_data::{AuthenticatedAttributes, AuthenticatedDataBuilder};
#[cfg(feature = "mac")]
pub use authenticated_data_stream::{
    AuthenticatedDataHeader, AuthenticatedDataStreamReader, AuthenticatedDataStreamWriter,
};
#[cfg(feature = "alloc")]
pub use create::sign_data;
pub use create::{EncodedAttribute, SignedDataBuilder, SignerAttributes, sign_data_out};
pub(crate) use create::{Extras, SigningCertificateId, sign_into};
pub use encrypted_data::EncryptedData;
pub use enveloped_data::{
    EncryptedContentInfo, EnvelopedData, EnvelopedDataBuilder, KEKIdentifier, KEKRecipientInfo,
    KEMRecipientInfo, KeyAgreeRecipientIdentifier, KeyAgreeRecipientInfo, KeyTransRecipientInfo,
    OriginatorIdentifierOrKey, OriginatorInfo, OriginatorPublicKey, OtherRecipientInfo,
    PasswordRecipientInfo, RecipientEncryptedKey, RecipientIdentifier, RecipientInfo,
    RecipientKeyIdentifier,
};
pub use enveloped_data_stream::{
    EnvelopedDataHeader, EnvelopedDataStreamReader, EnvelopedDataStreamWriter,
};
pub use error::CMSError;
pub use pkcs1::RSAEncryptionSigner;
#[cfg(feature = "pbe")]
pub use recipient::ByPasswordKeyUnwrapper;
pub(crate) use recipient::sole_recipient;
pub use recipient::{
    ByKEMKeyUnwrapper, ByKeyAgreeKeyUnwrapper, ByKeyUnwrapper, Recipient, RecipientKeyUnwrapper,
};
pub(crate) use signed_data::signed_attributes;
pub use signed_data::{
    Attribute, CertificateChoices, ContentInfo, EncapsulatedContentInfo, IssuerAndSerialNumber,
    RevocationInfoChoice, SignedAttributes, SignedData, SignerIdentifier, SignerInfo,
};
pub use signed_data_stream::{
    SignedDataHeader, SignedDataStreamBuilder, SignedDataStreamReader, SignedDataStreamWriter,
    SignedDataTrailer,
};
pub use stream::{SEGMENT_OVERHEAD, StreamEvent, StreamStep};
#[cfg(feature = "std")]
pub use stream_input::{DecryptingStreamReader, StreamInput, StreamReader};
#[cfg(feature = "std")]
pub use stream_output::{EncryptingWriter, StreamOutput, StreamWriter};
