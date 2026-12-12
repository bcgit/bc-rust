//! The Certificate Management Protocol (RFC 9810): PKI messages on [`crate::asn1`], their
//! protection by signature or by a MAC from a shared secret, and the message bodies, which
//! carry [`crate::crmf`] requests. [`lightweight`] adds the rules of the Lightweight CMP
//! Profile (RFC 9483).
//!
//! A sender fills in a [`PKIHeader`] and a [`PKIBody`] and has a [`PKIMessageBuilder`]
//! protect and write the [`PKIMessage`]. A receiver reads it with [`PKIMessage::from_der`]
//! and checks the protection with [`PKIMessage::verify_signature`] or
//! [`PKIMessage::verify_mac`] before using anything in it. Moving the messages is the
//! caller's.
//!
//! # Usage Examples
//!
//! `examples/cmp_enrolment.rs` runs an enrolment between an end entity and a CA. A general
//! message under a shared secret, and its check:
//!
//! ```
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_digest::sha2::SHA256;
//! use bouncycastle_pkix::asn1::SequenceOf;
//! use bouncycastle_pkix::cmp::lightweight::Transaction;
//! use bouncycastle_pkix::cmp::{InfoTypeAndValue, PKIBody, PKIMessage, PKIMessageBuilder, Pvno, oid};
//! use bouncycastle_pkix::operator::mac::{PBMAC1Calculator, PasswordMACVerifierProvider};
//! use bouncycastle_pkix::x509::{GeneralName, NameBuilder};
//! use bouncycastle_rng::DefaultRNG;
//!
//! let mut rng = DefaultRNG::default();
//! let secret = KeyMaterial::<32>::from_bytes_as_type(b"shared out of band", KeyType::Unknown)?;
//! let salt = [0x5A; 16]; // drawn from an RNG
//!
//! let (mut sender, mut recipient) = ([0u8; 64], [0u8; 8]);
//! let sender = NameBuilder::new(&mut sender).with_common_name("reference 17").finish()?;
//! let recipient = NameBuilder::new(&mut recipient).finish()?; // the NULL-DN
//! let transaction = Transaction::start(&mut rng)?;
//! let header = transaction
//!     .header(Pvno::cmp2021, GeneralName::DirectoryName(sender), GeneralName::DirectoryName(recipient))
//!     .with_sender_kid(b"reference 17");
//! let ask = [InfoTypeAndValue::new(oid::ID_IT_CA_CERTS)];
//!
//! let mut mac_scratch = [0u8; 128];
//! let iterations = 10_000.try_into()?;
//! let mac = PBMAC1Calculator::<SHA256>::new(&secret, &salt, iterations, &mut mac_scratch)?;
//! let mut der = [0u8; 512];
//! let len = PKIMessageBuilder::new(header, PKIBody::genm(SequenceOf::from_slice(&ask)))
//!     .protect_mac_out(mac, &mut der)?;
//!
//! // The CA, which finds the secret by senderKID.
//! let message = PKIMessage::from_der(&der[..len])?;
//! message.verify_mac(&PasswordMACVerifierProvider::new(&secret))?;
//! assert!(matches!(message.body(), PKIBody::genm(_)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Memory Usage
//!
//! Nothing allocates unless a `Vec`-returning method is called. Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `PKIMessage` | 2688 |
//! | `PKIMessageBuilder` | 2632 |
//! | `PKIBody` | 2024 |
//! | `PKIHeader` | 528 |
//! | `lightweight::Transaction` | 192 |
//!
//! A message is decoded in place and borrows from its encoding; a builder holds the header
//! and body and encodes into the caller's buffer, which for a signed message also needs the
//! signer's
//! [`max_signature_value_len`](crate::operator::ContentSigner::max_signature_value_len) of
//! working space.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Nothing in a message is to be relied on before its protection has verified, and the
//! protection covers the header and body only: "The CMP message extraCerts field is not
//! covered by this protection" (RFC 9483 Section 3.2). A certificate found there is a hint
//! for building a path, and verifying a message with a key taken from it proves nothing
//! until that certificate is validated to a trust anchor and authorized for its role, which
//! this module does not do. Nor does it check that `sender` names the protection
//! certificate, or `messageTime`.
//!
//! An unprotected message decodes like any other, and [`PKIMessage::verify_signature`] and
//! [`PKIMessage::verify_mac`] refuse it with [`CMPError::NotProtected`]. The verifying
//! method is the caller's statement of the kind of protection it expects; a receiver that
//! accepts both kinds decides from `protectionAlg` which secret or key applies, and a MAC
//! must not be accepted where a signature is required.
//!
//! MAC protection from a password is as strong as the password; see
//! [`crate::operator::mac`]. The DH-based and KEM-based MACs are carried as types
//! ([`DHBMParameter`], [`KemBMParameter`]) and not computed here.
//!
//! Replay within and across operations is what the transaction identifier and nonces are
//! for; checking them is [`lightweight::Transaction`]'s. The certificate a response carries
//! is the CA's answer, and "the requester is responsible for ascertaining the differences"
//! under `grantedWithMods` (RFC 9810 Appendix F, `PKIStatus`), so check it before confirming it.
//!
//! Encrypted values ([`CertOrEncCert::EncryptedCert`], a centrally generated private key,
//! a [`Challenge`]) are carried and not opened here; [`crate::cms`] decrypts an
//! enveloped-data.

mod body;
mod error;
mod header;
pub mod lightweight;
mod message;
pub mod oid;
mod status;

pub use body::{
    CAKeyUpdAnnContent, CAKeyUpdContent, CRLSource, CRLStatus, CertOrEncCert, CertRepMessage,
    CertReqTemplateContent, CertResponse, CertStatus, CertifiedKeyPair, Challenge, DHBMParameter,
    ErrorMsgContent, KemBMParameter, KemCiphertextInfo, KemOtherInfo, KeyRecRepContent,
    OOBCertHash, PKIBody, PollRep, PollReq, Rand, RevAnnContent, RevDetails, RevRepContent,
    RootCaKeyUpdateContent,
};
pub use error::CMPError;
pub use header::{InfoTypeAndValue, PKIHeader, Pvno};
pub use message::{PKIMessage, PKIMessageBuilder, PKIMessages, ProtectedPart};
pub use status::{PKIFailureInfo, PKIStatus, PKIStatusInfo};

pub use crate::tsp::PKIFreeText;
