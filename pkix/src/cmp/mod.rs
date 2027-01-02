//! The Certificate Management Protocol (RFC 9810): PKI messages on [`crate::asn1`], their
//! protection by signature, by a MAC from a shared secret or by one from a KEM, and the message bodies, which
//! carry [`crate::crmf`] requests. [`lightweight`] adds the rules of the Lightweight CMP
//! Profile (RFC 9483).
//!
//! A sender fills in a [`PKIHeader`] and a [`PKIBody`] and has a [`PKIMessageBuilder`]
//! protect and write the [`PKIMessage`]. A receiver reads it with [`PKIMessage::from_der`]
//! and checks the protection with `PKIMessage::verify_signed_by_sender` (a signature feature and
//! `alloc`), [`PKIMessage::verify_signature`] or
//! `PKIMessage::verify_mac` (feature `mac`) before using anything in it. Moving the messages is the
//! caller's.
//!
//! # Usage Examples
//!
//! `examples/cmp_enrolment.rs` runs an enrolment between an end entity and a CA. A general
//! message under a shared secret, and its check:
//!
//! ```
//! use bouncycastle_digest::sha2::SHA256;
//! use bouncycastle_pkix::asn1::SequenceOf;
//! use bouncycastle_pkix::cmp::lightweight::Transaction;
//! use bouncycastle_pkix::cmp::{InfoTypeAndValue, PKIBody, PKIMessage, PKIMessageBuilder, Pvno, oid};
//! use bouncycastle_pkix::operator::mac::{PBMAC1Calculator, PasswordMACVerifierProvider};
//! use bouncycastle_pkix::operator::Password;
//! use bouncycastle_pkix::x509::{GeneralName, NameBuilder};
//! use bouncycastle_rng::DefaultRNG;
//!
//! let mut rng = DefaultRNG::default();
//! let secret = Password::new("shared out of band")?;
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
//! let iterations = 10_000;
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
//! ## Protection under a KEM key
//!
//! A key that cannot sign, such as an ML-KEM key, protects its holder's messages by a MAC (RFC 9810
//! Section 5.1.3.4, features `kem` and `mac`). The other side encapsulates to the key, sends the
//! ciphertext and keeps a `KemBasedMacVerifier`; the holder makes a `KemBasedMacKey` from the
//! message the ciphertext came in, with a private key that may be in a device, and protects its
//! messages for the rest of the operation. Who begins is RFC 9810 Appendix E's:
//!
//! - **The client has the KEM key** (Figure 3): it asks for a ciphertext with a
//!   [`kem_ciphertext_request`] in an unprotected `genm`, its certificate in `extraCerts`. The
//!   server, with [`Transaction::accept_kem_request`](lightweight::Transaction::accept_kem_request),
//!   validates the certificate and answers with the ciphertext in an unprotected `genp`, which the
//!   client gives to
//!   [`Transaction::accept_kem_ciphertext`](lightweight::Transaction::accept_kem_ciphertext).
//! - **The server has it, and the client has its certificate** (Figure 4): the client sends the
//!   ciphertext in the general information of its request, and the response is protected with it.
//! - **The server has it, and the client does not know it** (Figure 5): the server finds no
//!   ciphertext, and answers with an unprotected error, `wrongIntegrity`, its certificate in
//!   `extraCerts`. The client validates that and begins a new operation as in Figure 4.
//! - **Both have one**: each makes a ciphertext for the other, and there is a key for each
//!   direction.
//!
//! Figure 4's response, with the two sides' random number generators and headers as above:
//!
//! ```
//! # #[cfg(all(feature = "mlkem", feature = "mac"))] {
//! # use bouncycastle_core::traits::KeyPairGenerator;
//! # use bouncycastle_digest::sha2::SHA256;
//! # use bouncycastle_pkix::asn1::{Null, SequenceOf};
//! # use bouncycastle_pkix::cmp::lightweight::Transaction;
//! # use bouncycastle_pkix::cmp::{PKIBody, PKIMessage, PKIMessageBuilder, Pvno};
//! # use bouncycastle_pkix::x509::{GeneralName, NameBuilder};
//! # use bouncycastle_rng::DefaultRNG;
//! use bouncycastle_pkix::cmp::{
//!     KemBasedMacAlgorithms, KemBasedMacKey, KemBasedMacVerifier, kem_ciphertext_scratch_len,
//! };
//! use bouncycastle_pqc::mlkem::{MLKEM768_CT_LEN, MLKEM768PrivateKey};
//! # let mut rng = DefaultRNG::default();
//! # let (server_pk, server_sk) = MLKEM768PrivateKey::generate(&mut rng)?;
//! # let mut name = [0u8; 8];
//! # let name = GeneralName::DirectoryName(NameBuilder::new(&mut name).finish()?);
//!
//! // The client, which has server_pk from its configuration. With a validated certificate it is
//! // KemBasedMacVerifier::for_certificate.
//! let mut client = Transaction::start(&mut rng)?;
//! let mut scratch = [0u8; kem_ciphertext_scratch_len(MLKEM768_CT_LEN)];
//! let (verifier, ciphertext) = KemBasedMacVerifier::new(
//!     &mut rng, &server_pk, "the RA", client.transaction_id(), &mut scratch,
//! )?;
//! let info = [ciphertext];
//! let header = client.header(Pvno::cmp2021, name.clone(), name.clone()).with_general_info(&info);
//! // .. the client's request goes out with that header, protected by what the client has ..
//! # let mut request = [0u8; 2048];
//! # let len = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null)).encode_out(&mut request)?;
//! # let request = &request[..len];
//! # let mut server = Transaction::start(&mut rng)?;
//!
//! // The server, once it has verified the request.
//! let request = PKIMessage::from_der(request)?;
//! let algorithms = KemBasedMacAlgorithms::new::<SHA256, SHA256>();
//! let mac_key = KemBasedMacKey::from_message(&server_sk, &request, &algorithms)?;
//! # let header = server.header(Pvno::cmp2021, name.clone(), name.clone())
//! #     .with_transaction_id(client.transaction_id())
//! #     .with_recip_nonce(request.header().sender_nonce.as_ref().unwrap().as_bytes());
//! # let body = PKIBody::pkiconf(Null);
//! let mut response = [0u8; 1024];
//! let len = mac_key.protect_out(&PKIMessageBuilder::new(header, body), &mut response)?;
//!
//! // The client.
//! let response = PKIMessage::from_der(&response[..len])?;
//! let verified = verifier.verify(&response)?;
//! assert_eq!(*verified.holder(), "the RA");
//! client.accept(verified.message())?;
//! # }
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
//! | `KemBasedMacKey` | 488 |
//! | `KemBasedMacVerifier`, over ML-KEM for a certificate | 128 |
//! | `PopChallenge` | 80 |
//! | `PopChallenges` | 88 |
//! | `PopAnswer` | 136 |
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
//! until that certificate is validated to a trust anchor, is the `sender`'s, and is authorized for
//! its role. `PKIMessage::verify_signed_by_sender` does the first two with the signature;
//! [`PKIMessage::verify_signature`] does neither. The role is the caller's to check, and
//! `messageTime`.
//!
//! An unprotected message decodes like any other, and the methods that verify
//! refuse it with [`CMPError::NotProtected`]. The verifying
//! method is the caller's statement of the kind of protection it expects; a receiver that
//! accepts both kinds decides from `protectionAlg` which secret or key applies, and a MAC
//! must not be accepted where a signature is required.
//!
//! MAC protection from a password is as strong as the password; see
//! `crate::operator::mac`. The DH-based MAC is carried as a type ([`DHBMParameter`]) and not
//! computed here.
//!
//! A KEM-based MAC that verifies says that the message was protected in this operation by the holder
//! of the private key of the KEM key that the verifying side encapsulated to. **It is worth what that
//! key is worth**: a key is taken from a validated certificate, or known by other means, never from
//! `extraCerts` as it came. It says nothing the other way: anybody can make a ciphertext for a
//! public key, so a ciphertext that decapsulates tells the key's holder nothing about who sent it,
//! and the key it gives protects and does not verify. The `genm` and `genp` that exchange a
//! ciphertext are the unprotected messages that RFC 9483 otherwise has rejected, and are accepted
//! with that content alone. The strength is the least of the KEM's, the KDF's hash's and the MAC's.
//!
//! Replay within and across operations is what the transaction identifier and nonces are
//! for; checking them is [`lightweight::Transaction`]'s. The certificate a response carries
//! is the CA's answer, and "the requester is responsible for ascertaining the differences"
//! under `grantedWithMods` (RFC 9810 Appendix F, `PKIStatus`), so check it before confirming it.
//!
//! A certificate that is encrypted for the key in it ([`CertResponse::accepted_encrypted`]) is a
//! proof of possession only once its hash has come back: the CA does not publish it before, and the
//! client, which opens it with [`lightweight::EncryptedCertificate`], owes the confirmation. The
//! other way for a key that cannot sign is a challenge before anything is issued: `PopChallenge` for
//! the server and `PopChallenges` for the client (feature `mac`). **A client decrypts neither but
//! from a message that verified**: it tells the sender what it found, and `PopChallenges` is told who
//! that is. A centrally generated private
//! key is carried and not opened here; [`crate::cms`] decrypts an enveloped-data.

mod body;
mod encrypted;
mod error;
mod header;
mod kem_ciphertext;
#[cfg(all(feature = "kem", feature = "mac"))]
mod kem_mac;
pub mod lightweight;
mod message;
pub mod oid;
#[cfg(feature = "mac")]
mod pop_challenge;
mod signer;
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
pub use kem_ciphertext::kem_ciphertext_request;
#[cfg(all(feature = "kem", feature = "mac"))]
pub use kem_mac::{
    KemAuthenticatedMessage, KemBasedMacAlgorithms, KemBasedMacKey, KemBasedMacVerifier,
    MAX_KEM_CONTEXT_LEN, MAX_KEM_MAC_KEY_LEN, kem_ciphertext_scratch_len,
};
pub use message::{PKIMessage, PKIMessageBuilder, PKIMessages, ProtectedPart};
#[cfg(feature = "mac")]
pub use pop_challenge::{POP_NUMBER_LEN, PopAnswer, PopChallenge, PopChallenges};
pub use status::{PKIFailureInfo, PKIStatus, PKIStatusInfo};

pub use crate::tsp::PKIFreeText;
