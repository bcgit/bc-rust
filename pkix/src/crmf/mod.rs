//! The Certificate Request Message Format (RFC 4211, with RFC 9045's algorithm update and
//! the registration controls RFC 9810 adds): the request a certificate management protocol
//! carries, on [`crate::asn1`], with its proof of possession.
//!
//! A requester fills in a [`CertTemplate`], adds controls from a [`ControlsBuilder`] and
//! registration information from a [`RegInfoBuilder`], and has a [`CertReqMsgBuilder`] write the
//! [`CertReqMsg`] with the proof that fits the key: a signature for a signing key, in one of the
//! three forms of RFC 4211 Section 4.1, or one of the [`POPOPrivKey`] forms given whole. A CA or RA
//! reads the message with [`CertReqMsg::from_der`] and checks a signature proof with
//! [`CertReqMsg::verify_pop_signature`]. An ECDH key's possession is shown to a CA or an RA with an
//! ECDH certificate by `CertReqMsgBuilder::ecdh_pop` (features `ecdh` and `mac`). The protocol
//! around the request is what authenticates the requester.
//!
//! # Usage Examples
//!
//! [`CertReqMsgBuilder`] has a request for an ECDSA key, signed and verified. A request
//! with no subject of its own, authenticated by a shared secret:
//!
//! ```
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_digest::sha2::SHA256;
//! use bouncycastle_ec::P256;
//! use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
//! use bouncycastle_pkix::asn1::Int;
//! use bouncycastle_pkix::crmf::{CertReqMsg, CertReqMsgBuilder, CertTemplate, ControlsBuilder};
//! use bouncycastle_pkix::operator::mac::{PBMAC1Calculator, PasswordMACVerifierProvider};
//! use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider, Password};
//! use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
//! use bouncycastle_rng::DefaultRNG;
//!
//! let mut rng = DefaultRNG::default();
//! let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
//! let secret = Password::new("shared out of band")?;
//! let salt = [0x5A; 16]; // drawn from an RNG
//!
//! let mut spki_scratch = [0u8; 128];
//! let template = CertTemplate::new().with_public_key(pk.to_spki(&mut spki_scratch)?);
//! let mut controls_scratch = [0u8; 64];
//! let controls = ControlsBuilder::new(&mut controls_scratch).with_reg_token("ticket 42").finish()?;
//! let mut mac_scratch = [0u8; 128];
//! let iterations = 10_000;
//! let mac = PBMAC1Calculator::<SHA256>::new(&secret, &salt, iterations, &mut mac_scratch)?;
//!
//! let mut der = [0u8; 1024];
//! let len = CertReqMsgBuilder::new(Int::new(&[0])?, template)
//!     .with_controls(controls)
//!     .sign_with_public_key_mac_out(mac, KeySigner::new(&sk, &mut rng)?, &mut der)?;
//!
//! // The CA, which finds the secret by the token.
//! let request = CertReqMsg::from_der(&der[..len])?;
//! let controls = request.cert_request().controls.as_ref().unwrap();
//! assert_eq!(controls.reg_token()?.unwrap().as_str(), "ticket 42");
//! request.verify_pop_signature_with_mac(
//!     &KeyVerifierProvider::new(&pk),
//!     &PasswordMACVerifierProvider::new(&secret),
//! )?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Memory Usage
//!
//! Nothing allocates unless a `Vec`-returning method is called. Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `CertReqMsg` | 1192 |
//! | `CertTemplate` | 544 |
//! | `ProofOfPossession` | 456 |
//! | `Controls` | 80 |
//! | `RegInfo` | 80 |
//!
//! A message is decoded in place and borrows from its encoding; a builder holds the request
//! and encodes into the caller's buffer, which for a signed request also needs the signer's
//! [`max_signature_value_len`](crate::operator::ContentSigner::max_signature_value_len) of
//! working space.
//!
//! # 🚨 Security Considerations 🚨
//!
//! A proof of possession shows that the requester holds the private key. It does not show
//! who the requester is: that is the enclosing protocol's protection, a `publicKeyMAC`'s
//! shared secret, or the CA's check of a `sender`, a token or an authenticator, none of
//! which [`CertReqMsg::verify_pop_signature`] makes.
//!
//! The verifier a proof is checked with must hold the public key of the template, which is
//! the caller's to arrange: a provider over another key proves possession of that key.
//!
//! "With the exception of the publicKey field, the CA/RA is permitted to alter any requested
//! field" (RFC 4211 Section 5), so a requester checks the certificate it is given. A
//! template's fields are requests and nothing in this module holds a CA to them or checks
//! that a request leaves out the fields RFC 4211 says must be omitted.
//!
//! `raVerified` is an RA's statement that it has checked possession; a CA accepts it only
//! from an RA it trusts to have done so (RFC 9810 Section 5.2.8.1: "An end entity MUST NOT
//! use raVerified").
//!
//! The encrypted-key forms ([`EncryptedKey`], [`POPOPrivKey::EncryptedKey`]) are carried and
//! not opened here; [`crate::cms`] decrypts an enveloped-data.

mod controls;
mod create;
mod error;
mod messages;
pub mod oid;
mod pop;
mod reg_info;

pub use controls::{
    CertId, Controls, ControlsBuilder, EncKeyIdentifier, EncKeyWithID, EncryptedKey,
    EncryptedValue, PKIArchiveOptions, PKIPublicationInfo, PublicationAction, PublicationMethod,
    SinglePubInfo,
};
pub use create::CertReqMsgBuilder;
pub use error::CRMFError;
pub use messages::{
    AttributeTypeAndValue, CertReqMessages, CertReqMsg, CertRequest, CertTemplate, OptionalValidity,
};
pub use pop::{
    AuthInfo, PKMACValue, POPOPrivKey, POPOSigningKey, POPOSigningKeyInput, ProofOfPossession,
    SubsequentMessage,
};
pub use reg_info::{RegInfo, RegInfoBuilder};
