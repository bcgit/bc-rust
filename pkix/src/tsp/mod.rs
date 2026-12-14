//! The Time-Stamp Protocol (RFC 3161, with RFC 5816's `ESSCertIDv2` update): its messages on
//! [`crate::asn1`], and the time-stamp token on [`crate::cms`]'s signed-data.
//!
//! A requester hashes its data, sends a [`TimeStampReq`], reads the [`TimeStampResp`], checks
//! it against the request with [`TimeStampResp::validate`] and verifies the
//! [`TimeStampToken`] that gives against the TSA's certificate with
//! [`TimeStampToken::verify`]. A token kept for later is read with
//! [`TimeStampToken::from_ber`] and matched to the data with [`TSTInfo::check_imprint`]. A
//! TSA reads the request and answers it with a [`TimeStampTokenBuilder`], which takes a
//! time and a serial number of the TSA's own and signs the token or the whole response;
//! a refusal is [`time_stamp_resp_out`]. Nothing allocates and nothing reads a clock; the transports of
//! RFC 3161 Section 3 are the application's.
//!
//! # Usage Examples
//!
//! Requesting a time-stamp for a SHA-256 digest and verifying the answer with the TSA's
//! ECDSA P-256 key:
//!
//! ```no_run
//! use bouncycastle_digest::sha2::SHA256;
//! use bouncycastle_ec::P256;
//! use bouncycastle_ec::ecdsa::ECDSAPublicKey;
//! use bouncycastle_pkix::asn1::Int;
//! use bouncycastle_pkix::operator::{KeyVerifierProvider, oid::ID_SHA256};
//! use bouncycastle_pkix::tsp::{MessageImprint, TimeStampReq, TimeStampResp};
//! use bouncycastle_pkix::x509::Certificate;
//!
//! # fn send(request: &[u8]) -> Vec<u8> { unimplemented!() }
//! # let (digest, random, tsa_certificate) = ([0u8; 32], [0x40u8; 8], [0u8; 0]);
//! let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest))
//!     .with_nonce(Int::new(&random)?)
//!     .with_cert_req(true);
//! let mut encoded = [0u8; 128];
//! let len = request.encode_out(&mut encoded)?;
//! let answer = send(&encoded[..len]);
//!
//! let response = TimeStampResp::from_ber(&answer, &mut [])?;
//! let token = response.validate(&request)?;
//! let pk: ECDSAPublicKey<P256, SHA256> = Certificate::from_der(&tsa_certificate)?.public_key()?;
//! token.verify(&tsa_certificate, &KeyVerifierProvider::new(&pk))?;
//! let time = &token.tst_info().gen_time;
//! # let _ = time;
//! # Ok::<(), bouncycastle_pkix::tsp::TSPError>(())
//! ```
//!
//! `examples/tsp_round_trip.rs` has both sides.
//!
//! # Memory Usage
//!
//! Nothing allocates. Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `TimeStampToken` | 1200 |
//! | `TSTInfo` | 352 |
//! | `TimeStampResp` | 216 |
//! | `TimeStampReq` | 224 |
//!
//! Verification adds the signed-data's and one decoded `Certificate`;
//! [`TimeStampTokenBuilder`] works in the caller's buffer.
//!
//! # 🚨 Security Considerations 🚨
//!
//! A token that verifies was signed with the key of the certificate given; whether that
//! certificate is a TSA the application trusts, was valid at the time and is not revoked is
//! the application's to decide (RFC 3161 Section 2.2 and Section 4), as is whether the
//! token's policy and hash algorithm are acceptable.
//!
//! [`TimeStampResp::validate`] checks the response against the request and does not verify
//! the signature; [`TimeStampToken::verify`] does that and does not look at the request.
//! Without a nonce in the request, replay is detected only by comparing `genTime` with a
//! local clock, which this module does not have.
//!
//! The signing-certificate attribute (RFC 2634) identifies the certificate by SHA-1, which
//! a TSA that predates RFC 5816 has no alternative to; `verify` accepts it, and
//! [`TimeStampToken::verify_as`] names the one hash to accept.
//!
//! A TSA must give every token a serial number it never repeats and take `genTime` from a
//! trusted source; both come from the caller here.

mod create;
mod error;
mod ess;
mod messages;
pub mod oid;
mod token;

#[cfg(feature = "alloc")]
pub use create::time_stamp_resp;
pub use create::{CertificateHash, SignerDigest, TimeStampTokenBuilder, time_stamp_resp_out};
pub use error::TSPError;
pub use ess::{ESSCertID, ESSCertIDv2, IssuerSerial, SigningCertificate, SigningCertificateV2};
pub use messages::{
    Accuracy, MessageImprint, PKIFailureInfo, PKIFreeText, PKIStatus, PKIStatusInfo, TSTInfo,
    TimeStampReq, TimeStampResp,
};
pub use token::{TimeStampToken, check_tsa_certificate};
