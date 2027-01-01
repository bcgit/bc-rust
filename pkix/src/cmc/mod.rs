//! Certificate Management over CMS (RFC 10002): the content of a Full PKI Request and of a
//! Full PKI Response, on [`crate::asn1`], with the certification requests, controls and CMS
//! messages in them.
//!
//! A [`PKIDataBuilder`] makes a request's [`PKIData`] from PKCS #10 and [`crate::crmf`]
//! requests and controls, and a [`PKIResponseBuilder`] the [`PKIResponse`] that answers it;
//! either side reads the other's with `from_ber_with`, and looks up what a control refers to
//! by its number with [`PKIData::find`]. The encoding goes in a signed-data or
//! authenticated-data of [`crate::cms`], under the content type
//! [`ID_CCT_PKI_DATA`](oid::ID_CCT_PKI_DATA) or
//! [`ID_CCT_PKI_RESPONSE`](oid::ID_CCT_PKI_RESPONSE). The values of the controls are the
//! caller's to decode, as the types RFC 10002 gives them; [`oid`] has the identifiers.
//!
//! # Usage Examples
//!
//! [`PKIDataBuilder`] has a request built and read. A CA answering one with a status for
//! every certification request in it, under the numbers the client gave them:
//!
//! ```
//! use bouncycastle_pkix::asn1::{Asn1, Config, Null, OctetString, SequenceOf, oid as new_oid};
//! use bouncycastle_pkix::cmc::{
//!     BodyPartReference, PKIData, PKIDataBuilder, PKIResponse, PKIResponseBuilder, oid,
//! };
//!
//! /// `CMCStatusInfoV2` (RFC 10002 Section 6.1.1), without its optional fields.
//! #[derive(Asn1)]
//! struct Status<'a> {
//!     status: u8,
//!     body_list: SequenceOf<'a, BodyPartReference<'a>>,
//! }
//!
//! # let mut client = [0u8; 128];
//! # let mut builder = PKIDataBuilder::new(&mut client);
//! # builder.add_control(&oid::ID_CMC_SENDER_NONCE, &OctetString::new(&[0x5A; 16]))?;
//! # builder.add_other_request(&new_oid!("1.3.6.1.4.1.22554.999.2"), &Null)?;
//! # let received = builder.finish()?;
//! let request = PKIData::from_ber_with(received, &Config::BER)?;
//! let mut scratch = [0u8; 256];
//! let mut response = PKIResponseBuilder::new(&mut scratch);
//! for certification_request in request.req_sequence.value.iter() {
//!     let body_list = [BodyPartReference::BodyPartID(certification_request?.body_part_id()?)];
//!     let success = Status { status: 0, body_list: SequenceOf::from_slice(&body_list) };
//!     response.add_control(&oid::ID_CMC_STATUS_INFO_V2, &success)?;
//! }
//! let der = response.finish()?;
//! assert_eq!(PKIResponse::from_der(der)?.control_sequence.len(), 1);
//! # Ok::<(), bouncycastle_pkix::cmc::CMCError>(())
//! ```
//!
//! # Memory Usage
//!
//! Nothing allocates unless a `Vec`-returning method or a `_vec_backed` constructor is called.
//! Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `PKIData` | 336 |
//! | `PKIResponse` | 240 |
//! | `TaggedRequest` | 1192 |
//! | `TaggedAttribute` | 104 |
//! | `TaggedContentInfo` | 96 |
//! | `OtherMsg` | 96 |
//! | `BodyPart` | 1192 |
//! | `PKIDataBuilder` | 56 |
//!
//! A message is decoded in place and borrows from its encoding. Checking that no two parts
//! have one number takes 8 kB of stack where the numbers in a sequence do not ascend. A
//! builder's scratch space holds the whole message.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Nothing here is authenticated: these are the contents of a CMS message, and nothing in
//! them is to be relied on before the signature or MAC around them has verified. What is in a
//! [`CMCUnsignedData`] is covered by neither.
//!
//! No proof of identity or of possession is checked here, and no control is processed. A
//! server must act on every control it is given: "The final server MUST fail the processing of
//! an entire PKIData if any included control is not recognized" and not marked as processed
//! (RFC 10002 Section 3.2.1.1), and "CAs MUST enforce POP checking before issuing any
//! certificate" (RFC 10004 Section 5). A request under
//! [`ID_ALG_NO_SIGNATURE`](oid::ID_ALG_NO_SIGNATURE) has shown nothing about its key.
//!
//! A number refers to what is in one message only: the same number names something else in a
//! message nested in it, and a reference may name nothing. A message that repeats a number is
//! read only by [`PKIData::from_ber_allow_any_body_part_id`] and its namesake.

mod body_part;
mod create;
mod error;
mod message;
pub mod oid;

pub use body_part::{BodyPart, BodyPartID, BodyPartPath, BodyPartReference};
pub use create::{PKIDataBuilder, PKIResponseBuilder};
pub use error::CMCError;
pub use message::{
    CMCUnsignedData, OtherMsg, OtherRequest, PKIData, PKIResponse, TaggedAttribute,
    TaggedCertificationRequest, TaggedContentInfo, TaggedRequest,
};
