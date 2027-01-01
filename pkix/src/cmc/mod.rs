//! Certificate Management over CMS (RFC 10002): the content of a Full PKI Request and of a
//! Full PKI Response, on [`crate::asn1`], with the certification requests, controls and CMS
//! messages in them.
//!
//! A [`PKIDataBuilder`] makes a request's [`PKIData`] from PKCS #10 and [`crate::crmf`]
//! requests and controls, and a [`PKIResponseBuilder`] the [`PKIResponse`] that answers it;
//! either side reads the other's with `from_ber_with`, and looks up what a control refers to
//! by its number with [`PKIData::find`] and [`PKIData::resolve`]. The encoding goes in a
//! signed-data or authenticated-data of [`crate::cms`], under the content type
//! [`ID_CCT_PKI_DATA`](oid::ID_CCT_PKI_DATA) or
//! [`ID_CCT_PKI_RESPONSE`](oid::ID_CCT_PKI_RESPONSE). [`Control`] lists the types of the
//! controls.
//!
//! # Usage Examples
//!
//! [`PKIDataBuilder`] has a request built and read. A server going over the controls of one,
//! returning what the client is to have back and answering with a status for each control it
//! does not know, and the client reading the answer:
//!
//! ```
//! use bouncycastle_pkix::asn1::{Config, OctetString};
//! use bouncycastle_pkix::cmc::{
//!     BodyPartReference, CMCFailInfo, CMCStatus, CMCStatusInfoV2, Control, DataReturn,
//!     OtherInfoV2, PKIData, PKIResponse, PKIResponseBuilder, RecipientNonce, SenderNonce,
//!     TransactionId,
//! };
//!
//! # use bouncycastle_pkix::asn1::{Int, Null, oid as new_oid};
//! # use bouncycastle_pkix::cmc::PKIDataBuilder;
//! # let (client_nonce, server_nonce) = ([0x5A; 16], [0xA5; 16]);
//! # let mut client = [0u8; 128];
//! # let mut builder = PKIDataBuilder::new(&mut client);
//! # builder.add_control(&TransactionId(Int::new(&[7])?))?;
//! # builder.add_control(&SenderNonce(OctetString::new(&client_nonce)))?;
//! # let unknown = builder.add_other_control(&new_oid!("1.3.6.1.4.1.22554.999.1"), &Null)?;
//! # let received = builder.finish()?;
//! let request = PKIData::from_ber_with(received, &Config::BER)?;
//! let mut scratch = [0u8; 256];
//! let mut response = PKIResponseBuilder::new(&mut scratch);
//! if let Some(transaction_id) = request.control::<TransactionId>()? {
//!     response.add_control(&transaction_id)?;
//! }
//! if let Some(SenderNonce(nonce)) = request.control()? {
//!     response.add_control(&RecipientNonce(nonce))?;
//!     response.add_control(&SenderNonce(OctetString::new(&server_nonce)))?;
//! }
//! for data_return in request.controls::<DataReturn>() {
//!     response.add_control(&data_return?.1)?;
//! }
//!
//! let known = [TransactionId::ATTR_TYPE, SenderNonce::ATTR_TYPE, DataReturn::ATTR_TYPE];
//! for control in request.control_sequence.iter() {
//!     let control = control?;
//!     if !known.contains(&control.attr_type) {
//!         let body_list = [BodyPartReference::BodyPartID(control.body_part_id)];
//!         let status = CMCStatusInfoV2::new(CMCStatus::FAILED, &body_list)
//!             .with_other_info(OtherInfoV2::failInfo(CMCFailInfo::BAD_REQUEST));
//!         response.add_control(&status)?;
//!     }
//! }
//! let answer = response.finish()?;
//!
//! let response = PKIResponse::from_ber_with(answer, &Config::BER)?;
//! let echoed = response.control::<RecipientNonce>()?;
//! assert_eq!(echoed, Some(RecipientNonce(OctetString::new(&client_nonce))));
//! for status in response.controls::<CMCStatusInfoV2>() {
//!     let (_, status) = status?;
//!     assert_eq!(status.cmc_status, CMCStatus::FAILED);
//!     // The client's own number for the control.
//!     let refused = status.body_list.iter().next().transpose()?;
//!     assert_eq!(refused, Some(BodyPartReference::BodyPartID(unknown)));
//! }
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
//! | `CMCStatusInfoV2` | 192 |
//! | `CMCStatusInfo` | 144 |
//! | `EncryptedPOP` | 1488 |
//! | `ModCertTemplate` | 712 |
//! | `GetCRL` | 208 |
//! | `RevokeRequest` | 152 |
//! | `AddExtensions` | 168 |
//! | `CMCPublicationInfo` | 256 |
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
//! No control is processed here, and the types of the proofs of identity and of possession are
//! their syntax: none is made or checked. A server must act on every control it is given: "The
//! final server MUST fail the processing of an entire PKIData if any included control is not
//! recognized" and not marked as processed (RFC 10002 Section 3.2.1.1), and "CAs MUST enforce
//! POP checking before issuing any certificate" (RFC 10004 Section 5). A request under
//! [`ID_ALG_NO_SIGNATURE`](oid::ID_ALG_NO_SIGNATURE) has shown nothing about its key.
//!
//! A [`RaIdentityWitness`], [`LraPopWitness`], [`ControlsProcessed`], [`ModCertTemplate`] or
//! [`AddExtensions`] is acted on only if the signer of the layer it is in is an authorized RA: a
//! CA "MUST verify that the RA is fully identified and authorized to make the assertion or
//! modification it is claiming. If it is not identified or authorized, then any request MUST be
//! rejected" (RFC 10002 Section 10).
//!
//! Compare a proof, or the shared secret of a [`RevokeRequest`], in constant time: the types
//! that hold one have no comparison of their own. `Debug` of a [`RevokeRequest`] does not show
//! the secret, and that of the message it is in shows all its octets.
//!
//! A number refers to what is in one message only: the same number names something else in a
//! message nested in it, and a reference may name nothing. Looking one up reads the numbers of
//! all the parts, so following a list costs its references times the parts, and the sender
//! chooses both: bound the length of a list before following it. A message that repeats a
//! number is read only by [`PKIData::from_ber_allow_any_body_part_id`] and its namesake.

mod body_part;
mod controls;
mod create;
mod error;
mod message;
pub mod oid;
mod proofs;
mod status;

pub use body_part::{BodyPart, BodyPartID, BodyPartList, BodyPartPath, BodyPartReference};
pub use controls::{
    AddExtensions, AuthPublish, BatchRequests, BatchResponses, CMCCertId, CMCPublicationInfo,
    ChangeSubjectName, Control, ControlPlace, ControlsProcessed, DataReturn, GetCRL, GetCert,
    ModCertTemplate, PublishTrustAnchors, QueryPending, RaIdentityWitness, RecipientNonce, RegInfo,
    ResponseBody, ResponseInfo, RevokeRequest, SenderNonce, TransactionId,
};
pub use create::{PKIDataBuilder, PKIResponseBuilder};
pub use error::CMCError;
pub use message::{
    CMCUnsignedData, OtherMsg, OtherRequest, PKIData, PKIResponse, TaggedAttribute,
    TaggedCertificationRequest, TaggedContentInfo, TaggedRequest,
};
pub use proofs::{
    DecryptedPOP, EncryptedPOP, Identification, IdentityProof, IdentityProofV2, LraPopWitness,
    PopLinkRandom, PopLinkWitness, PopLinkWitnessV2,
};
pub use status::{
    CMCFailInfo, CMCStatus, CMCStatusInfo, CMCStatusInfoV2, ExtendedFailInfo, OtherInfo,
    OtherInfoV2, PendInfo,
};
