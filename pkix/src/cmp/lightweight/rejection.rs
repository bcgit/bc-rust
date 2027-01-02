//! Refusals, received and made (RFC 9483 Sections 3.6.1 to 3.6.4).

use super::{refused, sole_response};
use crate::asn1::{Int, SequenceOf};
use crate::cmp::body::{CertRepMessage, CertResponse, ErrorMsgContent, PKIBody, RevRepContent};
use crate::cmp::error::CMPError;
use crate::cmp::message::PKIMessage;
use crate::cmp::status::{PKIFailureInfo, PKIStatus, PKIStatusInfo};

/// What a status says of a request.
pub(super) enum Outcome {
    Granted { with_mods: bool },
    Rejected,
    Waiting,
}

/// Reads `status` as the profile allows one: any but these four is an error, and so is a `failInfo`
/// that "MUST be absent if status is "accepted" or "grantedWithMods"".
pub(super) fn outcome(status: &PKIStatusInfo<'_>) -> Result<Outcome, CMPError> {
    let with_mods = match status.status {
        PKIStatus::accepted => false,
        PKIStatus::grantedWithMods => true,
        PKIStatus::rejection => return Ok(Outcome::Rejected),
        PKIStatus::waiting => return Ok(Outcome::Waiting),
        _ => return Err(refused(PKIFailureInfo::badDataFormat, "a status the profile lacks")),
    };
    if status.fail_info.is_some() {
        return Err(refused(PKIFailureInfo::badDataFormat, "failInfo with a positive status"));
    }
    Ok(Outcome::Granted { with_mods })
}

/// The other side's refusal, if `message` is one: the status of an `ip`, `cp`, `kup`, `ccp`, `rp`
/// or `krp` that says `rejection`, or of an error message, which refuses whatever its status says,
/// unless that is `waiting`. The status returned is always `rejection`; its
/// [`text`](PKIStatusInfo::text) and `fail_info` are the other side's.
///
/// **`None` is not a grant**: it is also the answer for `waiting`, and for a body that has no
/// status. Only [`issued_certificate`](super::issued_certificate) and its like say that something
/// was granted. And a refusal is worth what its protection is: [`Transaction::accept`] takes an
/// error message without any, which anyone may have sent
/// ([`PKIMessage::is_protected`]).
///
/// [`Transaction::accept`]: super::Transaction::accept
///
/// # Errors
/// [`CMPError::Validation`] with `badDataFormat` for a response that the profile does not allow, so
/// that nothing can be told from it: not one status, a status other than `accepted`,
/// `grantedWithMods`, `rejection` and `waiting`, or a positive one with a `failInfo`. And
/// [`CMPError::ASN1`] if it does not decode.
pub fn rejection<'a>(message: &PKIMessage<'a>) -> Result<Option<PKIStatusInfo<'a>>, CMPError> {
    let status = match message.body() {
        PKIBody::ip(reply) | PKIBody::cp(reply) | PKIBody::kup(reply) | PKIBody::ccp(reply) => {
            sole_response(reply)?.status
        }
        PKIBody::rp(reply) => {
            let mut statuses = reply.status.iter();
            let (Some(status), None) = (statuses.next(), statuses.next()) else {
                return Err(refused(PKIFailureInfo::badDataFormat, "not one status"));
            };
            status?
        }
        PKIBody::krp(reply) => reply.status.clone(),
        PKIBody::error(error) => {
            let status = error.pki_status_info.clone();
            return Ok(match status.status {
                PKIStatus::waiting => None,
                _ => Some(PKIStatusInfo { status: PKIStatus::rejection, ..status }),
            });
        }
        _ => return Ok(None),
    };
    Ok(match outcome(&status)? {
        Outcome::Rejected => Some(status),
        Outcome::Granted { .. } | Outcome::Waiting => None,
    })
}

/// The status `rejection` for `error`, a failure on this side, with the bit
/// [`CMPError::fail_info`] gives for it, or else `systemFailure`. The bit is encoded into
/// `scratch`. What is written for a person to read,
/// [`with_status_string`](PKIStatusInfo::with_status_string), is the caller's choice: it goes to
/// whoever sent the message, so that it says no more of a failed check than the bit does.
///
/// # Errors
/// [`CMPError::InvalidForCreation`] for a [`CMPError::Validation`] whose `fail_info` has a bit the
/// syntax does not name.
pub fn rejection_status<'a>(
    error: &CMPError,
    scratch: &'a mut [u8; 8],
) -> Result<PKIStatusInfo<'a>, CMPError> {
    let bits = error.fail_info().unwrap_or(PKIFailureInfo::systemFailure);
    Ok(PKIStatusInfo::rejection(PKIFailureInfo::from_bits(bits, scratch)?))
}

/// The body of an error message for `error`, a failure on this side (RFC 9483 Section 3.6.4), with
/// the [`rejection_status`]. It answers a message whose header or protection is refused, and any
/// that is no request for a certificate or a revocation; what is wrong in the body of one of those
/// has an answer of its own, [`RequestRejection`]. An end entity sends no error message (Section
/// 3.6.1).
///
/// # Errors
/// Those of [`rejection_status`].
pub fn error_body<'a>(error: &CMPError, scratch: &'a mut [u8; 8]) -> Result<PKIBody<'a>, CMPError> {
    Ok(PKIBody::error(ErrorMsgContent::new(rejection_status(error, scratch)?)))
}

/// The refusal of a request for what is wrong **in its body**, a policy's refusal included: an error
/// "in the body of an ir, cr, p10cr, kur, or rr message" is reported "in the specific response
/// message, i.e., an ip, cp, kup, or rp with "rejection" status" (RFC 9483 Section 3.6.2). For a
/// fault in the header or the protection, whose sender is then not known, it is [`error_body`].
///
/// It holds what the body, [`body`](Self::body), borrows.
#[derive(Clone, Debug)]
pub struct RequestRejection<'a> {
    answer: Answer,
    response: [CertResponse<'a>; 1],
}

#[derive(Clone, Copy, Debug)]
enum Answer {
    Ip,
    Cp,
    Kup,
    Rp,
    Error,
}

impl<'a> RequestRejection<'a> {
    /// The answer to `request` with `status`, which is one from [`rejection_status`] or
    /// [`PKIStatusInfo::rejection`]: an `ip` to an `ir`, a `cp` to a `cr` and, under the
    /// `certReqId` -1, a `p10cr`, a `kup` to a `kur` and an `rp` to an `rr`. A message of any other
    /// kind is answered with an error message.
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] if `status` is not a `rejection`.
    pub fn new(request: &PKIMessage<'_>, status: PKIStatusInfo<'a>) -> Result<Self, CMPError> {
        if status.status != PKIStatus::rejection {
            return Err(CMPError::InvalidForCreation("the status is not rejection"));
        }
        let (answer, id) = match request.body() {
            PKIBody::ir(_) => (Answer::Ip, 0),
            PKIBody::cr(_) => (Answer::Cp, 0),
            PKIBody::p10cr(_) => (Answer::Cp, -1),
            PKIBody::kur(_) => (Answer::Kup, 0),
            PKIBody::rr(_) => (Answer::Rp, 0),
            _ => (Answer::Error, 0),
        };
        Ok(RequestRejection { answer, response: [CertResponse::rejected(Int::small(id), status)] })
    }

    /// The body to send.
    pub fn body(&self) -> PKIBody<'_> {
        let [CertResponse { status, .. }] = &self.response;
        let reply = || CertRepMessage::new(SequenceOf::from_slice(&self.response));
        match self.answer {
            Answer::Ip => PKIBody::ip(reply()),
            Answer::Cp => PKIBody::cp(reply()),
            Answer::Kup => PKIBody::kup(reply()),
            Answer::Rp => PKIBody::rp(RevRepContent::new(SequenceOf::from_slice(
                core::slice::from_ref(status),
            ))),
            Answer::Error => PKIBody::error(ErrorMsgContent::new(status.clone())),
        }
    }
}
