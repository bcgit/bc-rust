//! The Lightweight CMP Profile (RFC 9483) over [`crate::cmp`]: the header fields of a PKI
//! management operation, the generic validation of a received message, and the contents of
//! the enrolment exchange. Nothing here does I/O: a [`Transaction`] holds the identifier
//! and nonces of one operation, and the caller moves the messages. Revocation, the support
//! messages, central key generation and an RA's forwarding have their body types in
//! [`crate::cmp`] and no checks of their own here; of delayed delivery there is the nonce
//! the final response answers ([`Transaction::renew_nonce_for_poll`]).
//!
//! A received message is checked in two steps, both the caller's to make: its protection,
//! with `PKIMessage::verify_signed_by_sender`, which has the sender's certificate and its path
//! in it, or with `PKIMessage::verify_mac`, and then the profile's rules, with
//! [`Transaction::accept`]. What the profile leaves to local policy is not checked here: that the
//! sender is authorized for the operation, and `messageTime`.

use bouncycastle_core::traits::{RNG, RNGExt};

use crate::asn1::{Any, Config, Int, Null, OctetString, SequenceOf};
use crate::cmp::body::{CertOrEncCert, CertRepMessage, CertResponse, CertifiedKeyPair, PKIBody};
use crate::cmp::error::CMPError;
use crate::cmp::header::{InfoTypeAndValue, PKIHeader, Pvno};
use crate::cmp::message::PKIMessage;
use crate::cmp::oid::{ID_IT_IMPLICIT_CONFIRM, ID_IT_KEM_CIPHERTEXT_INFO};
use crate::cmp::signer::subject_key_identifier;
use crate::cmp::status::{PKIFailureInfo, PKIStatus};
use crate::crmf::{CertReqMsg, EncryptedKey};
use crate::x509::{Certificate, GeneralName};

#[cfg(feature = "digest")]
mod confirmation;
mod encrypted_certificate;
mod rejection;
mod stored;

#[cfg(feature = "digest")]
pub use confirmation::{CertHash, cert_hash, cert_status};
pub use encrypted_certificate::{EncryptedCertificate, encrypted_certificate};
use rejection::{Outcome, outcome};
pub use rejection::{RequestRejection, error_body, rejection, rejection_status};

/// The length of a transaction identifier and of a nonce made here: "128 bits of random
/// data" (RFC 9483 Section 3.1).
pub const NONCE_LEN: usize = 16;

/// The longest transaction identifier or nonce accepted from the other side.
pub const MAX_PEER_VALUE_LEN: usize = 64;

/// An identifier or nonce the other side chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::cmp) struct PeerValue {
    bytes: [u8; MAX_PEER_VALUE_LEN],
    len: usize,
}

impl PeerValue {
    pub(in crate::cmp) fn new(value: &[u8]) -> Option<Self> {
        let mut bytes = [0u8; MAX_PEER_VALUE_LEN];
        bytes.get_mut(..value.len())?.copy_from_slice(value);
        Some(PeerValue { bytes, len: value.len() })
    }

    pub(in crate::cmp) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

const fn refused(fail_info: u32, what: &'static str) -> CMPError {
    CMPError::Validation { fail_info, what }
}

/// The checks of RFC 9483 Section 3.5 that every received message gets, and the sender's nonce if
/// they pass.
fn check_header(message: &PKIMessage<'_>) -> Result<PeerValue, CMPError> {
    let nonce = check_header_fields(message)?;
    // "Messages without protection MUST be rejected except for error messages as described
    // in Section 3.6.4.", whose status "MUST have the value "rejection"". A response with
    // status "waiting" is Section 4.4's, which has "protection REQUIRED".
    let negative = matches!(message.body(), PKIBody::error(_)) && !delays(message.body());
    if !message.is_protected() && !negative {
        return Err(refused(PKIFailureInfo::badMessageCheck, "no protection"));
    }
    Ok(nonce)
}

/// [`check_header`], less whether the message is protected.
fn check_header_fields(message: &PKIMessage<'_>) -> Result<PeerValue, CMPError> {
    let header = message.header();
    // "The pvno MUST be cmp2000(2) or cmp2021(3). (failInfo bit: unsupportedVersion)"
    if header.pvno < Pvno::cmp2000 {
        return Err(refused(PKIFailureInfo::unsupportedVersion, "the pvno is cmp1999"));
    }
    // "The transactionID MUST be present. (failInfo bit: badDataFormat)"
    if header.transaction_id.is_none() {
        return Err(refused(PKIFailureInfo::badDataFormat, "no transactionID"));
    }
    // "The senderNonce MUST be present and MUST contain at least 128 bits of data.
    // (failInfo bit: badSenderNonce)"
    let nonce = header.sender_nonce.as_ref().map(OctetString::as_bytes).unwrap_or_default();
    if nonce.len() < NONCE_LEN {
        return Err(refused(PKIFailureInfo::badSenderNonce, "no senderNonce of 128 bits"));
    }
    PeerValue::new(nonce)
        .ok_or(refused(PKIFailureInfo::badSenderNonce, "the senderNonce is too long"))
}

/// The one entry of the unprotected `genm` or `genp` of a KEM ciphertext exchange: anything else
/// in one would be taken from whoever sent it.
fn unprotected_entry<'a>(
    message: &PKIMessage<'a>,
    body: &SequenceOf<'a, InfoTypeAndValue<'a>>,
) -> Result<InfoTypeAndValue<'a>, CMPError> {
    if message.is_protected() {
        return Err(refused(PKIFailureInfo::badRequest, "protected, and to be verified"));
    }
    let mut entries = body.iter();
    if let (Some(entry), None) = (entries.next().transpose()?, entries.next())
        && entry.info_type == ID_IT_KEM_CIPHERTEXT_INFO
    {
        return Ok(entry);
    }
    Err(refused(PKIFailureInfo::badMessageCheck, "no protection, and not for a KEM ciphertext"))
}

/// Whether `body` says the response is not there yet (Section 4.4): a status of `waiting`
/// in an error message or in a response to a certificate request, or a `pollRep`.
fn delays(body: &PKIBody<'_>) -> bool {
    match body {
        PKIBody::pollRep(_) => true,
        PKIBody::error(error) => error.pki_status_info.status == PKIStatus::waiting,
        PKIBody::ip(reply) | PKIBody::cp(reply) | PKIBody::kup(reply) => reply
            .response
            .iter()
            .any(|response| response.is_ok_and(|r| r.status.status == PKIStatus::waiting)),
        _ => false,
    }
}

/// The identifier and nonces of one PKI management operation (RFC 9483 Section 3.1), on
/// either side of it.
///
/// The side that starts the operation makes one with [`start`](Self::start); the side that
/// answers makes one from the first request with [`accept_request`](Self::accept_request).
/// Each then takes the header of its next message from [`header`](Self::header) and gives
/// each message it receives, once its protection has verified, to
/// [`accept`](Self::accept). One that has to outlast the program has a
/// [stored form](Self#storing-an-operation).
#[derive(Clone, Debug)]
pub struct Transaction {
    transaction_id: PeerValue,
    sender_nonce: [u8; NONCE_LEN],
    /// The `senderNonce` of the message last accepted, which the next header returns.
    peer_nonce: Option<PeerValue>,
    /// The `senderNonce` of a request whose response was delayed, which the final response
    /// returns (RFC 9483 Section 4.4).
    delayed_nonce: Option<[u8; NONCE_LEN]>,
}

impl Transaction {
    fn fresh(rng: &mut dyn RNG) -> Result<[u8; NONCE_LEN], CMPError> {
        rng.next_array().map_err(CMPError::RNG)
    }

    /// A new operation: a transaction identifier and a first nonce, each 128 bits from
    /// `rng`.
    ///
    /// # Errors
    /// [`CMPError::RNG`] if `rng` fails.
    pub fn start(rng: &mut dyn RNG) -> Result<Self, CMPError> {
        let mut bytes = [0u8; MAX_PEER_VALUE_LEN];
        let (id, _) = bytes.split_at_mut(NONCE_LEN);
        id.copy_from_slice(&Self::fresh(rng)?);
        let transaction_id = PeerValue { bytes, len: NONCE_LEN };
        Ok(Transaction {
            transaction_id,
            sender_nonce: Self::fresh(rng)?,
            peer_nonce: None,
            delayed_nonce: None,
        })
    }

    /// The operation that `request` starts, for the side that answers it: checks the
    /// request as [`accept`](Self::accept) does, less the `recipNonce`, which a first
    /// message has none to match, and draws this side's first nonce from `rng`. A request
    /// is protected: the error message that may go without is an answer, and starts
    /// nothing. Whether the transaction identifier is already in use is the caller's to
    /// know.
    ///
    /// # Errors
    /// [`CMPError::Validation`] for a rule of RFC 9483 Section 3.5 the request breaks, or
    /// a transaction identifier longer than [`MAX_PEER_VALUE_LEN`], and [`CMPError::RNG`]
    /// if `rng` fails.
    pub fn accept_request(request: &PKIMessage<'_>, rng: &mut dyn RNG) -> Result<Self, CMPError> {
        let peer_nonce = check_header(request)?;
        if !request.is_protected() {
            return Err(refused(PKIFailureInfo::badMessageCheck, "no protection"));
        }
        Self::answering(request, peer_nonce, rng)
    }

    /// The operation that `request`, an unprotected `genm`, starts by asking for a KEM ciphertext
    /// and for nothing else: the first message of RFC 9810 Appendix E, Figure 3, which the sender
    /// cannot protect before it has the ciphertext. It is otherwise checked as
    /// [`accept_request`](Self::accept_request) checks one.
    ///
    /// **Nobody is authenticated by it.** The answer is a ciphertext for the key of a certificate
    /// that the recipient has validated, and whatever comes next in the operation goes to
    /// [`accept`](Self::accept), which takes no unprotected request. This profile has no such
    /// message (RFC 9483 Section 3.5 rejects one): a server that serves no KEM keys does not call
    /// this. The general information of the header is not looked at, and is as unauthenticated as
    /// the rest.
    ///
    /// # Errors
    /// Those of [`accept_request`](Self::accept_request), with `badMessageCheck` for an
    /// unprotected message of any other kind, and `badRequest` for a protected one, which is to be
    /// verified and given to that method.
    pub fn accept_kem_request(
        request: &PKIMessage<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Self, CMPError> {
        let peer_nonce = check_header_fields(request)?;
        let PKIBody::genm(body) = request.body() else {
            return Err(refused(PKIFailureInfo::badMessageCheck, "not a genm"));
        };
        if unprotected_entry(request, body)?.info_value.is_some() {
            return Err(refused(PKIFailureInfo::badRequest, "a ciphertext and not a request"));
        }
        Self::answering(request, peer_nonce, rng)
    }

    fn answering(
        request: &PKIMessage<'_>,
        peer_nonce: PeerValue,
        rng: &mut dyn RNG,
    ) -> Result<Self, CMPError> {
        let id = request.header().transaction_id.as_ref().map(OctetString::as_bytes);
        let transaction_id = PeerValue::new(id.unwrap_or_default())
            .ok_or(refused(PKIFailureInfo::badDataFormat, "the transactionID is too long"))?;
        Ok(Transaction {
            transaction_id,
            sender_nonce: Self::fresh(rng)?,
            peer_nonce: Some(peer_nonce),
            delayed_nonce: None,
        })
    }

    /// The transaction identifier.
    pub fn transaction_id(&self) -> &[u8] {
        self.transaction_id.as_bytes()
    }

    /// The header of this side's next message: `transactionID`, this side's `senderNonce`,
    /// and as `recipNonce` the `senderNonce` of the message last accepted, absent in the
    /// first message of the operation. `sender` is the subject of the protection
    /// certificate, or for MAC-based protection a name that identifies the shared secret,
    /// which also goes in `senderKID`; `recipient` is the name of the intended recipient,
    /// or an empty directory name.
    pub fn header<'a>(
        &'a self,
        pvno: Pvno,
        sender: GeneralName<'a>,
        recipient: GeneralName<'a>,
    ) -> PKIHeader<'a> {
        let header = PKIHeader::new(pvno, sender, recipient)
            .with_transaction_id(self.transaction_id.as_bytes())
            .with_sender_nonce(&self.sender_nonce);
        match &self.peer_nonce {
            Some(nonce) => header.with_recip_nonce(nonce.as_bytes()),
            None => header,
        }
    }

    /// The [`header`](Self::header) of this side's next message, for one that the key of
    /// `certificate` is to sign: the sender is the certificate's subject, and `senderKID` its
    /// subject key identifier, if it has one (RFC 9483 Section 3.1). The certificate also goes
    /// first in `extraCerts`, which is the
    /// [`PKIMessageBuilder`](crate::cmp::PKIMessageBuilder)'s.
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] if the certificate has no subject, or one of spaces, and
    /// [`CMPError::ASN1`] if its extension does not decode.
    pub fn header_for_certificate<'a>(
        &'a self,
        pvno: Pvno,
        certificate: &Certificate<'a>,
        recipient: GeneralName<'a>,
    ) -> Result<PKIHeader<'a>, CMPError> {
        let subject = certificate.subject();
        if !subject.matches_non_empty(subject) {
            return Err(CMPError::InvalidForCreation("the sender's certificate has no subject"));
        }
        let mut header = self.header(pvno, GeneralName::DirectoryName(subject.clone()), recipient);
        header.sender_kid = subject_key_identifier(certificate)?;
        Ok(header)
    }

    /// Checks a message received in this operation against RFC 9483 Section 3.5, after its
    /// protection has verified: the version, that the transaction identifier is this
    /// operation's, the sender's nonce, that `recipNonce` is the `senderNonce` of this
    /// side's last message or, for a message that does not delay the response again, of the
    /// request kept by [`renew_nonce_for_poll`](Self::renew_nonce_for_poll), and that the
    /// message is protected unless it is an error message that reports a failure. Its
    /// `senderNonce` is kept for the next header. A message that is refused changes
    /// nothing, and nor does an error message without protection, which anyone may have
    /// sent.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with the failure bit the profile names.
    pub fn accept(&mut self, message: &PKIMessage<'_>) -> Result<(), CMPError> {
        let peer_nonce = check_header(message)?;
        let header = message.header();
        self.check_transaction_id(message)?;
        // "The recipNonce MUST be present and MUST equal the senderNonce of the previous
        // message ... (failInfo bit: badRecipientNonce)"
        // "... or equal the senderNonce of the most recent request message for which the
        // response was delayed, in case of delayed delivery as specified in Section 4.4."
        // That nonce is for "checking the recipNonce of the final response": a message
        // that delays again answers the poll before it.
        let recip_nonce = header.recip_nonce.as_ref().map(OctetString::as_bytes);
        let delayed = self.delayed_nonce.as_ref().map(|nonce| &nonce[..]);
        let delays = delays(message.body());
        let answers_last = recip_nonce == Some(&self.sender_nonce[..]);
        let answers_delayed = !delays && recip_nonce.is_some() && recip_nonce == delayed;
        if !answers_last && !answers_delayed {
            return Err(refused(PKIFailureInfo::badRecipientNonce, "the recipNonce is another"));
        }
        if !message.is_protected() {
            return Ok(());
        }
        // The final response has come, under either nonce.
        if !delays {
            self.delayed_nonce = None;
        }
        self.peer_nonce = Some(peer_nonce);
        Ok(())
    }

    /// Checks the unprotected `genp` that answers this side's first message with a KEM ciphertext
    /// and nothing else (RFC 9810 Appendix E, Figure 3, step 5), and keeps its `senderNonce` for
    /// the next header, which wants a [fresh nonce](Self::renew_nonce) of this side's. The key for
    /// the messages that follow is then made from the same `genp`.
    ///
    /// **Nobody is authenticated by it**: anyone can have made the ciphertext. If it was not the
    /// recipient, the messages protected after it do not verify there. Where this side can verify
    /// the other, having given it a ciphertext itself, that `genp` is protected, and is to be
    /// verified and given to [`accept`](Self::accept). The general information of the header is not
    /// looked at, and is as unauthenticated as the rest.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with the failure bit, as [`accept`](Self::accept) has them;
    /// `badMessageCheck` for an unprotected message of any other kind, and `badRequest` for a
    /// protected one and for one that comes after a message has been accepted.
    pub fn accept_kem_ciphertext(&mut self, message: &PKIMessage<'_>) -> Result<(), CMPError> {
        let peer_nonce = check_header_fields(message)?;
        if self.peer_nonce.is_some() {
            return Err(refused(PKIFailureInfo::badRequest, "not the first answer"));
        }
        let PKIBody::genp(body) = message.body() else {
            return Err(refused(PKIFailureInfo::badMessageCheck, "not a genp"));
        };
        if unprotected_entry(message, body)?.info_value.is_none() {
            return Err(refused(PKIFailureInfo::badDataFormat, "no KEM ciphertext"));
        }
        self.check_transaction_id(message)?;
        let recip_nonce = message.header().recip_nonce.as_ref().map(OctetString::as_bytes);
        if recip_nonce != Some(&self.sender_nonce[..]) {
            return Err(refused(PKIFailureInfo::badRecipientNonce, "the recipNonce is another"));
        }
        self.peer_nonce = Some(peer_nonce);
        Ok(())
    }

    fn check_transaction_id(&self, message: &PKIMessage<'_>) -> Result<(), CMPError> {
        let id = message.header().transaction_id.as_ref().map(OctetString::as_bytes);
        if id != Some(self.transaction_id.as_bytes()) {
            return Err(refused(PKIFailureInfo::badRequest, "another transactionID"));
        }
        Ok(())
    }

    /// Draws a fresh `senderNonce` for this side's next message, after the answer to the
    /// last one has been accepted.
    ///
    /// # Errors
    /// [`CMPError::RNG`] if `rng` fails.
    pub fn renew_nonce(&mut self, rng: &mut dyn RNG) -> Result<(), CMPError> {
        self.sender_nonce = Self::fresh(rng)?;
        Ok(())
    }

    /// As [`renew_nonce`](Self::renew_nonce) for a `pollReq`, after a response said
    /// `waiting`: the `senderNonce` of the delayed request is kept, "because this value
    /// will be needed for checking the recipNonce of the final response to be received
    /// after polling" (RFC 9483 Section 4.4), and through further polls until that
    /// response is accepted.
    ///
    /// # Errors
    /// [`CMPError::RNG`] if `rng` fails.
    pub fn renew_nonce_for_poll(&mut self, rng: &mut dyn RNG) -> Result<(), CMPError> {
        let fresh = Self::fresh(rng)?;
        self.delayed_nonce.get_or_insert(self.sender_nonce);
        self.sender_nonce = fresh;
        Ok(())
    }
}

/// The DER of `NULL`.
const NULL: [u8; 2] = [0x05, 0x00];

/// The `implicitConfirm` general information (RFC 9483 Section 3.1), whose value "MUST be
/// NULL": in a request it asks that the `certConf` message be left out, in a response it
/// grants that.
pub fn implicit_confirm() -> InfoTypeAndValue<'static> {
    // The two octets are a NULL, so the value is always there.
    InfoTypeAndValue { info_type: ID_IT_IMPLICIT_CONFIRM, info_value: Any::from_der(&NULL).ok() }
}

/// Whether `message` carries `implicitConfirm` in its general information.
///
/// # Errors
/// [`CMPError::Validation`] with `badDataFormat` if it is there with a value that is not
/// NULL, and [`CMPError::ASN1`] if the general information does not decode.
pub fn has_implicit_confirm(message: &PKIMessage<'_>) -> Result<bool, CMPError> {
    match message.header().general_info(&ID_IT_IMPLICIT_CONFIRM)? {
        None => Ok(false),
        Some(Some(value)) if value.decode_as::<Null>(&Config::BER).is_ok() => Ok(true),
        Some(_) => Err(refused(PKIFailureInfo::badDataFormat, "implicitConfirm is not NULL")),
    }
}

/// The one request of an `ir`, `cr` or `kur` message (RFC 9483 Sections 4.1.1 to 4.1.3):
/// the body "MUST contain a sequence of one CertReqMsg" whose `certReqId` "MUST be 0", and
/// the template's subject is required. Its proof of possession is the caller's to check,
/// with [`CertReqMsg::verify_pop_signature`].
///
/// # Errors
/// [`CMPError::Validation`] with `badRequest` for another body, `badDataFormat` for a
/// count other than one, and `badCertTemplate` for the identifier or a missing subject;
/// [`CMPError::ASN1`] if the request does not decode.
pub fn single_request<'a>(message: &PKIMessage<'a>) -> Result<CertReqMsg<'a>, CMPError> {
    let (PKIBody::ir(requests) | PKIBody::cr(requests) | PKIBody::kur(requests)) = message.body()
    else {
        return Err(refused(PKIFailureInfo::badRequest, "not a certificate request"));
    };
    let mut requests = requests.iter();
    let (Some(request), None) = (requests.next(), requests.next()) else {
        return Err(refused(PKIFailureInfo::badDataFormat, "not one CertReqMsg"));
    };
    let request = request?;
    if request.cert_request().cert_req_id.as_bytes() != [0] {
        return Err(refused(PKIFailureInfo::badCertTemplate, "the certReqId is not 0"));
    }
    if request.cert_template().subject.is_none() {
        return Err(refused(PKIFailureInfo::badCertTemplate, "no subject in the template"));
    }
    Ok(request)
}

/// The request an enrolment starts with, which decides the response it may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum EnrolmentRequest {
    /// An initialization request, answered by `ip` (RFC 9483 Section 4.1.1).
    ir,
    /// A certification request, answered by `cp` (Section 4.1.2).
    cr,
    /// A key update request, answered by `kup` (Section 4.1.3).
    kur,
    /// A PKCS #10 request, answered by `cp` with "The certReqId in the cp message MUST be
    /// -1" (Section 4.1.4).
    p10cr,
}

/// What a positive `ip`, `cp` or `kup` message carries.
#[derive(Clone, Debug)]
pub struct IssuedCertificate<'a> {
    /// "The newly enrolled X.509 certificate."
    pub certificate: Certificate<'a>,
    /// "The encrypted private key in an EnvelopedData structure ... in case the private key
    /// was generated centrally."
    pub private_key: Option<EncryptedKey<'a>>,
    /// The response's `certReqId`, which the confirmation repeats.
    pub cert_req_id: Int<'a>,
    /// Whether the certificate was granted as asked, or `grantedWithMods`: "the requester
    /// is responsible for ascertaining the differences".
    pub with_mods: bool,
    /// Whether the response carries `implicitConfirm`. It grants what the request asked
    /// for: in answer to a request without it, a `certConf` is still owed.
    pub implicit_confirm: bool,
}

/// The one `CertResponse` of a response to a request for a certificate.
fn sole_response<'a>(reply: &CertRepMessage<'a>) -> Result<CertResponse<'a>, CMPError> {
    let mut responses = reply.response.iter();
    let (Some(response), None) = (responses.next(), responses.next()) else {
        return Err(refused(PKIFailureInfo::badDataFormat, "not one CertResponse"));
    };
    Ok(response?)
}

/// What a positive response to a request for a certificate has.
struct Granted<'a> {
    pair: CertifiedKeyPair<'a>,
    cert_req_id: Int<'a>,
    with_mods: bool,
}

/// The checks of [`issued_certificate`], less those of the certificate and the header.
fn granted_key_pair<'a>(
    message: &PKIMessage<'a>,
    request: EnrolmentRequest,
) -> Result<Granted<'a>, CMPError> {
    let reply = match (message.body(), request) {
        (PKIBody::ip(reply), EnrolmentRequest::ir)
        | (PKIBody::cp(reply), EnrolmentRequest::cr | EnrolmentRequest::p10cr)
        | (PKIBody::kup(reply), EnrolmentRequest::kur) => reply,
        (PKIBody::error(error), _) if error.pki_status_info.status == PKIStatus::waiting => {
            return Err(CMPError::Waiting);
        }
        (PKIBody::error(_), _) => return Err(CMPError::Rejected),
        _ => return Err(refused(PKIFailureInfo::badRequest, "not the response to the request")),
    };
    let response = sole_response(reply)?;
    let expected: &[u8] = if request == EnrolmentRequest::p10cr { &[0xFF] } else { &[0] };
    if response.cert_req_id.as_bytes() != expected {
        return Err(refused(PKIFailureInfo::badDataFormat, "the certReqId is another"));
    }
    let with_mods = match outcome(&response.status)? {
        Outcome::Granted { with_mods } => with_mods,
        Outcome::Rejected => return Err(CMPError::Rejected),
        Outcome::Waiting => return Err(CMPError::Waiting),
    };
    let Some(pair) = response.certified_key_pair else {
        return Err(refused(PKIFailureInfo::badDataFormat, "no certifiedKeyPair"));
    };
    Ok(Granted { pair, cert_req_id: response.cert_req_id, with_mods })
}

/// The certificate of the response to `request` (RFC 9483 Sections 4.1.1 to 4.1.4), after
/// the message has been verified and accepted: the body is the one that answers the
/// request, with one `CertResponse`, whose `certReqId` is 0, or -1 for a `p10cr`, and
/// whose status is `accepted` or `grantedWithMods` with no `failInfo` and the certificate
/// present.
///
/// The certificate is the CA's answer, not yet checked: that it holds the key and the
/// names asked for, and chains to a trust anchor, is the caller's to establish before
/// confirming it. One that comes encrypted is refused here: it is [`encrypted_certificate`]'s.
///
/// # Errors
/// [`CMPError::Rejected`] for an error message or a `rejection`, whose reasons [`rejection`]
/// gives, [`CMPError::Waiting`]
/// for a `waiting` status, [`CMPError::Validation`] for anything else the profile does not
/// allow, and [`CMPError::ASN1`] if the response does not decode.
pub fn issued_certificate<'a>(
    message: &PKIMessage<'a>,
    request: EnrolmentRequest,
) -> Result<IssuedCertificate<'a>, CMPError> {
    let granted = granted_key_pair(message, request)?;
    let CertOrEncCert::Certificate(certificate) = granted.pair.cert_or_enc_cert else {
        return Err(refused(PKIFailureInfo::badDataFormat, "the certificate is encrypted"));
    };
    Ok(IssuedCertificate {
        certificate,
        private_key: granted.pair.private_key,
        cert_req_id: granted.cert_req_id,
        with_mods: granted.with_mods,
        implicit_confirm: has_implicit_confirm(message)?,
    })
}
