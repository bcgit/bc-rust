//! The two content types and what they are made of, RFC 10002 Sections 3.2 and 4.2, and the
//! CMC Unsigned Data attribute. The module's tags are implicit.

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Any, Asn1, Config, Decode, Encode, Error, ErrorKind, OID, Rules, SequenceOf, SequenceOfIter,
    SetOf, SliceReader, Tag, WithRaw, Writer, encode_to_slice, header_len,
};
use crate::cms::ContentInfo;
use crate::crmf::CertReqMsg;
use crate::pkcs::CertificationRequest;
use crate::x509::{Extensions, Name};

use crate::PKIXError;
use crate::cmc::body_part::{BodyPart, BodyPartID, BodyPartPath, Numbered, Parts};
use crate::cmc::controls::{
    Control, ControlPlace, RecipientNonce, SenderNonce, TransactionId, control, controls,
};
use crate::cmc::error::CMCError;
use crate::cmc::oid;
use crate::cmc::status::{CMCStatus, CMCStatusInfo, CMCStatusInfoV2, RequestNumbers, Status};

/// Decodes the whole of `ber` as one `T` under `config`.
fn decode_whole<'a, T: Decode<'a>>(ber: &'a [u8], config: &Config) -> Result<T, CMCError> {
    let mut reader = SliceReader::new(ber, config);
    let value = reader.read::<T>()?;
    reader.finish()?;
    Ok(value)
}

/// Holds the whole of `ber` to the DER form where `config` is DER: a member of a sequence is
/// otherwise read, and its rules kept, only when it is asked for.
fn check_form(ber: &[u8], config: &Config) -> Result<(), CMCError> {
    if config.rules() == Rules::DER {
        decode_whole::<WithRaw<'_, Any<'_>>>(ber, config)?;
    }
    Ok(())
}

/// A constructed value of `members`, which are borrowed.
pub(in crate::cmc) struct Constructed<'m>(
    pub(in crate::cmc) Identifier,
    pub(in crate::cmc) &'m [&'m dyn Encode],
);

impl Constructed<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        self.1.iter().try_fold(0usize, |sum, member| Ok(sum.saturating_add(member.encoded_len()?)))
    }
}

impl Encode for Constructed<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        let len = self.value_len()?;
        Ok(header_len(self.0.tag, true, len).saturating_add(len))
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write_header(self.0, u64::try_from(self.value_len()?).unwrap_or(u64::MAX))?;
        self.1.iter().try_for_each(|member| member.encode(w))
    }
}

pub(in crate::cmc) const SEQUENCE: Identifier =
    Identifier { tag: Tag::SEQUENCE, constructed: true };

/// Writes the DER of `value` into the front of `out`, zeroized first, and returns its length.
fn encode_whole<T: Encode>(value: &T, out: &mut [u8]) -> Result<usize, CMCError> {
    out.fill(0);
    Ok(encode_to_slice(value, out)?.len())
}

/// The controls that are not for a server to act on but to give back.
const ANSWERED_CONTROLS: [OID<'static>; 3] =
    [oid::ID_CMC_TRANSACTION_ID, oid::ID_CMC_SENDER_NONCE, oid::ID_CMC_DATA_RETURN];

const STATUS_CONTROLS: [OID<'static>; 2] = [oid::ID_CMC_STATUS_INFO, oid::ID_CMC_STATUS_INFO_V2];

/// `PKIData ::= SEQUENCE { controlSequence SEQUENCE SIZE(0..MAX) OF TaggedAttribute,
/// reqSequence SEQUENCE SIZE(0..MAX) OF TaggedRequest, cmsSequence SEQUENCE SIZE(0..MAX) OF
/// TaggedContentInfo, otherMsgSequence SEQUENCE SIZE(0..MAX) OF OtherMsg }` (RFC 10002 Section
/// 3.2.1), the content of a Full PKI Request, of type
/// [`ID_CCT_PKI_DATA`](crate::cmc::oid::ID_CCT_PKI_DATA).
///
/// Made with a [`PKIDataBuilder`](crate::cmc::PKIDataBuilder). One in which two parts have
/// the same number, or a part has the number 0, is neither read nor written.
#[derive(Clone, Debug)]
pub struct PKIData<'a> {
    /// The controls. Their "order in the sequence is not significant".
    pub control_sequence: SequenceOf<'a, TaggedAttribute<'a>>,
    /// The certification requests. When decoded, `raw` is the field as it was read, "including
    /// the sequence type and length", which is what an identity proof is a MAC over (Sections
    /// 6.2.1 and 6.2.2). In a `PKIData` put together by hand it is what the caller gives: one
    /// that is empty, or is not the encoding of `value`, is no use for a proof.
    pub req_sequence: WithRaw<'a, SequenceOf<'a, TaggedRequest<'a>>>,
    /// CMS messages, which are ignored unless a control refers to them.
    pub cms_sequence: SequenceOf<'a, TaggedContentInfo<'a>>,
    /// Other data, which is ignored unless a control refers to it.
    pub other_msg_sequence: SequenceOf<'a, OtherMsg<'a>>,
}

impl<'a> PKIData<'a> {
    /// Decodes a DER `PKIData`, the whole of `der`, all of it held to the DER form, the
    /// messages in `cmsSequence` too ([`WithRaw`](crate::asn1::WithRaw) has what that leaves
    /// out): RFC 10002 does not ask a sender for DER, so a receiver takes
    /// [`from_ber_with`](Self::from_ber_with).
    ///
    /// Of each part the number is read here, and the rest when the part is read from its
    /// sequence. One that does not decode is a [`CMCError::ASN1`] there, which has no number: a
    /// server answers for the whole message, [`BodyPartID::CURRENT`].
    ///
    /// # Errors
    /// [`CMCError::RepeatedBodyPartID`], [`CMCError::ReservedBodyPartID`] and
    /// [`CMCError::TooManyBodyParts`] for the parts' numbers, and [`CMCError::ASN1`] for
    /// anything the strict DER rules refuse, a number that is out of range and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, CMCError> {
        Self::from_ber_with(der, &Config::DER)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration:
    /// [`Config::BER`] for a message from elsewhere, whose CMS wrapping may be BER too. A
    /// string in segments does not decode as the type that borrows it.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(ber: &'a [u8], config: &Config) -> Result<Self, CMCError> {
        let message = Self::from_ber_unchecked(ber, config)?;
        message.parts().check_numbers()?;
        Ok(message)
    }

    /// As [`from_ber_with`](Self::from_ber_with), for a message in which a part is numbered 0
    /// or several have one number, which RFC 10002 Section 3.2.2 forbids: for a server to
    /// answer one, which takes its Transaction Identifier and Sender Nonce (Section 6.6), or to
    /// read a peer that numbers its parts so. It has no limit on the parts that are out of
    /// order.
    ///
    /// A reference to a repeated number is ambiguous, and [`find`](Self::find) refuses it; 0
    /// still names the message, and not the part that has it. The message does not encode.
    ///
    /// # Errors
    /// [`CMCError::ASN1`], as [`from_ber_with`](Self::from_ber_with) has it: a number that is
    /// not in the range of a [`BodyPartID`] is refused here too.
    pub fn from_ber_allow_any_body_part_id(
        ber: &'a [u8],
        config: &Config,
    ) -> Result<Self, CMCError> {
        let message = Self::from_ber_unchecked(ber, config)?;
        message.parts().check_range()?;
        Ok(message)
    }

    fn from_ber_unchecked(ber: &'a [u8], config: &Config) -> Result<Self, CMCError> {
        check_form(ber, config)?;
        let mut reader = SliceReader::new(ber, config);
        let message = reader.read_sequence(|message| {
            Ok(PKIData {
                control_sequence: message.read()?,
                req_sequence: message.read()?,
                cms_sequence: message.read()?,
                other_msg_sequence: message.read()?,
            })
        })?;
        reader.finish()?;
        Ok(message)
    }

    /// Checks the parts' numbers, as [`from_ber_with`](Self::from_ber_with) does: for a message
    /// that was read by
    /// [`from_ber_allow_any_body_part_id`](Self::from_ber_allow_any_body_part_id) or put together
    /// by hand.
    ///
    /// # Errors
    /// [`CMCError::ReservedBodyPartID`], [`CMCError::RepeatedBodyPartID`] and
    /// [`CMCError::TooManyBodyParts`].
    pub fn check_body_part_ids(&self) -> Result<(), CMCError> {
        self.parts().check_numbers()
    }

    fn parts(&self) -> Parts<'_, 'a> {
        Parts {
            controls: &self.control_sequence,
            requests: Some(&self.req_sequence.value),
            content_infos: &self.cms_sequence,
            other_msgs: &self.other_msg_sequence,
        }
    }

    /// The part numbered `id`, [`BodyPart::Current`] for 0, or `None` if there is none: a
    /// control may refer to a part that is not there. Every part's number is read, **each time**,
    /// and the sender chooses how many parts there are: to go over the certification requests take
    /// [`requests`](Self::requests), which is one pass, and not this for each number.
    ///
    /// # Errors
    /// [`CMCError::RepeatedBodyPartID`] if several parts are numbered `id`, and
    /// [`CMCError::ASN1`] if the part does not decode.
    pub fn find(&self, id: BodyPartID) -> Result<Option<BodyPart<'a>>, CMCError> {
        self.parts().find(id)
    }

    /// The control `T`, for one that the message is to have once at most.
    ///
    /// # Errors
    /// With the number of the control: [`CMCError::RepeatedControl`] if the message has it more
    /// than once, [`CMCError::MisplacedControl`] if it may not be in a `PKIData`,
    /// [`CMCError::ControlValueCount`] if it has no value or several, and
    /// [`CMCError::InvalidControlValue`] if the value does not decode. [`CMCError::ASN1`] if a
    /// control of any type does not decode as a [`TaggedAttribute`].
    pub fn control<T: Control<'a>>(&self) -> Result<Option<T>, CMCError> {
        control(&self.control_sequence, ControlPlace::PKIData)
    }

    /// Every control `T` with its number, in the order of the message: for one that it may
    /// have several of. All of them are read before the first is given: if one does not decode
    /// there is an error and no control, so that no certificate is revoked for one before it is
    /// known that the message has to be refused. **A list in a control is read when it is gone
    /// over**, as the numbers of a [`BatchRequests`](crate::cmc::BatchRequests) and the extensions
    /// of an [`AddExtensions`](crate::cmc::AddExtensions) or a
    /// [`ModCertTemplate`](crate::cmc::ModCertTemplate) are: evaluate every control before acting
    /// on any. To go over all the controls, whatever they are, take `control_sequence` and ask each
    /// for its [`value`](TaggedAttribute::value).
    ///
    /// # Errors
    /// Those of [`control`](Self::control), for the first control that has one; that there are
    /// several is none.
    pub fn controls<T: Control<'a>>(
        &self,
    ) -> Result<impl Iterator<Item = (BodyPartID, T)> + use<'a, T>, CMCError> {
        controls(&self.control_sequence, ControlPlace::PKIData)
    }

    /// The certification requests with their numbers, in the order of the message. All of them are
    /// read before the first is given, with the lists in them: the subject's name, a PKCS #10
    /// request's attributes and the extensions it asks for, and a CRMF request's extensions,
    /// controls and `regInfo`. If one does not decode there is an error and no request.
    ///
    /// **The value of an extension or of a control is read when it is asked for**, its type being
    /// the caller's to know, and what is in an [`OtherRequest`] too: a server evaluates every
    /// request before it issues a certificate for any.
    ///
    /// # Errors
    /// [`CMCError::InvalidRequestExtensions`], with the request's number, if the extensions of any
    /// do not decode or an `extensionRequest` is there twice, and [`CMCError::ASN1`] if anything
    /// else in any does not: the answer is then for the whole message, [`BodyPartID::CURRENT`].
    pub fn requests(
        &self,
    ) -> Result<impl Iterator<Item = (BodyPartID, TaggedRequest<'a>)> + use<'a>, CMCError> {
        for request in self.req_sequence.value.iter() {
            request?.check_lists()?;
        }
        // Each was read above.
        Ok(self.req_sequence.value.iter().filter_map(|request| {
            let request = request.ok()?;
            Some((request.body_part_id().ok()?, request))
        }))
    }

    /// The [`requests`](Self::requests), each with its octets as they were received: for the
    /// challenges of a server, whose proofs are MACs over them
    /// ([`EncryptedPOP`](crate::cmc::EncryptedPOP)). As there, all are read before the first is
    /// given, and it takes two passes however many there are.
    ///
    /// # Errors
    /// Those of [`requests`](Self::requests), and [`PKIXError::NoSignedBytes`] in a
    /// [`CMCError::CMS`] for requests that were not decoded, which have no octets.
    pub fn requests_as_received(
        &self,
    ) -> Result<
        impl Iterator<Item = (BodyPartID, WithRaw<'a, TaggedRequest<'a>>)> + use<'a>,
        CMCError,
    > {
        let requests = &self.req_sequence.value;
        let mut reader = requests.encoded();
        if reader.is_none() && !requests.is_empty() {
            return Err(PKIXError::NoSignedBytes.into());
        }
        for request in requests.iter() {
            request?.check_lists()?;
        }
        // Each was read above.
        Ok(core::iter::from_fn(move || {
            let reader = reader.as_mut().filter(|reader| !reader.is_empty())?;
            let request = reader.read::<WithRaw<'a, TaggedRequest<'a>>>().ok()?;
            Some((request.value.body_part_id().ok()?, request))
        }))
    }

    /// The one certification request numbered `id` with its octets as they were received. `None` if
    /// there is none, and for a `PKIData` that was not decoded. Of the other requests the numbers
    /// are read, **each time**: for more than one request it is
    /// [`requests_as_received`](Self::requests_as_received) that a server goes over, the sender
    /// choosing how many there are.
    ///
    /// # Errors
    /// [`CMCError::RepeatedBodyPartID`] if two requests have the number, and [`CMCError::ASN1`] if
    /// the request does not decode.
    pub fn request_as_received(
        &self,
        id: BodyPartID,
    ) -> Result<Option<WithRaw<'a, TaggedRequest<'a>>>, CMCError> {
        let Some(mut reader) = self.req_sequence.value.encoded() else { return Ok(None) };
        let mut found = None;
        while !reader.is_empty() {
            #[cfg(test)]
            crate::cmc::body_part::tests::count_a_read();
            let request = reader.clone();
            if TaggedRequest::read_number(&mut reader)? == id && found.replace(request).is_some() {
                return Err(CMCError::RepeatedBodyPartID(id));
            }
        }
        Ok(found.map(|mut request| request.read()).transpose()?)
    }

    /// Whether the message has anything in its `cmsSequence` or `otherMsgSequence`, which a server
    /// that reads the controls and the certification requests alone has not looked at: a whole
    /// request may be nested there. RFC 10002 has them "ignored unless a control references" them
    /// (Section 3.2.1.3), and a server does not act on a control of a kind it does not know, so
    /// that going on is not wrong; but the sender is not told that they were ignored.
    pub fn has_cms_or_other_messages(&self) -> bool {
        !self.cms_sequence.is_empty() || !self.other_msg_sequence.is_empty()
    }

    /// Whether the message has nothing but [`CMCStatusInfoV2`] and [`CMCStatusInfo`] controls, or
    /// nothing at all: one that is not to be answered where its signature does not verify, so that
    /// two servers do not answer each other's refusals without end. To any other, a response with
    /// [`BAD_MESSAGE_CHECK`](crate::cmc::CMCFailInfo::BAD_MESSAGE_CHECK) for
    /// [`BodyPartID::CURRENT`] "MUST be returned" (RFC 10002 Section 3.2.1.3.4). It is asked of a
    /// message that nothing authenticates ([`unauthenticated_pki_data`]).
    ///
    /// [`unauthenticated_pki_data`]: crate::cmc::unauthenticated_pki_data
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if a control does not decode.
    pub fn is_status_only(&self) -> Result<bool, CMCError> {
        let mut statuses_only = self.req_sequence.value.is_empty()
            && self.cms_sequence.is_empty()
            && self.other_msg_sequence.is_empty();
        for control in self.control_sequence.iter() {
            statuses_only &= STATUS_CONTROLS.contains(&control?.attr_type);
        }
        Ok(statuses_only)
    }

    /// The first of the [`unrecognized_controls`](Self::unrecognized_controls), with the same
    /// `recognized`: for a server to ask before it does anything that the message asks, and to go
    /// on only if the answer is `Ok(None)`.
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if a control before the first of them, or any if there is none, does not
    /// decode: the message is to be refused as for a control that is not recognized.
    pub fn first_unrecognized_control(
        &self,
        recognized: &[OID<'_>],
    ) -> Result<Option<BodyPartID>, CMCError> {
        self.unrecognized_controls(recognized).next().transpose()
    }

    /// The numbers of the controls that are of none of the types `recognized`, in the order of the
    /// message. With one there, a server that passes the request to no other "MUST fail the
    /// processing of an entire PKIData", and answer with
    /// [`BAD_REQUEST`](crate::cmc::CMCFailInfo::BAD_REQUEST) and these numbers (RFC 10002 Section
    /// 3.2.1.1). Whether there is one is [`first_unrecognized_control`]'s to say.
    ///
    /// [`first_unrecognized_control`]: Self::first_unrecognized_control
    ///
    /// `recognized` is what the server acts on, which is its own to say and need not be all that
    /// this library has a type for. Three are never among the numbers: those that
    /// [`add_returned_controls`](crate::cmc::PKIResponseBuilder::add_returned_controls) answers.
    /// Name [`RecipientNonce`](crate::cmc::RecipientNonce) if it is compared with the nonce the
    /// server sent: "in the first message of a transaction, a Recipient Nonce control is not
    /// transmitted" (RFC 10002 Section 6.6).
    ///
    /// A control is recognized by its type alone, so one that is named passes wherever it is: a
    /// Recipient Nonce in a first message, or a control of a certification request, such as
    /// [`PopLinkWitnessV2`](crate::cmc::PopLinkWitnessV2), among the message's. Not looked at are
    /// the controls and attributes of the certification requests, and the controls of a message
    /// nested in this one.
    ///
    /// The rule leaves out a control "already marked as processed by a Control Processed control".
    /// Whether the one who sent that is authorized to is for the caller to know: for an RA that
    /// is, name [`ControlsProcessed`](crate::cmc::ControlsProcessed) in `recognized` and pass over
    /// the numbers it [has](crate::cmc::ControlsProcessed::has).
    ///
    /// # Errors
    /// An item is [`CMCError::ASN1`] for a control that does not decode, and the last: what comes
    /// after it is not known. It fails the message and is never to be skipped, as `flatten` does,
    /// which can leave nothing of a message full of unknown controls.
    pub fn unrecognized_controls<'k>(
        &self,
        recognized: &'k [OID<'k>],
    ) -> impl Iterator<Item = Result<BodyPartID, CMCError>> + use<'a, 'k> {
        self.control_sequence.iter().filter_map(move |control| match control {
            Ok(control) => {
                let known = ANSWERED_CONTROLS.contains(&control.attr_type)
                    || recognized.contains(&control.attr_type);
                (!known).then_some(Ok(control.body_part_id))
            }
            Err(e) => Some(Err(e.into())),
        })
    }

    /// The part that the next number of `path` names, as [`find`](Self::find) has it, and
    /// `None` also if the path goes on and the part is not a CMS message, which alone has
    /// others inside it. To go on, open the message and give what is left of `path` to the one
    /// inside.
    ///
    /// Each reference followed goes over all the parts of a message, and the sender chooses how
    /// many there are of both.
    ///
    /// # Errors
    /// Those of [`find`](Self::find), and [`CMCError::ASN1`] for a number of the path that is
    /// out of range.
    pub fn resolve(
        &self,
        path: &mut SequenceOfIter<'_, BodyPartID>,
    ) -> Result<Option<BodyPart<'a>>, CMCError> {
        self.parts().resolve(path)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first, and returns its
    /// length. What is inside an open value, such as a control's, is written as
    /// it was given or read.
    ///
    /// # Errors
    /// As [`from_der`](Self::from_der) for the parts' numbers, and [`CMCError::ASN1`] if `out`
    /// is too small or a value cannot be encoded: one is a control read from BER whose values
    /// were not in order ([`ErrorKind::SetOfNotSorted`](crate::asn1::ErrorKind::SetOfNotSorted)).
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, CMCError> {
        out.fill(0);
        self.parts().check_numbers()?;
        encode_whole(
            &Constructed(
                SEQUENCE,
                &[
                    &self.control_sequence, &self.req_sequence, &self.cms_sequence,
                    &self.other_msg_sequence,
                ],
            ),
            out,
        )
    }

    /// As [`encode_out`](Self::encode_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`encode_out`](Self::encode_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, CMCError> {
        self.parts().check_numbers()?;
        Ok(crate::asn1::encode_to_vec(&Constructed(
            SEQUENCE,
            &[
                &self.control_sequence, &self.req_sequence, &self.cms_sequence,
                &self.other_msg_sequence,
            ],
        ))?)
    }
}

/// `PKIResponse ::= SEQUENCE { controlSequence SEQUENCE SIZE(0..MAX) OF TaggedAttribute,
/// cmsSequence SEQUENCE SIZE(0..MAX) OF TaggedContentInfo, otherMsgSequence SEQUENCE
/// SIZE(0..MAX) OF OtherMsg }` (RFC 10002 Section 4.2.1), the content of a Full PKI Response,
/// of type [`ID_CCT_PKI_RESPONSE`](crate::cmc::oid::ID_CCT_PKI_RESPONSE). The certificates it
/// is about are in the signed-data around it.
///
/// Made with a [`PKIResponseBuilder`](crate::cmc::PKIResponseBuilder). One in which two parts
/// have the same number, or a part has the number 0, is neither read nor written.
#[derive(Clone, Debug)]
pub struct PKIResponse<'a> {
    /// The controls. Their order is not significant.
    pub control_sequence: SequenceOf<'a, TaggedAttribute<'a>>,
    /// CMS messages, which are ignored unless a control refers to them.
    pub cms_sequence: SequenceOf<'a, TaggedContentInfo<'a>>,
    /// Other data, which is ignored unless a control refers to it.
    pub other_msg_sequence: SequenceOf<'a, OtherMsg<'a>>,
}

impl<'a> PKIResponse<'a> {
    /// Decodes a DER `PKIResponse`, as [`PKIData::from_der`] does a request.
    ///
    /// # Errors
    /// Those of [`PKIData::from_der`].
    pub fn from_der(der: &'a [u8]) -> Result<Self, CMCError> {
        Self::from_ber_with(der, &Config::DER)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration, as
    /// [`PKIData::from_ber_with`] has it.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(ber: &'a [u8], config: &Config) -> Result<Self, CMCError> {
        let message = Self::from_ber_unchecked(ber, config)?;
        message.parts().check_numbers()?;
        Ok(message)
    }

    /// As [`from_ber_with`](Self::from_ber_with), for a message in which a part is numbered 0
    /// or several have one number, as [`PKIData::from_ber_allow_any_body_part_id`] reads a
    /// request.
    ///
    /// # Errors
    /// Those of [`PKIData::from_ber_allow_any_body_part_id`].
    pub fn from_ber_allow_any_body_part_id(
        ber: &'a [u8],
        config: &Config,
    ) -> Result<Self, CMCError> {
        let message = Self::from_ber_unchecked(ber, config)?;
        message.parts().check_range()?;
        Ok(message)
    }

    fn from_ber_unchecked(ber: &'a [u8], config: &Config) -> Result<Self, CMCError> {
        check_form(ber, config)?;
        let mut reader = SliceReader::new(ber, config);
        let message = reader.read_sequence(|message| {
            Ok(PKIResponse {
                control_sequence: message.read()?,
                cms_sequence: message.read()?,
                other_msg_sequence: message.read()?,
            })
        })?;
        reader.finish()?;
        Ok(message)
    }

    /// Checks the parts' numbers, as [`from_ber_with`](Self::from_ber_with) does: for a message
    /// that was read by
    /// [`from_ber_allow_any_body_part_id`](Self::from_ber_allow_any_body_part_id) or put together
    /// by hand.
    ///
    /// # Errors
    /// [`CMCError::ReservedBodyPartID`], [`CMCError::RepeatedBodyPartID`] and
    /// [`CMCError::TooManyBodyParts`].
    pub fn check_body_part_ids(&self) -> Result<(), CMCError> {
        self.parts().check_numbers()
    }

    fn parts(&self) -> Parts<'_, 'a> {
        Parts {
            controls: &self.control_sequence,
            requests: None,
            content_infos: &self.cms_sequence,
            other_msgs: &self.other_msg_sequence,
        }
    }

    /// The part numbered `id`, as [`PKIData::find`] has it. The numbers in a status control
    /// are those of the request it answers, and are looked up there.
    ///
    /// # Errors
    /// Those of [`PKIData::find`].
    pub fn find(&self, id: BodyPartID) -> Result<Option<BodyPart<'a>>, CMCError> {
        self.parts().find(id)
    }

    /// The control `T`, as [`PKIData::control`] has it. A status is read with
    /// [`first_unsuccessful_status`](Self::first_unsuccessful_status) and
    /// [`statuses`](Self::statuses).
    ///
    /// # Errors
    /// Those of [`PKIData::control`].
    pub fn control<T: Control<'a>>(&self) -> Result<Option<T>, CMCError> {
        control(&self.control_sequence, ControlPlace::PKIResponse)
    }

    /// Every control `T` with its number, as [`PKIData::controls`] has them. A status is in one of
    /// two controls, and one type of them here misses a refusal in the other:
    /// [`statuses`](Self::statuses) has both.
    ///
    /// # Errors
    /// Those of [`PKIData::controls`].
    pub fn controls<T: Control<'a>>(
        &self,
    ) -> Result<impl Iterator<Item = (BodyPartID, T)> + use<'a, T>, CMCError> {
        controls(&self.control_sequence, ControlPlace::PKIResponse)
    }

    /// Checks that this answers the request that was sent with `transaction_id` and `sender_nonce`,
    /// each `None` if it was not in that request, and gives the server's own nonce for the next
    /// request of the transaction to return as its [`RecipientNonce`] (RFC 10002 Section 6.6).
    /// `Ok(None)` is that the server sent none, which it has to where the request had one: the next
    /// request then has none to return, and a caller that wants one refuses the response. Ask it of
    /// a response that has verified, and before anything else in it.
    ///
    /// Each control that the request had "MUST" be returned, so that a response without it is an
    /// error and no match, and one that the request did not have is an answer to another. With
    /// neither in the request nothing ties an answer to it, and an older answer passes here.
    ///
    /// # Errors
    /// [`CMCError::ReturnedControlMismatch`] if either is another than was sent: nothing in the
    /// response is an answer to the request, a refusal neither. Otherwise
    /// [`CMCError::MissingReturnedControl`] if one that was sent is not there: a server that could
    /// not read the request may have to refuse it so, and then
    /// [`first_unsuccessful_status`](Self::first_unsuccessful_status) has the reason, but a success
    /// is not to be taken from it. And those of [`control`](Self::control).
    pub fn check_returned_controls(
        &self,
        transaction_id: Option<&TransactionId<'_>>,
        sender_nonce: Option<&SenderNonce<'_>>,
    ) -> Result<Option<SenderNonce<'a>>, CMCError> {
        let returned_id = self.control::<TransactionId<'_>>()?;
        let returned_nonce = self.control::<RecipientNonce<'_>>()?;
        let of_another = returned_id.as_ref().is_some_and(|id| Some(id) != transaction_id)
            || returned_nonce
                .as_ref()
                .is_some_and(|nonce| Some(&nonce.0) != sender_nonce.map(|sent| &sent.0));
        if of_another {
            return Err(CMCError::ReturnedControlMismatch);
        }
        if returned_id.is_some() != transaction_id.is_some()
            || returned_nonce.is_some() != sender_nonce.is_some()
        {
            return Err(CMCError::MissingReturnedControl);
        }
        self.control()
    }

    /// The first of the [`statuses`](Self::statuses) that is not
    /// [`SUCCESS`](CMCStatus::SUCCESS), whatever part it names: with one there, take nothing for
    /// granted. A client that sent several requests asks
    /// [`unsuccessful_statuses_out`](Self::unsuccessful_statuses_out), which has the outcome of
    /// each.
    ///
    /// `Ok(None)` is no refusal, and no proof either that what was asked was done:
    /// [`statuses`](Self::statuses) has what that takes.
    ///
    /// # Errors
    /// Those of [`statuses`](Self::statuses), for the first error that comes before such a status.
    /// The response is then not to be relied on.
    pub fn first_unsuccessful_status(&self) -> Result<Option<Status<'a>>, CMCError> {
        let success = |status: &Status<'_>| status.cmc_status == CMCStatus::SUCCESS;
        self.statuses().find(|status| !status.as_ref().is_ok_and(success)).transpose()
    }

    /// For each of `requests`, in `found` at the same place, what
    /// [`unsuccessful_status_of`](Self::unsuccessful_status_of) has for it: for a client that sent
    /// several. The message is gone over once, however many there are.
    ///
    /// `requests` are the numbers of all the requests and of nothing else, as there, in the order
    /// that [`add_certification_request`](crate::cmc::PKIDataBuilder::add_certification_request)
    /// gave them, which ascends; numbers that do not are taken too, as the `certReqId`s of CRMF
    /// requests may be, and are then gone over for each part that a status names, which sorting
    /// them avoids.
    ///
    /// # Errors
    /// Those of [`unsuccessful_status_of`](Self::unsuccessful_status_of), and [`CMCError::ASN1`]
    /// with [`ErrorKind::InsufficientSize`] if `found` is shorter than `requests`. `found` is then
    /// all `None`, **which is not to be taken as no refusal**.
    pub fn unsuccessful_statuses_out(
        &self,
        requests: &[BodyPartID],
        found: &mut [Option<Status<'a>>],
    ) -> Result<(), CMCError> {
        found.fill(None);
        let required = requests.len();
        let outcomes = found
            .get_mut(..required)
            .ok_or(Error::new(ErrorKind::InsufficientSize { required }, 0))?;
        let result = self.find_unsuccessful(&RequestNumbers::new(requests), outcomes);
        if result.is_err() {
            found.fill(None);
        }
        result
    }

    /// As [`unsuccessful_statuses_out`](Self::unsuccessful_statuses_out), into a `Vec` as long as
    /// `requests`.
    ///
    /// # Errors
    /// As [`unsuccessful_statuses_out`](Self::unsuccessful_statuses_out), less the length's.
    #[cfg(feature = "alloc")]
    pub fn unsuccessful_statuses(
        &self,
        requests: &[BodyPartID],
    ) -> Result<alloc::vec::Vec<Option<Status<'a>>>, CMCError> {
        let mut found = alloc::vec![None; requests.len()];
        self.unsuccessful_statuses_out(requests, &mut found)?;
        Ok(found)
    }

    fn find_unsuccessful(
        &self,
        requests: &RequestNumbers<'_>,
        outcomes: &mut [Option<Status<'a>>],
    ) -> Result<(), CMCError> {
        // Whether a status of the kind, pending or another, has counted against every request.
        // None after it of the kind is the first for any, so that all are gone over twice at most.
        let (mut all_pending, mut all_refused) = (false, false);
        for status in self.statuses() {
            let status = status?;
            if status.cmc_status == CMCStatus::SUCCESS {
                continue;
            }
            let pending = status.cmc_status == CMCStatus::PENDING;
            let count_against = |outcome: &mut Option<Status<'a>>| {
                #[cfg(test)]
                crate::cmc::body_part::tests::count_a_read();
                let is_first = match outcome {
                    None => true,
                    Some(earlier) => !pending && earlier.cmc_status == CMCStatus::PENDING,
                };
                if is_first {
                    *outcome = Some(status.clone());
                }
            };
            let mut of_all = false;
            for part in status.body_list() {
                let number = part?.sole_number()?;
                let is_request = number.is_some_and(|number| {
                    requests.for_each_place(number, |place| {
                        outcomes.get_mut(place).into_iter().for_each(count_against);
                    })
                });
                of_all |= !is_request;
            }
            let done = if pending { &mut all_pending } else { &mut all_refused };
            if of_all && !core::mem::replace(done, true) {
                outcomes.iter_mut().for_each(count_against);
            }
        }
        Ok(())
    }

    /// The first status other than [`SUCCESS`](CMCStatus::SUCCESS) that may be about the request
    /// numbered `id`, where the message had several and one may be granted without the other.
    /// `requests` are the numbers of all of them, as
    /// [`add_certification_request`](crate::cmc::PKIDataBuilder::add_certification_request) gave
    /// them, **and of nothing else the client sent**: a status is passed over only if each part it
    /// names is another of these. One that names a control, the whole message, a part of a nested
    /// message or a number the client did not use counts against every request, and so does one
    /// that names `id` among others.
    ///
    /// Where there are several, one that is [`PENDING`](CMCStatus::PENDING) is given only if there
    /// is no other kind. `Ok(None)` is no refusal, and no proof that a certificate was issued,
    /// which is the certificate for the request's key.
    ///
    /// The whole message is read, **each time**: for the outcome of every request it is
    /// [`unsuccessful_statuses_out`](Self::unsuccessful_statuses_out) that goes over it once.
    ///
    /// # Errors
    /// Those of [`statuses`](Self::statuses), wherever in the message, and [`CMCError::ASN1`] if a
    /// reference in an unsuccessful status does not decode: nothing is known of any request then.
    pub fn unsuccessful_status_of(
        &self,
        id: BodyPartID,
        requests: &[BodyPartID],
    ) -> Result<Option<Status<'a>>, CMCError> {
        let (mut refused, mut pending) = (None, None);
        let requests = RequestNumbers::new(requests);
        for status in self.statuses() {
            let status = status?;
            if status.cmc_status == CMCStatus::SUCCESS
                || status.is_only_about_others(id, &requests)?
            {
                continue;
            }
            let first =
                if status.cmc_status == CMCStatus::PENDING { &mut pending } else { &mut refused };
            first.get_or_insert(status);
        }
        Ok(refused.or(pending))
    }

    /// Every status, of a [`CMCStatusInfoV2`] or of the older [`CMCStatusInfo`], in the order of
    /// the message. "Servers MUST use the Extended CMC Status Info control, but they MAY
    /// additionally use the CMC Status Info control" (RFC 10002 Section 6.1), and some send the
    /// older alone.
    ///
    /// There may be several about one part, and they may disagree. A status other than success
    /// means that a request was not granted, even one that does not
    /// [apply to](Status::applies_to) its number, unless the client knows that the part it names
    /// is independent of the request.
    ///
    /// A response without a status is not an answer about a part. The RFC has it that "the value of
    /// success is assumed" for the request, but what shows that a certificate was issued is the
    /// certificate, and that one was revoked, a status that applies to the Revocation Request
    /// control.
    ///
    /// # Errors
    /// Those of [`control`](Self::control), each in its place; that there are several is none.
    /// After a [`CMCError::ASN1`] there are no more items, and a refusal that the message has may
    /// be missing: an error fails the response and is never to be skipped, as `flatten` does.
    pub fn statuses(&self) -> impl Iterator<Item = Result<Status<'a>, CMCError>> + use<'a> {
        self.control_sequence.iter().filter_map(|control| {
            let read = |control: TaggedAttribute<'a>| {
                #[cfg(test)]
                crate::cmc::body_part::tests::count_a_read();
                Ok(match control.value::<CMCStatusInfoV2<'a>>()? {
                    Some(status) => Some(status.into()),
                    None => control.value::<CMCStatusInfo<'a>>()?.map(Status::from),
                })
            };
            control.map_err(CMCError::from).and_then(read).transpose()
        })
    }

    /// The part that the next number of `path` names, as [`PKIData::resolve`] has it.
    ///
    /// # Errors
    /// Those of [`PKIData::resolve`].
    pub fn resolve(
        &self,
        path: &mut SequenceOfIter<'_, BodyPartID>,
    ) -> Result<Option<BodyPart<'a>>, CMCError> {
        self.parts().resolve(path)
    }

    /// Writes the DER encoding into the front of `out`, as [`PKIData::encode_out`] does.
    ///
    /// # Errors
    /// Those of [`PKIData::encode_out`].
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, CMCError> {
        out.fill(0);
        self.parts().check_numbers()?;
        encode_whole(
            &Constructed(
                SEQUENCE,
                &[&self.control_sequence, &self.cms_sequence, &self.other_msg_sequence],
            ),
            out,
        )
    }

    /// As [`encode_out`](Self::encode_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`encode_out`](Self::encode_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, CMCError> {
        self.parts().check_numbers()?;
        Ok(crate::asn1::encode_to_vec(&Constructed(
            SEQUENCE,
            &[&self.control_sequence, &self.cms_sequence, &self.other_msg_sequence],
        ))?)
    }
}

/// `TaggedAttribute ::= SEQUENCE { bodyPartID BodyPartID, attrType OBJECT IDENTIFIER,
/// attrValues SET OF ANY DEFINED BY attrType }` (RFC 10002 Section 3.2.1.1): a control.
///
/// A control of any type decodes, its values kept as they are encoded, and
/// [`value`](Self::value) reads one as its type. One that the final server does not know fails
/// the request, unless a Control Processed control lists it; that is for the server to see to.
#[derive(Asn1, Clone, Debug)]
pub struct TaggedAttribute<'a> {
    /// "a unique integer that identifies this control".
    pub body_part_id: BodyPartID,
    /// What control it is: one of [`oid`](crate::cmc::oid)'s `ID_CMC_` identifiers, or
    /// another's.
    pub attr_type: OID<'a>,
    /// "the data values used in processing the control".
    #[asn1(tolerate(unsorted_set_of))]
    pub attr_values: SetOf<'a, Any<'a>>,
}

/// `TaggedRequest ::= CHOICE { tcr [0] TaggedCertificationRequest, crm [1] CertReqMsg, orm [2]
/// SEQUENCE { .. } }` (RFC 10002 Section 3.2.1.2): a certification request.
// A request is one of the three, held where it is decoded.
#[allow(clippy::large_enum_variant)]
#[derive(Asn1, Clone, Debug)]
#[allow(non_camel_case_types)]
pub enum TaggedRequest<'a> {
    /// A PKCS #10 request.
    #[asn1(implicit = 0)]
    tcr(TaggedCertificationRequest<'a>),
    /// A CRMF request, whose `certReqId` is its number in the message. What Section 3.2.1.2.2
    /// requires of one (a subject and a public key, no `regInfo`) is not checked on decoding.
    #[asn1(implicit = 1)]
    crm(CertReqMsg<'a>),
    /// A request of another kind.
    #[asn1(implicit = 2)]
    orm(OtherRequest<'a>),
}

impl<'a> TaggedRequest<'a> {
    /// The PKCS #10 request, if it is one. `None` is a CRMF request or one of another kind, which
    /// needs an answer as well: a server that takes PKCS #10 alone refuses it by its number.
    pub fn certification_request(&self) -> Option<&CertificationRequest<'a>> {
        match self {
            TaggedRequest::tcr(request) => Some(&request.certification_request),
            TaggedRequest::crm(_) | TaggedRequest::orm(_) => None,
        }
    }

    /// The request's number in the message.
    ///
    /// # Errors
    /// [`CMCError::ASN1`] for a CRMF request whose `certReqId` is not in the range of a
    /// [`BodyPartID`]; there is none in a message that has been decoded.
    pub fn body_part_id(&self) -> Result<BodyPartID, CMCError> {
        match self {
            TaggedRequest::tcr(request) => Ok(request.body_part_id),
            TaggedRequest::crm(request) => crm_number(request),
            TaggedRequest::orm(request) => Ok(request.body_part_id),
        }
    }
}

impl TaggedRequest<'_> {
    /// Reads what decoding the request leaves for when it is asked for, but for the values whose
    /// type is not known here.
    fn check_lists(&self) -> Result<(), CMCError> {
        let id = self.body_part_id()?;
        let (subject, extensions) = match self {
            TaggedRequest::tcr(request) => {
                let info = request.certification_request.info();
                for attribute in info.attributes() {
                    read_all(attribute?.values())?;
                }
                let extensions = info.extension_request();
                let extensions =
                    extensions.map_err(|e| CMCError::InvalidRequestExtensions(id, e))?;
                (Some(&info.subject), extensions)
            }
            TaggedRequest::crm(request) => {
                if let Some(controls) = &request.cert_request().controls {
                    read_all(controls.iter())?;
                }
                if let Some(reg_info) = &request.reg_info {
                    read_all(reg_info.iter())?;
                }
                let template = request.cert_template();
                (template.subject.as_ref(), template.extensions.clone())
            }
            TaggedRequest::orm(_) => return Ok(()),
        };
        for rdn in subject.into_iter().flat_map(Name::iter) {
            read_all(rdn?.iter())?;
        }
        let extensions = extensions.iter().flat_map(Extensions::iter);
        read_all(extensions).map_err(|e| CMCError::InvalidRequestExtensions(id, e.into()))
    }
}

/// A value by its encoding, which is written as it is.
#[cfg(feature = "mac")]
pub(in crate::cmc) struct Encoded<'m>(pub(in crate::cmc) &'m [u8]);

#[cfg(feature = "mac")]
impl Encode for Encoded<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        Ok(self.0.len())
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write_bytes(self.0)
    }
}

/// The first error of `elements`, if there is one.
fn read_all<T>(mut elements: impl Iterator<Item = Result<T, Error>>) -> Result<(), Error> {
    elements.try_for_each(|element| element.map(drop))
}

/// The `certReqId` of a CRMF request as the number it is in a message.
pub(in crate::cmc) fn crm_number(request: &CertReqMsg<'_>) -> Result<BodyPartID, CMCError> {
    Ok(BodyPartID(u32::try_from(&request.cert_request().cert_req_id)?))
}

/// `TaggedCertificationRequest ::= SEQUENCE { bodyPartID BodyPartID, certificationRequest
/// CertificationRequest }` (RFC 10002 Section 3.2.1.2.1).
#[derive(Asn1, Clone, Debug)]
pub struct TaggedCertificationRequest<'a> {
    /// The request's number.
    pub body_part_id: BodyPartID,
    /// The PKCS #10 request.
    pub certification_request: CertificationRequest<'a>,
}

/// The `orm` of a [`TaggedRequest`]: `SEQUENCE { bodyPartID BodyPartID, requestMessageType
/// OBJECT IDENTIFIER, requestMessageValue ANY DEFINED BY requestMessageType }` (RFC 10002
/// Section 3.2.1.2), "an externally defined certification request".
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct OtherRequest<'a> {
    /// The request's number.
    pub body_part_id: BodyPartID,
    /// The kind of request.
    pub request_message_type: OID<'a>,
    /// The request, as encoded.
    pub request_message_value: Any<'a>,
}

/// `TaggedContentInfo ::= SEQUENCE { bodyPartID BodyPartID, contentInfo ContentInfo }` (RFC
/// 10002 Section 3.2.1.3): a CMS message. It is not opened here, whatever is nested in it. One that
/// has strings in segments, as BER allows, is opened by encoding `content_info` and reading that
/// with [`ContentInfo::from_ber`] and a scratch of its own.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct TaggedContentInfo<'a> {
    /// "a unique integer that identifies this content info object".
    pub body_part_id: BodyPartID,
    /// The message.
    pub content_info: ContentInfo<'a>,
}

/// `OtherMsg ::= SEQUENCE { bodyPartID BodyPartID, otherMsgType OBJECT IDENTIFIER,
/// otherMsgValue ANY DEFINED BY otherMsgType }` (RFC 10002 Section 3.2.1.4): data a control
/// refers to, for one that has too much to hold itself.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct OtherMsg<'a> {
    /// "the unique id identifying this data object".
    pub body_part_id: BodyPartID,
    /// What the data is.
    pub other_msg_type: OID<'a>,
    /// The data, as encoded.
    pub other_msg_value: Any<'a>,
}

/// `CMCUnsignedData ::= SEQUENCE { bodyPartPath BodyPartPath, identifier OBJECT IDENTIFIER,
/// content ANY DEFINED BY identifier }` (RFC 10002 Section 3.2.3), a value of the unsigned or
/// unauthenticated attribute
/// [`ID_AA_CMC_UNSIGNED_DATA`](crate::cmc::oid::ID_AA_CMC_UNSIGNED_DATA): data that an RA is
/// to remove, which no signature covers.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct CMCUnsignedData<'a> {
    /// "the path pointing to the control associated with this data". An RA that wraps the
    /// message in another puts the number it gives it in front.
    pub body_part_path: BodyPartPath<'a>,
    /// What the data is.
    pub identifier: OID<'a>,
    /// The data, as encoded.
    pub content: Any<'a>,
}

impl<'a> CMCUnsignedData<'a> {
    /// Decodes a DER `CMCUnsignedData`, the whole of `der`, all of it held to the DER form
    /// ([`WithRaw`](crate::asn1::WithRaw)).
    ///
    /// # Errors
    /// [`CMCError::ASN1`] for anything the strict DER rules refuse, an empty path and trailing
    /// bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, CMCError> {
        Self::from_ber_with(der, &Config::DER)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(ber: &'a [u8], config: &Config) -> Result<Self, CMCError> {
        check_form(ber, config)?;
        decode_whole(ber, config)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first, and returns its
    /// length. What is inside `content` is written as it was given or
    /// read.
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if `out` is too small or the path is empty.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, CMCError> {
        encode_whole(self, out)
    }

    /// As [`encode_out`](Self::encode_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`encode_out`](Self::encode_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, CMCError> {
        Ok(crate::asn1::encode_to_vec(self)?)
    }
}
