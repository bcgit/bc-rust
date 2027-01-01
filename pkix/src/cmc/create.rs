//! Making a PKIData or a PKIResponse.

use bouncycastle_core::traits::RNG;

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Config, Encode, Error, ErrorKind, Implicit, OID, Tag, Writer, encode_to_slice, header_len,
};
use crate::cms::ContentInfo;
use crate::crmf::{CertReqMsg, POPOPrivKey, ProofOfPossession, SubsequentMessage};
use crate::pkcs::CertificationRequest;
use crate::scratch::Scratch;

use crate::cmc::body_part::BodyPartID;
use crate::cmc::controls::{
    Control, ControlPlace, DataReturn, NONCE_LEN, RecipientNonce, SenderNonce, TransactionId,
    check_for_creation,
};
use crate::cmc::error::CMCError;
use crate::cmc::message::{
    Constructed, OtherMsg, PKIData, PKIResponse, SEQUENCE, TaggedAttribute, TaggedContentInfo,
    TaggedRequest, crm_number,
};
use crate::cmc::oid;

const SET: Identifier = Identifier { tag: Tag::SET, constructed: true };

/// A CRMF request as the `crm [1]` of a `TaggedRequest`, borrowed.
struct Crm<'m, 'a>(&'m CertReqMsg<'a>);

impl Encode for Crm<'_, '_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        Implicit::<1, CertReqMsg<'_>>::encoded_len_of(self.0)
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        Implicit::<1, CertReqMsg<'_>>::encode_of(self.0, w)
    }
}

/// One of a message's sequences, in the order a `PKIData` has them.
#[derive(Clone, Copy)]
enum Sequence {
    Control,
    Req,
    Cms,
    OtherMsg,
}

const PKI_DATA: &[Sequence] =
    &[Sequence::Control, Sequence::Req, Sequence::Cms, Sequence::OtherMsg];
const PKI_RESPONSE: &[Sequence] = &[Sequence::Control, Sequence::Cms, Sequence::OtherMsg];

/// What a finished message is read under, to refuse one that a receiver would: an open value
/// may hold BER, and the length is the caller's affair.
const READ_BACK: Config = Config::BER.with_max_value_len(u64::MAX);

/// The parts of a message being made, encoded into scratch space from its start: those of
/// each sequence together, one sequence after another, with nothing between.
#[derive(Debug)]
struct PartsBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of each sequence's parts, by [`Sequence`].
    lens: [usize; 4],
    /// The largest number used, or 0.
    highest: BodyPartID,
}

impl<'s> PartsBuilder<'s> {
    fn new(scratch: Scratch<'s>) -> Self {
        PartsBuilder { scratch, lens: [0; 4], highest: BodyPartID::CURRENT }
    }

    fn total(&self) -> usize {
        self.lens.iter().sum()
    }

    /// Where the parts of `sequence` end.
    fn end_of(&self, sequence: Sequence) -> usize {
        self.lens.iter().take(sequence as usize + 1).sum()
    }

    fn next(&self) -> Result<BodyPartID, CMCError> {
        self.highest.0.checked_add(1).map(BodyPartID).ok_or(CMCError::InvalidForCreation(
            "a part is numbered 4294967295, and none can be numbered after it",
        ))
    }

    /// Adds `part`, numbered `id`, to `sequence`. On an error nothing is added.
    fn add(
        &mut self,
        sequence: Sequence,
        id: BodyPartID,
        part: &dyn Encode,
    ) -> Result<BodyPartID, CMCError> {
        if id == BodyPartID::CURRENT {
            return Err(CMCError::ReservedBodyPartID);
        }
        let (place, used) = (self.end_of(sequence), self.total());
        self.scratch.reserve(used, part.encoded_len()?);
        let written =
            encode_to_slice(part, self.scratch.get_mut(used..).unwrap_or_default())?.len();
        // Written after all the parts, and moved to the end of its sequence's.
        if let Some(moved) = self.scratch.get_mut(place..used.saturating_add(written)) {
            moved.rotate_right(written);
        }
        if let Some(len) = self.lens.get_mut(sequence as usize) {
            *len += written;
        }
        self.highest = self.highest.max(id);
        Ok(id)
    }

    /// Takes back the controls added since `lens` and `highest` were as given, nothing else having
    /// been added.
    fn take_controls_back(&mut self, lens: [usize; 4], highest: BodyPartID) {
        let added = self.total() - lens.iter().sum::<usize>();
        let (end, used) = (self.end_of(Sequence::Control), self.total());
        // What comes after the controls moves to where the first of these was.
        if let Some(moved) = self.scratch.get_mut(end - added..used) {
            moved.rotate_left(added);
        }
        (self.lens, self.highest) = (lens, highest);
    }

    /// Adds `SEQUENCE { id, type, value }`, tagged `tag`, under the next number.
    fn add_typed(
        &mut self,
        sequence: Sequence,
        tag: Identifier,
        r#type: &OID<'_>,
        value: &dyn Encode,
    ) -> Result<BodyPartID, CMCError> {
        let id = self.next()?;
        self.add(sequence, id, &Constructed(tag, &[&id, r#type, value]))
    }

    /// Adds the control `attr_type`, with the one value `value`, under the next number.
    fn add_control(
        &mut self,
        attr_type: &OID<'_>,
        value: &dyn Encode,
    ) -> Result<BodyPartID, CMCError> {
        if [oid::ID_CMC_IDENTITY_PROOF, oid::ID_CMC_POP_LINK_WITNESS].contains(attr_type) {
            return Err(CMCError::InvalidForCreation(
                "an IdentityProof or a PopLinkWitness, whose SHA-1 is fixed, is not written",
            ));
        }
        self.add_typed(Sequence::Control, SEQUENCE, attr_type, &Constructed(SET, &[value]))
    }

    /// The message of `sequences`: its parts are moved up, the last first, to make room for
    /// the headers.
    fn finish(self, sequences: &[Sequence]) -> Result<&'s [u8], CMCError> {
        let used = self.total();
        let PartsBuilder { mut scratch, lens, .. } = self;
        let len_of = |sequence: &Sequence| lens.get(*sequence as usize).copied().unwrap_or(0);
        let header = |len| header_len(Tag::SEQUENCE, true, len);
        let contents =
            sequences.iter().map(len_of).fold(0, |sum: usize, len| sum + header(len) + len);
        let total = header(contents) + contents;
        scratch.reserve(used, total - used);
        let scratch = scratch.into_slice();
        let Some(out) = scratch.get_mut(..total) else {
            return Err(Error::new(ErrorKind::InsufficientSize { required: total }, 0).into());
        };
        let write_header = |out: &mut [u8], at: usize, len: usize| {
            Writer::new(out.get_mut(at..).unwrap_or_default())
                .write_header(SEQUENCE, u64::try_from(len).unwrap_or(u64::MAX))
        };
        let (mut from, mut to) = (used, total);
        for len in sequences.iter().rev().map(len_of) {
            (from, to) = (from - len, to - len);
            out.copy_within(from..from + len, to);
            to -= header(len);
            write_header(out, to, len)?;
        }
        write_header(out, 0, contents)?;
        Ok(out)
    }
}

/// Refuses a CRMF request that Section 3.2.1.2.2 does not allow in a message.
pub(in crate::cmc) fn check_crm(request: &CertReqMsg<'_>) -> Result<(), CMCError> {
    let template = request.cert_template();
    if template.subject.is_none() || template.public_key.is_none() {
        return Err(CMCError::InvalidForCreation(
            "a CRMF request in a PKIData needs the subject and the public key in its template",
        ));
    }
    if request.reg_info.is_some() {
        return Err(CMCError::InvalidForCreation("a CRMF request in a PKIData has no regInfo"));
    }
    match &request.popo {
        Some(ProofOfPossession::Signature(pop)) if pop.poposk_input.is_some() => {
            Err(CMCError::InvalidForCreation("a CRMF request in a PKIData has no poposkInput"))
        }
        Some(
            ProofOfPossession::KeyEncipherment(POPOPrivKey::SubsequentMessage(
                SubsequentMessage::encrCert,
            ))
            | ProofOfPossession::KeyAgreement(POPOPrivKey::SubsequentMessage(
                SubsequentMessage::encrCert,
            )),
        ) => Err(CMCError::InvalidForCreation(
            "a CRMF request in a PKIData does not ask for its proof by encrCert",
        )),
        _ => Ok(()),
    }
}

/// Builds a [`PKIData`](crate::cmc::PKIData) into the caller's scratch space, one part at a
/// time and in any order.
///
/// A part is numbered here, after the largest number in use, or keeps the number it comes
/// with: the methods for a `Tagged` type and for a CRMF request, whose `certReqId` its proof
/// of possession may sign. Each gives the number back, for a control to refer to. That no two
/// parts have one number is checked by [`finish`](Self::finish).
///
/// A message whose parts are numbered here may have any number of them. Where the caller
/// numbers them, the sequences in which the numbers do not ascend may have 4096 together.
///
/// ```
/// use bouncycastle_pkix::asn1::{Null, OctetString, oid};
/// use bouncycastle_pkix::cmc::{BodyPart, BodyPartID, PKIData, PKIDataBuilder, SenderNonce};
///
/// let mut scratch = [0u8; 128];
/// let mut builder = PKIDataBuilder::new(&mut scratch);
/// let data = builder.add_other_msg(&oid!("1.3.6.1.4.1.22554.999.1"), &Null)?;
/// let nonce = builder.add_control(&SenderNonce(OctetString::new(&[0x5A; 16])))?;
/// assert_eq!((data, nonce), (BodyPartID(1), BodyPartID(2)));
/// let der = builder.finish()?;
///
/// let request = PKIData::from_der(der)?;
/// assert!(matches!(request.find(nonce)?, Some(BodyPart::Control(_))));
/// # Ok::<(), bouncycastle_pkix::cmc::CMCError>(())
/// ```
#[derive(Debug)]
pub struct PKIDataBuilder<'s>(PartsBuilder<'s>);

impl<'s> PKIDataBuilder<'s> {
    /// A message with no parts yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        PKIDataBuilder(PartsBuilder::new(Scratch::Fixed(scratch)))
    }

    /// A message with no parts yet, to be encoded into `scratch`, which is lengthened as
    /// needed.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        PKIDataBuilder(PartsBuilder::new(Scratch::Growing(scratch)))
    }

    /// The number the next part that is numbered here will have: for the `certReqId` of a
    /// CRMF request, which is chosen before the request is signed.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] if a part is numbered 4294967295.
    pub fn next_body_part_id(&self) -> Result<BodyPartID, CMCError> {
        self.0.next()
    }

    /// Adds a control.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] for a control that may not be in a `PKIData`
    /// ([`Control::PLACE`]), for a value that RFC 10002 does not let a sender make
    /// ([`Control::check_for_creation`]) and as
    /// [`next_body_part_id`](Self::next_body_part_id) has it, and [`CMCError::ASN1`] if the
    /// scratch space is too small or the value cannot be encoded. On an error, here and in the
    /// other methods, nothing is added.
    pub fn add_control<'c, T: Control<'c> + Encode>(
        &mut self,
        control: &T,
    ) -> Result<BodyPartID, CMCError> {
        check_for_creation(control, ControlPlace::PKIData)?;
        self.0.add_control(&T::ATTR_TYPE, control)
    }

    /// Adds the control `attr_type`, one that has no [`Control`] type, with the one value
    /// `value`. For one that has a type, [`add_control`](Self::add_control) is the method:
    /// neither where the control may be nor whether `value` is one of it is checked here.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] for the proofs that are fixed to SHA-1,
    /// [`IdentityProof`](crate::cmc::IdentityProof) and
    /// [`PopLinkWitness`](crate::cmc::PopLinkWitness), which are not written;
    /// [`CMCError::ASN1`] if the scratch space is too small or the value cannot be encoded, and
    /// those of [`next_body_part_id`](Self::next_body_part_id).
    pub fn add_other_control<T: Encode>(
        &mut self,
        attr_type: &OID<'_>,
        value: &T,
    ) -> Result<BodyPartID, CMCError> {
        self.0.add_control(attr_type, value)
    }

    /// Adds a control under the number it has.
    ///
    /// # Errors
    /// [`CMCError::ReservedBodyPartID`] for the number 0, and [`CMCError::ASN1`] if the
    /// scratch space is too small or the control cannot be encoded.
    pub fn add_tagged_attribute(
        &mut self,
        control: &TaggedAttribute<'_>,
    ) -> Result<BodyPartID, CMCError> {
        self.0.add(Sequence::Control, control.body_part_id, control)
    }

    /// Adds a PKCS #10 request.
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if the scratch space is too small or the request cannot be encoded,
    /// and those of [`next_body_part_id`](Self::next_body_part_id).
    pub fn add_certification_request(
        &mut self,
        request: &CertificationRequest<'_>,
    ) -> Result<BodyPartID, CMCError> {
        let id = self.0.next()?;
        let tcr = Identifier { tag: Tag::context(0), constructed: true };
        self.0.add(Sequence::Req, id, &Constructed(tcr, &[&id, request]))
    }

    /// Adds a CRMF request, whose number is its `certReqId`.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] for a request that RFC 10002 Section 3.2.1.2.2 does not
    /// allow: one whose template lacks the subject or the public key, or that has a `regInfo`,
    /// a `poposkInput` or the `encrCert` proof. Otherwise as
    /// [`add_tagged_attribute`](Self::add_tagged_attribute), with [`CMCError::ASN1`] for a
    /// `certReqId` that is no [`BodyPartID`].
    pub fn add_cert_req_msg(&mut self, request: &CertReqMsg<'_>) -> Result<BodyPartID, CMCError> {
        check_crm(request)?;
        self.0.add(Sequence::Req, crm_number(request)?, &Crm(request))
    }

    /// Adds a request of another kind, `request_message_type`.
    ///
    /// # Errors
    /// As [`add_certification_request`](Self::add_certification_request).
    pub fn add_other_request<T: Encode>(
        &mut self,
        request_message_type: &OID<'_>,
        value: &T,
    ) -> Result<BodyPartID, CMCError> {
        let orm = Identifier { tag: Tag::context(2), constructed: true };
        self.0.add_typed(Sequence::Req, orm, request_message_type, value)
    }

    /// Adds a request under the number it has.
    ///
    /// # Errors
    /// As [`add_tagged_attribute`](Self::add_tagged_attribute), and for a CRMF request as
    /// [`add_cert_req_msg`](Self::add_cert_req_msg).
    pub fn add_tagged_request(
        &mut self,
        request: &TaggedRequest<'_>,
    ) -> Result<BodyPartID, CMCError> {
        if let TaggedRequest::crm(request) = request {
            return self.add_cert_req_msg(request);
        }
        self.0.add(Sequence::Req, request.body_part_id()?, request)
    }

    /// Adds a CMS message. What is inside its content is written as it was given or read, in
    /// BER if that is what it is.
    ///
    /// # Errors
    /// As [`add_certification_request`](Self::add_certification_request).
    pub fn add_content_info(
        &mut self,
        content_info: &ContentInfo<'_>,
    ) -> Result<BodyPartID, CMCError> {
        add_content_info(&mut self.0, content_info)
    }

    /// Adds a CMS message under the number it has.
    ///
    /// # Errors
    /// As [`add_tagged_attribute`](Self::add_tagged_attribute).
    pub fn add_tagged_content_info(
        &mut self,
        content_info: &TaggedContentInfo<'_>,
    ) -> Result<BodyPartID, CMCError> {
        self.0.add(Sequence::Cms, content_info.body_part_id, content_info)
    }

    /// Adds data of another kind, `other_msg_type`.
    ///
    /// # Errors
    /// As [`add_certification_request`](Self::add_certification_request).
    pub fn add_other_msg<T: Encode>(
        &mut self,
        other_msg_type: &OID<'_>,
        value: &T,
    ) -> Result<BodyPartID, CMCError> {
        self.0.add_typed(Sequence::OtherMsg, SEQUENCE, other_msg_type, value)
    }

    /// Adds data of another kind under the number it has.
    ///
    /// # Errors
    /// As [`add_tagged_attribute`](Self::add_tagged_attribute).
    pub fn add_tagged_other_msg(&mut self, message: &OtherMsg<'_>) -> Result<BodyPartID, CMCError> {
        self.0.add(Sequence::OtherMsg, message.body_part_id, message)
    }

    /// The encoding of the `PKIData`, borrowed from the scratch space: DER, if the open values
    /// and the CMS messages in it are.
    ///
    /// # Errors
    /// [`CMCError::RepeatedBodyPartID`] if two parts have one number,
    /// [`CMCError::TooManyBodyParts`] for more than 4096 whose numbers are out of order, and
    /// [`CMCError::ASN1`] with [`ErrorKind::InsufficientSize`] if the scratch space is too
    /// small: it holds the whole message.
    pub fn finish(self) -> Result<&'s [u8], CMCError> {
        let message = self.0.finish(PKI_DATA)?;
        PKIData::from_ber_with(message, &READ_BACK)?;
        Ok(message)
    }
}

/// Builds a [`PKIResponse`](crate::cmc::PKIResponse) into the caller's scratch space, as
/// [`PKIDataBuilder`] does a request, with the same limit on the parts.
#[derive(Debug)]
pub struct PKIResponseBuilder<'s>(PartsBuilder<'s>);

impl<'s> PKIResponseBuilder<'s> {
    /// A message with no parts yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        PKIResponseBuilder(PartsBuilder::new(Scratch::Fixed(scratch)))
    }

    /// A message with no parts yet, to be encoded into `scratch`, which is lengthened as
    /// needed.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        PKIResponseBuilder(PartsBuilder::new(Scratch::Growing(scratch)))
    }

    /// Adds a control, as [`PKIDataBuilder::add_control`] does.
    ///
    /// # Errors
    /// Those of [`PKIDataBuilder::add_control`], of what may not be in a `PKIResponse`.
    pub fn add_control<'c, T: Control<'c> + Encode>(
        &mut self,
        control: &T,
    ) -> Result<BodyPartID, CMCError> {
        check_for_creation(control, ControlPlace::PKIResponse)?;
        self.0.add_control(&T::ATTR_TYPE, control)
    }

    /// Adds what an answer to `request` has to give back (RFC 10002 Sections 6.4 and 6.6): its
    /// transaction identifier, each of its [`DataReturn`] controls, and for a [`SenderNonce`] that
    /// value as the [`RecipientNonce`] and a new nonce from `rng`. Each only where the request has
    /// it; without a nonce in the request `rng` is not drawn from, and there is none in the answer.
    ///
    /// Call it once for a response, and **before acting on the request**: it is what checks the
    /// controls it answers, which [`PKIData::unrecognized_controls`] leaves out, and a server that
    /// has issued a certificate first may find that it cannot answer. Nothing here relies on
    /// `request`, which may be one that is refused and did not verify.
    ///
    /// The nonce that was made is returned, for a server that expects another request in the
    /// transaction, which is to have it as its [`RecipientNonce`]: keep it with the transaction. A
    /// client may not have had the last answer, so the nonces sent since the last one that came
    /// back stay valid.
    ///
    /// # Errors
    /// Those of [`PKIData::control`], of a transaction identifier or nonce that is there twice for
    /// one, [`CMCError::RNG`] if `rng` fails, and those of
    /// [`PKIDataBuilder::add_control`]. On an error nothing is added. For a control of `request`
    /// that is repeated or does not decode, the answer is
    /// [`BAD_REQUEST`](crate::cmc::CMCFailInfo::BAD_REQUEST) for its number, which
    /// [`CMCError::body_part_id`] gives.
    ///
    /// That answer "MUST include" the client's nonce too, if it can be read, and the transaction
    /// identifier. Add those that [`PKIData::control`] gives by themselves: the
    /// [`SenderNonce`]'s value as a [`RecipientNonce`], with a new [`SenderNonce::from_rng`], and
    /// the [`TransactionId`]. A [`DataReturn`] too large for the scratch space is left out so.
    pub fn add_returned_controls(
        &mut self,
        request: &PKIData<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Option<[u8; NONCE_LEN]>, CMCError> {
        let (lens, highest) = (self.0.lens, self.0.highest);
        let added = self.add_returned(request, rng);
        if added.is_err() {
            self.0.take_controls_back(lens, highest);
        }
        added
    }

    fn add_returned(
        &mut self,
        request: &PKIData<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Option<[u8; NONCE_LEN]>, CMCError> {
        if let Some(transaction_id) = request.control::<TransactionId<'_>>()? {
            self.add_control(&transaction_id)?;
        }
        let mut made = None;
        if let Some(SenderNonce(nonce)) = request.control()? {
            self.add_control(&RecipientNonce(nonce))?;
            let mut octets = [0; NONCE_LEN];
            self.add_control(&SenderNonce::from_rng(rng, &mut octets)?)?;
            made = Some(octets);
        }
        for data_return in request.controls::<DataReturn<'_>>() {
            self.add_control(&data_return?.1)?;
        }
        Ok(made)
    }

    /// As [`PKIDataBuilder::add_other_control`].
    ///
    /// # Errors
    /// Those of [`PKIDataBuilder::add_other_control`].
    pub fn add_other_control<T: Encode>(
        &mut self,
        attr_type: &OID<'_>,
        value: &T,
    ) -> Result<BodyPartID, CMCError> {
        self.0.add_control(attr_type, value)
    }

    /// As [`PKIDataBuilder::add_tagged_attribute`].
    ///
    /// # Errors
    /// Those of [`PKIDataBuilder::add_tagged_attribute`].
    pub fn add_tagged_attribute(
        &mut self,
        control: &TaggedAttribute<'_>,
    ) -> Result<BodyPartID, CMCError> {
        self.0.add(Sequence::Control, control.body_part_id, control)
    }

    /// As [`PKIDataBuilder::add_content_info`].
    ///
    /// # Errors
    /// Those of [`PKIDataBuilder::add_content_info`].
    pub fn add_content_info(
        &mut self,
        content_info: &ContentInfo<'_>,
    ) -> Result<BodyPartID, CMCError> {
        add_content_info(&mut self.0, content_info)
    }

    /// As [`PKIDataBuilder::add_tagged_content_info`].
    ///
    /// # Errors
    /// Those of [`PKIDataBuilder::add_tagged_attribute`].
    pub fn add_tagged_content_info(
        &mut self,
        content_info: &TaggedContentInfo<'_>,
    ) -> Result<BodyPartID, CMCError> {
        self.0.add(Sequence::Cms, content_info.body_part_id, content_info)
    }

    /// As [`PKIDataBuilder::add_other_msg`].
    ///
    /// # Errors
    /// Those of [`PKIDataBuilder::add_other_msg`].
    pub fn add_other_msg<T: Encode>(
        &mut self,
        other_msg_type: &OID<'_>,
        value: &T,
    ) -> Result<BodyPartID, CMCError> {
        self.0.add_typed(Sequence::OtherMsg, SEQUENCE, other_msg_type, value)
    }

    /// As [`PKIDataBuilder::add_tagged_other_msg`].
    ///
    /// # Errors
    /// Those of [`PKIDataBuilder::add_tagged_attribute`].
    pub fn add_tagged_other_msg(&mut self, message: &OtherMsg<'_>) -> Result<BodyPartID, CMCError> {
        self.0.add(Sequence::OtherMsg, message.body_part_id, message)
    }

    /// The encoding of the `PKIResponse`, as [`PKIDataBuilder::finish`] gives a request's.
    ///
    /// # Errors
    /// Those of [`PKIDataBuilder::finish`].
    pub fn finish(self) -> Result<&'s [u8], CMCError> {
        let message = self.0.finish(PKI_RESPONSE)?;
        PKIResponse::from_ber_with(message, &READ_BACK)?;
        Ok(message)
    }
}

/// A `TaggedContentInfo` under the next number.
fn add_content_info(
    parts: &mut PartsBuilder<'_>,
    content_info: &ContentInfo<'_>,
) -> Result<BodyPartID, CMCError> {
    let id = parts.next()?;
    parts.add(Sequence::Cms, id, &Constructed(SEQUENCE, &[&id, content_info]))
}
