//! Making a PKIData or a PKIResponse.

use bouncycastle_core::traits::RNG;

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Config, Encode, Error, ErrorKind, Implicit, OID, OctetString, Tag, Writer, encode_to_slice,
    header_len,
};
#[cfg(feature = "mac")]
use crate::asn1::{SliceReader, UTF8String};
use crate::cms::ContentInfo;
use crate::crmf::{CertReqMsg, POPOPrivKey, ProofOfPossession, SubsequentMessage};
use crate::pkcs::CertificationRequest;
use crate::scratch::Scratch;
#[cfg(feature = "mac")]
use crate::{
    operator::mac::{MAX_MAC_LEN, hmac_identifier},
    x509::AlgorithmIdentifier,
};

use crate::cmc::body_part::{BodyPartID, BodyPartList};
use crate::cmc::controls::{
    Control, ControlPlace, DataReturn, NONCE_LEN, RecipientNonce, SenderNonce, TransactionId,
    check_for_creation,
};
use crate::cmc::error::CMCError;
#[cfg(feature = "mac")]
use crate::cmc::message::Encoded;
use crate::cmc::message::{
    Constructed, OtherMsg, PKIData, PKIResponse, SEQUENCE, TaggedAttribute, TaggedContentInfo,
    TaggedRequest, crm_number,
};
use crate::cmc::oid;
#[cfg(feature = "mac")]
use crate::cmc::pop_challenge::{OpenedPopChallenge, PopChallenge};
#[cfg(feature = "mac")]
use crate::cmc::proof_mac::{
    ProofHash, ProofKeyDerivation, ProofMAC, ProofMACInput, whole_mac_out,
};
#[cfg(feature = "mac")]
use crate::cmc::proofs::{Identification, IdentityProofV2};
use crate::cmc::status::{CMCFailInfo, CMCStatus, CMCStatusInfoV2, OtherInfoV2, PendInfo};

/// The controls that are an identity proof, of which a message that is made has one.
const IDENTITY_PROOFS: [OID<'static>; 2] =
    [oid::ID_CMC_IDENTITY_PROOF_V2, oid::ID_CMC_IDENTITY_PROOF];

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

/// A `bodyList` of parts of the request itself: a BodyPartReference that is a number is encoded as
/// the number, and a list of such as a BodyPartList.
fn numbers(body_list: &[BodyPartID]) -> Result<BodyPartList<'_>, CMCError> {
    if body_list.is_empty() {
        return Err(CMCError::InvalidForCreation("a status names the parts it is about"));
    }
    Ok(BodyPartList::from_slice(body_list))
}

/// The control `T` of `request`, unless there is another or its value does not decode. What comes
/// after a control that does not decode is not known, and is passed over.
fn sole_readable<'a, T: Control<'a>>(request: &PKIData<'a>) -> Option<T> {
    let controls = request.control_sequence.iter().flatten();
    let mut found = controls.filter(|control| control.attr_type == T::ATTR_TYPE);
    let (Some(control), None) = (found.next(), found.next()) else { return None };
    control.value().ok().flatten()
}

/// The numbers of the controls of `request` that are not `recognized`, as [`numbers`] has a list.
struct Unrecognized<'m, 'a> {
    request: &'m PKIData<'a>,
    recognized: &'m [OID<'m>],
}

impl Unrecognized<'_, '_> {
    fn value_len(&self) -> Result<usize, Error> {
        let mut len = 0usize;
        self.for_each(&mut |id| {
            len = len.saturating_add(id.encoded_len()?);
            Ok(())
        })?;
        Ok(len)
    }

    fn for_each(&self, each: &mut dyn FnMut(BodyPartID) -> Result<(), Error>) -> Result<(), Error> {
        for id in self.request.unrecognized_controls(self.recognized) {
            match id {
                Ok(id) => each(id)?,
                Err(CMCError::ASN1(e)) => return Err(e),
                Err(_) => return Err(Error::new(ErrorKind::ConstraintViolated, 0)),
            }
        }
        Ok(())
    }
}

impl Encode for Unrecognized<'_, '_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        let len = self.value_len()?;
        Ok(header_len(Tag::SEQUENCE, true, len).saturating_add(len))
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write_header(SEQUENCE, u64::try_from(self.value_len()?).unwrap_or(u64::MAX))?;
        self.for_each(&mut |id| id.encode(w))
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
    /// Whether there is an identity proof, which has the identifier in its key: another, or an
    /// identifier, is not added after it.
    has_proof: bool,
    /// Whether that proof was made for the certification requests there are: none is added.
    proved: bool,
}

impl<'s> PartsBuilder<'s> {
    fn new(scratch: Scratch<'s>) -> Self {
        PartsBuilder {
            scratch,
            lens: [0; 4],
            highest: BodyPartID::CURRENT,
            has_proof: false,
            proved: false,
        }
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
        if self.proved && matches!(sequence, Sequence::Req) {
            return Err(CMCError::InvalidForCreation(
                "an identity proof is over the certification requests, and none is added after it",
            ));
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

    /// Takes back the parts added since `lens` and `highest` were as given.
    fn take_back(&mut self, lens: [usize; 4], highest: BodyPartID) {
        for sequence in PKI_DATA {
            // What comes after the parts moves to where the first of them was.
            let (end, used) = (self.end_of(*sequence), self.total());
            let (Some(len), Some(before)) =
                (self.lens.get_mut(*sequence as usize), lens.get(*sequence as usize))
            else {
                continue;
            };
            let added = *len - before;
            if let Some(moved) = self.scratch.get_mut(end - added..used) {
                moved.rotate_left(added);
            }
            *len = *before;
        }
        self.highest = highest;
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
        self.check_no_proof(attr_type)?;
        let id =
            self.add_typed(Sequence::Control, SEQUENCE, attr_type, &Constructed(SET, &[value]))?;
        self.proved |= *attr_type == oid::ID_CMC_IDENTITY_PROOF_V2;
        self.has_proof |= self.proved;
        Ok(id)
    }

    /// Refuses the control `attr_type` if there is an identity proof and it is another or the
    /// identifier.
    fn check_no_proof(&self, attr_type: &OID<'_>) -> Result<(), CMCError> {
        if self.has_proof
            && (IDENTITY_PROOFS.contains(attr_type) || *attr_type == oid::ID_CMC_IDENTIFICATION)
        {
            return Err(CMCError::InvalidForCreation(
                "an identity proof is the only one, and the identifier it is made with is added \
                 before it",
            ));
        }
        Ok(())
    }

    /// Calls `f` with the `reqSequence` as [`finish`](Self::finish) will have it, its tag and
    /// length included. The scratch space has room for it: the header is part of the message.
    #[cfg(feature = "mac")]
    fn with_req_sequence<T>(
        &mut self,
        f: impl FnOnce(&[u8]) -> Result<T, CMCError>,
    ) -> Result<T, CMCError> {
        let (start, end) = (self.end_of(Sequence::Control), self.end_of(Sequence::Req));
        let (used, len) = (self.total(), end - start);
        let header = header_len(Tag::SEQUENCE, true, len);
        self.scratch.reserve(used, header);
        let required = used.saturating_add(header);
        if self.scratch.len() < required {
            return Err(Error::new(ErrorKind::InsufficientSize { required }, 0).into());
        }
        // What comes after the controls is moved up for the header, and back again.
        self.scratch.copy_within(start..used, start + header);
        let sequence = self.scratch.get_mut(start..end + header).unwrap_or_default();
        let written = Writer::new(&mut *sequence)
            .write_header(SEQUENCE, u64::try_from(len).unwrap_or(u64::MAX));
        let result = written.map_err(CMCError::from).and_then(|()| f(sequence));
        self.scratch.copy_within(start + header..required, start);
        result
    }

    /// The identifier in the Identification control there is, if there is one.
    #[cfg(feature = "mac")]
    fn identification(&self) -> Result<Option<&str>, CMCError> {
        let controls = self.scratch.get(..self.end_of(Sequence::Control)).unwrap_or_default();
        let mut reader = SliceReader::new(controls, &READ_BACK);
        let mut found = None;
        while !reader.is_empty() {
            let control = reader.read::<TaggedAttribute<'_>>()?;
            if let Some(Identification(identifier)) = control.value()? {
                if found.is_some() {
                    return Err(CMCError::RepeatedControl(control.body_part_id));
                }
                found = Some(identifier.as_str());
            }
        }
        Ok(found)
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

/// Refuses a message with certification requests in which a part of a POP link is there and another
/// is not, the random string or the witness in any request, or in which a witness could be put in
/// without its key.
fn check_pop_links(message: &PKIData<'_>) -> Result<(), CMCError> {
    let (mut with, mut without) = (false, None);
    for request in message.req_sequence.value.iter() {
        let request = request?;
        if request.has_pop_link_witness()? {
            if !request.pop_covers_controls() {
                return Err(CMCError::PopLinkWitnessNotCovered(request.body_part_id()?));
            }
            with = true;
        } else if without.is_none() {
            without = Some(request.body_part_id()?);
        }
    }
    let mut controls = message.control_sequence.iter().flatten();
    let random = controls.any(|control| control.attr_type == oid::ID_CMC_POP_LINK_RANDOM);
    match without {
        Some(id) if with || random => Err(CMCError::MissingPopLinkWitness(id)),
        _ if with && !random => Err(CMCError::NoPopLinkRandom),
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

    /// Adds the [`Identification`] of `secret`, unless the message has it already, and the
    /// [`IdentityProofV2`](crate::cmc::IdentityProofV2) made with `secret` and `hash` for the
    /// certification requests that have been added (RFC 10002 Section 6.2.1): **add them all
    /// first**, since after it the builder takes no more. Gives the number of the proof. A `secret`
    /// whose identifier is empty gets no `Identification`.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] if there is no certification request or there is an
    /// identity proof, [`CMCError::IdentificationMismatch`] if the message has the `Identification`
    /// of another secret, those of [`ProofMAC::mac_out`], the `fips` feature's refusal of a
    /// [`SharedSecret`](crate::cmc::SharedSecret) under 14 octets among them,
    /// [`PKIXError::MAC`](crate::PKIXError::MAC) for a MAC that is not of the HMAC's length, and
    /// those of [`add_control`](Self::add_control).
    #[cfg(feature = "mac")]
    pub fn add_identity_proof<M: ProofMAC + ?Sized>(
        &mut self,
        secret: &M,
        hash: ProofHash,
    ) -> Result<BodyPartID, CMCError> {
        self.0.check_no_proof(&oid::ID_CMC_IDENTITY_PROOF_V2)?;
        if self.0.end_of(Sequence::Control) == self.0.end_of(Sequence::Req) {
            return Err(CMCError::InvalidForCreation(
                "an identity proof is over the certification requests, and there is none",
            ));
        }
        let identifier = secret.identifier();
        let named = match self.0.identification()? {
            Some(named) if named != identifier => return Err(CMCError::IdentificationMismatch),
            named => named.is_some(),
        };
        let hash = hash.named();
        let mut mac = [0; MAX_MAC_LEN];
        let len = self.0.with_req_sequence(|message| {
            let input = ProofMACInput {
                key_derivation: ProofKeyDerivation::Hash(hash.hash_id()),
                after_secret: identifier.as_bytes(),
                mac: hash.hmac_id(),
                message,
            };
            whole_mac_out(secret, &input, &mut mac)
        })?;
        let (lens, highest) = (self.0.lens, self.0.highest);
        if !named && !identifier.is_empty() {
            self.add_control(&Identification(UTF8String::new(identifier)))?;
        }
        let added = self.add_control(&IdentityProofV2 {
            proof_alg_id: AlgorithmIdentifier::new(hash.hash_id()),
            mac_alg_id: hmac_identifier(hash.hmac_id()),
            witness: OctetString::new(mac.get(..len).unwrap_or_default()),
        });
        if added.is_err() {
            self.0.take_back(lens, highest);
        }
        added
    }

    /// Writes the `reqSequence` of the certification requests that have been added to the front of
    /// `out`, which is zeroized first, as the message will have it, its tag and length included,
    /// and gives its length: what an identity proof is the MAC of, for one that is made elsewhere
    /// and added with [`add_control`](Self::add_control).
    /// `add_identity_proof` (feature `mac`) does both, also over a secret in a device.
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if `out` is too small.
    pub fn req_sequence_out(&self, out: &mut [u8]) -> Result<usize, CMCError> {
        out.fill(0);
        let parts = self.0.end_of(Sequence::Control)..self.0.end_of(Sequence::Req);
        let parts = self.0.scratch.get(parts).unwrap_or_default();
        let header = header_len(Tag::SEQUENCE, true, parts.len());
        let required = header + parts.len();
        let Some(out) = out.get_mut(..required) else {
            return Err(Error::new(ErrorKind::InsufficientSize { required }, 0).into());
        };
        Writer::new(&mut *out)
            .write_header(SEQUENCE, u64::try_from(parts.len()).unwrap_or(u64::MAX))?;
        out.get_mut(header..).unwrap_or_default().copy_from_slice(parts);
        Ok(required)
    }

    /// [`req_sequence_out`](Self::req_sequence_out) into a `Vec`.
    ///
    /// # Errors
    /// None that a buffer of the right length does not rule out.
    #[cfg(feature = "alloc")]
    pub fn req_sequence(&self) -> Result<alloc::vec::Vec<u8>, CMCError> {
        let parts = self.0.end_of(Sequence::Req) - self.0.end_of(Sequence::Control);
        let mut out = alloc::vec![0; header_len(Tag::SEQUENCE, true, parts) + parts];
        self.req_sequence_out(&mut out)?;
        Ok(out)
    }

    /// Adds a control under the number it has. An [`IdentityProofV2`](crate::cmc::IdentityProofV2)
    /// added so is a copy of one, and certification requests may still be added after it, to be
    /// those it was made for. What may not be added after any identity proof is refused after a
    /// copy too: a second one, and an [`Identification`](crate::cmc::Identification), which is
    /// copied first.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] for an identity proof or an `Identification` after an
    /// identity proof, [`CMCError::ReservedBodyPartID`] for the number 0, and [`CMCError::ASN1`] if
    /// the scratch space is too small or the control cannot be encoded.
    pub fn add_tagged_attribute(
        &mut self,
        control: &TaggedAttribute<'_>,
    ) -> Result<BodyPartID, CMCError> {
        self.0.check_no_proof(&control.attr_type)?;
        let id = self.0.add(Sequence::Control, control.body_part_id, control)?;
        self.0.has_proof |= IDENTITY_PROOFS.contains(&control.attr_type);
        Ok(id)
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

    /// Adds the answers to `challenges` (RFC 10002 Section 6.7): for each the certification request
    /// that it is about, to the octet as the challenge has it, and the
    /// [`DecryptedPOP`](crate::cmc::DecryptedPOP) for it.
    ///
    /// The requests keep their numbers, which are the client's own of the message before. So these
    /// are the first thing that is added, **and all in one call**: another part may have been given
    /// the number of one, which [`finish`](Self::finish) then refuses. What else that message had is
    /// for the caller to add, such as the [`PopLinkRandom`](crate::cmc::PopLinkRandom) of a request
    /// with a witness, and after the requests an identity proof.
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if the scratch space is too small, and [`CMCError::InvalidForCreation`]
    /// for a request after an identity proof. Nothing is added then.
    #[cfg(feature = "mac")]
    pub fn add_pop_answers(
        &mut self,
        challenges: &[OpenedPopChallenge<'_, '_>],
    ) -> Result<(), CMCError> {
        let (lens, highest) = (self.0.lens, self.0.highest);
        // The answers are numbered after the requests and written before them: a control added
        // behind the requests would move them all each time.
        self.0.highest =
            challenges.iter().map(OpenedPopChallenge::body_part_id).fold(highest, BodyPartID::max);
        let mut add = || {
            for challenge in challenges {
                challenge.with_answer(|answer| self.add_control(answer))?;
            }
            challenges.iter().try_for_each(|challenge| {
                let request = Encoded(challenge.request().raw);
                self.0.add(Sequence::Req, challenge.body_part_id(), &request).map(|_| ())
            })
        };
        let added = add();
        if added.is_err() {
            self.0.take_back(lens, highest);
        }
        added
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
    /// An RA passes on a request that has a POP link witness with the client's whole message,
    /// nested by [`add_content_info`](Self::add_content_info): the witness is the MAC of the random
    /// string in that message.
    ///
    /// # Errors
    /// [`CMCError::RepeatedBodyPartID`] if two parts have one number,
    /// [`CMCError::TooManyBodyParts`] for more than 4096 whose numbers are out of order,
    /// [`CMCError::NoPopLinkRandom`] and [`CMCError::MissingPopLinkWitness`] if a message that has
    /// one part of a [POP link](crate::cmc::PopLinkWitnessV2) lacks another,
    /// [`CMCError::PopLinkWitnessNotCovered`] for a CRMF request whose proof of possession is not
    /// over its witness, and
    /// [`CMCError::ASN1`] with [`ErrorKind::InsufficientSize`] if the scratch space is too
    /// small: it holds the whole message.
    pub fn finish(self) -> Result<&'s [u8], CMCError> {
        let message = self.0.finish(PKI_DATA)?;
        check_pop_links(&PKIData::from_ber_with(message, &READ_BACK)?)?;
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

    /// Adds a [`CMCStatusInfoV2`] of [`SUCCESS`](CMCStatus::SUCCESS) for the parts of the request
    /// numbered `body_list`, or for the whole of it, [`BodyPartID::CURRENT`]. What is in a message
    /// nested in the request has a path, and its status is added with
    /// [`add_control`](Self::add_control).
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] if `body_list` is empty, and those of
    /// [`add_control`](Self::add_control).
    pub fn add_success(&mut self, body_list: &[BodyPartID]) -> Result<BodyPartID, CMCError> {
        self.add_status(&numbers(body_list)?, CMCStatusInfoV2::new(CMCStatus::SUCCESS, &[]))
    }

    /// As [`add_success`](Self::add_success), of [`FAILED`](CMCStatus::FAILED) for the reason
    /// `fail_info`. `text` goes to whoever sent the request, and is for a person: nothing in it
    /// that only the operator should know.
    ///
    /// # Errors
    /// Those of [`add_success`](Self::add_success), and [`CMCError::InvalidForCreation`] for a
    /// `fail_info` that is none of RFC 10002's and not in the range from 1000 to 1999.
    pub fn add_failure(
        &mut self,
        body_list: &[BodyPartID],
        fail_info: CMCFailInfo,
        text: Option<&str>,
    ) -> Result<BodyPartID, CMCError> {
        let mut status = CMCStatusInfoV2::new(CMCStatus::FAILED, &[])
            .with_other_info(OtherInfoV2::failInfo(fail_info));
        if let Some(text) = text {
            status = status.with_status_string(text);
        }
        self.add_status(&numbers(body_list)?, status)
    }

    /// As [`add_success`](Self::add_success), of [`PENDING`](CMCStatus::PENDING): the client asks
    /// again with the token, not before the time. Whoever has the token can ask, so that it is one
    /// that nobody can guess, and is not by itself a reason to hand anything out.
    ///
    /// # Errors
    /// Those of [`add_success`](Self::add_success).
    pub fn add_pending(
        &mut self,
        body_list: &[BodyPartID],
        pend_info: &PendInfo<'_>,
    ) -> Result<BodyPartID, CMCError> {
        let status = CMCStatusInfoV2::new(CMCStatus::PENDING, &[])
            .with_other_info(OtherInfoV2::pendInfo(pend_info.clone()));
        self.add_status(&numbers(body_list)?, status)
    }

    /// Adds `challenge`, whose value is encrypted in `cms`: the status
    /// [`FAILED`](CMCStatus::FAILED) for its request with
    /// [`POP_REQUIRED`](CMCFailInfo::POP_REQUIRED), and the
    /// [`EncryptedPOP`](crate::cmc::EncryptedPOP), whose number is given back. It has the request
    /// to the octet as it was received. The other parts of the request get a status of their own.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] if `cms` is not an enveloped-data or an
    /// authenticated-enveloped-data of `id-data` for one recipient, named by
    /// [`PopChallenge::recipient_identifier`]. **Whether it has the challenge's value, encrypted to
    /// the request's key, does not show.** Otherwise those of [`add_control`](Self::add_control).
    #[cfg(feature = "mac")]
    pub fn add_pop_challenge(
        &mut self,
        challenge: &PopChallenge<'_, '_>,
        cms: &ContentInfo<'_>,
    ) -> Result<BodyPartID, CMCError> {
        challenge.check_encrypted(cms)?;
        let hash = challenge.hash();
        let mut witness = [0; MAX_MAC_LEN];
        let len = challenge.witness_out(&mut witness);
        let request = Encoded(challenge.request().raw);
        let (mac, hash) =
            (hmac_identifier(hash.hmac_id()), AlgorithmIdentifier::new(hash.hash_id()));
        let witness = OctetString::new(witness.get(..len).unwrap_or_default());
        let parts: [&dyn Encode; 5] = [&request, cms, &mac, &hash, &witness];
        let value = Constructed(SEQUENCE, &parts);
        let (lens, highest) = (self.0.lens, self.0.highest);
        let added = self
            .add_failure(&[challenge.body_part_id()], CMCFailInfo::POP_REQUIRED, None)
            .and_then(|_| self.0.add_control(&oid::ID_CMC_ENCRYPTED_POP, &value));
        if added.is_err() {
            self.0.take_back(lens, highest);
        }
        added
    }

    /// Adds `status` with `body_list` for its own, which is empty.
    fn add_status(
        &mut self,
        body_list: &dyn Encode,
        status: CMCStatusInfoV2<'_>,
    ) -> Result<BodyPartID, CMCError> {
        status.check_for_creation()?;
        let members: [&dyn Encode; 4] =
            [&status.cmc_status, body_list, &status.status_string, &status.other_info];
        self.0.add_control(&CMCStatusInfoV2::ATTR_TYPE, &Constructed(SEQUENCE, &members))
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
    /// identifier: [`add_readable_returned_controls`](Self::add_readable_returned_controls) is for
    /// it.
    pub fn add_returned_controls(
        &mut self,
        request: &PKIData<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Option<[u8; NONCE_LEN]>, CMCError> {
        let (lens, highest) = (self.0.lens, self.0.highest);
        let added = self.add_returned(request, rng);
        if added.is_err() {
            self.0.take_back(lens, highest);
        }
        added
    }

    /// As [`add_returned_controls`](Self::add_returned_controls) for the answer that **refuses**
    /// `request`, which may be why: of the same controls it adds those that can be read, and leaves
    /// out without a word a transaction identifier or a nonce that is there twice and whatever does
    /// not decode. **Everything behind a control that does not decode as a [`TaggedAttribute`] is
    /// left out too**, since where the next one starts is not known. A client may not know such an
    /// answer for its own. Only `add_returned_controls` shows that a request can be answered as it
    /// has to be before it is acted on.
    ///
    /// # Errors
    /// [`CMCError::RNG`] if `rng` fails, and [`CMCError::ASN1`] if the scratch space is too small,
    /// a [`DataReturn`] being as long as the client made it. On an error nothing is added.
    pub fn add_readable_returned_controls(
        &mut self,
        request: &PKIData<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Option<[u8; NONCE_LEN]>, CMCError> {
        let (lens, highest) = (self.0.lens, self.0.highest);
        let added = self.add_readable(request, rng);
        if added.is_err() {
            self.0.take_back(lens, highest);
        }
        added
    }

    fn add_readable(
        &mut self,
        request: &PKIData<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Option<[u8; NONCE_LEN]>, CMCError> {
        if let Some(transaction_id) = sole_readable::<TransactionId<'_>>(request) {
            self.add_control(&transaction_id)?;
        }
        let mut made = None;
        if let Some(SenderNonce(nonce)) = sole_readable(request) {
            made = Some(self.add_nonces(nonce, rng)?);
        }
        for control in request.control_sequence.iter().flatten() {
            if let Ok(Some(data_return)) = control.value::<DataReturn<'_>>() {
                self.add_control(&data_return)?;
            }
        }
        Ok(made)
    }

    /// Adds `nonce`, the client's, as the recipient's, and a new one, which is returned.
    fn add_nonces(
        &mut self,
        nonce: OctetString<'_>,
        rng: &mut dyn RNG,
    ) -> Result<[u8; NONCE_LEN], CMCError> {
        self.add_control(&RecipientNonce(nonce))?;
        let mut octets = [0; NONCE_LEN];
        self.add_control(&SenderNonce::from_rng(rng, &mut octets)?)?;
        Ok(octets)
    }

    /// If `request` has [`unrecognized_controls`](PKIData::unrecognized_controls), with the same
    /// `recognized`, adds the one status that refuses it for them, [`FAILED`](CMCStatus::FAILED)
    /// with [`BAD_REQUEST`](CMCFailInfo::BAD_REQUEST) and all their numbers, and gives `true`:
    /// **nothing that the request asks is then to be done**. `false` is that there is none, and
    /// nothing was added. Controls that an RA has processed
    /// ([`ControlsProcessed`](crate::cmc::ControlsProcessed)) are refused too: a CA that takes them
    /// goes over `unrecognized_controls` itself.
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if a control does not decode, and the message is to be refused too, or if
    /// the scratch space is too small, and nothing was added.
    pub fn refuse_unrecognized_controls(
        &mut self,
        request: &PKIData<'_>,
        recognized: &[OID<'_>],
    ) -> Result<bool, CMCError> {
        if request.first_unrecognized_control(recognized)?.is_none() {
            return Ok(false);
        }
        let status = CMCStatusInfoV2::new(CMCStatus::FAILED, &[])
            .with_other_info(OtherInfoV2::failInfo(CMCFailInfo::BAD_REQUEST));
        self.add_status(&Unrecognized { request, recognized }, status)?;
        Ok(true)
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
            made = Some(self.add_nonces(nonce, rng)?);
        }
        for data_return in request.controls::<DataReturn<'_>>()? {
            self.add_control(&data_return.1)?;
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
