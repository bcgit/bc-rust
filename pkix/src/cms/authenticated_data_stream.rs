//! Authenticated-data written and read a piece at a time. The MAC is over the content,
//! or over the authenticated attributes that follow it and hold its digest (RFC 5652
//! Section 9.2), so either way the content passes once and is not kept.

use crate::any_digest::AnyDigest;
use crate::asn1::{
    Asn1, Config, OID, OctetString, SetOf, SetOfIter, Tag, WithRaw, decode_from_slice,
    encode_to_slice,
};
use crate::operator::mac::{
    HMACInputVerifierProvider, InputMACVerifier, InputMACVerifierProvider, MAX_MAC_LEN,
    OutputMACCalculator,
};
use crate::operator::{MAX_DIGEST_LEN, zeroized_on_error};
use crate::scratch::Scratch;
use crate::x509::AlgorithmIdentifier;

use crate::cms::authenticated_data::{
    AuthenticatedAttributes, AuthenticatedDataBuilder, BUILT_ATTRIBUTES, check_attributes,
    check_message_digest, check_no_attributes, check_written_mac, content_digest,
    content_digest_for, key_taken, push_authenticated,
};
use crate::cms::create::{Attribute, AttributeList};
use crate::cms::enveloped_data::{OriginatorInfo, RecipientIdentifier, RecipientInfo};
use crate::cms::error::CMSError;
use crate::cms::oid::ID_CT_AUTH_DATA;
use crate::cms::recipient::{
    Recipient, RecipientKeyUnwrapper, password_recipients, recipient_for, recipient_for_kek,
};
use crate::cms::signed_data::{EncapsulatedContentInfo, SignedAttributes};
use crate::cms::stream::{
    Opening, Out, Piece, Scanner, Seen, Segments, StreamEvent, StreamStep, insufficient, malformed,
};

impl<'s, 'm, M: OutputMACCalculator<'m>, const MAX_RECIPIENTS: usize>
    AuthenticatedDataBuilder<'s, M, MAX_RECIPIENTS>
{
    /// Writes the start of a BER `ContentInfo`, everything before the content, into the
    /// front of `out`, and returns its length with the writer for the rest, which holds
    /// the calculator.
    ///
    /// # Errors
    /// As [`finish_out`](Self::finish_out); `out` is left zeroized.
    pub fn start_stream_out(
        self,
        out: &mut [u8],
    ) -> Result<(usize, AuthenticatedDataStreamWriter<'s, M>), CMSError> {
        let attributes = self.attributes();
        let (calculator, content_type) = (self.calculator, self.content_type);
        let (originator, detached) = (self.originator, self.detached);
        let digest_algorithm = AlgorithmIdentifier::new(calculator.digest_algorithm());
        check_written_mac(&calculator.algorithm_identifier())?;
        let digest = match &attributes {
            Some(attributes) => {
                attributes.check()?;
                Some(content_digest(&digest_algorithm, false)?)
            }
            None => None,
        };
        let len = zeroized_on_error(out, |out| {
            self.recipients.finish(0, |recipients, _| {
                let mut out = Out::new(out);
                // ContentInfo, its contentType, [0] EXPLICIT, AuthenticatedData.
                out.bytes(&[0x30, 0x80])?;
                out.value(&ID_CT_AUTH_DATA)?;
                out.bytes(&[0xa0, 0x80, 0x30, 0x80])?;
                // Version 0: the originator's certificates and CRLs are X.509's.
                out.value(&0u8)?;
                out.originator(&originator)?;
                out.value(&recipients)?;
                out.value(&calculator.algorithm_identifier())?;
                if digest.is_some() {
                    // digestAlgorithm [1] IMPLICIT.
                    let at = out.len();
                    out.value(&digest_algorithm)?;
                    out.retag(at, 0xa1);
                }
                if detached {
                    let absent = EncapsulatedContentInfo {
                        e_content_type: content_type.clone(),
                        e_content: None,
                    };
                    out.value(&absent)?;
                } else {
                    // EncapsulatedContentInfo, as far as eContent [0] EXPLICIT and its
                    // constructed OCTET STRING.
                    out.bytes(&[0x30, 0x80])?;
                    out.value(&content_type)?;
                    out.bytes(&[0xa0, 0x80, 0x24, 0x80])?;
                }
                Ok(out.len())
            })
        })?;
        let writer = AuthenticatedDataStreamWriter {
            calculator,
            digest,
            attributes,
            content_type,
            detached,
        };
        Ok((len, writer))
    }
}

/// Writes the content and the end of an authenticated-data message begun by
/// [`AuthenticatedDataBuilder::start_stream_out`].
pub struct AuthenticatedDataStreamWriter<'s, M> {
    calculator: M,
    digest: Option<AnyDigest>,
    attributes: Option<AuthenticatedAttributes<'s>>,
    content_type: OID<'s>,
    detached: bool,
}

impl<'m, M: OutputMACCalculator<'m>> AuthenticatedDataStreamWriter<'_, M> {
    /// Authenticates `content` and writes it as one segment into the front of `out`,
    /// which must hold [`SEGMENT_OVERHEAD`](crate::cms::SEGMENT_OVERHEAD) more than it.
    /// Returns the length written.
    ///
    /// # Errors
    /// [`CMSError::ContentNotDetached`] for a detached message, whose content goes to
    /// [`authenticate_content`](Self::authenticate_content), and [`CMSError::ASN1`] with
    /// `InsufficientSize`.
    pub fn update_out(&mut self, content: &[u8], out: &mut [u8]) -> Result<usize, CMSError> {
        if self.detached {
            return Err(CMSError::ContentNotDetached);
        }
        let mut out = Out::new(out);
        out.segment(|body| {
            let slot = body.get_mut(..content.len()).ok_or_else(|| insufficient(content.len()))?;
            slot.copy_from_slice(content);
            Ok::<_, CMSError>(content.len())
        })?;
        self.authenticate_content(content);
        Ok(out.len())
    }

    /// Authenticates `content` without writing it: the content of a detached message,
    /// which [`update_out`](Self::update_out) is not given.
    pub fn authenticate_content(&mut self, content: &[u8]) {
        match &mut self.digest {
            Some(digest) => digest.do_update(content),
            None => self.calculator.do_update(content),
        }
    }

    /// A length of `out` that serves [`finish_out`](Self::finish_out).
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if an attribute's length cannot be had.
    pub fn finish_len(&self) -> Result<usize, CMSError> {
        let attributes = match &self.attributes {
            Some(attributes) => attributes.room(&self.content_type)?,
            None => 0,
        };
        // The ends of the content and of the message, and the MAC with its header.
        Ok(attributes + MAX_MAC_LEN + 24)
    }

    /// Writes the end of the content, the authenticated attributes, the MAC, the
    /// unauthenticated attributes and the end of the message into the front of `out`, and
    /// returns the length. [`finish_len`](Self::finish_len) octets serve.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with `InsufficientSize`, and the calculator's own; `out` is left
    /// zeroized.
    pub fn finish_out(self, out: &mut [u8]) -> Result<usize, CMSError> {
        let mut calculator = self.calculator;
        let (attributes, content_type) = (self.attributes, self.content_type);
        let (digest, detached) = (self.digest, self.detached);
        zeroized_on_error(out, |out| {
            let mut out = Out::new(out);
            if !detached {
                // The OCTET STRING, eContent [0] and EncapsulatedContentInfo.
                out.ends(3)?;
            }
            let mac_algorithm = calculator.algorithm_identifier();
            let digest_algorithm = AlgorithmIdentifier::new(calculator.digest_algorithm());
            let mut content_digest = [0u8; MAX_DIGEST_LEN];
            if let (Some(attributes), Some(digest)) = (&attributes, &digest) {
                let len = digest.digest_out(&mut content_digest);
                let protection =
                    attributes.algorithm_protection.then_some((&digest_algorithm, &mac_algorithm));
                let mut authenticated = AttributeList::<
                    { BUILT_ATTRIBUTES + AuthenticatedAttributes::MAX_ATTRIBUTES },
                >::new();
                push_authenticated(
                    &mut authenticated,
                    &content_type,
                    content_digest.get(..len).unwrap_or(&[]),
                    protection,
                    attributes.authenticated,
                );
                let set = authenticated.sorted(out.free())?;
                // Section 9.2: the MAC is over the attributes under their SET tag, and the
                // message has them under authAttrs [2] IMPLICIT.
                let at = out.len();
                let encoded = encode_to_slice(&set, out.free())?;
                calculator.do_update(encoded);
                let len = encoded.len();
                out.claim(len);
                out.retag(at, 0xa2);
            }
            let mut mac = [0u8; MAX_MAC_LEN];
            let mac_len = calculator.do_final_out(&mut mac)?;
            out.value(&OctetString::new(mac.get(..mac_len).unwrap_or(&[])))?;
            let unauthenticated = attributes.as_ref().map_or(&[][..], |a| a.unauthenticated);
            if !unauthenticated.is_empty() {
                let mut list = AttributeList::<{ AuthenticatedAttributes::MAX_ATTRIBUTES }>::new();
                for attribute in unauthenticated {
                    list.push(Attribute::Encoded(attribute.clone()));
                }
                let set = list.sorted(out.free())?;
                // unauthAttrs [3] IMPLICIT.
                let at = out.len();
                out.value(&set)?;
                out.retag(at, 0xa3);
            }
            // AuthenticatedData, [0], ContentInfo.
            out.ends(3)?;
            Ok(out.len())
        })
    }
}

/// What an authenticated-data message has before its content: `AuthenticatedData`'s
/// version, originator, recipients and algorithms, and `EncapsulatedContentInfo`'s type
/// (RFC 5652 Section 9.1).
#[derive(Asn1, Clone, Debug)]
pub struct AuthenticatedDataHeader<'a> {
    /// The syntax version.
    #[asn1(constraint = "0..5")]
    pub version: u8,
    /// The originator's certificates and CRLs.
    #[asn1(implicit = 0)]
    pub originator_info: Option<OriginatorInfo<'a>>,
    /// The per-recipient information.
    pub recipient_infos: SetOf<'a, RecipientInfo<'a>>,
    /// The message authentication code algorithm, with its parameters.
    pub mac_algorithm: AlgorithmIdentifier<'a>,
    /// The algorithm the content is digested with, in a message that has authenticated
    /// attributes.
    #[asn1(implicit = 1)]
    pub digest_algorithm: Option<AlgorithmIdentifier<'a>>,
    /// The type of the content.
    pub content_type: OID<'a>,
}

impl<'a> AuthenticatedDataHeader<'a> {
    /// The recipients.
    pub fn recipients(&self) -> SetOfIter<'a, RecipientInfo<'a>> {
        self.recipient_infos.iter()
    }

    /// The password recipients, in order, as
    /// [`EnvelopedData::password_recipients`](crate::cms::EnvelopedData::password_recipients)
    /// has them.
    pub fn password_recipients(&self) -> impl Iterator<Item = Result<Recipient<'a>, CMSError>> {
        password_recipients(self.recipients())
    }

    /// The entry for the recipient whose certificate `rid` names, whatever its kind.
    ///
    /// # Errors
    /// [`CMSError::NoRecipient`] if there is none, and [`CMSError::ASN1`] if an entry is
    /// malformed.
    pub fn recipient_for(&self, rid: &RecipientIdentifier<'_>) -> Result<Recipient<'a>, CMSError> {
        recipient_for(self.recipients(), rid)
    }

    /// The entry for the key-encryption key `key_identifier` names.
    ///
    /// # Errors
    /// [`CMSError::NoRecipient`] if there is none, and [`CMSError::ASN1`] if an entry is
    /// malformed.
    pub fn recipient_for_kek(&self, key_identifier: &[u8]) -> Result<Recipient<'a>, CMSError> {
        recipient_for_kek(self.recipients(), key_identifier)
    }

    /// The MAC verifier under the key `unwrapper` recovers from `recipient`, for the
    /// reader's [`update`](AuthenticatedDataStreamReader::update) and
    /// [`finish`](AuthenticatedDataStreamReader::finish). The one verifier sees the
    /// message once, so a provider that
    /// [accepts attributes as read](InputMACVerifierProvider::accepts_authenticated_as_read)
    /// gets no second check over them: `finish` checks the MAC over their DER form alone.
    ///
    /// The reader readies a SHA-1 content digest whatever the MAC; whether `provider`
    /// [takes it](InputMACVerifierProvider::accepts_sha1_content_digest) is asked here, as
    /// [`AuthenticatedData::verify_with`](crate::cms::AuthenticatedData::verify_with)
    /// asks it, and no verifier is handed out for a message it is refused for.
    ///
    /// # Errors
    /// As [`AuthenticatedData::verify_with`](crate::cms::AuthenticatedData::verify_with),
    /// before the verification.
    pub fn verifier_with<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::Verifier, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputMACVerifierProvider,
    {
        let algorithm = &self.mac_algorithm;
        if let Some(digest_algorithm) = &self.digest_algorithm {
            content_digest_for(provider, algorithm, digest_algorithm)?;
        }
        unwrapper.content_key(
            recipient,
            |key| key_taken(provider, algorithm, key),
            |key| Ok(provider.get(algorithm, key)?),
        )
    }

    /// [`verifier_with`](Self::verifier_with) with the MAC algorithms of
    /// [`HMACInputVerifierProvider::new`], which HMAC with SHA-1 is not among.
    ///
    /// # Errors
    /// As [`verifier_with`](Self::verifier_with).
    pub fn verifier<U, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
    ) -> Result<<HMACInputVerifierProvider as InputMACVerifierProvider>::Verifier, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.verifier_with(recipient, unwrapper, &HMACInputVerifierProvider::new())
    }
}

/// What follows the content: `authAttrs [2] IMPLICIT AuthAttributes OPTIONAL, mac
/// MessageAuthenticationCode`, as the reader captured it.
#[derive(Asn1)]
struct Trailer<'a> {
    /// Captured under the SET tag, which is how they are authenticated.
    auth_attrs: Option<WithRaw<'a, SignedAttributes<'a>>>,
    mac: OctetString<'a>,
}

/// The last member of `AuthenticatedData` read after the content, which are in the order
/// of Section 9.1.
#[derive(Clone, Copy)]
enum Tail {
    Start,
    AuthAttrs,
    #[allow(clippy::upper_case_acronyms)] // the field's name
    MAC,
    UnauthAttrs,
}

#[derive(Clone, Copy)]
enum State {
    /// The fields of `AuthenticatedData` as far as `macAlgorithm`.
    Fields,
    /// `digestAlgorithm`, before `EncapsulatedContentInfo`.
    Algorithms,
    /// The type in `EncapsulatedContentInfo`, before the content.
    Info,
    Content(Segments),
    /// What is left of `EncapsulatedContentInfo` after the content.
    AfterContent,
    /// The attributes and the MAC, as far as the member named.
    Tail(Tail),
    /// What follows `AuthenticatedData`.
    Closing,
}

/// Reads an authenticated-data message a piece at a time, BER or DER: [`step`](Self::step)
/// is given the input as it arrives and reports the header, then the content in pieces,
/// then the end. The caller makes a verifier once the header is there
/// ([`AuthenticatedDataHeader::verifier_with`]), gives each piece of the content to
/// [`update`](Self::update) with it, and at the end [`finish`](Self::finish) checks the
/// MAC: only then is the content the message's. `scratch` holds the header and the
/// attributes as encoded.
///
/// The unauthenticated attributes are passed over without being decoded, where
/// [`AuthenticatedData`](crate::cms::AuthenticatedData) reads them, and a recipient's entry
/// is decoded when it is asked for, so one that is malformed does not stop another
/// recipient. A MAC whose OCTET STRING is constructed is refused
/// (`ConstructedNotAllowed`).
pub struct AuthenticatedDataStreamReader<'s> {
    scanner: Scanner<'s>,
    opening: Opening,
    state: State,
    header: (usize, usize),
    trailer: (usize, usize),
    digest: Option<AnyDigest>,
}

impl<'s> AuthenticatedDataStreamReader<'s> {
    /// A reader at the start of a message.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        Self::over(Scratch::Fixed(scratch))
    }

    /// As [`new`](Self::new), with a scratch that is lengthened to what the message has
    /// around its content: an empty `Vec` will do. Nothing bounds that, so a message of
    /// unknown origin is better read over a slice.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        Self::over(Scratch::Growing(scratch))
    }

    fn over(scratch: Scratch<'s>) -> Self {
        AuthenticatedDataStreamReader {
            scanner: Scanner::new(scratch),
            opening: Opening::ContentInfo,
            state: State::Fields,
            header: (0, 0),
            trailer: (0, 0),
            digest: None,
        }
    }

    /// Reads on from `input`, as
    /// [`EnvelopedDataStreamReader::step`](crate::cms::EnvelopedDataStreamReader::step)
    /// does.
    ///
    /// # Errors
    /// [`CMSError::NotAuthenticatedData`] for another content type, [`CMSError::ASN1`] for
    /// a message that is not an authenticated-data one, is cut short, or has a header and
    /// attributes longer than the scratch (`InsufficientSize`), and
    /// [`CMSError::DigestAlgorithmMismatch`] for a `digestAlgorithm` that is served to no
    /// provider.
    /// Every step after a refusal is refused, as an [`CMSError::ASN1`].
    pub fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CMSError> {
        let (opening, state) = (&mut self.opening, &mut self.state);
        let (header, trailer) = (&mut self.header, &mut self.trailer);
        let step = self.scanner.step(input, eof, |scanner, seen, raw| {
            if *opening != Opening::Open {
                let wrong = CMSError::NotAuthenticatedData;
                opening.advance(scanner, &seen, raw, &ID_CT_AUTH_DATA, wrong)?;
                return Ok(None);
            }
            match (*state, seen) {
                // macAlgorithm, the first SEQUENCE among the fields.
                (State::Fields, Seen::Start(tag, true, 3)) if tag == Tag::SEQUENCE => {
                    scanner.capture(raw, 3)?;
                    *state = State::Algorithms;
                }
                // EncapsulatedContentInfo, the second.
                (State::Algorithms, Seen::Start(tag, true, 3)) if tag == Tag::SEQUENCE => {
                    *state = State::Info;
                }
                (State::Fields | State::Algorithms, Seen::Start(_, _, 3)) => {
                    scanner.capture(raw, 3)?;
                }
                // eContent [0] EXPLICIT, around the OCTET STRING.
                (State::Info, Seen::Start(tag, true, 4)) if tag == Tag::context(0) => {
                    *header = scanner.seal()?;
                    *state = State::Content(Segments::at(4));
                    return Ok(Some(StreamEvent::Header));
                }
                (State::Info, Seen::Start(_, _, 4)) => scanner.capture(raw, 4)?,
                (
                    State::Fields | State::Algorithms | State::Info | State::Tail(_),
                    Seen::Captured,
                ) => {}
                // No eContent: the content is held elsewhere.
                (State::Info, Seen::Finish(3)) => {
                    *header = scanner.seal()?;
                    *state = State::Tail(Tail::Start);
                    return Ok(Some(StreamEvent::Header));
                }
                (State::Content(segments), seen) => match segments.take(scanner, seen)? {
                    Piece::Framing => {}
                    Piece::Content(bytes) => return Ok(Some(StreamEvent::Content(bytes))),
                    Piece::End => *state = State::AfterContent,
                },
                (State::AfterContent, Seen::Finish(3)) => *state = State::Tail(Tail::Start),
                // authAttrs [2], kept as the SET the MAC is computed over.
                (State::Tail(Tail::Start), Seen::Start(tag, true, 3)) if tag == Tag::context(2) => {
                    scanner.capture_as(raw, 3, 0x31)?;
                    *state = State::Tail(Tail::AuthAttrs);
                }
                (State::Tail(Tail::Start | Tail::AuthAttrs), Seen::Start(tag, _, 3))
                    if tag == Tag::OCTET_STRING =>
                {
                    scanner.capture(raw, 3)?;
                    *state = State::Tail(Tail::MAC);
                }
                // unauthAttrs [3], once and after the MAC.
                (State::Tail(Tail::MAC), Seen::Start(tag, true, 3)) if tag == Tag::context(3) => {
                    scanner.skip()?;
                    *state = State::Tail(Tail::UnauthAttrs);
                }
                (State::Tail(Tail::UnauthAttrs), Seen::Finish(3)) => {}
                (State::Tail(Tail::MAC | Tail::UnauthAttrs), Seen::Finish(2)) => {
                    *trailer = scanner.seal()?;
                    *state = State::Closing;
                }
                (State::Closing, Seen::Finish(1)) => {}
                (State::Closing, Seen::Finish(0)) => scanner.finish(),
                _ => return Err(malformed(scanner.position())),
            }
            Ok(None)
        })?;
        if step.event == StreamEvent::Header
            && let Err(error) = self.start_digest()
        {
            self.scanner.refuse(&error);
            return Err(error);
        }
        Ok(step)
    }

    /// Readies the digest of the content, for a message that names one.
    fn start_digest(&mut self) -> Result<(), CMSError> {
        let header: AuthenticatedDataHeader<'_> =
            decode_from_slice(self.scanner.sealed(self.header), &Config::BER)?;
        self.digest = match &header.digest_algorithm {
            // SHA-1 among them: the provider is not known yet, and the content reaches the
            // digest through `update`, with the verifier `verifier_with` hands out only
            // where its provider takes SHA-1 beside the message's MAC.
            Some(algorithm) => Some(content_digest(algorithm, true)?),
            None => None,
        };
        Ok(())
    }

    /// The header, once [`step`](Self::step) has reported it.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if what precedes the content is not an authenticated-data
    /// message's.
    pub fn header(&self) -> Result<AuthenticatedDataHeader<'_>, CMSError> {
        Ok(decode_from_slice(self.scanner.sealed(self.header), &Config::BER)?)
    }

    /// The MAC verifier for the recipient `rid` names, once [`step`](Self::step) has
    /// reported the header: [`AuthenticatedDataHeader::recipient_for`] and then
    /// [`verifier_with`](AuthenticatedDataHeader::verifier_with).
    ///
    /// # Errors
    /// Those of the two, and of [`header`](Self::header).
    pub fn verifier_for_with<U, P, Kind>(
        &self,
        rid: &RecipientIdentifier<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::Verifier, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputMACVerifierProvider,
    {
        let header = self.header()?;
        header.verifier_with(&header.recipient_for(rid)?, unwrapper, provider)
    }

    /// As [`verifier_for_with`](Self::verifier_for_with), for the recipient who holds the
    /// key-encryption key `key_identifier` names.
    ///
    /// # Errors
    /// As [`verifier_for_with`](Self::verifier_for_with).
    pub fn verifier_for_kek_with<U, P, Kind>(
        &self,
        key_identifier: &[u8],
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::Verifier, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputMACVerifierProvider,
    {
        let header = self.header()?;
        header.verifier_with(&header.recipient_for_kek(key_identifier)?, unwrapper, provider)
    }

    /// Takes the next of the content, with the verifier made from the header: each piece
    /// [`step`](Self::step) reports, or the content of a detached message, of which it
    /// reports none. The content goes to the digest in a message with authenticated
    /// attributes and to `verifier` in one without.
    pub fn update<V: InputMACVerifier>(&mut self, verifier: &mut V, content: &[u8]) {
        match &mut self.digest {
            Some(digest) => digest.do_update(content),
            None => verifier.do_update(content),
        }
    }

    fn trailer(&self) -> Result<Trailer<'_>, CMSError> {
        self.scanner.ended()?;
        Ok(decode_from_slice(self.scanner.sealed(self.trailer), &Config::BER)?)
    }

    /// The authenticated attributes, once [`step`](Self::step) has reported the end.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if what follows the content is not attributes and a MAC, and
    /// with `Truncated` before the end.
    pub fn auth_attrs(&self) -> Result<Option<SignedAttributes<'_>>, CMSError> {
        Ok(self.trailer()?.auth_attrs.map(|attributes| attributes.value))
    }

    /// Checks the MAC, once [`step`](Self::step) has reported the end: `verifier` is the
    /// one [`update`](Self::update) was given. Only when this returns is the content the
    /// message's.
    ///
    /// The checks are those of
    /// [`AuthenticatedData::verify_with`](crate::cms::AuthenticatedData::verify_with),
    /// but that authenticated attributes that are not DER are authenticated in their DER
    /// form alone.
    ///
    /// A `verifier` that this reader or its header did not make is not refused where the
    /// content digest is SHA-1, whatever its provider takes: a caller that makes its own
    /// checks the header's `digest_algorithm` itself.
    ///
    /// # Errors
    /// As [`AuthenticatedData::verify_with`](crate::cms::AuthenticatedData::verify_with),
    /// and [`CMSError::ASN1`] with `Truncated` before the end and with `ConstraintViolated`
    /// for a message that has one of `digestAlgorithm` and `authAttrs` without the other.
    pub fn finish<V: InputMACVerifier>(&self, mut verifier: V) -> Result<(), CMSError> {
        let trailer = self.trailer()?;
        let header = self.header()?;
        match (&trailer.auth_attrs, &header.digest_algorithm, &self.digest) {
            (Some(WithRaw { value: attributes, .. }), Some(digest_algorithm), Some(hash)) => {
                let content_type = &header.content_type;
                check_attributes(
                    attributes, content_type, digest_algorithm, &header.mac_algorithm,
                )?;
                let mut digest = [0u8; MAX_DIGEST_LEN];
                let len = hash.digest_out(&mut digest);
                check_message_digest(attributes, digest.get(..len).unwrap_or(&[]))?;
                attributes.write_der_for_signature(&mut |piece| verifier.do_update(piece))?;
            }
            (None, None, _) => check_no_attributes(&header.content_type)?,
            // "If the digestAlgorithm field is present, then the authAttrs field MUST
            // also be present", and the other way about.
            _ => return Err(malformed(0)),
        }
        Ok(verifier.do_verify_final(trailer.mac.as_bytes())?)
    }
}
