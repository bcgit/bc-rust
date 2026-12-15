//! Authenticated-enveloped-data written and read a piece at a time.
//!
//! The authenticated attributes follow the content in the message and precede it in the
//! cipher's input (RFC 5083 Section 2.2), so the decrypting worker is given them at the
//! end, with the tag.

use crate::asn1::{
    Asn1, Config, OID, OctetString, SetOf, SetOfIter, Tag, WithRaw, decode_from_slice,
};
#[cfg(feature = "aes")]
use crate::operator::aes::AESInputDecryptorProvider;
use crate::operator::{
    AEADDecryptStream, AEADEncryptStream, AEADEncryptStreamKey, InputAEADDecryptorProvider,
    MAX_STREAM_FINAL_LEN, OutputAEADEncryptor, zeroized_on_error,
};
use crate::scratch::Scratch;
use crate::x509::AlgorithmIdentifier;

use crate::cms::auth_enveloped_data::{
    AuthEnvelopedDataBuilder, MAX_AUTH_ATTRS_LEN, check_auth_attrs_len,
};
use crate::cms::create::{Attribute, AttributeSet};
use crate::cms::enveloped_data::RecipientIdentifier;
use crate::cms::enveloped_data::{OriginatorInfo, RecipientInfo};
use crate::cms::error::CMSError;
use crate::cms::oid::{ID_CONTENT_TYPE, ID_CT_AUTH_ENVELOPED_DATA, ID_DATA};
use crate::cms::recipient::{
    Recipient, RecipientKeyUnwrapper, password_recipients, recipient_for, recipient_for_kek,
};
use crate::cms::signed_data::SignedAttributes;
use crate::cms::stream::{
    Opening, Out, Piece, SEGMENT_OVERHEAD, Scanner, Seen, Segments, StreamEvent, StreamStep,
    malformed,
};

/// The longest tag written or read here.
const MAX_MAC_LEN: usize = 32;

impl<'s, E: OutputAEADEncryptor, const MAX_RECIPIENTS: usize>
    AuthEnvelopedDataBuilder<'s, E, MAX_RECIPIENTS>
{
    /// Writes the start of a BER `ContentInfo`, everything before the encrypted content,
    /// into the front of `out`, and returns its length, the writer for the content and the
    /// worker that encrypts it, which has been given the authenticated attributes. The
    /// worker borrows its cipher, which is made of this builder's encryptor and put in
    /// `key`, replacing what was there: the caller holds the place, not a key.
    ///
    /// # Errors
    /// As [`finish_out`](Self::finish_out), and those of
    /// [`OutputAEADEncryptor::stream_key`]; `out` is left zeroized, and `key` empty unless
    /// it is the worker that refused the attributes.
    pub fn start_stream_out<'k>(
        self,
        key: &'k mut Option<E::StreamKey>,
        out: &mut [u8],
    ) -> Result<
        (usize, AuthEnvelopedDataStreamWriter, <E::StreamKey as AEADEncryptStreamKey>::Stream<'k>),
        CMSError,
    > {
        *key = None;
        let encryptor = self.encryptor;
        out.fill(0);
        let stream_key = encryptor.stream_key()?;
        let content_type = self.content_type;
        let stated = self.content_type_attribute || content_type != ID_DATA;
        // The attributes under their SET tag: the AAD (Section 2.2), and what the writer
        // puts after the content.
        let mut auth_attrs = [0u8; MAX_AUTH_ATTRS_LEN];
        let mut auth_attrs_len = 0;
        let originator = self.originator;
        let len = zeroized_on_error(out, |out| {
            if stated {
                let attributes = [Attribute::ContentType(content_type.clone())];
                check_auth_attrs_len(&AttributeSet(&attributes))?;
            }
            self.recipients.finish(0, |recipients, _| {
                let mut out = Out::new(out);
                // ContentInfo, its contentType, [0] EXPLICIT, AuthEnvelopedData.
                out.bytes(&[0x30, 0x80])?;
                out.value(&ID_CT_AUTH_ENVELOPED_DATA)?;
                out.bytes(&[0xa0, 0x80, 0x30, 0x80])?;
                // "It MUST be set to 0."
                out.value(&0u8)?;
                out.originator(&originator)?;
                out.value(&recipients)?;
                // EncryptedContentInfo, as far as encryptedContent [0] IMPLICIT, a
                // constructed OCTET STRING.
                out.bytes(&[0x30, 0x80])?;
                out.value(&content_type)?;
                out.value(&encryptor.algorithm_identifier())?;
                out.bytes(&[0xa0, 0x80])?;
                if stated {
                    let attributes = [Attribute::ContentType(content_type.clone())];
                    let aad =
                        crate::asn1::encode_to_slice(&AttributeSet(&attributes), &mut auth_attrs)?;
                    auth_attrs_len = aad.len();
                }
                Ok(out.len())
            })
        })?;
        let mut stream = key.insert(stream_key).encrypt_stream();
        if auth_attrs_len != 0 {
            let aad = auth_attrs.get(..auth_attrs_len).unwrap_or(&[]);
            if let Err(e) = stream.update_aad(aad) {
                out.fill(0);
                return Err(e.into());
            }
        }
        Ok((len, AuthEnvelopedDataStreamWriter { auth_attrs, auth_attrs_len }, stream))
    }
}

/// Writes the content and the end of an authenticated-enveloped-data message begun by
/// [`AuthEnvelopedDataBuilder::start_stream_out`].
pub struct AuthEnvelopedDataStreamWriter {
    auth_attrs: [u8; MAX_AUTH_ATTRS_LEN],
    auth_attrs_len: usize,
}

impl AuthEnvelopedDataStreamWriter {
    /// The most [`finish_out`](Self::finish_out) writes.
    pub const FINISH_LEN: usize =
        SEGMENT_OVERHEAD + MAX_STREAM_FINAL_LEN + MAX_AUTH_ATTRS_LEN + MAX_MAC_LEN + 12;

    /// Encrypts `content` with `stream` and writes what that produces, as one segment,
    /// into the front of `out`, which must hold [`SEGMENT_OVERHEAD`] more than
    /// [`AEADEncryptStream::update_out_len`] of it. Returns the length written.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with `InsufficientSize`, and the cipher's own.
    pub fn update_out<S: AEADEncryptStream>(
        &mut self,
        stream: &mut S,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
        let mut out = Out::new(out);
        out.segment(|body| stream.update_out(content, body))?;
        Ok(out.len())
    }

    /// Writes the end of the ciphertext, the authenticated attributes, the tag and the
    /// end of the message into the front of `out`, at most
    /// [`FINISH_LEN`](Self::FINISH_LEN) octets, and returns the length.
    ///
    /// # Errors
    /// As [`update_out`](Self::update_out).
    pub fn finish_out<S: AEADEncryptStream>(
        self,
        stream: S,
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
        let mut mac = [0u8; MAX_MAC_LEN];
        let mut mac_len = 0;
        let mut out = Out::new(out);
        out.segment(|body| {
            let (len, tag_len) = stream.finish_out(body, &mut mac)?;
            mac_len = tag_len;
            Ok::<_, CMSError>(len)
        })?;
        // encryptedContent, EncryptedContentInfo.
        out.ends(2)?;
        if let Some(encoded) = self.auth_attrs.get(1..self.auth_attrs_len) {
            // authAttrs [1] IMPLICIT: the SET under the context tag.
            out.bytes(&[0xa1])?;
            out.bytes(encoded)?;
        }
        out.value(&OctetString::new(mac.get(..mac_len).unwrap_or(&[])))?;
        // AuthEnvelopedData, [0], ContentInfo.
        out.ends(3)?;
        Ok(out.len())
    }
}

/// What an authenticated-enveloped-data message has before its content:
/// `AuthEnvelopedData`'s version, originator and recipients, and `EncryptedContentInfo`'s
/// type and algorithm (RFC 5083 Section 2.1).
#[derive(Asn1, Clone, Debug)]
pub struct AuthEnvelopedDataHeader<'a> {
    /// The syntax version: "It MUST be set to 0." It is not interpreted.
    pub version: u8,
    /// The originator's certificates and CRLs.
    #[asn1(implicit = 0)]
    pub originator_info: Option<OriginatorInfo<'a>>,
    /// The per-recipient information.
    pub recipient_infos: SetOf<'a, RecipientInfo<'a>>,
    /// The type of the content that was encrypted.
    pub content_type: OID<'a>,
    /// The content-authenticated-encryption algorithm, with its parameters.
    pub content_encryption_algorithm: AlgorithmIdentifier<'a>,
}

impl<'a> AuthEnvelopedDataHeader<'a> {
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

    /// The content cipher under the key `unwrapper` recovers from `recipient`: its worker
    /// decrypts the content as the reader hands it out.
    ///
    /// # Errors
    /// As [`AuthEnvelopedData::decrypt_with_out`](crate::cms::AuthEnvelopedData::decrypt_with_out), before the decryption.
    pub fn stream_key_with<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputAEADDecryptorProvider,
    {
        let algorithm = &self.content_encryption_algorithm;
        unwrapper.content_key(
            recipient,
            |key| provider.get(algorithm, key).map(|_| ()),
            |key| Ok(provider.stream_key(algorithm, key)?),
        )
    }

    /// [`stream_key_with`](Self::stream_key_with) with the content-encryption algorithms
    /// of [`AESInputDecryptorProvider::new`].
    ///
    /// # Errors
    /// As [`stream_key_with`](Self::stream_key_with).
    #[cfg(feature = "aes")]
    pub fn stream_key<U, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
    ) -> Result<<AESInputDecryptorProvider as InputAEADDecryptorProvider>::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.stream_key_with(recipient, unwrapper, &AESInputDecryptorProvider::new())
    }
}

/// What follows the content: `authAttrs [1] IMPLICIT AuthAttributes OPTIONAL, mac
/// MessageAuthenticationCode`, as the reader captured it.
#[derive(Asn1)]
struct Trailer<'a> {
    /// Captured under the SET tag, which is how they are authenticated.
    auth_attrs: Option<WithRaw<'a, SignedAttributes<'a>>>,
    mac: OctetString<'a>,
}

#[derive(Clone, Copy)]
enum State {
    /// The fields of `AuthEnvelopedData`, before `EncryptedContentInfo`.
    Fields,
    /// The fields of `EncryptedContentInfo`, before the content.
    Info,
    Content(Segments),
    /// What is left of `EncryptedContentInfo` after the content.
    AfterContent,
    /// The attributes and the tag.
    Tail,
    /// What follows `AuthEnvelopedData`.
    Closing,
}

/// Reads an authenticated-enveloped-data message a piece at a time, BER or DER:
/// [`step`](Self::step) is given the input as it arrives and reports the header, then
/// the encrypted content in pieces, then the end, after which
/// [`finish_out`](Self::finish_out) checks the tag. `scratch` holds the header and the
/// attributes as encoded.
///
/// The unauthenticated attributes are passed over.
pub struct AuthEnvelopedDataStreamReader<'s> {
    scanner: Scanner<'s>,
    opening: Opening,
    state: State,
    header: (usize, usize),
    trailer: (usize, usize),
}

impl<'s> AuthEnvelopedDataStreamReader<'s> {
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
        AuthEnvelopedDataStreamReader {
            scanner: Scanner::new(scratch),
            opening: Opening::ContentInfo,
            state: State::Fields,
            header: (0, 0),
            trailer: (0, 0),
        }
    }

    /// Reads on from `input`, as
    /// [`EnvelopedDataStreamReader::step`](crate::cms::EnvelopedDataStreamReader::step)
    /// does.
    ///
    /// # Errors
    /// [`CMSError::NotAuthEnvelopedData`] for another content type, [`CMSError::ASN1`]
    /// for a message that is not an authenticated-enveloped-data one, is cut short, or
    /// has a header and attributes longer than the scratch (`InsufficientSize`). Every step after a
    /// refusal is refused, as an [`CMSError::ASN1`].
    pub fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CMSError> {
        let (opening, state) = (&mut self.opening, &mut self.state);
        let (header, trailer) = (&mut self.header, &mut self.trailer);
        self.scanner.step(input, eof, |scanner, seen, raw| {
            if *opening != Opening::Open {
                let wrong = CMSError::NotAuthEnvelopedData;
                opening.advance(scanner, &seen, raw, &ID_CT_AUTH_ENVELOPED_DATA, wrong)?;
                return Ok(None);
            }
            match (*state, seen) {
                (State::Fields, Seen::Start(tag, true, 3)) if tag == Tag::SEQUENCE => {
                    *state = State::Info;
                }
                (State::Fields, Seen::Start(_, _, 3)) => scanner.capture(raw, 3)?,
                (State::Info, Seen::Start(tag, _, 4)) if tag == Tag::context(0) => {
                    *header = scanner.seal()?;
                    *state = State::Content(Segments::at(4));
                    return Ok(Some(StreamEvent::Header));
                }
                (State::Info, Seen::Start(_, _, 4)) => scanner.capture(raw, 4)?,
                (State::Fields | State::Info | State::Tail, Seen::Captured) => {}
                // No encryptedContent: it is "supplied by other means".
                (State::Info, Seen::Finish(3)) => {
                    *header = scanner.seal()?;
                    *state = State::Tail;
                    return Ok(Some(StreamEvent::Header));
                }
                (State::Content(segments), seen) => match segments.take(scanner, seen)? {
                    Piece::Framing => {}
                    Piece::Content(bytes) => return Ok(Some(StreamEvent::Content(bytes))),
                    Piece::End => *state = State::AfterContent,
                },
                (State::AfterContent, Seen::Finish(3)) => *state = State::Tail,
                // unauthAttrs [2].
                (State::Tail, Seen::Start(tag, _, 3)) if tag == Tag::context(2) => {
                    scanner.skip()?;
                }
                // authAttrs [1], kept as the SET the tag is computed over.
                (State::Tail, Seen::Start(tag, true, 3)) if tag == Tag::context(1) => {
                    scanner.capture_as(raw, 3, 0x31)?;
                }
                (State::Tail, Seen::Start(_, _, 3)) => scanner.capture(raw, 3)?,
                (State::Tail, Seen::Finish(3)) => {}
                (State::Tail, Seen::Finish(2)) => {
                    *trailer = scanner.seal()?;
                    *state = State::Closing;
                }
                (State::Closing, Seen::Finish(1)) => {}
                (State::Closing, Seen::Finish(0)) => scanner.finish(),
                _ => return Err(malformed(scanner.position())),
            }
            Ok(None)
        })
    }

    /// The header, once [`step`](Self::step) has reported it.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if what precedes the content is not an
    /// authenticated-enveloped-data message's.
    pub fn header(&self) -> Result<AuthEnvelopedDataHeader<'_>, CMSError> {
        Ok(decode_from_slice(self.scanner.sealed(self.header), &Config::BER)?)
    }

    /// The content cipher for the recipient `rid` names, once [`step`](Self::step) has
    /// reported the header: [`AuthEnvelopedDataHeader::recipient_for`] and then
    /// [`stream_key_with`](AuthEnvelopedDataHeader::stream_key_with).
    ///
    /// # Errors
    /// Those of the two, and of [`header`](Self::header).
    pub fn stream_key_for_with<U, P, Kind>(
        &self,
        rid: &RecipientIdentifier<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputAEADDecryptorProvider,
    {
        let header = self.header()?;
        header.stream_key_with(&header.recipient_for(rid)?, unwrapper, provider)
    }

    /// As [`stream_key_for_with`](Self::stream_key_for_with), for the recipient who holds the
    /// key-encryption key `key_identifier` names.
    ///
    /// # Errors
    /// As [`stream_key_for_with`](Self::stream_key_for_with).
    pub fn stream_key_for_kek_with<U, P, Kind>(
        &self,
        key_identifier: &[u8],
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputAEADDecryptorProvider,
    {
        let header = self.header()?;
        header.stream_key_with(&header.recipient_for_kek(key_identifier)?, unwrapper, provider)
    }

    /// [`stream_key_for_with`](Self::stream_key_for_with) with the content-encryption
    /// algorithms of [`AESInputDecryptorProvider::new`].
    ///
    /// # Errors
    /// As [`stream_key_for_with`](Self::stream_key_for_with).
    #[cfg(feature = "aes")]
    pub fn stream_key_for<U, Kind>(
        &self,
        rid: &RecipientIdentifier<'_>,
        unwrapper: &U,
    ) -> Result<<AESInputDecryptorProvider as InputAEADDecryptorProvider>::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.stream_key_for_with(rid, unwrapper, &AESInputDecryptorProvider::new())
    }

    /// [`stream_key_for_kek_with`](Self::stream_key_for_kek_with) with the
    /// content-encryption algorithms of [`AESInputDecryptorProvider::new`].
    ///
    /// # Errors
    /// As [`stream_key_for_with`](Self::stream_key_for_with).
    #[cfg(feature = "aes")]
    pub fn stream_key_for_kek<U, Kind>(
        &self,
        key_identifier: &[u8],
        unwrapper: &U,
    ) -> Result<<AESInputDecryptorProvider as InputAEADDecryptorProvider>::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.stream_key_for_kek_with(key_identifier, unwrapper, &AESInputDecryptorProvider::new())
    }

    fn trailer(&self) -> Result<Trailer<'_>, CMSError> {
        self.scanner.ended()?;
        Ok(decode_from_slice(self.scanner.sealed(self.trailer), &Config::BER)?)
    }

    /// The authenticated attributes, once [`step`](Self::step) has reported the end.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if what follows the content is not attributes and a tag, and with
    /// `Truncated` before the end.
    pub fn auth_attrs(&self) -> Result<Option<SignedAttributes<'_>>, CMSError> {
        Ok(self.trailer()?.auth_attrs.map(|attributes| attributes.value))
    }

    /// Checks the tag, once [`step`](Self::step) has reported the end: `stream` is the
    /// worker the content was decrypted with. Writes the end of the plaintext into the
    /// front of `out` and returns its length. Only then is what the worker released the
    /// message's.
    ///
    /// # Errors
    /// [`CMSError::ContentTypeMismatch`] and [`CMSError::NoAuthenticatedAttributes`] as
    /// the whole-buffer API, [`CMSError::ASN1`] with `Truncated` before the end and with
    /// `InsufficientSize` if the attributes
    /// are not DER and `out` has no room for their DER form after
    /// [`MAX_STREAM_FINAL_LEN`] octets, and
    /// [`CMSError::PKIX`] if the tag does not verify. `out` is left zeroized.
    pub fn finish_out<S: AEADDecryptStream>(
        &self,
        stream: S,
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
        out.fill(0);
        let trailer = self.trailer()?;
        let content_type = self.header()?.content_type;
        let aad = match &trailer.auth_attrs {
            Some(WithRaw { value: attributes, raw }) => {
                let stated = attributes.get(&ID_CONTENT_TYPE)?.is_some();
                if stated && attributes.content_type()? != content_type {
                    return Err(CMSError::ContentTypeMismatch);
                }
                // The additional authenticated data is the DER encoding (Section 2.2),
                // which what was captured is when its length is in the shortest form and
                // the attributes are DER.
                let (header, header_len) = attributes.header_for_signature();
                let header = header.get(..header_len).unwrap_or(&[]);
                let captured_is_der = attributes.is_der_form()
                    && raw.starts_with(header)
                    && raw.len() == header_len + attributes.contents().len();
                if !captured_is_der {
                    // Otherwise the DER form is written after the plaintext's place.
                    let mut der_len = 0usize;
                    attributes.write_der_for_signature(&mut |piece| der_len += piece.len())?;
                    let required = MAX_STREAM_FINAL_LEN + der_len;
                    let (last, room) =
                        out.split_at_mut_checked(MAX_STREAM_FINAL_LEN).ok_or_else(|| {
                            crate::asn1::Error::new(
                                crate::asn1::ErrorKind::InsufficientSize { required },
                                0,
                            )
                        })?;
                    let aad_len = attributes.der_for_signature(room)?;
                    let aad = room.get(..aad_len).unwrap_or(&[]);
                    let result = stream.finish_out(aad, trailer.mac.as_bytes(), last);
                    room.fill(0);
                    return Ok(result?);
                }
                *raw
            }
            // "The authAttrs MUST be present if the content type carried in
            // EncryptedContentInfo is not id-data."
            None if content_type != ID_DATA => return Err(CMSError::NoAuthenticatedAttributes),
            None => &[],
        };
        Ok(stream.finish_out(aad, trailer.mac.as_bytes(), out)?)
    }
}
