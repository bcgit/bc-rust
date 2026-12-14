//! Enveloped-data written and read a piece at a time.

use crate::asn1::{Asn1, Config, OID, SetOf, SetOfIter, Tag, decode_from_slice};
use crate::operator::{
    EncryptStream, InputDecryptorProvider, MAX_STREAM_FINAL_LEN, OutputEncryptor, zeroized_on_error,
};
use crate::scratch::Scratch;
use crate::x509::AlgorithmIdentifier;

use crate::cms::enveloped_data::RecipientIdentifier;
use crate::cms::enveloped_data::{EnvelopedDataBuilder, OriginatorInfo, RecipientInfo};
use crate::cms::error::CMSError;
use crate::cms::oid::ID_ENVELOPED_DATA;
use crate::cms::recipient::{
    Recipient, RecipientKeyUnwrapper, password_recipients, recipient_for, recipient_for_kek,
};
use crate::cms::stream::{
    Opening, Out, Piece, SEGMENT_OVERHEAD, Scanner, Seen, Segments, StreamEvent, StreamStep,
    malformed,
};

impl<'s, E: OutputEncryptor, const MAX_RECIPIENTS: usize>
    EnvelopedDataBuilder<'s, E, MAX_RECIPIENTS>
{
    /// The cipher a streamed message's content is encrypted with, under this builder's
    /// encryptor: take it before [`start_stream_out`](Self::start_stream_out), and make one
    /// worker of it, for this builder's message alone. The recipients were given this key
    /// and the header names its parameters, so a message written with another's cannot be
    /// opened.
    ///
    /// # Errors
    /// Those of [`OutputEncryptor::stream_key`].
    pub fn stream_key(&self) -> Result<E::StreamKey, CMSError> {
        Ok(self.encryptor.stream_key()?)
    }

    /// Writes the start of a BER `ContentInfo`, everything before the encrypted content,
    /// into the front of `out`, and returns its length with the writer for the content,
    /// which is encrypted by the one worker of [`stream_key`](Self::stream_key).
    ///
    /// # Errors
    /// As [`finish_out`](Self::finish_out); `out` is left zeroized.
    pub fn start_stream_out(
        self,
        out: &mut [u8],
    ) -> Result<(usize, EnvelopedDataStreamWriter), CMSError> {
        let encryptor = self.encryptor;
        let originator = self.originator;
        let content_type = self.content_type;
        let version = self.recipients.enveloped_data_version(originator.is_present());
        let len = zeroized_on_error(out, |out| {
            self.recipients.finish(0, |recipients, _| {
                let mut out = Out::new(out);
                // ContentInfo, its contentType, [0] EXPLICIT, EnvelopedData.
                out.bytes(&[0x30, 0x80])?;
                out.value(&ID_ENVELOPED_DATA)?;
                out.bytes(&[0xa0, 0x80, 0x30, 0x80])?;
                out.value(&version)?;
                out.originator(&originator)?;
                out.value(&recipients)?;
                // EncryptedContentInfo, as far as encryptedContent [0] IMPLICIT, a
                // constructed OCTET STRING.
                out.bytes(&[0x30, 0x80])?;
                out.value(&content_type)?;
                out.value(&encryptor.algorithm_identifier())?;
                out.bytes(&[0xa0, 0x80])?;
                Ok(out.len())
            })
        })?;
        Ok((len, EnvelopedDataStreamWriter(())))
    }
}

/// Writes the content and the end of an enveloped-data message begun by
/// [`EnvelopedDataBuilder::start_stream_out`].
pub struct EnvelopedDataStreamWriter(());

impl EnvelopedDataStreamWriter {
    /// The most [`finish_out`](Self::finish_out) writes.
    pub const FINISH_LEN: usize = SEGMENT_OVERHEAD + MAX_STREAM_FINAL_LEN + 10;

    /// Encrypts `content` with `stream` and writes what that produces, as one segment,
    /// into the front of `out`, which must hold [`SEGMENT_OVERHEAD`] more than
    /// [`EncryptStream::update_out_len`] of it. Returns the length written, which is 0
    /// while the cipher holds a partial block.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with `InsufficientSize`, and the cipher's own.
    pub fn update_out<S: EncryptStream>(
        &mut self,
        stream: &mut S,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
        let mut out = Out::new(out);
        out.segment(|body| stream.update_out(content, body))?;
        Ok(out.len())
    }

    /// Writes the end of the ciphertext and of the message into the front of `out`, at
    /// most [`FINISH_LEN`](Self::FINISH_LEN) octets, and returns the length.
    ///
    /// # Errors
    /// As [`update_out`](Self::update_out).
    pub fn finish_out<S: EncryptStream>(
        self,
        stream: S,
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
        let mut out = Out::new(out);
        out.segment(|body| stream.finish_out(body))?;
        // encryptedContent, EncryptedContentInfo, EnvelopedData, [0], ContentInfo.
        out.ends(5)?;
        Ok(out.len())
    }
}

/// What an enveloped-data message has before its content: `EnvelopedData`'s version,
/// originator and recipients, and `EncryptedContentInfo`'s type and algorithm (RFC 5652
/// Section 6.1).
#[derive(Asn1, Clone, Debug)]
pub struct EnvelopedDataHeader<'a> {
    /// The syntax version, which is not interpreted.
    pub version: u8,
    /// The originator's certificates and CRLs.
    #[asn1(implicit = 0)]
    pub originator_info: Option<OriginatorInfo<'a>>,
    /// The per-recipient information.
    pub recipient_infos: SetOf<'a, RecipientInfo<'a>>,
    /// The type of the content that was encrypted.
    pub content_type: OID<'a>,
    /// The content-encryption algorithm, with its parameters.
    pub content_encryption_algorithm: AlgorithmIdentifier<'a>,
}

impl<'a> EnvelopedDataHeader<'a> {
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
    /// As [`EnvelopedData::decrypt_with_out`](crate::cms::EnvelopedData::decrypt_with_out), before the decryption.
    pub fn stream_key<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputDecryptorProvider,
    {
        let algorithm = &self.content_encryption_algorithm;
        unwrapper.content_key(
            recipient,
            |key| provider.get(algorithm, key).map(|_| ()),
            |key| Ok(provider.stream_key(algorithm, key)?),
        )
    }
}

#[derive(Clone, Copy)]
enum State {
    /// The fields of `EnvelopedData`, before `EncryptedContentInfo`.
    Fields,
    /// The fields of `EncryptedContentInfo`, before the content.
    Info,
    Content(Segments),
    /// What is left of `EncryptedContentInfo` after the content.
    AfterContent,
    /// What follows `EncryptedContentInfo`.
    Tail,
}

/// Reads an enveloped-data message a piece at a time, BER or DER: [`step`](Self::step)
/// is given the input as it arrives and reports the header, then the encrypted content
/// in pieces, then the end. `scratch` holds the header as encoded, the recipients being
/// most of it.
///
/// The unprotected attributes, which follow the content, are passed over.
pub struct EnvelopedDataStreamReader<'s> {
    scanner: Scanner<'s>,
    opening: Opening,
    state: State,
    header: (usize, usize),
}

impl<'s> EnvelopedDataStreamReader<'s> {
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
        EnvelopedDataStreamReader {
            scanner: Scanner::new(scratch),
            opening: Opening::ContentInfo,
            state: State::Fields,
            header: (0, 0),
        }
    }

    /// Reads on from `input`, the octets of the message that follow those already
    /// consumed; `eof` says there are no more after them. The caller discards
    /// [`consumed`](StreamStep::consumed) octets and calls again, with more input after
    /// a [`NeedMore`](StreamEvent::NeedMore), until [`End`](StreamEvent::End).
    /// Octets after the message are not consumed.
    ///
    /// # Errors
    /// [`CMSError::NotEnvelopedData`] for another content type, [`CMSError::ASN1`] for a
    /// message that is not an enveloped-data one, is cut short, or has a header longer
    /// than the scratch (`InsufficientSize`).
    pub fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CMSError> {
        let (opening, state, header) = (&mut self.opening, &mut self.state, &mut self.header);
        self.scanner.step(input, eof, |scanner, seen, raw| {
            if *opening != Opening::Open {
                let wrong = CMSError::NotEnvelopedData;
                opening.advance(scanner, &seen, raw, &ID_ENVELOPED_DATA, wrong)?;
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
                (State::Fields | State::Info, Seen::Captured) => {}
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
                (State::Tail, Seen::Start(_, _, 3)) => scanner.skip()?,
                (State::Tail, Seen::Finish(1..=3)) => {}
                (State::Tail, Seen::Finish(0)) => scanner.finish(),
                _ => return Err(malformed(scanner.position())),
            }
            Ok(None)
        })
    }

    /// The header, once [`step`](Self::step) has reported it.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if what precedes the content is not an enveloped-data
    /// message's.
    pub fn header(&self) -> Result<EnvelopedDataHeader<'_>, CMSError> {
        Ok(decode_from_slice(self.scanner.sealed(self.header), &Config::BER)?)
    }

    /// The content cipher for the recipient `rid` names, once [`step`](Self::step) has
    /// reported the header: [`EnvelopedDataHeader::recipient_for`] and then
    /// [`stream_key`](EnvelopedDataHeader::stream_key).
    ///
    /// # Errors
    /// Those of the two, and of [`header`](Self::header).
    pub fn stream_key_for<U, P, Kind>(
        &self,
        rid: &RecipientIdentifier<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputDecryptorProvider,
    {
        let header = self.header()?;
        header.stream_key(&header.recipient_for(rid)?, unwrapper, provider)
    }

    /// As [`stream_key_for`](Self::stream_key_for), for the recipient who holds the
    /// key-encryption key `key_identifier` names.
    ///
    /// # Errors
    /// As [`stream_key_for`](Self::stream_key_for).
    pub fn stream_key_for_kek<U, P, Kind>(
        &self,
        key_identifier: &[u8],
        unwrapper: &U,
        provider: &P,
    ) -> Result<P::StreamKey, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputDecryptorProvider,
    {
        let header = self.header()?;
        header.stream_key(&header.recipient_for_kek(key_identifier)?, unwrapper, provider)
    }
}
