//! Messages processed a piece at a time, for content too large to hold: the framing shared
//! by the stream writers and readers.
//!
//! A writer produces BER: the structures around the content have indefinite lengths, and
//! the content is a constructed OCTET STRING of one segment per call. A reader takes BER
//! or DER, the content in one piece or in segments. Neither does any I/O: each call is
//! given input and an output buffer, as the tokenizer underneath is.

use crate::asn1::codec::Length;
use crate::asn1::stream::{Event, EventSource, StepKind, Tokenizer};
use crate::asn1::{Config, Encode, Error, ErrorKind, OID, Tag, decode_from_slice, encode_to_slice};
use crate::cms::enveloped_data::OriginatorInfoOut;
use crate::scratch::Scratch;

use crate::cms::error::CMSError;

/// The most a stream writer's call adds around the content it is given: an OCTET STRING
/// header.
pub const SEGMENT_OVERHEAD: usize = 6;

/// The values open at once in a message read as a stream, the content's segments
/// included.
const DEPTH: usize = 16;

/// The room left in the scratch for a SEQUENCE header: the identifier octet and the length
/// octets of contents up to 2^32 - 1.
const WRAPPER_LEN: usize = 6;

pub(in crate::cms) fn insufficient(required: usize) -> CMSError {
    Error::new(ErrorKind::InsufficientSize { required }, 0).into()
}

pub(in crate::cms) fn malformed(offset: u64) -> CMSError {
    Error::new(ErrorKind::ConstraintViolated, offset).into()
}

/// An output buffer being filled from the front.
pub(in crate::cms) struct Out<'o> {
    out: &'o mut [u8],
    len: usize,
}

impl<'o> Out<'o> {
    pub(in crate::cms) fn new(out: &'o mut [u8]) -> Self {
        Out { out, len: 0 }
    }

    pub(in crate::cms) fn len(&self) -> usize {
        self.len
    }

    pub(in crate::cms) fn bytes(&mut self, bytes: &[u8]) -> Result<(), CMSError> {
        let end = self.len + bytes.len();
        self.out.get_mut(self.len..end).ok_or_else(|| insufficient(end))?.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    pub(in crate::cms) fn value<T: Encode>(&mut self, value: &T) -> Result<(), CMSError> {
        let free = self.out.get_mut(self.len..).unwrap_or_default();
        self.len += encode_to_slice(value, free)?.len();
        Ok(())
    }

    /// One segment of the content: what `fill` writes, as an OCTET STRING. Nothing is
    /// written when `fill` writes nothing.
    pub(in crate::cms) fn segment<E: Into<CMSError>>(
        &mut self,
        fill: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<(), CMSError> {
        let free = self.out.get_mut(self.len..).unwrap_or_default();
        let body =
            free.get_mut(SEGMENT_OVERHEAD..).ok_or_else(|| insufficient(SEGMENT_OVERHEAD))?;
        let len = fill(body).map_err(Into::into)?;
        if len == 0 {
            return Ok(());
        }
        let mut header = [0u8; SEGMENT_OVERHEAD];
        let length = Length::Definite(len as u64);
        if 1 + length.encoded_len() > SEGMENT_OVERHEAD {
            return Err(malformed(0));
        }
        let header_len = 1 + length.encode(header.get_mut(1..).unwrap_or_default())?;
        if let Some(tag) = header.first_mut() {
            *tag = 0x04;
        }
        free.copy_within(SEGMENT_OVERHEAD..SEGMENT_OVERHEAD + len, header_len);
        if let Some(front) = free.get_mut(..header_len) {
            front.copy_from_slice(header.get(..header_len).unwrap_or(&[]));
        }
        self.len += header_len + len;
        Ok(())
    }

    /// `originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL`.
    pub(in crate::cms) fn originator(
        &mut self,
        originator: &OriginatorInfoOut<'_>,
    ) -> Result<(), CMSError> {
        if originator.is_present() {
            let at = self.len;
            self.value(originator)?;
            self.retag(at, 0xa0);
        }
        Ok(())
    }

    /// Replaces the octet at `at`, a tag written as its universal form.
    pub(in crate::cms) fn retag(&mut self, at: usize, tag: u8) {
        if let Some(octet) = self.out.get_mut(at) {
            *octet = tag;
        }
    }

    /// What is free, for a value encoded in place, and a way to claim it.
    pub(in crate::cms) fn free(&mut self) -> &mut [u8] {
        self.out.get_mut(self.len..).unwrap_or_default()
    }

    /// Takes `len` octets written into [`free`](Self::free) as written.
    pub(in crate::cms) fn claim(&mut self, len: usize) {
        self.len += len;
    }

    /// `count` end-of-contents markers.
    pub(in crate::cms) fn ends(&mut self, count: usize) -> Result<(), CMSError> {
        (0..count).try_for_each(|_| self.bytes(&[0, 0]))
    }
}

/// What a stream reader's step found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamEvent<'a> {
    /// The input must hold at least this many octets for the reader to go on.
    NeedMore {
        /// The least the input must hold.
        at_least: usize,
    },
    /// Everything before the content has been read, and the reader's header is there to
    /// be asked for.
    Header,
    /// A piece of the content, as it is in the message.
    Content(&'a [u8]),
    /// Everything after the content has been read, and the reader's trailer, if it has
    /// one, is there to be asked for.
    End,
}

/// One step of a stream reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamStep<'a> {
    /// The octets of the input the caller is to discard before the next step.
    pub consumed: usize,
    /// What was found in them.
    pub event: StreamEvent<'a>,
}

/// What the tokenizer's event means to the reader that drives a [`Scanner`].
pub(in crate::cms) enum Seen<'a> {
    /// A value starts: its tag, whether it is constructed, and its depth.
    Start(Tag, bool, usize),
    /// A piece of a primitive value's contents.
    Content(&'a [u8]),
    /// The value at this depth ends.
    Finish(usize),
    /// A value the reader asked to be captured is complete in the scratch.
    Captured,
}

/// The tokenizer under a stream reader, with the scratch that values are captured into
/// as encoded.
pub(in crate::cms) struct Scanner<'s> {
    tokenizer: Tokenizer<DEPTH>,
    scratch: Scratch<'s>,
    len: usize,
    /// Where the values being captured start: past room for a SEQUENCE header.
    base: usize,
    capturing: Option<usize>,
    done: bool,
    /// What a step failed with: every step after it fails so.
    failed: Option<Error>,
}

impl<'s> Scanner<'s> {
    pub(in crate::cms) fn new(scratch: Scratch<'s>) -> Self {
        Scanner {
            tokenizer: Tokenizer::new(Config::BER),
            scratch,
            len: WRAPPER_LEN,
            base: WRAPPER_LEN,
            capturing: None,
            done: false,
            failed: None,
        }
    }

    /// The offset of the next octet of the message.
    pub(in crate::cms) fn position(&self) -> u64 {
        self.tokenizer.position()
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), CMSError> {
        let end = self.len + bytes.len();
        self.scratch.reserve(self.len, bytes.len());
        self.scratch
            .get_mut(self.len..end)
            .ok_or_else(|| insufficient(end))?
            .copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    /// Captures the value whose start was just seen, at `depth`, header and all.
    pub(in crate::cms) fn capture(&mut self, header: &[u8], depth: usize) -> Result<(), CMSError> {
        self.capturing = Some(depth);
        self.push(header)
    }

    /// As [`capture`](Self::capture), with `tag` in place of the value's own first octet:
    /// an IMPLICIT tag put back to the universal one.
    pub(in crate::cms) fn capture_as(
        &mut self,
        header: &[u8],
        depth: usize,
        tag: u8,
    ) -> Result<(), CMSError> {
        let at = self.len;
        self.capture(header, depth)?;
        if let Some(octet) = self.scratch.get_mut(at) {
            *octet = tag;
        }
        Ok(())
    }

    /// Skips the value whose start was just seen.
    pub(in crate::cms) fn skip(&mut self) -> Result<(), CMSError> {
        Ok(self.tokenizer.skip_content()?)
    }

    /// Marks the message complete: the outermost value has ended.
    pub(in crate::cms) fn finish(&mut self) {
        self.done = true;
    }

    /// That the message is complete, for what is read of it only then.
    ///
    /// # Errors
    /// [`ErrorKind::Truncated`], at the octet the message has been read to.
    pub(in crate::cms) fn ended(&self) -> Result<(), CMSError> {
        if self.done {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Truncated, self.position()).into())
        }
    }

    /// What has been captured, in order.
    pub(in crate::cms) fn captured(&self) -> &[u8] {
        self.scratch.get(self.base..self.len).unwrap_or(&[])
    }

    /// Forgets what has been captured.
    pub(in crate::cms) fn clear(&mut self) {
        self.len = self.base;
    }

    /// Wraps what has been captured as the contents of one SEQUENCE and returns where it
    /// is, for [`sealed`](Self::sealed). What is captured next is kept apart from it.
    pub(in crate::cms) fn seal(&mut self) -> Result<(usize, usize), CMSError> {
        let length = Length::Definite((self.len - self.base) as u64);
        let header_len = 1 + length.encoded_len();
        let start = WRAPPER_LEN.checked_sub(header_len).ok_or_else(|| insufficient(self.len))?;
        let start = self.base - WRAPPER_LEN + start;
        self.scratch.reserve(self.len, 0);
        let header = self.scratch.get_mut(start..self.base).unwrap_or_default();
        if let Some((tag, rest)) = header.split_first_mut() {
            *tag = 0x30;
            length.encode(rest)?;
        }
        let sealed = (start, self.len);
        self.base = self.len + WRAPPER_LEN;
        self.len = self.base;
        Ok(sealed)
    }

    /// A SEQUENCE [`seal`](Self::seal) made.
    pub(in crate::cms) fn sealed(&self, (start, end): (usize, usize)) -> &[u8] {
        self.scratch.get(start..end).unwrap_or(&[])
    }

    /// Advances over `input` until `on` returns an event for the caller, the input runs
    /// out, or the message ends. `on` is given each thing seen, with the scanner and the
    /// octets it was read from.
    ///
    /// # Errors
    /// The tokenizer's and those of `on`. After one, every call fails: with the same ASN.1
    /// error, or with [`ErrorKind::ConstraintViolated`] where the first was another kind.
    pub(in crate::cms) fn step<'a>(
        &mut self,
        input: &'a [u8],
        eof: bool,
        on: impl FnMut(&mut Self, Seen<'a>, &'a [u8]) -> Result<Option<StreamEvent<'a>>, CMSError>,
    ) -> Result<StreamStep<'a>, CMSError> {
        if let Some(error) = &self.failed {
            return Err(error.clone().into());
        }
        let result = self.advance(input, eof, on);
        if let Err(error) = &result {
            self.refuse(error);
        }
        result
    }

    /// Makes `error`, which a reader met in what a step gave it, the failure every later
    /// step has.
    pub(in crate::cms) fn refuse(&mut self, error: &CMSError) {
        self.failed = Some(match error {
            CMSError::ASN1(error) => error.clone(),
            _ => Error::new(ErrorKind::ConstraintViolated, self.position()),
        });
    }

    fn advance<'a>(
        &mut self,
        input: &'a [u8],
        eof: bool,
        mut on: impl FnMut(&mut Self, Seen<'a>, &'a [u8]) -> Result<Option<StreamEvent<'a>>, CMSError>,
    ) -> Result<StreamStep<'a>, CMSError> {
        let mut consumed = 0;
        loop {
            if self.done {
                return Ok(StreamStep { consumed, event: StreamEvent::End });
            }
            let rest = input.get(consumed..).unwrap_or(&[]);
            let step = self.tokenizer.step(rest, eof)?;
            let raw = rest.get(..step.consumed).unwrap_or(&[]);
            consumed += step.consumed;
            let event = match step.kind {
                StepKind::NeedMore { at_least } => {
                    return Ok(StreamStep { consumed, event: StreamEvent::NeedMore { at_least } });
                }
                // The outermost value ending is what completes a message.
                StepKind::Done => {
                    return Err(Error::new(ErrorKind::Truncated, self.position()).into());
                }
                StepKind::Skipped => continue,
                StepKind::Event(event) => event,
            };
            let seen = if let Some(depth) = self.capturing {
                self.push(raw)?;
                match event {
                    Event::End { depth: ended, .. } if ended == depth => {
                        self.capturing = None;
                        Seen::Captured
                    }
                    _ => continue,
                }
            } else {
                match event {
                    Event::Header { header, depth } => {
                        Seen::Start(header.tag(), header.constructed(), depth)
                    }
                    Event::Content(bytes) => Seen::Content(bytes),
                    Event::End { depth, .. } => Seen::Finish(depth),
                }
            };
            if let Some(event) = on(self, seen, raw)? {
                return Ok(StreamStep { consumed, event });
            }
        }
    }
}

/// The start of every message: `ContentInfo ::= SEQUENCE { contentType, content [0]
/// EXPLICIT }` around a SEQUENCE, as far as that SEQUENCE's first field.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::cms) enum Opening {
    ContentInfo,
    ContentType,
    ContentTypeRead,
    Content,
    Body,
    Open,
}

impl Opening {
    /// Takes what was seen as the next part of the opening of a message of type
    /// `content_type`. Once it is [`Opening::Open`], the fields of the message's SEQUENCE
    /// follow, at depth 3.
    pub(in crate::cms) fn advance(
        &mut self,
        scanner: &mut Scanner<'_>,
        seen: &Seen<'_>,
        raw: &[u8],
        content_type: &OID<'static>,
        wrong_type: CMSError,
    ) -> Result<(), CMSError> {
        *self = match (*self, seen) {
            (Opening::ContentInfo, Seen::Start(tag, true, 0)) if *tag == Tag::SEQUENCE => {
                Opening::ContentType
            }
            (Opening::ContentType, Seen::Start(tag, false, 1))
                if *tag == Tag::OBJECT_IDENTIFIER =>
            {
                scanner.capture(raw, 1)?;
                Opening::ContentTypeRead
            }
            (Opening::ContentTypeRead, Seen::Captured) => {
                // Compared as a value: BER allows the length a longer form than DER's.
                let captured: OID<'_> = decode_from_slice(scanner.captured(), &Config::BER)?;
                if captured != *content_type {
                    return Err(wrong_type);
                }
                scanner.clear();
                Opening::Content
            }
            (Opening::Content, Seen::Start(tag, true, 1)) if *tag == Tag::context(0) => {
                Opening::Body
            }
            (Opening::Body, Seen::Start(tag, true, 2)) if *tag == Tag::SEQUENCE => Opening::Open,
            _ => return Err(malformed(scanner.position())),
        };
        Ok(())
    }
}

/// The content of a message, in one piece or in segments, from the start of its
/// `[0]` to the end of it.
#[derive(Clone, Copy)]
pub(in crate::cms) struct Segments {
    depth: usize,
}

impl Segments {
    /// The content whose `[0]` started at `depth`.
    pub(in crate::cms) fn at(depth: usize) -> Self {
        Segments { depth }
    }

    /// Takes what was seen inside the content.
    pub(in crate::cms) fn take<'a>(
        &self,
        scanner: &Scanner<'_>,
        seen: Seen<'a>,
    ) -> Result<Piece<'a>, CMSError> {
        match seen {
            // "the encrypted content ... is an OCTET STRING": its segments are too.
            Seen::Start(tag, _, depth) if depth > self.depth && tag == Tag::OCTET_STRING => {
                Ok(Piece::Framing)
            }
            Seen::Content(bytes) if !bytes.is_empty() => Ok(Piece::Content(bytes)),
            Seen::Content(_) => Ok(Piece::Framing),
            Seen::Finish(depth) if depth == self.depth => Ok(Piece::End),
            Seen::Finish(_) => Ok(Piece::Framing),
            _ => Err(malformed(scanner.position())),
        }
    }
}

/// What [`Segments::take`] found.
pub(in crate::cms) enum Piece<'a> {
    Framing,
    Content(&'a [u8]),
    End,
}
