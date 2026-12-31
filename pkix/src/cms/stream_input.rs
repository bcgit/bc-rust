//! A stream reader's input drawn from a [`Read`]: the buffering between the two.

use std::io::{self, Read};
use std::ops::Range;
use std::vec::Vec;

use crate::cms::error::CMSError;
use crate::cms::stream::{StreamEvent, StreamStep};
use crate::cms::{
    AuthEnvelopedDataStreamReader, EnvelopedDataStreamReader, SignedDataStreamReader,
};
use crate::operator::{AEADDecryptStream, DecryptStream, MAX_STREAM_FINAL_LEN};

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::SignedDataStreamReader<'_> {}
    impl Sealed for super::EnvelopedDataStreamReader<'_> {}
    impl Sealed for super::AuthEnvelopedDataStreamReader<'_> {}
    #[cfg(feature = "mac")]
    impl Sealed for crate::cms::AuthenticatedDataStreamReader<'_> {}
}

/// A reader of a message a piece at a time: what [`StreamInput`] drives. Implemented by
/// the stream readers, and sealed.
pub trait StreamReader: sealed::Sealed {
    /// One step over `input`, the octets that have arrived and are not yet consumed, with
    /// `eof` set when no more will.
    ///
    /// # Errors
    /// The reader's own, for a message it refuses.
    fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CMSError>;
}

impl StreamReader for SignedDataStreamReader<'_> {
    fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CMSError> {
        SignedDataStreamReader::step(self, input, eof)
    }
}

impl StreamReader for EnvelopedDataStreamReader<'_> {
    fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CMSError> {
        EnvelopedDataStreamReader::step(self, input, eof)
    }
}

impl StreamReader for AuthEnvelopedDataStreamReader<'_> {
    fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CMSError> {
        AuthEnvelopedDataStreamReader::step(self, input, eof)
    }
}

#[cfg(feature = "mac")]
impl StreamReader for crate::cms::AuthenticatedDataStreamReader<'_> {
    fn step<'a>(&mut self, input: &'a [u8], eof: bool) -> Result<StreamStep<'a>, CMSError> {
        crate::cms::AuthenticatedDataStreamReader::step(self, input, eof)
    }
}

/// A reader of an encrypted message, over the cipher worker `S`: what
/// [`StreamInput::read_decrypted`] and [`StreamInput::finish_decrypted`] drive.
/// Implemented by the enveloped-data and authenticated-enveloped-data readers, and sealed.
pub trait DecryptingStreamReader<S>: StreamReader {
    /// The most [`update_out`](Self::update_out) writes for `len` octets of ciphertext.
    fn update_out_len(stream: &S, len: usize) -> usize;

    /// Decrypts `ciphertext` into the front of `out`, and returns the length written.
    ///
    /// # Errors
    /// The cipher's own.
    fn update_out(stream: &mut S, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, CMSError>;

    /// Ends the decryption, once the reader has reported the end: writes the end of the
    /// plaintext, at most [`MAX_STREAM_FINAL_LEN`] octets, into the front of `out` and
    /// returns its length. For authenticated-enveloped-data this is where the tag is
    /// checked.
    ///
    /// # Errors
    /// The reader's and the cipher's own.
    fn finish_out(&self, stream: S, out: &mut [u8]) -> Result<usize, CMSError>;
}

impl<S: DecryptStream> DecryptingStreamReader<S> for EnvelopedDataStreamReader<'_> {
    fn update_out_len(stream: &S, len: usize) -> usize {
        stream.update_out_len(len)
    }

    fn update_out(stream: &mut S, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, CMSError> {
        Ok(stream.update_out(ciphertext, out)?)
    }

    fn finish_out(&self, stream: S, out: &mut [u8]) -> Result<usize, CMSError> {
        Ok(stream.finish_out(out)?)
    }
}

impl<S: AEADDecryptStream> DecryptingStreamReader<S> for AuthEnvelopedDataStreamReader<'_> {
    fn update_out_len(stream: &S, len: usize) -> usize {
        stream.update_out_len(len)
    }

    fn update_out(stream: &mut S, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, CMSError> {
        Ok(stream.update_out(ciphertext, out)?)
    }

    fn finish_out(&self, stream: S, out: &mut [u8]) -> Result<usize, CMSError> {
        AuthEnvelopedDataStreamReader::finish_out(self, stream, out)
    }
}

/// What a step that does not ask for more found, the content as a range of the buffer.
enum Found {
    Header,
    Content(Range<usize>),
    End,
}

/// The input of a stream reader, read from `R` as the reader asks for it:
///
/// ```no_run
/// # use bouncycastle_pkix::cms::{SignedDataStreamReader, StreamInput};
/// # fn main() -> std::io::Result<()> {
/// let mut scratch = [0u8; 4096];
/// let mut reader = SignedDataStreamReader::new(&mut scratch);
/// let mut input = StreamInput::new(std::fs::File::open("signed.p7m")?, 64 * 1024);
/// input.read_header(&mut reader)?;
/// while let Some(content) = input.read_content(&mut reader)? {
///     // digest the content, or decrypt it
/// }
/// // the reader's trailer, or its `finish_out`
/// # Ok(()) }
/// ```
///
/// The buffer starts at the capacity given and grows only when the reader asks for more
/// at once, which it does for the header and the trailer, not for the content. A reader's
/// refusal is an [`io::Error`] whose source is the [`CMSError`].
///
/// An encrypted message's content is decrypted on the way, by the worker of the reader's
/// `stream_key`:
///
/// ```no_run
/// # use std::io::Write;
/// # use bouncycastle_pkix::cms::{AuthEnvelopedDataStreamReader, StreamInput};
/// # use bouncycastle_pkix::operator::AEADDecryptStream;
/// # fn open(
/// #     mut input: StreamInput<std::fs::File>, mut reader: AuthEnvelopedDataStreamReader<'_>,
/// #     mut stream: impl AEADDecryptStream, mut plaintext: impl Write,
/// # ) -> std::io::Result<()> {
/// while let Some(piece) = input.read_decrypted(&mut reader, &mut stream)? {
///     plaintext.write_all(piece)?; // not yet authenticated
/// }
/// plaintext.write_all(input.finish_decrypted(&reader, stream)?)?; // the tag is checked here
/// # Ok(()) }
/// ```
///
/// The plaintext it lends is wiped when the input is dropped.
pub struct StreamInput<R> {
    from: R,
    buffer: Vec<u8>,
    /// The octets read and not yet consumed are `buffer[start..end]`.
    start: usize,
    end: usize,
    eof: bool,
    /// What the last step consumed, discarded at the next: a content piece is lent from
    /// the buffer until then.
    consumed: usize,
    /// The plaintext of the last piece decrypted.
    plain: Vec<u8>,
}

impl<R> core::fmt::Debug for StreamInput<R> {
    /// The plaintext, and the message with it, are left out.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamInput").field("eof", &self.eof).finish_non_exhaustive()
    }
}

impl<R> Drop for StreamInput<R> {
    fn drop(&mut self) {
        self.plain.fill(0);
    }
}

impl<R: Read> StreamInput<R> {
    /// Input from `from`, read `capacity` octets at a time.
    pub fn new(from: R, capacity: usize) -> Self {
        let buffer = std::vec![0u8; capacity.max(1)];
        let plain = Vec::new();
        StreamInput { from, buffer, start: 0, end: 0, eof: false, consumed: 0, plain }
    }

    /// Reads up to the content, after which the reader's header is there to be asked for.
    ///
    /// # Errors
    /// The source's, the reader's refusal of the message, and
    /// [`io::ErrorKind::InvalidData`] if the header has been read already.
    pub fn read_header<S: StreamReader>(&mut self, reader: &mut S) -> io::Result<()> {
        match self.next(reader)? {
            Found::Header => Ok(()),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "the header has been read")),
        }
    }

    /// The next piece of the content as it is in the message, or `None` once everything
    /// after the content has been read.
    ///
    /// # Errors
    /// The source's, the reader's refusal of the message, and
    /// [`io::ErrorKind::InvalidData`] if the header has not been read.
    pub fn read_content<S: StreamReader>(&mut self, reader: &mut S) -> io::Result<Option<&[u8]>> {
        match self.next(reader)? {
            Found::Content(range) => Ok(self.buffer.get(range)),
            Found::End => Ok(None),
            Found::Header => {
                Err(io::Error::new(io::ErrorKind::InvalidData, "the header has not been read"))
            }
        }
    }

    /// The next piece of the content, decrypted with `stream`, or `None` once everything
    /// after the content has been read and [`finish_decrypted`](Self::finish_decrypted)
    /// is due. Under an authenticated cipher the plaintext is not the message's until
    /// that has returned.
    ///
    /// # Errors
    /// Those of [`read_content`](Self::read_content), and the cipher's.
    pub fn read_decrypted<S, D: DecryptingStreamReader<S>>(
        &mut self,
        reader: &mut D,
        stream: &mut S,
    ) -> io::Result<Option<&[u8]>> {
        loop {
            let range = match self.next(reader)? {
                Found::Content(range) => range,
                Found::End => return Ok(None),
                Found::Header => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the header has not been read",
                    ));
                }
            };
            let ciphertext = self.buffer.get(range).unwrap_or(&[]);
            let room = D::update_out_len(stream, ciphertext.len());
            if self.plain.len() < room {
                self.plain.resize(room, 0);
            }
            let len =
                D::update_out(stream, ciphertext, &mut self.plain).map_err(io::Error::other)?;
            // A block cipher holding a partial block releases nothing for a piece.
            if len > 0 {
                return Ok(self.plain.get(..len));
            }
        }
    }

    /// The end of the plaintext, once [`read_decrypted`](Self::read_decrypted) has
    /// returned `None`: what the cipher held back, with, for authenticated-enveloped-data,
    /// the tag checked over everything before it.
    ///
    /// # Errors
    /// The reader's and the cipher's own: a tag that does not verify is one, and nothing
    /// is lent.
    pub fn finish_decrypted<S, D: DecryptingStreamReader<S>>(
        &mut self,
        reader: &D,
        stream: S,
    ) -> io::Result<&[u8]> {
        self.plain.fill(0);
        if self.plain.len() < MAX_STREAM_FINAL_LEN {
            self.plain.resize(MAX_STREAM_FINAL_LEN, 0);
        }
        let len = reader.finish_out(stream, &mut self.plain).map_err(io::Error::other)?;
        Ok(self.plain.get(..len).unwrap_or(&[]))
    }

    /// Steps `reader`, reading more whenever it asks, to the next thing it finds.
    fn next<S: StreamReader>(&mut self, reader: &mut S) -> io::Result<Found> {
        loop {
            self.start += core::mem::take(&mut self.consumed);
            let pending = self.buffer.get(self.start..self.end).unwrap_or(&[]);
            let step = reader.step(pending, self.eof).map_err(io::Error::other)?;
            let found = match step.event {
                StreamEvent::NeedMore { at_least } => {
                    self.start += step.consumed;
                    if self.eof {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    self.fill(at_least)?;
                    continue;
                }
                StreamEvent::Header => Found::Header,
                StreamEvent::End => Found::End,
                // The piece is part of the input it was found in: where, is its range.
                StreamEvent::Content(piece) => {
                    let offset =
                        (piece.as_ptr() as usize).saturating_sub(pending.as_ptr() as usize);
                    let at = self.start + offset.min(pending.len());
                    Found::Content(at..at + piece.len())
                }
            };
            self.consumed = step.consumed;
            return Ok(found);
        }
    }

    /// Reads until at least `at_least` octets are pending, or the source ends.
    fn fill(&mut self, at_least: usize) -> io::Result<()> {
        self.buffer.copy_within(self.start..self.end, 0);
        self.end -= self.start;
        self.start = 0;
        if self.buffer.len() < at_least {
            self.buffer.resize(at_least, 0);
        }
        while self.end < at_least.max(1) && !self.eof {
            let read = match self.from.read(self.buffer.get_mut(self.end..).unwrap_or(&mut [])) {
                Ok(read) => read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            self.eof = read == 0;
            self.end += read;
        }
        Ok(())
    }
}
