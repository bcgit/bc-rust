//! A stream writer's output sent to a [`Write`]: the buffering between the two.

use std::io::{self, Write};
use std::vec::Vec;

use crate::asn1::Encode;
use crate::cms::error::CMSError;
use crate::cms::stream::SEGMENT_OVERHEAD;
use crate::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamWriter, EnvelopedDataBuilder,
    EnvelopedDataStreamWriter, SignedDataStreamBuilder, SignedDataStreamWriter, SignerIdentifier,
};
#[cfg(feature = "digest")]
use crate::operator::MAX_DIGEST_LEN;
use crate::operator::{
    AEADEncryptStream, AEADEncryptStreamKey, ContentSigner, EncryptStream, EncryptStreamKey,
    OutputAEADEncryptor, OutputEncryptor,
};

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::EnvelopedDataStreamWriter {}
    impl Sealed for super::AuthEnvelopedDataStreamWriter {}
}

/// A writer of an encrypted message a piece at a time, over the cipher worker `S`: what
/// [`StreamOutput::write_content`] and [`StreamOutput::finish`] drive. Implemented by the
/// enveloped-data and authenticated-enveloped-data writers, and sealed.
pub trait StreamWriter<S>: sealed::Sealed {
    /// The most [`finish_out`](Self::finish_out) writes.
    const FINISH_LEN: usize;

    /// The most [`update_out`](Self::update_out) writes for `len` octets of content.
    fn update_out_len(stream: &S, len: usize) -> usize;

    /// Encrypts `content` into the front of `out` as one segment, and returns its length.
    ///
    /// # Errors
    /// The writer's and the cipher's own.
    fn update_out(
        &mut self,
        stream: &mut S,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CMSError>;

    /// Writes the end of the message into the front of `out`, and returns its length.
    ///
    /// # Errors
    /// The writer's and the cipher's own.
    fn finish_out(self, stream: S, out: &mut [u8]) -> Result<usize, CMSError>;
}

impl<S: EncryptStream> StreamWriter<S> for EnvelopedDataStreamWriter {
    const FINISH_LEN: usize = EnvelopedDataStreamWriter::FINISH_LEN;

    fn update_out_len(stream: &S, len: usize) -> usize {
        stream.update_out_len(len) + SEGMENT_OVERHEAD
    }

    fn update_out(
        &mut self,
        stream: &mut S,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
        EnvelopedDataStreamWriter::update_out(self, stream, content, out)
    }

    fn finish_out(self, stream: S, out: &mut [u8]) -> Result<usize, CMSError> {
        EnvelopedDataStreamWriter::finish_out(self, stream, out)
    }
}

impl<S: AEADEncryptStream> StreamWriter<S> for AuthEnvelopedDataStreamWriter {
    const FINISH_LEN: usize = AuthEnvelopedDataStreamWriter::FINISH_LEN;

    fn update_out_len(stream: &S, len: usize) -> usize {
        stream.update_out_len(len) + SEGMENT_OVERHEAD
    }

    fn update_out(
        &mut self,
        stream: &mut S,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
        AuthEnvelopedDataStreamWriter::update_out(self, stream, content, out)
    }

    fn finish_out(self, stream: S, out: &mut [u8]) -> Result<usize, CMSError> {
        AuthEnvelopedDataStreamWriter::finish_out(self, stream, out)
    }
}

/// A stream writer with the worker of the content cipher it writes under, as a builder's
/// `start_stream` pairs them: what [`StreamOutput::write_content`] and
/// [`StreamOutput::finish`] take.
pub struct EncryptingWriter<Wr, S> {
    writer: Wr,
    stream: S,
}

/// The output of a stream writer, sent to `W` as it is produced:
///
/// ```no_run
/// # use std::io::Read;
/// # use bouncycastle_pkix::cms::{EnvelopedDataBuilder, StreamOutput};
/// # use bouncycastle_pkix::operator::OutputEncryptor;
/// # fn send<E: OutputEncryptor>(
/// #     builder: EnvelopedDataBuilder<'_, E>, mut content: impl Read,
/// # ) -> std::io::Result<()> {
/// let mut output = StreamOutput::new(std::fs::File::create("enveloped.p7m")?);
/// // The worker borrows its cipher, which the builder puts here.
/// let mut key = None;
/// let mut writer = builder.start_stream(&mut key, &mut output)?;
/// let mut piece = vec![0u8; 64 * 1024];
/// loop {
///     let read = content.read(&mut piece)?;
///     if read == 0 {
///         break;
///     }
///     output.write_content(&mut writer, &piece[..read])?;
/// }
/// output.finish(writer)
/// # }
/// ```
///
/// The buffer grows to the largest piece written. A writer's refusal is an [`io::Error`]
/// whose source is the [`CMSError`].
pub struct StreamOutput<W> {
    to: W,
    buffer: Vec<u8>,
}

impl<W> core::fmt::Debug for StreamOutput<W> {
    /// The buffer, which may hold plaintext, is left out.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamOutput").finish_non_exhaustive()
    }
}

impl<W: Write> StreamOutput<W> {
    /// Output to `to`.
    pub fn new(to: W) -> Self {
        StreamOutput { to, buffer: Vec::new() }
    }

    /// Gives `write` a buffer of `capacity` octets and sends on the front of it, as many
    /// octets as `write` returns: any of a writer's `_out` methods.
    ///
    /// # Errors
    /// `write`'s, and the destination's.
    pub fn write_with<E: Into<CMSError>>(
        &mut self,
        capacity: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> io::Result<()> {
        self.start_with(capacity, |out| write(out).map(|len| (len, ())))
    }

    /// As [`write_with`](Self::write_with) for a method that returns something beside the
    /// length, as a builder's `start_stream_out` returns the writer.
    ///
    /// # Errors
    /// `write`'s, and the destination's.
    pub fn start_with<T, E: Into<CMSError>>(
        &mut self,
        capacity: usize,
        write: impl FnOnce(&mut [u8]) -> Result<(usize, T), E>,
    ) -> io::Result<T> {
        if self.buffer.len() < capacity {
            self.buffer.resize(capacity, 0);
        }
        let out = self.buffer.get_mut(..capacity).unwrap_or(&mut []);
        let (len, value) = write(out).map_err(|e| io::Error::other(e.into()))?;
        self.to.write_all(out.get(..len).unwrap_or(&[]))?;
        Ok(value)
    }

    /// Encrypts `content` and sends it on as one segment of the message.
    ///
    /// # Errors
    /// The writer's, the cipher's and the destination's.
    pub fn write_content<S, Wr: StreamWriter<S>>(
        &mut self,
        writer: &mut EncryptingWriter<Wr, S>,
        content: &[u8],
    ) -> io::Result<()> {
        let EncryptingWriter { writer, stream } = writer;
        let capacity = Wr::update_out_len(stream, content.len());
        self.write_with(capacity, |out| writer.update_out(stream, content, out))
    }

    /// Sends on the end of the message, and flushes the destination.
    ///
    /// # Errors
    /// The writer's, the cipher's and the destination's.
    pub fn finish<S, Wr: StreamWriter<S>>(
        &mut self,
        writer: EncryptingWriter<Wr, S>,
    ) -> io::Result<()> {
        let EncryptingWriter { writer, stream } = writer;
        self.write_with(Wr::FINISH_LEN, |out| writer.finish_out(stream, out))?;
        self.to.flush()
    }

    /// Sends `content` on as one segment of a signed-data message.
    ///
    /// # Errors
    /// The writer's and the destination's.
    pub fn write_signed_content(
        &mut self,
        writer: &mut SignedDataStreamWriter<'_>,
        content: &[u8],
    ) -> io::Result<()> {
        let capacity = content.len() + SEGMENT_OVERHEAD;
        self.write_with(capacity, |out| writer.update_out(content, out))
    }

    /// Sends on one signer of a signed-data message, after its content, which the writer
    /// has digested: `sid` and `signer` are as the builder was given.
    ///
    /// # Errors
    /// The writer's, the signer's and the destination's.
    #[cfg(feature = "digest")]
    pub fn write_signer<S: ContentSigner>(
        &mut self,
        writer: &mut SignedDataStreamWriter<'_>,
        sid: &SignerIdentifier<'_>,
        signer: S,
    ) -> io::Result<()> {
        let capacity = writer.signer_len(sid, &signer).map_err(other)? + MAX_DIGEST_LEN;
        self.write_with(capacity, |out| writer.signer_over_content_out(sid, signer, out))
    }

    /// As `write_signer` (feature `digest`), with `digest` the content's under the
    /// signer's digest algorithm, computed by the caller.
    ///
    /// # Errors
    /// The writer's, the signer's and the destination's.
    pub fn write_signer_with_digest<S: ContentSigner>(
        &mut self,
        writer: &mut SignedDataStreamWriter<'_>,
        sid: &SignerIdentifier<'_>,
        signer: S,
        digest: &[u8],
    ) -> io::Result<()> {
        let capacity = writer.signer_len(sid, &signer).map_err(other)? + digest.len();
        self.write_with(capacity, |out| writer.signer_out(sid, signer, digest, out))
    }

    /// Sends on the end of a signed-data message, and flushes the destination.
    ///
    /// # Errors
    /// The writer's and the destination's.
    pub fn finish_signed(&mut self, writer: SignedDataStreamWriter<'_>) -> io::Result<()> {
        let capacity = writer.finish_len().map_err(other)?;
        self.write_with(capacity, |out| writer.finish_out(out))?;
        self.to.flush()
    }

    /// The destination.
    pub fn into_inner(self) -> W {
        self.to
    }
}

/// The octets everything before the content takes at most: the recipients and the
/// originator's certificates as they are, the content cipher's identifier, and 128 for
/// the fixed fields and the headers.
fn start_len(
    recipients: usize,
    originator: Result<usize, crate::asn1::Error>,
    algorithm: Result<usize, crate::asn1::Error>,
) -> io::Result<usize> {
    let rest = originator.and_then(|o| Ok(o + algorithm?)).map_err(|e| other(e.into()))?;
    Ok(recipients + rest + 128)
}

fn other(e: CMSError) -> io::Error {
    io::Error::other(e)
}

impl<E: OutputEncryptor, const MAX_RECIPIENTS: usize> EnvelopedDataBuilder<'_, E, MAX_RECIPIENTS> {
    /// Sends everything before the encrypted content to `output`, and returns the writer
    /// for the content with its worker, whose cipher the builder puts in `key`:
    /// [`start_stream_out`](Self::start_stream_out) into a buffer sized here.
    ///
    /// # Errors
    /// Those of [`start_stream_out`](Self::start_stream_out), less the buffer's, and the
    /// destination's, after which `key` holds the cipher of a message that was not begun.
    pub fn start_stream<'k, W: Write>(
        self,
        key: &'k mut Option<E::StreamKey>,
        output: &mut StreamOutput<W>,
    ) -> io::Result<
        EncryptingWriter<EnvelopedDataStreamWriter, <E::StreamKey as EncryptStreamKey>::Stream<'k>>,
    > {
        *key = None;
        let capacity = start_len(
            self.recipients.used(),
            self.originator.field_len(),
            self.encryptor.algorithm_identifier().encoded_len(),
        )?;
        let (writer, stream) = output.start_with(capacity, |out| {
            self.start_stream_out(key, out).map(|(len, writer, stream)| (len, (writer, stream)))
        })?;
        Ok(EncryptingWriter { writer, stream })
    }
}

impl<E: OutputAEADEncryptor, const MAX_RECIPIENTS: usize>
    AuthEnvelopedDataBuilder<'_, E, MAX_RECIPIENTS>
{
    /// Sends everything before the encrypted content to `output`, and returns the writer
    /// for the content with its worker, whose cipher the builder puts in `key`:
    /// [`start_stream_out`](Self::start_stream_out) into a buffer sized here.
    ///
    /// # Errors
    /// Those of [`start_stream_out`](Self::start_stream_out), less the buffer's, and the
    /// destination's, after which `key` holds the cipher of a message that was not begun.
    pub fn start_stream<'k, W: Write>(
        self,
        key: &'k mut Option<E::StreamKey>,
        output: &mut StreamOutput<W>,
    ) -> io::Result<
        EncryptingWriter<
            AuthEnvelopedDataStreamWriter,
            <E::StreamKey as AEADEncryptStreamKey>::Stream<'k>,
        >,
    > {
        *key = None;
        let capacity = start_len(
            self.recipients.used(),
            self.originator.field_len(),
            self.encryptor.algorithm_identifier().encoded_len(),
        )?;
        let (writer, stream) = output.start_with(capacity, |out| {
            self.start_stream_out(key, out).map(|(len, writer, stream)| (len, (writer, stream)))
        })?;
        Ok(EncryptingWriter { writer, stream })
    }
}

impl<'a, const MAX_SIGNERS: usize> SignedDataStreamBuilder<'a, MAX_SIGNERS> {
    /// Sends everything before the content to `output`, and returns the writer for the
    /// rest: [`start_stream_out`](Self::start_stream_out) into a buffer sized here.
    ///
    /// # Errors
    /// The destination's.
    pub fn start_stream<W: Write>(
        self,
        output: &mut StreamOutput<W>,
    ) -> io::Result<SignedDataStreamWriter<'a>> {
        let capacity = self.start_len().map_err(other)?;
        output.start_with(capacity, |out| self.start_stream_out(out))
    }
}
