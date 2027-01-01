//! The textual encoding of RFC 7468, "PEM": a parser ([`PEMParser`], [`parse`]) and an
//! encoder ([`encode_out`]).
//!
//! A text holds any number of blocks, each between a `-----BEGIN <label>-----` boundary and
//! its `-----END <label>-----` boundary; text outside the blocks is ignored. The parser finds the
//! blocks without decoding them, so a caller picks one by its label and decodes it into a
//! buffer of its own. Nothing allocates unless the `alloc` feature's `encode` and
//! `PEMBlock::decode` are used.
//!
//! ```
//! use bouncycastle_pkix::pem::{self, label};
//!
//! let mut text = [0u8; 128];
//! let len = pem::encode_out(label::PUBLIC_KEY, &[0x30, 0x03, 0x02, 0x01, 0x05], &mut text)?;
//! assert_eq!(&text[..len], b"-----BEGIN PUBLIC KEY-----\nMAMCAQU=\n-----END PUBLIC KEY-----\n");
//!
//! let block = pem::parse(&text[..len])?;
//! assert_eq!(block.label(), label::PUBLIC_KEY);
//! let mut der = [0u8; 16];
//! let len = block.decode_out(&mut der)?;
//! assert_eq!(&der[..len], &[0x30, 0x03, 0x02, 0x01, 0x05]);
//! # Ok::<(), pem::PEMError>(())
//! ```
//!
//! # What is accepted
//!
//! The parser follows RFC 7468's lax grammar (Section 3, Figure 2), in which a block needs
//! no line breaks, so that one carried in a JSON string with its line breaks removed or made
//! spaces is read: the base64 and the `-----END <label>-----` boundary follow
//! `-----BEGIN <label>-----` on its line or on later ones, lines end in LF, CRLF or CR, and
//! the base64 may have blanks and line ends anywhere in it. It is narrower than that grammar
//! in three ways. A BEGIN boundary is the first thing on its line, or follows the block
//! before it; after an END boundary come only blanks and then the end of the line or the
//! next BEGIN; and VT and FF are not whitespace. The labels of the two boundaries must match,
//! and what lies between them is checked when it is decoded, where a string whose escapes
//! were never decoded, a backslash and an `n` for a line break, fails as not base64. The
//! headers of an RFC 1421 message, which a legacy encrypted key has, are
//! [`PEMError::LegacyHeaders`]: "textual encoding does *not* define or permit headers to be
//! encoded alongside the data" (Section 2). "Files MAY contain multiple textual encoding
//! instances", so the parser goes on to the blocks after such a one. The encoder writes the
//! strict form: 64-character lines ended by LF.
//!
//! The label says what the block is meant to hold and nothing checks that it does; Section
//! 4's labels are in [`label`].

#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

use bouncycastle_core::base64::{self, Base64Decoder, Base64Error};

/// The labels of RFC 7468 Section 4, Figure 4.
pub mod label {
    /// `Certificate` (RFC 5280).
    pub const CERTIFICATE: &str = "CERTIFICATE";
    /// `CertificateList` (RFC 5280).
    pub const X509_CRL: &str = "X509 CRL";
    /// `CertificationRequest` (RFC 2986).
    pub const CERTIFICATE_REQUEST: &str = "CERTIFICATE REQUEST";
    /// `ContentInfo` (RFC 2315).
    pub const PKCS7: &str = "PKCS7";
    /// `ContentInfo` (RFC 5652).
    pub const CMS: &str = "CMS";
    /// `PrivateKeyInfo`, `OneAsymmetricKey` (RFC 5958).
    pub const PRIVATE_KEY: &str = "PRIVATE KEY";
    /// `EncryptedPrivateKeyInfo` (RFC 5958).
    pub const ENCRYPTED_PRIVATE_KEY: &str = "ENCRYPTED PRIVATE KEY";
    /// `AttributeCertificate` (RFC 5755).
    pub const ATTRIBUTE_CERTIFICATE: &str = "ATTRIBUTE CERTIFICATE";
    /// `SubjectPublicKeyInfo` (RFC 5280).
    pub const PUBLIC_KEY: &str = "PUBLIC KEY";
}

const BEGIN: &[u8] = b"-----BEGIN ";
const END: &[u8] = b"-----END ";
const DASHES: &[u8] = b"-----";

/// The base64 characters on an encoded line: "exactly 64 characters except for the final
/// line" (RFC 7468 Section 2), which is 48 octets of data.
const LINE_CHARS: usize = 64;
const LINE_OCTETS: usize = 48;

/// What the parser or the encoder refuses.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PEMError {
    /// The text holds no `-----BEGIN` boundary at the start of a line.
    NoBlock,
    /// A boundary is not `-----BEGIN <label>-----` or `-----END <label>-----` with a label of
    /// RFC 7468's grammar, something other than blanks follows an `-----END` boundary on its
    /// line, or a label given to the encoder is not one.
    InvalidLabel,
    /// The text ends, or another block begins, before the block's `-----END` boundary.
    MissingEnd,
    /// The `-----END` boundary's label is not the `-----BEGIN` boundary's.
    LabelMismatch,
    /// The block has RFC 1421 headers (`Proc-Type:` and the like) before its base64, which
    /// RFC 7468 does not permit; a legacy encrypted key is such a block.
    LegacyHeaders,
    /// What lies between the boundaries is not base64.
    Base64(Base64Error),
    /// The output buffer is shorter than `required`.
    InsufficientSize {
        /// The length the buffer must have.
        required: usize,
    },
}

impl core::fmt::Display for PEMError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PEMError::NoBlock => f.write_str("no PEM block"),
            PEMError::InvalidLabel => f.write_str("not a PEM boundary or label"),
            PEMError::MissingEnd => f.write_str("PEM block without its END boundary"),
            PEMError::LabelMismatch => f.write_str("PEM BEGIN and END labels differ"),
            PEMError::LegacyHeaders => {
                f.write_str("PEM block with RFC 1421 headers, which RFC 7468 does not permit")
            }
            PEMError::Base64(e) => write!(f, "PEM body: {e}"),
            PEMError::InsufficientSize { required } => {
                write!(f, "output buffer shorter than {required}")
            }
        }
    }
}

impl core::error::Error for PEMError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            PEMError::Base64(e) => Some(e),
            _ => None,
        }
    }
}

/// One block of a text: its label, and the base64 between its boundaries, not yet decoded.
#[derive(Clone, Copy)]
pub struct PEMBlock<'a> {
    label: &'a str,
    body: &'a [u8],
}

// The body may be a private key.
impl core::fmt::Debug for PEMBlock<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PEMBlock").field("label", &self.label).finish_non_exhaustive()
    }
}

impl<'a> PEMBlock<'a> {
    /// The label of the `-----BEGIN` boundary.
    pub fn label(&self) -> &'a str {
        self.label
    }

    /// The length [`decode_out`](Self::decode_out) needs of its buffer: an upper bound on
    /// the data's, since the body's whitespace and padding are counted.
    pub fn decoded_max_len(&self) -> usize {
        Base64Decoder::new(true).final_out_len(self.body.len())
    }

    /// Decodes the block into the front of `out`, zeroized first and left so on an error,
    /// and returns the data's length.
    ///
    /// # Errors
    /// [`PEMError::InsufficientSize`] if `out` is shorter than
    /// [`decoded_max_len`](Self::decoded_max_len), [`PEMError::Base64`] if the body is not
    /// base64.
    pub fn decode_out(&self, out: &mut [u8]) -> Result<usize, PEMError> {
        out.fill(0);
        let required = self.decoded_max_len();
        if out.len() < required {
            return Err(PEMError::InsufficientSize { required });
        }
        Base64Decoder::new(true).do_final_out(self.body, out).map_err(PEMError::Base64)
    }

    /// The block's data.
    ///
    /// # Errors
    /// [`PEMError::Base64`] if the body is not base64.
    #[cfg(feature = "alloc")]
    pub fn decode(&self) -> Result<Vec<u8>, PEMError> {
        let mut out = alloc::vec![0u8; self.decoded_max_len()];
        let len = self.decode_out(&mut out)?;
        out.truncate(len);
        Ok(out)
    }
}

/// The first block of `text`.
///
/// # Errors
/// [`PEMError::NoBlock`] if there is none, and the errors of [`PEMParser`].
pub fn parse(text: &[u8]) -> Result<PEMBlock<'_>, PEMError> {
    PEMParser::new(text).next().unwrap_or(Err(PEMError::NoBlock))
}

/// The blocks of a text, in order: an iterator of [`PEMBlock`]s. It goes on to the next
/// block after a [`PEMError::LegacyHeaders`], and ends at any other error.
///
/// # Errors
/// [`PEMError::InvalidLabel`], [`PEMError::MissingEnd`] and [`PEMError::LabelMismatch`] for
/// a block's boundaries, and [`PEMError::LegacyHeaders`] for a block within its boundaries
/// whose first line that is not blank has a colon.
#[derive(Clone)]
pub struct PEMParser<'a> {
    rest: &'a [u8],
}

// The text may have a private key in it.
impl core::fmt::Debug for PEMParser<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PEMParser(<{} octets left>)", self.rest.len())
    }
}

impl<'a> PEMParser<'a> {
    /// A parser over `text`.
    pub fn new(text: &'a [u8]) -> Self {
        PEMParser { rest: text }
    }

    /// The next line of the text without its end, CRLF, CR or LF.
    fn next_line(&mut self) -> Option<&'a [u8]> {
        if self.rest.is_empty() {
            return None;
        }
        let end = self.rest.iter().position(|b| matches!(b, b'\r' | b'\n'));
        let (line, after) = match end {
            None => (self.rest, &[][..]),
            Some(end) => {
                let (line, after) = self.rest.split_at(end);
                let eol = if after.starts_with(b"\r\n") { 2 } else { 1 };
                (line, after.get(eol..).unwrap_or(&[]))
            }
        };
        self.rest = after;
        Some(line)
    }

    /// The block whose BEGIN boundary the text starts with, leaving the text after its END
    /// boundary.
    fn block(&mut self) -> Result<PEMBlock<'a>, PEMError> {
        let (label, after) = boundary(self.rest, BEGIN)?;
        // Base64 has no hyphen, so the body runs to the next boundary, which is to be this
        // block's END.
        let body_len = find(after, END).ok_or(PEMError::MissingEnd)?;
        let (body, end) = after.split_at_checked(body_len).ok_or(PEMError::MissingEnd)?;
        if find(body, BEGIN).is_some() {
            return Err(PEMError::MissingEnd);
        }
        let (end_label, after) = boundary(end, END)?;
        let blanks = after.iter().position(|b| !matches!(b, b' ' | b'\t')).unwrap_or(after.len());
        let after = after.get(blanks..).unwrap_or(&[]);
        let next = after.first();
        if !(matches!(next, None | Some(b'\r' | b'\n')) || after.starts_with(BEGIN)) {
            return Err(PEMError::InvalidLabel);
        }
        if end_label != label {
            return Err(PEMError::LabelMismatch);
        }
        // The text after a headed block's END boundary is read as after any other.
        self.rest = after;
        // An RFC 1421 header is `name: value` on the first line that is not blank; base64
        // has no colon.
        let mut lines = body.split(|b| matches!(b, b'\r' | b'\n'));
        if lines.find(|line| !is_blank(line)).is_some_and(|line| line.contains(&b':')) {
            return Err(PEMError::LegacyHeaders);
        }
        Ok(PEMBlock { label, body })
    }
}

/// Whether `line` is empty or all blanks.
fn is_blank(line: &[u8]) -> bool {
    line.iter().all(|b| matches!(b, b' ' | b'\t'))
}

/// Where `needle` first occurs in `text`.
fn find(text: &[u8], needle: &[u8]) -> Option<usize> {
    text.windows(needle.len()).position(|window| window == needle)
}

/// The label of the boundary that `text` starts with, `prefix` being its opening, and the
/// text after the boundary.
fn boundary<'a>(text: &'a [u8], prefix: &[u8]) -> Result<(&'a str, &'a [u8]), PEMError> {
    let labelled = text.strip_prefix(prefix).ok_or(PEMError::InvalidLabel)?;
    // A label has no two hyphens together, so the first five end it.
    let label_len = find(labelled, DASHES).ok_or(PEMError::InvalidLabel)?;
    let (label, closing) = labelled.split_at_checked(label_len).ok_or(PEMError::InvalidLabel)?;
    let after = closing.get(DASHES.len()..).unwrap_or(&[]);
    // A sixth hyphen is not the boundary's, unless it opens the next one.
    if after.starts_with(b"-") && !after.starts_with(BEGIN) && !after.starts_with(END) {
        return Err(PEMError::InvalidLabel);
    }
    if !is_label(label) {
        return Err(PEMError::InvalidLabel);
    }
    let label = core::str::from_utf8(label).map_err(|_| PEMError::InvalidLabel)?;
    Ok((label, after))
}

/// `label = [ labelchar *( ["-" / SP] labelchar ) ]`, with `labelchar = %x21-2C / %x2E-7E`
/// (RFC 7468 Section 3): printable characters, with single spaces and hyphens only between
/// two of the others.
fn is_label(label: &[u8]) -> bool {
    let mut after_separator = true;
    for byte in label {
        match byte {
            b' ' | b'-' if after_separator => return false,
            b' ' | b'-' => after_separator = true,
            0x21..=0x7E => after_separator = false,
            _ => return false,
        }
    }
    label.is_empty() || !after_separator
}

impl<'a> Iterator for PEMParser<'a> {
    type Item = Result<PEMBlock<'a>, PEMError>;

    fn next(&mut self) -> Option<Self::Item> {
        // A BEGIN boundary starts a line, or follows the last block's END boundary.
        while !self.rest.starts_with(BEGIN) {
            self.next_line()?;
        }
        let block = self.block();
        // A headed block has both its boundaries, so what follows it can be read; after
        // any other error where the next block begins is not known.
        if matches!(block, Err(ref e) if !matches!(e, PEMError::LegacyHeaders)) {
            self.rest = &[];
        }
        Some(block)
    }
}

/// The length of the encoding of `data_len` octets under `label`.
pub const fn encoded_len(label: &str, data_len: usize) -> usize {
    let chars = base64::encode_out_len(data_len);
    let lines = chars.div_ceil(LINE_CHARS);
    // Each boundary line is its fixed text, the label and LF; each base64 line ends in LF.
    let boundaries = BEGIN.len() + END.len() + 2 * (label.len() + DASHES.len() + 1);
    boundaries + chars + lines
}

/// A cursor over the encoder's output.
struct Output<'o> {
    out: &'o mut [u8],
    at: usize,
}

impl Output<'_> {
    fn put(&mut self, bytes: &[u8]) {
        if let Some(slot) = self.out.get_mut(self.at..self.at + bytes.len()) {
            slot.copy_from_slice(bytes);
        }
        self.at += bytes.len();
    }

    fn boundary(&mut self, prefix: &[u8], label: &str) {
        self.put(prefix);
        self.put(label.as_bytes());
        self.put(DASHES);
        self.put(b"\n");
    }
}

/// Writes `data` under `label` in RFC 7468's strict form into the front of `out`, zeroized
/// first and left so on an error, and returns the length written.
///
/// # Errors
/// [`PEMError::InvalidLabel`] if `label` is not one of RFC 7468's grammar, and
/// [`PEMError::InsufficientSize`] if `out` is shorter than [`encoded_len`].
pub fn encode_out(label: &str, data: &[u8], out: &mut [u8]) -> Result<usize, PEMError> {
    out.fill(0);
    if !is_label(label.as_bytes()) {
        return Err(PEMError::InvalidLabel);
    }
    let required = encoded_len(label, data.len());
    if out.len() < required {
        return Err(PEMError::InsufficientSize { required });
    }
    let mut output = Output { out, at: 0 };
    output.boundary(BEGIN, label);
    for chunk in data.chunks(LINE_OCTETS) {
        // Every chunk but the last is 48 octets, so only the last line is padded.
        let mut line = [0u8; LINE_CHARS];
        let encoded = base64::encode_out(chunk, &mut line);
        let chars = encoded.map(|len| line.get(..len).unwrap_or(&[]));
        let written = chars.map(|chars| {
            output.put(chars);
            output.put(b"\n");
        });
        // The line may be of a private key.
        line.fill(0);
        if let Err(e) = written {
            output.out.fill(0);
            return Err(PEMError::Base64(e));
        }
    }
    output.boundary(END, label);
    Ok(output.at)
}

/// `data` under `label` in RFC 7468's strict form.
///
/// # Errors
/// [`PEMError::InvalidLabel`] if `label` is not one of RFC 7468's grammar.
#[cfg(feature = "alloc")]
pub fn encode(label: &str, data: &[u8]) -> Result<String, PEMError> {
    let mut out = alloc::vec![0u8; encoded_len(label, data.len())];
    let len = encode_out(label, data, &mut out)?;
    out.truncate(len);
    // The encoder writes base64, the label, which is a `str`, and ASCII punctuation.
    String::from_utf8(out).map_err(|_| PEMError::InvalidLabel)
}
