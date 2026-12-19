//! The framing of the record layer (RFC 9846 Section 5): a record's header, its limits,
//! and the records sent and received before protection has started. The protection of a
//! record under a traffic key is [`hazmat::record`](crate::hazmat::record).
//!
//! Nothing here fragments a message or joins fragments: that is the layer above.

use crate::TLSError;

/// The length of a record's header: type, legacy version and length.
pub const HEADER_LEN: usize = 5;

/// The most a `TLSPlaintext.fragment`, or a protected record's content with its padding,
/// may hold: "The length MUST NOT exceed 2^14 bytes" (Section 5.1).
pub const MAX_FRAGMENT_LEN: usize = 1 << 14;

/// The most a `TLSCiphertext.encrypted_record` may hold: "The length MUST NOT exceed 2^14
/// + 256 bytes" (Section 5.2).
pub const MAX_ENCRYPTED_LEN: usize = (1 << 14) + 256;

/// `legacy_record_version` of every record but an initial ClientHello's.
pub(crate) const LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

/// `legacy_record_version` an initial ClientHello "SHOULD have" (Section 5.1).
const INITIAL_CLIENT_HELLO_VERSION: [u8; 2] = [0x03, 0x01];

/// `ContentType` (Section 5.1), without `invalid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    /// `change_cipher_spec(20)`, "used only for compatibility purposes".
    ChangeCipherSpec,
    /// `alert(21)`.
    Alert,
    /// `handshake(22)`.
    Handshake,
    /// `application_data(23)`.
    ApplicationData,
}

impl ContentType {
    /// The type's value on the wire.
    pub const fn to_u8(self) -> u8 {
        match self {
            ContentType::ChangeCipherSpec => 20,
            ContentType::Alert => 21,
            ContentType::Handshake => 22,
            ContentType::ApplicationData => 23,
        }
    }

    /// The type a value names.
    ///
    /// # Errors
    /// [`TLSError::UnexpectedMessage`] for a value that is none of the four: "If a TLS
    /// implementation receives an unexpected record type, it MUST terminate the connection
    /// with an "unexpected_message" alert" (Section 5).
    pub const fn from_u8(value: u8) -> Result<Self, TLSError> {
        match value {
            20 => Ok(ContentType::ChangeCipherSpec),
            21 => Ok(ContentType::Alert),
            22 => Ok(ContentType::Handshake),
            23 => Ok(ContentType::ApplicationData),
            _ => Err(TLSError::UnexpectedMessage("a record of an unknown content type")),
        }
    }
}

/// A record's header as it is on the wire: the outer type and the length of what follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    /// `type`, or `opaque_type` of a protected record.
    pub content_type: ContentType,
    /// `length`: the octets of the record after its header.
    pub length: usize,
}

impl RecordHeader {
    /// Reads a header, for a reader to learn how many octets complete the record.
    /// `legacy_record_version` "MUST be ignored for all purposes" and is.
    ///
    /// # Errors
    /// [`TLSError::UnexpectedMessage`] for an unknown type, and [`TLSError::RecordOverflow`]
    /// for a length over 2^14 + 256, which no record may have. The limit of the kind of
    /// record it is, is checked when the record is read or opened.
    pub fn read(header: &[u8; HEADER_LEN]) -> Result<Self, TLSError> {
        let content_type = ContentType::from_u8(header[0])?;
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length > MAX_ENCRYPTED_LEN {
            return Err(TLSError::RecordOverflow);
        }
        Ok(RecordHeader { content_type, length })
    }
}

/// Splits a whole record into its header and what follows it. A buffer that is not one
/// whole record is the caller's framing gone wrong, not something the peer sent.
pub(crate) fn split(record: &[u8]) -> Result<(RecordHeader, usize), TLSError> {
    let header = record
        .first_chunk::<HEADER_LEN>()
        .ok_or(TLSError::InvalidInput("a record is shorter than its header"))?;
    let header = RecordHeader::read(header)?;
    if record.len() - HEADER_LEN != header.length {
        return Err(TLSError::InvalidInput("a record is not of the length its header gives"));
    }
    Ok((header, header.length))
}

/// What a sender may not put in a record of the type, protected or not.
pub(crate) fn check_for_sending(
    content_type: ContentType,
    content_len: usize,
) -> Result<(), TLSError> {
    // "Implementations MUST NOT send zero-length fragments of Handshake types", and "a
    // record with an Alert type MUST contain exactly one message" (Section 5.1).
    if content_len == 0 && content_type != ContentType::ApplicationData {
        return Err(TLSError::InvalidForSending("a record of the type cannot be empty"));
    }
    Ok(())
}

fn write_plaintext(
    content_type: ContentType,
    version: [u8; 2],
    fragment: &[u8],
    out: &mut [u8],
) -> Result<usize, TLSError> {
    out.fill(0);
    // "Application Data records MUST NOT be written to the wire unprotected".
    if content_type == ContentType::ApplicationData {
        return Err(TLSError::InvalidForSending("application data is only sent protected"));
    }
    check_for_sending(content_type, fragment.len())?;
    if fragment.len() > MAX_FRAGMENT_LEN {
        return Err(TLSError::InvalidForSending("a fragment is longer than 2^14 octets"));
    }
    let required = HEADER_LEN + fragment.len();
    let out = out.get_mut(..required).ok_or(TLSError::OutputTooShort { required })?;
    out[0] = content_type.to_u8();
    out[1..3].copy_from_slice(&version);
    out[3..5].copy_from_slice(&(fragment.len() as u16).to_be_bytes());
    out[HEADER_LEN..].copy_from_slice(fragment);
    Ok(required)
}

/// Writes `fragment` to the front of `out` as a `TLSPlaintext` record, as records are sent
/// before protection has started, and returns the record's length. The rest of `out` is
/// zero.
///
/// # Errors
/// [`TLSError::InvalidForSending`] for application data, for an empty fragment and for one
/// over 2^14 octets; [`TLSError::OutputTooShort`]. `out` is then all zero.
pub fn write_plaintext_out(
    content_type: ContentType,
    fragment: &[u8],
    out: &mut [u8],
) -> Result<usize, TLSError> {
    write_plaintext(content_type, LEGACY_VERSION, fragment, out)
}

/// As [`write_plaintext_out`] for the handshake record that carries an initial ClientHello,
/// whose `legacy_record_version` "SHOULD" be 0x0301 (Section 5.1).
///
/// # Errors
/// As [`write_plaintext_out`].
pub fn write_initial_client_hello_out(fragment: &[u8], out: &mut [u8]) -> Result<usize, TLSError> {
    write_plaintext(ContentType::Handshake, INITIAL_CLIENT_HELLO_VERSION, fragment, out)
}

/// Reads a whole `TLSPlaintext` record, one received before protection has started, and
/// returns its type and fragment.
///
/// A `change_cipher_spec` record is returned as any other: whether one may arrive where it
/// did, and that it is dropped, is the handshake's to say.
///
/// # Errors
/// - [`TLSError::InvalidInput`] if `record` is not one whole record.
/// - [`TLSError::RecordOverflow`] if the fragment is over 2^14 octets.
/// - [`TLSError::UnexpectedMessage`] for an unknown type, for application data, for an
///   empty handshake or alert fragment, and for a `change_cipher_spec` that is not "the
///   single byte value 0x01" (Section 5).
pub fn read_plaintext(record: &[u8]) -> Result<(ContentType, &[u8]), TLSError> {
    let (header, length) = split(record)?;
    if length > MAX_FRAGMENT_LEN {
        return Err(TLSError::RecordOverflow);
    }
    let fragment = &record[HEADER_LEN..];
    match header.content_type {
        ContentType::ApplicationData => {
            return Err(TLSError::UnexpectedMessage("application data that is not protected"));
        }
        ContentType::ChangeCipherSpec if fragment != [0x01] => {
            return Err(TLSError::UnexpectedMessage("a change_cipher_spec that is not 0x01"));
        }
        ContentType::Handshake | ContentType::Alert if fragment.is_empty() => {
            return Err(TLSError::UnexpectedMessage("an empty handshake or alert record"));
        }
        _ => {}
    }
    Ok((header.content_type, fragment))
}
