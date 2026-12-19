//! The handshake protocol's messages (RFC 9846 Section 4): their framing, the
//! [`messages`] themselves and their [`extensions`], to decode and to encode.
//!
//! Decoding borrows what was received and checks what a message can be checked for on its
//! own, each refusal a [`TLSError`] whose [`alert`](TLSError::alert) is the one the RFC
//! names. Nothing here knows what came before a message: the order of messages, whether
//! what a peer selected was offered, and the joining of a message that spans records are
//! the state machines'.

use crate::TLSError;
use crate::codec::Reader;
use crate::codepoint::HandshakeType;

pub mod extensions;
pub mod messages;
pub(crate) mod transcript;

use messages::{
    Certificate, CertificateRequest, CertificateVerify, ClientHello, EncryptedExtensions, Finished,
    KeyUpdate, NewSessionTicket, ServerHello,
};

/// The length of a handshake message's header: `HandshakeType msg_type; uint24 length`.
pub const HEADER_LEN: usize = 4;

/// The longest body a handshake message's `uint24 length` can give.
pub const MAX_BODY_LEN: usize = 0xFF_FFFF;

/// One handshake message as it lies in a buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawMessage<'a> {
    /// `msg_type`.
    pub msg_type: HandshakeType,
    /// The message's body, after the header.
    pub body: &'a [u8],
    /// The header and the body: what the transcript hash covers (Section 4.1).
    pub encoded: &'a [u8],
}

/// What is at the front of a buffer of handshake data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next<'a> {
    /// A whole message, and what follows it.
    Message {
        /// The message.
        message: RawMessage<'a>,
        /// The rest of the buffer.
        rest: &'a [u8],
    },
    /// Less than a whole message; `needed` more octets are wanted before asking again,
    /// which is the rest of the message once its header is in.
    Incomplete {
        /// How many more octets to wait for.
        needed: usize,
    },
}

/// Takes one handshake message from the front of `buffer`, if all of it is there.
///
/// `max_body_len` is the longest body the caller takes. A header's `uint24 length` may
/// say 2^24 - 1 octets, which a caller that joins fragments would otherwise be asked to
/// wait for and hold.
///
/// # Errors
/// [`TLSError::LimitExceeded`] for a message whose header gives a body over
/// `max_body_len`, told from the header alone.
pub fn next_message(buffer: &[u8], max_body_len: usize) -> Result<Next<'_>, TLSError> {
    let mut reader = Reader::new(buffer);
    let (Ok(msg_type), Ok(length)) = (reader.u8(), reader.u24()) else {
        return Ok(Next::Incomplete { needed: HEADER_LEN.saturating_sub(buffer.len()) });
    };
    // A uint24 fits a usize of 32 bits or more; on a smaller one no buffer holds it.
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    if length > max_body_len {
        return Err(TLSError::LimitExceeded("a handshake message is longer than is taken"));
    }
    let have = reader.rest().len();
    Ok(match (reader.bytes(length), buffer.split_at_checked(HEADER_LEN.saturating_add(length))) {
        (Ok(body), Some((encoded, rest))) => Next::Message {
            message: RawMessage { msg_type: HandshakeType(msg_type), body, encoded },
            rest,
        },
        _ => Next::Incomplete { needed: length.saturating_sub(have) },
    })
}

/// A handshake message, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handshake<'a> {
    /// `client_hello(1)`.
    ClientHello(ClientHello<'a>),
    /// `server_hello(2)`, a HelloRetryRequest included.
    ServerHello(ServerHello<'a>),
    /// `new_session_ticket(4)`.
    NewSessionTicket(NewSessionTicket<'a>),
    /// `end_of_early_data(5)`, which has no body. This crate offers no early data, so it
    /// is only ever a message that should not have come.
    EndOfEarlyData,
    /// `encrypted_extensions(8)`.
    EncryptedExtensions(EncryptedExtensions<'a>),
    /// `certificate(11)`.
    Certificate(Certificate<'a>),
    /// `certificate_request(13)`.
    CertificateRequest(CertificateRequest<'a>),
    /// `certificate_verify(15)`.
    CertificateVerify(CertificateVerify<'a>),
    /// `finished(20)`.
    Finished(Finished<'a>),
    /// `key_update(24)`.
    KeyUpdate(KeyUpdate),
}

impl<'a> Handshake<'a> {
    /// Decodes a message.
    ///
    /// # Errors
    /// What the message's own `decode` returns, and [`TLSError::UnexpectedMessage`] for a
    /// type that is not a TLS 1.3 handshake message.
    pub fn decode(message: RawMessage<'a>) -> Result<Self, TLSError> {
        let body = message.body;
        Ok(match message.msg_type {
            HandshakeType::CLIENT_HELLO => Handshake::ClientHello(ClientHello::decode(body)?),
            HandshakeType::SERVER_HELLO => Handshake::ServerHello(ServerHello::decode(body)?),
            HandshakeType::NEW_SESSION_TICKET => {
                Handshake::NewSessionTicket(NewSessionTicket::decode(body)?)
            }
            // `struct {} EndOfEarlyData`.
            HandshakeType::END_OF_EARLY_DATA => {
                Reader::new(body).finish()?;
                Handshake::EndOfEarlyData
            }
            HandshakeType::ENCRYPTED_EXTENSIONS => {
                Handshake::EncryptedExtensions(EncryptedExtensions::decode(body)?)
            }
            HandshakeType::CERTIFICATE => Handshake::Certificate(Certificate::decode(body)?),
            HandshakeType::CERTIFICATE_REQUEST => {
                Handshake::CertificateRequest(CertificateRequest::decode(body)?)
            }
            HandshakeType::CERTIFICATE_VERIFY => {
                Handshake::CertificateVerify(CertificateVerify::decode(body)?)
            }
            HandshakeType::FINISHED => Handshake::Finished(Finished::decode(body)),
            HandshakeType::KEY_UPDATE => Handshake::KeyUpdate(KeyUpdate::decode(body)?),
            _ => return Err(TLSError::UnexpectedMessage("not a TLS 1.3 handshake message")),
        })
    }
}
