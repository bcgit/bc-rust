//! What a connection is under either role: the caller's buffers, the records read from
//! and written to them, and the handshake messages put back together from records.
//!
//! Nothing here reads or writes a socket. Octets from the peer are given to
//! `read_tls`, octets for the peer are taken with `write_tls_out`, and `process` does
//! what the octets read so far allow.

use crate::TLSError;
use crate::alert::{Alert, AlertDescription};
use crate::codec::Writer;
use crate::codepoint::{CipherSuite, HandshakeType};
use crate::error::Failure;
use crate::group::SupportedGroup;
use crate::handshake::messages::Certificate;
pub use crate::handshake::messages::KeyUpdate;
use crate::handshake::{self, Next, RawMessage};
use crate::hazmat::record::TAG_LEN;
use crate::record::{
    ContentType, HEADER_LEN, LEGACY_VERSION, MAX_FRAGMENT_LEN, RecordHeader, read_plaintext,
    write_initial_client_hello_out, write_plaintext_out,
};
use crate::suite::{Keys, forget_within, forget_words};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_utils::stack_wipe::in_wiped_frame;

/// The least lengths of a configuration's [`ConnectionBuffers`], for the peer the
/// configuration's `min_buffer_lens` was told of.
/// [`incoming`](Self::incoming) holds a record of the configuration's record size limit,
/// by default the longest there is; for a configuration told to send no limit it is the
/// least alone, and the longest record to be taken is the caller's to add.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferLens {
    /// The least [`ConnectionBuffers::incoming`].
    pub incoming: usize,
    /// The least [`ConnectionBuffers::outgoing`].
    pub outgoing: usize,
    /// The least [`ConnectionBuffers::handshake`].
    pub handshake: usize,
}

impl BufferLens {
    /// The first of `buffers` that is shorter than its length here, as the error a
    /// connection gives for it.
    pub(crate) const fn check(&self, buffers: &ConnectionBuffers<'_>) -> Result<(), TLSError> {
        if buffers.outgoing.len() < self.outgoing {
            return Err(TLSError::BufferTooShort { buffer: "outgoing", required: self.outgoing });
        }
        if buffers.incoming.len() < self.incoming {
            return Err(TLSError::BufferTooShort { buffer: "incoming", required: self.incoming });
        }
        if buffers.handshake.len() < self.handshake {
            return Err(TLSError::BufferTooShort { buffer: "handshake", required: self.handshake });
        }
        Ok(())
    }
}

/// The memory a connection works in, the caller's: a connection allocates nothing.
pub struct ConnectionBuffers<'b> {
    /// Octets read from the peer, until the record they are part of is whole and has been
    /// processed: as long as the longest record that will be taken, its five-octet header
    /// and its tag included. A longer record ends the connection with `record_overflow`.
    /// A client wants at least [`client::MIN_INCOMING_LEN`](crate::client::MIN_INCOMING_LEN)
    /// and a server [`server::MIN_INCOMING_LEN`](crate::server::MIN_INCOMING_LEN).
    pub incoming: &'b mut [u8],
    /// Records for the peer, until they are taken: for a client at least
    /// [`client::MIN_OUTGOING_LEN`](crate::client::MIN_OUTGOING_LEN) and a ClientHello
    /// long, and for a server at least
    /// [`server::MIN_OUTGOING_LEN`](crate::server::MIN_OUTGOING_LEN).
    pub outgoing: &'b mut [u8],
    /// Handshake messages as they are put together from records: as long as the longest
    /// message that will be taken, and as a peer's Certificate and CertificateVerify
    /// together ([`peer_authentication_len`], or [`RECOMMENDED_HANDSHAKE_LEN`] for any
    /// peer). A longer message ends the handshake. Each role also writes its own
    /// messages here before they are protected, and a client that
    /// [keeps its server's certificates](crate::client::ClientConfig::with_server_certificates_kept)
    /// writes its own after them: each configuration's `min_buffer_lens` gives the length
    /// for a peer.
    pub handshake: &'b mut [u8],
}

/// The lengths and none of the octets, among which are an application's data before it is
/// protected and after.
impl core::fmt::Debug for ConnectionBuffers<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ConnectionBuffers(<{}, {} and {} octets>)",
            self.incoming.len(),
            self.outgoing.len(),
            self.handshake.len()
        )
    }
}

/// A length of [`ConnectionBuffers::handshake`] for a peer that authenticates under any
/// scheme of the default offer: three ML-DSA-87 certificates, of some 7.5 kB each, and
/// their key's CertificateVerify are under 28 kB. A peer with ECDSA, Ed25519 or RSA
/// certificates needs a fraction of it, and a caller that knows its peers' chains finds
/// what they need with [`peer_authentication_len`]. A buffer that is too short for what
/// the peer sends ends the handshake with [`TLSError::LimitExceeded`]; one that offers
/// ML-DSA to a peer that has both and has no room for it would have done better not to
/// offer it.
pub const RECOMMENDED_HANDSHAKE_LEN: usize = 1 << 15;

/// What a peer's authentication takes of [`ConnectionBuffers::handshake`], where its
/// Certificate and CertificateVerify are held together: for `certificates` certificates
/// of `certificates_len` octets of DER between them, sent without extensions of their
/// own, and a signature of `signature_len` octets (4627 for ML-DSA-87, 512 for RSA under
/// a 4096-bit modulus).
pub const fn peer_authentication_len(
    certificates: usize,
    certificates_len: usize,
    signature_len: usize,
) -> usize {
    // `opaque certificate_request_context<0..2^8-1>` and `CertificateEntry
    // certificate_list<0..2^24-1>` of `opaque cert_data<1..2^24-1>` and `Extension
    // extensions<0..2^16-1>` (Section 4.5.1).
    let certificate = handshake::HEADER_LEN + 1 + 3 + certificates * (3 + 2) + certificates_len;
    // `SignatureScheme algorithm` and `opaque signature<0..2^16-1>` (Section 4.5.2).
    let certificate_verify = handshake::HEADER_LEN + 2 + 2 + signature_len;
    certificate + certificate_verify
}

/// The room a connection keeps in [`ConnectionBuffers::outgoing`] for what processing a
/// record can make it send: the last flight of a handshake and an alert.
pub(crate) const OUTGOING_RESERVE: usize = 160;

/// The least of a flight that goes into a record when more of it is waiting than there is
/// the room for. An empty buffer of twice [`OUTGOING_RESERVE`] has the room for it.
const MIN_FLIGHT_RECORD_LEN: usize = 64;

pub(crate) mod sealed {
    /// What only this crate's connections are.
    pub trait Sealed {
        /// What ended the connection, if it has failed.
        #[cfg(feature = "std")]
        fn failed(&self) -> Option<crate::TLSError>;
    }
}

/// What a connection of either role does, for code that runs one without knowing which: a
/// [`ClientConnection`](crate::client::ClientConnection) or a
/// [`ServerConnection`](crate::server::ServerConnection), and nothing else. Each
/// connection's implementation has what is its role's of a method.
pub trait Endpoint: sealed::Sealed {
    /// Takes octets of the peer's records and returns how many it took.
    fn read_tls(&mut self, input: &[u8]) -> usize;

    /// Whether there are octets waiting for [`write_tls_out`](Self::write_tls_out).
    fn wants_write(&self) -> bool;

    /// Writes octets for the peer to the front of `out` and returns how many.
    fn write_tls_out(&mut self, out: &mut [u8]) -> usize;

    /// Whether the handshake is still to complete.
    fn is_handshaking(&self) -> bool;

    /// Handles what has been read, one record a call.
    ///
    /// # Errors
    /// What ended the connection.
    fn process(&mut self, rng: &mut dyn RNG) -> Result<Status, TLSError>;

    /// Queues application data and returns how much of `data` it took.
    ///
    /// # Errors
    /// As each connection's implementation of this method says.
    fn send(&mut self, data: &[u8]) -> Result<usize, TLSError>;

    /// Writes application data that has come to the front of `out` and returns how much.
    fn recv_out(&mut self, out: &mut [u8]) -> usize;

    /// Tells the connection that the transport has ended.
    ///
    /// # Errors
    /// [`TLSError::Truncated`] if the peer had not closed its side.
    fn end_of_input(&mut self) -> Result<(), TLSError>;

    /// Closes this side with `close_notify`.
    ///
    /// # Errors
    /// As each connection's implementation of this method says.
    fn close(&mut self) -> Result<(), TLSError>;

    /// Sends a KeyUpdate.
    ///
    /// # Errors
    /// As each connection's implementation of this method says.
    fn update_keys(&mut self, request: KeyUpdate) -> Result<(), TLSError>;

    /// Writes `len` octets of the exporter of RFC 9846 Section 7.5 to `out`.
    ///
    /// # Errors
    /// As each connection's implementation of this method says.
    fn export_keying_material_out(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
        out: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, TLSError>;

    /// Writes the connection's `tls-exporter` channel binding (RFC 9266) to `out` and
    /// returns its length, 32. Both ends of a connection get the same value and no other
    /// connection has it, so an authentication protocol run over the connection (SCRAM, or
    /// GSS-API over SASL) can tie itself to it.
    ///
    /// The value identifies the connection and authenticates nobody by itself. It is no
    /// secret, and "implementations MUST NOT use channel binding as a secret key to protect
    /// privileged information" (Section 4). An application must use it for no more than one
    /// "authentication mechanism instance" on a connection, and must close the connection when
    /// the protocol that used it has concluded (Section 4.1).
    ///
    /// # Errors
    /// As [`export_keying_material_out`](Self::export_keying_material_out), which it is made
    /// by: [`TLSError::InvalidInput`] before the handshake is complete and on a connection
    /// whose [device](crate::device::HandshakeDevice::exports) gives no exporter secret,
    /// [`TLSError::Closed`] after [`close`](Self::close), and what ended the connection if it
    /// has failed. `out` is left zero by each, and the connection as it was.
    fn tls_exporter_channel_binding_out(&self, out: &mut [u8; 32]) -> Result<usize, TLSError> {
        out.fill(0);
        // RFC 9266 Section 2: "Label: The ASCII string "EXPORTER-Channel-Binding" with no
        // terminating NUL. Context value: Zero-length string. Length: 32 bytes."
        let mut binding = KeyMaterial::<32>::new();
        let written = self.export_keying_material_out(
            b"EXPORTER-Channel-Binding",
            b"",
            out.len(),
            &mut binding,
        )?;
        out.copy_from_slice(binding.ref_to_bytes());
        Ok(written)
    }

    /// The cipher suite, once it is selected.
    fn cipher_suite(&self) -> Option<CipherSuite>;

    /// The group of the key exchange, once it is selected.
    fn group(&self) -> Option<SupportedGroup>;

    /// Whether the connection resumed a session, once the handshake is complete.
    fn is_resumed(&self) -> bool;

    /// The strength of the connection's keys.
    fn security_strength(&self) -> SecurityStrength;

    /// The protocol ALPN selected, if one was.
    fn alpn_protocol(&self) -> Option<&[u8]>;
}

/// What a call to `process` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Nothing: no whole record has been read. Give it more with `read_tls`.
    WantsRead,
    /// Nothing: there is not the room for what processing may send. Take what is waiting
    /// with `write_tls_out`: until some of it is taken, `process` returns this again.
    WantsWrite,
    /// A record was taken, or one message of a record whose next waits for what the
    /// first had sent to be taken. Call again.
    Progressed,
    /// A record was taken and the handshake is complete: application data can be sent.
    Established,
    /// A record was taken, and with it one ticket of the server's or several:
    /// [`session_out`](crate::client::ClientConnection::session_out) gives the session
    /// of each, until it returns zero. Call again. Only a client [with
    /// resumption](crate::client::ClientConfig::with_resumption) sees it.
    SessionReceived,
    /// Application data is waiting for `recv_out`, and nothing more is processed until it
    /// has been taken.
    Data,
    /// The peer has closed its side with `close_notify`: it sends no more. Only after the
    /// handshake: a `close_notify` before it is complete is the handshake's failure, the
    /// error [`TLSError::AlertReceived`], whether or not a `user_canceled` came before it.
    PeerClosed,
}

/// The content of a record that was read, in [`RecordLayer::incoming`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Content {
    pub(crate) content_type: ContentType,
    start: usize,
    end: usize,
    /// The whole record's length.
    total: usize,
}

/// The buffers and the keys: records in and out.
pub(crate) struct RecordLayer<'b> {
    incoming: &'b mut [u8],
    incoming_len: usize,
    /// Application data of the first record in `incoming` that the caller has not taken.
    unread: Option<Content>,
    outgoing: &'b mut [u8],
    outgoing_start: usize,
    outgoing_end: usize,
    pub(crate) keys: Option<Keys>,
    /// The most content a protected record sent may have.
    pub(crate) send_limit: usize,
    /// The longest `TLSInnerPlaintext` the peer was told to send, if it was told.
    pub(crate) receive_limit: Option<usize>,
    /// The octets of records that do not open that are still passed over: a server's
    /// allowance for early data it did not take (Section 4.3.10).
    pub(crate) early_data_skip: usize,
}

impl<'b> RecordLayer<'b> {
    pub(crate) fn new(incoming: &'b mut [u8], outgoing: &'b mut [u8]) -> Self {
        RecordLayer {
            incoming,
            incoming_len: 0,
            unread: None,
            outgoing,
            outgoing_start: 0,
            outgoing_end: 0,
            keys: None,
            send_limit: MAX_FRAGMENT_LEN,
            receive_limit: None,
            early_data_skip: 0,
        }
    }

    /// Takes as much of `input` as there is room for and returns how much that is.
    pub(crate) fn read_tls(&mut self, input: &[u8]) -> usize {
        let free = self.incoming.get_mut(self.incoming_len..).unwrap_or(&mut []);
        let n = free.len().min(input.len());
        free[..n].copy_from_slice(&input[..n]);
        self.incoming_len += n;
        n
    }

    /// Moves as much of what is waiting for the peer as fits into `out`, which is cleared
    /// first, and returns how much that is.
    pub(crate) fn write_tls_out(&mut self, out: &mut [u8]) -> usize {
        out.fill(0);
        let waiting = &self.outgoing[self.outgoing_start..self.outgoing_end];
        let n = waiting.len().min(out.len());
        out[..n].copy_from_slice(&waiting[..n]);
        self.outgoing_start += n;
        if self.outgoing_start == self.outgoing_end {
            self.outgoing_start = 0;
            self.outgoing_end = 0;
        }
        n
    }

    pub(crate) const fn wants_write(&self) -> bool {
        self.outgoing_end > self.outgoing_start
    }

    /// The room for records to send.
    pub(crate) const fn outgoing_free(&self) -> usize {
        self.outgoing.len() - (self.outgoing_end - self.outgoing_start)
    }

    fn writes_protected(&mut self) -> bool {
        self.keys.as_mut().is_some_and(|keys| keys.protection().writes_protected())
    }

    /// The length of the record a content of `len` octets is sent as.
    pub(crate) fn record_len(&mut self, len: usize) -> usize {
        if self.writes_protected() { HEADER_LEN + len + 1 + TAG_LEN } else { HEADER_LEN + len }
    }

    /// Puts one record of `content` with what is waiting for the peer, protected if the
    /// keys to write under are there.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] when there is not the room, with nothing changed, and
    /// what the sealer returns.
    pub(crate) fn queue(
        &mut self,
        content_type: ContentType,
        content: &[u8],
    ) -> Result<(), TLSError> {
        let protected = self.writes_protected();
        self.queue_record(content_type, content, protected)
    }

    /// Puts one unprotected handshake record with what is waiting for the peer, its
    /// message written by `write` where it is sent from: `write` is given up to `max_len`
    /// octets, all zero, and returns how many of them the message is. Returns the message.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] when there is no room, [`TLSError::InvalidForSending`]
    /// once records are protected or for a length `write` could not have written, and
    /// what `write` returns; nothing is queued then.
    pub(crate) fn queue_handshake_with(
        &mut self,
        max_len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, TLSError>,
    ) -> Result<&[u8], TLSError> {
        if self.writes_protected() {
            return Err(TLSError::InvalidForSending("a record in the clear after protection"));
        }
        let room = self.outgoing_free().saturating_sub(HEADER_LEN).min(max_len);
        if room == 0 {
            return Err(TLSError::OutputTooShort { required: HEADER_LEN + max_len });
        }
        self.outgoing.copy_within(self.outgoing_start..self.outgoing_end, 0);
        self.outgoing_end -= self.outgoing_start;
        self.outgoing_start = 0;
        let record = &mut self.outgoing[self.outgoing_end..][..HEADER_LEN + room];
        record.fill(0);
        let written = write(&mut record[HEADER_LEN..]).and_then(|len| {
            if len == 0 || len > room || len > MAX_FRAGMENT_LEN {
                return Err(TLSError::InvalidForSending("a handshake record of no length"));
            }
            Ok(len)
        });
        let len = match written {
            Ok(len) => len,
            Err(error) => {
                record.fill(0);
                return Err(error);
            }
        };
        record[0] = ContentType::Handshake.to_u8();
        record[1..3].copy_from_slice(&LEGACY_VERSION);
        record[3..5].copy_from_slice(&(len as u16).to_be_bytes());
        record[HEADER_LEN + len..].fill(0);
        let start = self.outgoing_end + HEADER_LEN;
        self.outgoing_end = start + len;
        Ok(&self.outgoing[start..self.outgoing_end])
    }

    /// Queues the `change_cipher_spec` record of the compatibility mode (Appendix E.4),
    /// which is "an unencrypted record of type change_cipher_spec consisting of the single
    /// byte value 0x01" (Section 5) whatever the keys.
    pub(crate) fn queue_change_cipher_spec(&mut self) -> Result<(), TLSError> {
        self.queue_record(ContentType::ChangeCipherSpec, &[1], false)
    }

    fn queue_record(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        protected: bool,
    ) -> Result<(), TLSError> {
        let len = if protected {
            HEADER_LEN + content.len() + 1 + TAG_LEN
        } else {
            HEADER_LEN + content.len()
        };
        if len > self.outgoing_free() {
            return Err(TLSError::OutputTooShort { required: len });
        }
        self.outgoing.copy_within(self.outgoing_start..self.outgoing_end, 0);
        self.outgoing_end -= self.outgoing_start;
        self.outgoing_start = 0;
        let out = &mut self.outgoing[self.outgoing_end..][..len];
        match self.keys.as_mut().map(Keys::protection) {
            Some(keys) if protected => keys.seal_out(content_type, content, out)?,
            _ => write_plaintext_out(content_type, content, out)?,
        };
        self.outgoing_end += len;
        Ok(())
    }

    /// Queues a first ClientHello, in the record form that is its alone.
    pub(crate) fn queue_client_hello(&mut self, client_hello: &[u8]) -> Result<(), TLSError> {
        let len = HEADER_LEN + client_hello.len();
        let out = self.outgoing.get_mut(..len).ok_or(TLSError::OutputTooShort { required: len })?;
        write_initial_client_hello_out(client_hello, out)?;
        self.outgoing_start = 0;
        self.outgoing_end = len;
        Ok(())
    }

    /// Queues an alert, if there is the room.
    pub(crate) fn queue_alert(&mut self, description: AlertDescription) -> Result<(), TLSError> {
        self.queue(ContentType::Alert, &Alert::new(description).encode())
    }

    /// The next whole record read, opened: `None` until there is one.
    ///
    /// # Errors
    /// What ends the connection: a record of an unknown type or over a limit, one that
    /// does not open, and one in the clear where a protected one is due, a
    /// `change_cipher_spec` of 0x01 excepted (Section 5).
    pub(crate) fn next_record(&mut self) -> Result<Option<Content>, TLSError> {
        loop {
            let read = &mut self.incoming[..self.incoming_len];
            let Some(header) = read.first_chunk::<HEADER_LEN>() else {
                return Ok(None);
            };
            let header = RecordHeader::read(header)?;
            let total = HEADER_LEN + header.length;
            if total > self.incoming.len() {
                return Err(TLSError::RecordOverflow);
            }
            if self.incoming_len < total {
                return Ok(None);
            }
            // After a HelloRetryRequest a server "ignores early data by skipping all
            // records with an external content type of "application_data" (indicating
            // that they are encrypted), up to the configured max_early_data_size"
            // (Section 4.3.10): there are no keys to try them under.
            let reads_protected =
                self.keys.as_mut().is_some_and(|keys| keys.protection().reads_protected());
            if !reads_protected
                && header.content_type == ContentType::ApplicationData
                && self.early_data_skip > 0
                && header.length <= self.early_data_skip
            {
                self.early_data_skip -= header.length;
                self.consume(Content {
                    content_type: header.content_type,
                    start: HEADER_LEN,
                    end: HEADER_LEN,
                    total,
                });
                continue;
            }
            let Some(record) = self.incoming[..self.incoming_len].get_mut(..total) else {
                return Ok(None);
            };
            let keys =
                self.keys.as_mut().map(Keys::protection).filter(|keys| keys.reads_protected());
            // "this record may appear at a point at the handshake where the implementation
            // is expecting protected records, and so it is necessary to detect this
            // condition prior to attempting to deprotect the record".
            let opened = match keys {
                Some(keys) if header.content_type != ContentType::ChangeCipherSpec => {
                    // RFC 8449 Section 4: "A TLS endpoint that receives a record larger
                    // than its advertised limit MUST generate a fatal "record_overflow"
                    // alert". The limit is of the plaintext, which is the record less its
                    // tag.
                    if self.receive_limit.is_some_and(|limit| header.length > limit + TAG_LEN) {
                        // What did not open, as far as passing over early data goes.
                        Err(TLSError::BadRecordMAC).map_err(|error| {
                            if header.length <= self.early_data_skip {
                                error
                            } else {
                                TLSError::RecordOverflow
                            }
                        })
                    } else {
                        keys.open_inplace(record)
                    }
                }
                _ => read_plaintext(record)
                    .map(|(content_type, fragment)| (content_type, fragment.len())),
            };
            // Only while an allowance is in force: without one a record that does not
            // open is "bad_record_mac" whatever its length, a length of zero included.
            let early_data = header.content_type == ContentType::ApplicationData
                && self.early_data_skip > 0
                && header.length <= self.early_data_skip;
            match opened {
                // A server that does not take early data "skips past early data by
                // attempting to deprotect received records using the handshake traffic
                // key, discarding records which fail deprotection (up to the configured
                // max_early_data_size)" (Section 4.3.10).
                Err(TLSError::BadRecordMAC) if early_data => {
                    self.early_data_skip -= header.length;
                    self.consume(Content {
                        content_type: header.content_type,
                        start: HEADER_LEN,
                        end: HEADER_LEN,
                        total,
                    });
                }
                Err(error) => return Err(error),
                Ok((content_type, len)) => {
                    // "Once a record is deprotected successfully, it is treated as the
                    // start of the client's second flight".
                    if header.content_type == ContentType::ApplicationData {
                        self.early_data_skip = 0;
                    }
                    let end = HEADER_LEN + len;
                    return Ok(Some(Content { content_type, start: HEADER_LEN, end, total }));
                }
            }
        }
    }

    pub(crate) fn content(&self, content: Content) -> &[u8] {
        &self.incoming[content.start..content.end]
    }

    /// Drops the record `content` is of from what was read.
    pub(crate) fn consume(&mut self, content: Content) {
        self.incoming.copy_within(content.total..self.incoming_len, 0);
        self.incoming[self.incoming_len - content.total..self.incoming_len].fill(0);
        self.incoming_len -= content.total;
    }

    /// Keeps application data for the caller to take.
    pub(crate) const fn hold_unread(&mut self, content: Content) {
        self.unread = Some(content);
    }

    pub(crate) const fn has_unread(&self) -> bool {
        self.unread.is_some()
    }

    /// Moves application data that was received into `out`, which is cleared first, and
    /// returns how much.
    pub(crate) fn recv_out(&mut self, out: &mut [u8]) -> usize {
        out.fill(0);
        let Some(mut content) = self.unread.take() else {
            return 0;
        };
        let data = &self.incoming[content.start..content.end];
        let n = data.len().min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        content.start += n;
        if content.start == content.end {
            self.consume(content);
        } else {
            self.unread = Some(content);
        }
        n
    }

    /// Sends as much of `data` as there is room for, as application data in records the
    /// peer's limit allows, and returns how much that is.
    pub(crate) fn send(&mut self, data: &[u8]) -> Result<usize, TLSError> {
        let mut sent = 0;
        while sent < data.len() {
            let overhead = self.record_len(0);
            let room = self.outgoing_free().saturating_sub(overhead);
            let n = (data.len() - sent).min(self.send_limit).min(room);
            if n == 0 {
                break;
            }
            self.queue(ContentType::ApplicationData, &data[sent..sent + n])?;
            sent += n;
        }
        Ok(sent)
    }

    /// Clears everything that was read and the keys: the connection has ended.
    pub(crate) fn shut(&mut self) {
        self.incoming.fill(0);
        self.incoming_len = 0;
        self.unread = None;
        forget_within::<{ forget_words(size_of::<Option<Keys>>()) }, _>(&mut self.keys);
    }
}

/// Handshake messages, put together from the records they came in: "Handshake messages
/// MAY be coalesced into a single TLSPlaintext record or fragmented across several
/// records" (Section 5.1).
pub(crate) struct Reassembly<'b> {
    buffer: &'b mut [u8],
    /// The length of a message kept at the front for a later one to be checked against.
    held: usize,
    len: usize,
    /// What is still to come of the body of a message that is passed over unread.
    skip: usize,
}

impl<'b> Reassembly<'b> {
    pub(crate) const fn new(buffer: &'b mut [u8]) -> Self {
        Reassembly { buffer, held: 0, len: 0, skip: 0 }
    }

    /// The buffer, for use as scratch while it holds nothing.
    pub(crate) const fn scratch(&mut self) -> &mut [u8] {
        self.buffer
    }

    /// The first `len` octets of the buffer, a message that is being answered, and the
    /// rest of it as scratch.
    fn split(&mut self, len: usize) -> (&[u8], &mut [u8]) {
        let (kept, scratch) = self.buffer.split_at_mut(len);
        (kept, scratch)
    }

    /// Adds as much of a handshake record's `content` as the next message is still
    /// without, and returns how much that is. A record's messages are taken one at a
    /// time, so the buffer holds the messages kept and the one being read, never the rest
    /// of the record they came in. A message of the type `passed_over` is counted off
    /// from its header and its body is not added, so it may be of any length: every
    /// one, or only one the buffer has not the room to keep with the time it came at and
    /// [`KEPT_RESERVE`] octets left over.
    ///
    /// # Errors
    /// [`TLSError::LimitExceeded`] for a message the buffer cannot hold, told from its
    /// header before its body is added.
    pub(crate) fn push_next(
        &mut self,
        content: &[u8],
        passed_over: Option<PassedOver>,
    ) -> Result<usize, TLSError> {
        let mut taken = 0;
        loop {
            if self.skip > 0 {
                let n = self.skip.min(content.len() - taken);
                self.skip -= n;
                taken += n;
                if self.skip > 0 {
                    return Ok(taken);
                }
            }
            let pending = &self.buffer[self.held..self.len];
            let room = self.buffer.len() - self.held;
            if let (Some(passed_over), Some(&[msg_type, a, b, c])) =
                (passed_over, pending.first_chunk::<{ handshake::HEADER_LEN }>())
                && msg_type == passed_over.msg_type.0
            {
                let body = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
                if !passed_over.kept_if_it_fits
                    || handshake::HEADER_LEN + body + KEPT_STAMP_LEN + KEPT_RESERVE > room
                {
                    self.skip = body;
                    self.buffer[self.held..self.len].fill(0);
                    self.len = self.held;
                    continue;
                }
            }
            let needed =
                match handshake::next_message(pending, room.saturating_sub(handshake::HEADER_LEN))?
                {
                    Next::Message { .. } => return Ok(taken),
                    Next::Incomplete { needed } => needed.min(content.len() - taken),
                };
            if needed == 0 {
                return Ok(taken);
            }
            self.push(&content[taken..taken + needed])?;
            taken += needed;
        }
    }

    fn push(&mut self, content: &[u8]) -> Result<(), TLSError> {
        self.buffer
            .get_mut(self.len..)
            .and_then(|free| free.get_mut(..content.len()))
            .ok_or(TLSError::LimitExceeded("the handshake messages are longer than their buffer"))?
            .copy_from_slice(content);
        self.len += content.len();
        Ok(())
    }

    /// Whether part of a message is waiting for the rest.
    pub(crate) const fn is_partial(&self) -> bool {
        self.len > self.held || self.skip > 0
    }

    /// The next whole message, and whether nothing follows it: here, or with `more` in
    /// the record it came in.
    ///
    /// # Errors
    /// [`TLSError::LimitExceeded`] for a message the buffer cannot hold.
    pub(crate) fn next(&self, more: bool) -> Result<Option<(RawMessage<'_>, bool)>, TLSError> {
        let pending = &self.buffer[self.held..self.len];
        let room = self.buffer.len() - self.held;
        match handshake::next_message(pending, room.saturating_sub(handshake::HEADER_LEN))? {
            Next::Message { message, rest } => Ok(Some((message, rest.is_empty() && !more))),
            Next::Incomplete { .. } => Ok(None),
        }
    }

    /// Where the buffer is free, the messages kept, and what is free of it: after the
    /// messages kept and what has come of one that is being put together.
    fn free(&mut self) -> (usize, &[u8], &mut [u8]) {
        let (used, free) = self.buffer.split_at_mut(self.len);
        (self.len, &used[..self.held], free)
    }

    /// The messages kept.
    pub(crate) fn held(&self) -> &[u8] {
        &self.buffer[..self.held]
    }

    /// Drops the first `len` octets of the messages kept, and leaves the rest.
    pub(crate) fn release_held(&mut self, len: usize) {
        self.release_held_at(0, len);
    }

    /// Drops `len` octets of the messages kept from `start` of them on, and leaves the
    /// rest.
    pub(crate) fn release_held_at(&mut self, start: usize, len: usize) {
        let start = start.min(self.held);
        let len = len.min(self.held - start);
        self.buffer.copy_within(start + len..self.len, start);
        self.buffer[self.len - len..self.len].fill(0);
        self.len -= len;
        self.held -= len;
    }

    /// Drops the next message, of `len` octets, and leaves the one kept.
    pub(crate) fn consume_next(&mut self, len: usize) {
        let end = self.held + len;
        self.buffer.copy_within(end..self.len, self.held);
        self.buffer[self.len - len..self.len].fill(0);
        self.len -= len;
    }

    /// Drops the next message, of `len` octets, and the one kept.
    pub(crate) fn consume(&mut self, len: usize) {
        let end = self.held + len;
        self.buffer.copy_within(end..self.len, 0);
        self.buffer[self.len - end..self.len].fill(0);
        self.len -= end;
        self.held = 0;
    }

    /// Keeps the next message, of `len` octets, at the front.
    pub(crate) const fn hold(&mut self, len: usize) {
        self.held += len;
    }

    /// Keeps the next message, of `len` octets, after those kept, with `at` in the
    /// [`KEPT_STAMP_LEN`] octets after it.
    ///
    /// # Errors
    /// [`TLSError::LimitExceeded`] if the buffer has not the room, which
    /// [`push_next`](Self::push_next) left for a message it did not pass over.
    pub(crate) fn keep(&mut self, len: usize, at: u64) -> Result<(), TLSError> {
        let end = self.held + len;
        if end > self.len || self.buffer.len() - self.len < KEPT_STAMP_LEN {
            return Err(TLSError::LimitExceeded("no room for the time a ticket came at"));
        }
        self.buffer.copy_within(end..self.len, end + KEPT_STAMP_LEN);
        self.buffer[end..end + KEPT_STAMP_LEN].copy_from_slice(&at.to_be_bytes());
        self.len += KEPT_STAMP_LEN;
        self.held = end + KEPT_STAMP_LEN;
        Ok(())
    }

    pub(crate) fn shut(&mut self) {
        self.buffer.fill(0);
        self.held = 0;
        self.len = 0;
        self.skip = 0;
    }
}

/// The peer's Certificate message, as it is held: the first of `held`.
pub(crate) fn held_certificate(held: &[u8]) -> Option<Certificate<'_>> {
    match handshake::next_message(held, handshake::MAX_BODY_LEN).ok()? {
        Next::Message { message, .. } => Certificate::decode(message.body).ok(),
        Next::Incomplete { .. } => None,
    }
}

/// What of `held` follows its first message, if `skip`: what is held after the
/// Certificate message a peer authenticated with.
pub(crate) fn held_after(held: &[u8], skip: bool) -> Option<&[u8]> {
    if !skip {
        return Some(held);
    }
    match handshake::next_message(held, handshake::MAX_BODY_LEN).ok()? {
        Next::Message { rest, .. } => Some(rest),
        Next::Incomplete { .. } => None,
    }
}

/// A type of message that is passed over unread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PassedOver {
    pub(crate) msg_type: HandshakeType,
    /// One that fits the handshake buffer is not passed over: it is read, and may be
    /// kept.
    pub(crate) kept_if_it_fits: bool,
}

/// What is left of the handshake buffer when a message is kept in it after the
/// handshake, for the messages that are still to be read: a KeyUpdate is five octets.
pub(crate) const KEPT_RESERVE: usize = 16;

/// The length of the time a message kept after the handshake has after it.
pub(crate) const KEPT_STAMP_LEN: usize = 8;

/// What handling a handshake message leaves to be done with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing more.
    Done,
    /// It is kept for the next message to be checked against.
    Hold,
    /// It is kept after the handshake, with the time it came at, in milliseconds, in the
    /// [`KEPT_STAMP_LEN`] octets after it.
    Keep(u64),
    /// The handshake is complete.
    Established,
    /// Nothing more, and the first of the messages kept, of this many octets, is dropped
    /// with it: those kept after it stay.
    Release(usize),
    /// The message is done with, and the role has a flight to send in answer to it:
    /// [`Driver::flight_out`] writes it.
    Flight,
    /// The role has a flight to send in answer to the message, which is kept while
    /// [`Driver::flight_out`] writes the flight after it.
    FlightKept,
}

/// What became of a flight that was waiting to be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    /// There was none, or the last of it has gone.
    Nothing,
    /// Some of it is waiting for room.
    Waiting,
    /// The last of it has gone, and the handshake is complete with it.
    Established,
}

/// "Handshake messages MUST NOT span key changes. Implementations MUST verify that all
/// messages immediately preceding a key change align with a record boundary; if not, then
/// they MUST terminate the connection with an "unexpected_message" alert" (Section 5.1).
/// `last` is whether the message ends the record it came in.
pub(crate) const fn aligned(last: bool) -> Result<(), TLSError> {
    if last {
        Ok(())
    } else {
        Err(TLSError::UnexpectedMessage("a message before a key change shares its record"))
    }
}

/// The most KeyUpdates a connection sends: "sending implementations MUST NOT allow the
/// epoch -- and hence the number of key updates -- to exceed 2^48-1" (Section 4.7.3). What
/// the peer sends is not counted: "receiving implementations MUST NOT enforce this rule".
pub(crate) const MAX_KEY_UPDATES: u64 = (1 << 48) - 1;

pub(crate) const NO_KEYS: TLSError = TLSError::KeySchedule("the keys of the step are not there");

/// A role's handshake: what a [`Connection`] asks of the client's or the server's.
pub(crate) trait Driver {
    /// Takes one message of the handshake. `held` is what an earlier message left with
    /// [`Outcome::Hold`], `last` whether the message ends the record it came in, and `rng`
    /// where what the message calls for is drawn from.
    fn handle(
        &mut self,
        layer: &mut RecordLayer<'_>,
        message: RawMessage<'_>,
        held: &[u8],
        last: bool,
        rng: &mut dyn RNG,
    ) -> Result<Outcome, TLSError>;

    /// Writes the messages that answer the one [`Outcome::Flight`] or
    /// [`Outcome::FlightKept`] was returned for into `scratch`, the handshake buffer or
    /// what of it follows the message, and returns their length, which may be zero. `kept` is the message
    /// for the second of the two, and empty for the first. The flight is sent as records
    /// under the keys in `layer` as there is room.
    fn flight_out(
        &mut self,
        layer: &mut RecordLayer<'_>,
        kept: &[u8],
        scratch: &mut [u8],
        rng: &mut dyn RNG,
    ) -> Result<usize, TLSError>;

    /// Called when the last of a flight has been protected: whether the handshake is
    /// thereby complete.
    fn flight_sent(&mut self, layer: &mut RecordLayer<'_>) -> Result<bool, TLSError>;

    /// Whether the message kept with [`Outcome::Hold`] stays when a later one is done
    /// with: a peer's certificates, for as long as the connection has them to show.
    fn keeps_held(&self) -> bool;

    /// Takes a handshake message that came after the handshake and is not a KeyUpdate:
    /// [`Outcome::Hold`] keeps it, after those kept before it, which are `held`, and
    /// [`Outcome::Done`] does not. A flight that answers it is written after what is
    /// kept, which stays. `closed` is whether this side's `close_notify` has gone: no
    /// flight answers a message then.
    fn post_handshake(
        &mut self,
        layer: &mut RecordLayer<'_>,
        message: RawMessage<'_>,
        held: &[u8],
        closed: bool,
    ) -> Result<Outcome, TLSError>;

    /// Whether the peer is part of the way through messages that are to follow one
    /// another with nothing between them: a KeyUpdate or application data is then out
    /// of place.
    fn mid_exchange(&self) -> bool {
        false
    }

    /// The type of message that is passed over unread where the handshake is, if one is.
    fn passes_over(&self) -> Option<PassedOver> {
        None
    }

    /// Whether the handshake is complete.
    fn is_connected(&self) -> bool;

    /// Whether a `change_cipher_spec` record is one to drop where the handshake is.
    fn drops_change_cipher_spec(&self) -> bool;

    /// Clears the secrets the handshake holds outside the record layer.
    fn wipe(&mut self);
}

/// One connection under either role: the records, the messages, how it ends, and the
/// handshake of the role, `D`.
pub(crate) struct Connection<'b, D: Driver> {
    pub(crate) driver: D,
    pub(crate) layer: RecordLayer<'b>,
    pub(crate) messages: Reassembly<'b>,
    failed: Failure,
    peer_closed: bool,
    closed: bool,
    /// The KeyUpdate that is to be sent before the next application data, if one is.
    key_update: Option<KeyUpdate>,
    /// Whether a KeyUpdate that asked for the peer's has gone and none of the peer's has
    /// come since.
    key_update_asked: bool,
    /// How many KeyUpdates have been sent.
    pub(crate) key_updates_sent: u64,
    /// What of the handshake buffer is a flight still to be sent.
    flight: Option<(usize, usize)>,
    /// A handshake record whose later messages wait for a flight to go, and how much of
    /// it has been taken.
    reading: Option<(Content, usize)>,
}

/// What the stack wipe overwrites after a step of [`Connection::process`], in 64-bit words:
/// 1280 bytes below it, sized by what `dev_scripts/tls_stack_harness` finds there and not
/// by the frames' depth. That is `step`, the record layer's frames and the top of the
/// driver's `handle`, whose frame alone can be deeper (2840 bytes for the client under
/// rustc 1.88 on x86-64, 3248 on arm64); what `handle` calls that derives a key wipes its
/// own. The least the harness passes with, the wipe's margin taken out, is 768 bytes on
/// x86-64 under rustc 1.88, over 512 and no more than 768 under 1.100, and 512 or less
/// under 1.97 nightly. On arm64 nothing is found with none under 1.88 or 1.100.
const PROCESS_STACK_WORDS: usize = 160;

/// The same after [`Connection::start_flight`]: 960 bytes, the least 768 under rustc 1.88,
/// 704 under 1.100 and none under 1.97 nightly (x86-64; arm64 is not measured). What is
/// found there is public, in runs too short for the harness to take them for it: bytes of
/// a transcript hash's state, and the first octets of the record the flight goes out in.
const START_FLIGHT_STACK_WORDS: usize = 120;

impl<'b, D: Driver> Connection<'b, D> {
    // Inlined, so that the driver is built in the connection and not moved into it.
    #[inline(always)]
    pub(crate) fn new(driver: D, buffers: ConnectionBuffers<'b>) -> Self {
        Connection {
            driver,
            layer: RecordLayer::new(buffers.incoming, buffers.outgoing),
            messages: Reassembly::new(buffers.handshake),
            failed: Failure::NONE,
            peer_closed: false,
            closed: false,
            key_update: None,
            key_update_asked: false,
            key_updates_sent: 0,
            flight: None,
            reading: None,
        }
    }

    pub(crate) const fn failed(&self) -> Option<TLSError> {
        self.failed.get()
    }

    /// Ends the connection for an error: its alert, if it has one, goes out once, the
    /// keys and what was read are cleared, and the error is what every later call returns.
    fn fail(&mut self, error: TLSError) -> TLSError {
        // Nothing follows a close_notify. Otherwise the room was kept by `process`; where
        // it was not, the alert is not sent.
        if let Some(description) = error.alert().filter(|_| !self.closed) {
            let _ = self.layer.queue_alert(description);
        }
        self.wipe();
        self.failed = Failure::of(error);
        error
    }

    /// Clears the keys, the handshake's secrets, and what was read and not given out.
    fn wipe(&mut self) {
        self.layer.shut();
        self.messages.shut();
        self.driver.wipe();
    }

    pub(crate) fn end_of_input(&mut self) -> Result<(), TLSError> {
        if let Some(error) = self.failed.get() {
            return Err(error);
        }
        if self.peer_closed {
            return Ok(());
        }
        Err(self.fail(TLSError::Truncated))
    }

    pub(crate) fn process(&mut self, rng: &mut dyn RNG) -> Result<Status, TLSError> {
        if let Some(error) = self.failed.get() {
            return Err(error);
        }
        if self.layer.has_unread() {
            return Ok(Status::Data);
        }
        // "Any data received after a closure alert has been received MUST be ignored"
        // (Section 6.1).
        if self.peer_closed {
            return Ok(Status::PeerClosed);
        }
        if self.layer.outgoing_free() < OUTGOING_RESERVE {
            return Ok(Status::WantsWrite);
        }
        // In a frame whose stack is overwritten afterwards: a register the record's AEAD
        // left a value in can be saved to a frame of this crate after the AEAD has
        // overwritten its own, and so can a word of the connection as it is read.
        in_wiped_frame::<PROCESS_STACK_WORDS, _>(|| {
            self.step(rng).map_err(|error| self.fail(error))
        })
    }

    fn step(&mut self, rng: &mut dyn RNG) -> Result<Status, TLSError> {
        // Not where no KeyUpdate may follow the ones sent: a key at its limit then ends
        // the sending, in `send`, and what the peer sends is still read.
        if self.driver.is_connected() && !self.closed && self.key_updates_sent < MAX_KEY_UPDATES {
            self.update_write_key(1)?;
        }
        // Nothing is read while a flight is waiting: its messages are where those read
        // are put together.
        match self.send_flight()? {
            Sent::Waiting => return Ok(Status::WantsWrite),
            Sent::Established => return Ok(Status::Established),
            Sent::Nothing => {}
        }
        // What has just gone may have left less than the room that is kept for what a
        // record calls for: the KeyUpdate before a flight among it, and an alert.
        if self.layer.outgoing_free() < OUTGOING_RESERVE {
            return Ok(Status::WantsWrite);
        }
        let (content, mut taken) = match self.reading.take() {
            Some(reading) => reading,
            None => match self.layer.next_record()? {
                Some(content) => (content, 0),
                None => return Ok(Status::WantsRead),
            },
        };
        // "Handshake messages MUST NOT be interleaved with other record types. That is,
        // if a handshake message is split over two or more records, there MUST NOT be any
        // other records between them" (Section 5.1).
        if content.content_type != ContentType::Handshake && self.messages.is_partial() {
            return Err(TLSError::UnexpectedMessage("a record within a handshake message"));
        }
        match content.content_type {
            ContentType::Handshake => {
                let total = self.layer.content(content).len();
                let mut status = Status::Progressed;
                loop {
                    let passed_over = self.driver.passes_over();
                    taken += self
                        .messages
                        .push_next(&self.layer.content(content)[taken..], passed_over)?;
                    let more = taken < total;
                    match self.messages_read(rng, more)? {
                        Status::Established => status = Status::Established,
                        Status::SessionReceived if status != Status::Established => {
                            status = Status::SessionReceived;
                        }
                        _ => {}
                    }
                    if !more {
                        break;
                    }
                    // The flight is written where the record's next message would be put
                    // together: the rest of the record waits for it to go, and for the
                    // room that is kept for what its next message may call for.
                    if self.flight.is_some() || self.layer.outgoing_free() < OUTGOING_RESERVE {
                        self.reading = Some((content, taken));
                        return Ok(status);
                    }
                }
                self.layer.consume(content);
                Ok(status)
            }
            ContentType::ApplicationData => {
                if !self.driver.is_connected() {
                    return Err(TLSError::UnexpectedMessage("application data in the handshake"));
                }
                if self.driver.mid_exchange() {
                    return Err(TLSError::UnexpectedMessage(
                        "application data within an authentication",
                    ));
                }
                if self.layer.content(content).is_empty() {
                    self.layer.consume(content);
                    return Ok(Status::Progressed);
                }
                self.layer.hold_unread(content);
                Ok(Status::Data)
            }
            ContentType::Alert => {
                let alert = Alert::decode(self.layer.content(content))?;
                self.layer.consume(content);
                match alert.description {
                    // A closure before the handshake is complete ends nothing cleanly:
                    // there is no data whose end it marks, and before the keys anyone
                    // on the path can write it. It is the failure of the handshake.
                    AlertDescription::CloseNotify if !self.driver.is_connected() => {
                        Err(TLSError::AlertReceived(AlertDescription::CloseNotify))
                    }
                    AlertDescription::CloseNotify => {
                        self.peer_closed = true;
                        Ok(Status::PeerClosed)
                    }
                    // Of user_canceled: "This alert MUST be followed by a "close_notify""
                    // (Section 6.1), and the closure is what is acted on.
                    AlertDescription::UserCanceled => Ok(Status::Progressed),
                    description => Err(TLSError::AlertReceived(description)),
                }
            }
            // "An implementation may receive an unencrypted record of type
            // change_cipher_spec consisting of the single byte value 0x01 at any time
            // after the first ClientHello message has been sent or received and before the
            // peer's Finished message has been received and MUST simply drop it without
            // further processing ... after the peer's Finished message, it MUST be treated
            // as an unexpected record type" (Section 5).
            ContentType::ChangeCipherSpec => {
                if !self.driver.drops_change_cipher_spec() {
                    return Err(TLSError::UnexpectedMessage("a change_cipher_spec out of place"));
                }
                self.layer.consume(content);
                Ok(Status::Progressed)
            }
        }
    }

    /// Takes every whole handshake message that has been put together; `more` of them
    /// are still in the record.
    fn messages_read(&mut self, rng: &mut dyn RNG, more: bool) -> Result<Status, TLSError> {
        let mut status = Status::Progressed;
        loop {
            let connected = self.driver.is_connected();
            let (outcome, len, last) = {
                let Some((message, last)) = self.messages.next(more)? else {
                    break;
                };
                let len = message.encoded.len();
                let outcome = if !connected {
                    let held = self.messages.held();
                    self.driver.handle(&mut self.layer, message, held, last, rng)?
                } else if message.msg_type == HandshakeType::KEY_UPDATE {
                    if self.driver.mid_exchange() {
                        return Err(TLSError::UnexpectedMessage(
                            "a key update within an authentication",
                        ));
                    }
                    let update = KeyUpdate::decode(message.body)?;
                    aligned(last)?;
                    self.layer.keys.as_mut().ok_or(NO_KEYS)?.protection().update_read()?;
                    self.key_update_asked = false;
                    // "the receiver MUST send a KeyUpdate of its own with request_update
                    // set to "update_not_requested" prior to sending its next Application
                    // Data record" (Section 4.7.3).
                    if update == KeyUpdate::Requested {
                        self.owe_key_update(KeyUpdate::NotRequested);
                    }
                    Outcome::Done
                } else {
                    let held = self.messages.held();
                    self.driver.post_handshake(&mut self.layer, message, held, self.closed)?
                };
                (outcome, len, last)
            };
            let keeps_held = self.driver.keeps_held();
            match outcome {
                Outcome::Keep(at) => {
                    self.messages.keep(len, at)?;
                    if status != Status::Established {
                        status = Status::SessionReceived;
                    }
                }
                Outcome::Hold => self.messages.hold(len),
                Outcome::Done | Outcome::Established if keeps_held => {
                    self.messages.consume_next(len);
                }
                Outcome::Done | Outcome::Established => self.messages.consume(len),
                Outcome::Release(first) => {
                    self.messages.consume_next(len);
                    self.messages.release_held(first);
                }
                // After the handshake what is kept stays, and the flight is written after
                // it: what follows the message in its record waits for the flight to go.
                Outcome::Flight | Outcome::FlightKept if connected => {
                    if outcome == Outcome::Flight {
                        self.messages.consume_next(len);
                    }
                    let kept = self.messages.held().len()
                        + if outcome == Outcome::FlightKept { len } else { 0 };
                    // The key the flight is written under protects every record of it
                    // (see `update_write_key`), so one that has not that many left is
                    // changed before it is written (Section 5.5). The room for the
                    // KeyUpdate is of what `step` keeps before each record and each
                    // message of one.
                    let room = self.messages.scratch().len() - kept;
                    let records = self.flight_records(room);
                    self.change_write_key_short_of(records)?;
                    let (message, scratch) = self.messages.split(kept);
                    let flight = self.driver.flight_out(&mut self.layer, message, scratch, rng)?;
                    if outcome == Outcome::FlightKept {
                        self.messages.consume_next(len);
                    }
                    if flight > 0 {
                        self.flight = Some((kept, kept + flight));
                        self.send_flight()?;
                    }
                    break;
                }
                Outcome::Flight | Outcome::FlightKept => {
                    // The buffer is the flight's from here, so nothing may follow the
                    // message in it; a role checks as much of a message its keys change
                    // after.
                    aligned(last)?;
                    let kept = if outcome == Outcome::FlightKept {
                        self.messages.held().len() + len
                    } else if keeps_held {
                        // What the connection keeps stays, and the flight is written
                        // after it.
                        self.messages.consume_next(len);
                        self.messages.held().len()
                    } else {
                        self.messages.consume(len);
                        0
                    };
                    let (message, scratch) = self.messages.split(kept);
                    let flight = self.driver.flight_out(&mut self.layer, message, scratch, rng)?;
                    if outcome == Outcome::FlightKept {
                        self.messages.consume(len);
                    }
                    // A flight of nothing has gone already.
                    let established = if flight == 0 {
                        self.driver.flight_sent(&mut self.layer)?
                    } else {
                        self.flight = Some((kept, kept + flight));
                        self.send_flight()? == Sent::Established
                    };
                    if established {
                        status = Status::Established;
                    }
                    break;
                }
            }
            if outcome == Outcome::Established {
                status = Status::Established;
            }
        }
        Ok(status)
    }

    /// Has `write` write a flight this side begins after the handshake, where the
    /// handshake buffer is free, and sends as much of it as there is room for. `write` is
    /// given the messages kept and returns the flight's length.
    /// `refusal` is what the driver refuses the flight with whatever room there is, which
    /// is said before any want of room is.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] before the handshake is done, after the peer's
    /// `close_notify` or while a flight is going, [`TLSError::Closed`],
    /// [`TLSError::OutputTooShort`] where the write key is to be changed first and there
    /// is not the room for its KeyUpdate, and what `refusal` and `write` return: the connection is as
    /// it was after each of them. What sending the flight fails with ends the connection,
    /// and so does a key that cannot be changed.
    pub(crate) fn start_flight(
        &mut self,
        refusal: impl FnOnce(&D) -> Result<(), TLSError>,
        write: impl FnOnce(&mut D, &mut RecordLayer<'_>, &[u8], &mut [u8]) -> Result<usize, TLSError>,
    ) -> Result<(), TLSError> {
        if let Some(error) = self.failed.get() {
            return Err(error);
        }
        if self.closed {
            return Err(TLSError::Closed);
        }
        if !self.driver.is_connected() {
            return Err(TLSError::InvalidInput("a flight before the handshake is done"));
        }
        // The peer "will not send any more messages on this connection" (Section 6.1):
        // nothing would answer the flight.
        if self.peer_closed {
            return Err(TLSError::InvalidInput("a flight after the peer has closed its side"));
        }
        if self.flight.is_some() {
            return Err(TLSError::InvalidInput("a flight is still going"));
        }
        refusal(&self.driver)?;
        // In a frame whose stack is overwritten afterwards, as in `process`: the driver
        // writes the flight over a transcript's hash and the record layer seals it, and
        // bytes of both are left.
        in_wiped_frame::<START_FLIGHT_STACK_WORDS, _>(|| {
            // As for a flight that answers a message: a key that has not the flight's
            // records left is changed first, or the flight is not begun. It is changed when
            // `write` has refused nothing, so the room for its KeyUpdate is looked for here,
            // before anything is written.
            let room = self.messages.free().2.len();
            let records = self.flight_records(room);
            let keys = self.layer.keys.as_ref().ok_or(NO_KEYS)?.protection_ref();
            if keys.write_key_is_short_of(records) {
                let required = self.layer.record_len(handshake::HEADER_LEN + 1);
                if required > self.layer.outgoing_free() {
                    return Err(TLSError::OutputTooShort { required });
                }
            }
            let (start, kept, free) = self.messages.free();
            let written = write(&mut self.driver, &mut self.layer, kept, free);
            let len = match written {
                Ok(len) if len <= free.len() => len,
                Ok(_) => {
                    free.fill(0);
                    return Err(TLSError::InvalidInput("a flight longer than its buffer"));
                }
                Err(error) => {
                    free.fill(0);
                    return Err(error);
                }
            };
            self.change_write_key_short_of(records).map_err(|error| self.fail(error))?;
            if len > 0 {
                self.flight = Some((start, start + len));
                self.send_flight().map_err(|error| self.fail(error))?;
            }
            Ok(())
        })
    }

    /// The most records a flight of `len` octets goes in: [`send_flight`](Self::send_flight)
    /// makes none but the last of fewer octets than this divides by.
    fn flight_records(&self, len: usize) -> u64 {
        (len / self.layer.send_limit.clamp(1, MIN_FLIGHT_RECORD_LEN)) as u64 + 1
    }

    /// Sends as much of a waiting flight as there is room for, in records of the length
    /// the peer takes.
    fn send_flight(&mut self) -> Result<Sent, TLSError> {
        let mut sent = Sent::Nothing;
        while let Some((start, end)) = self.flight {
            let overhead = self.layer.record_len(0);
            let room = self.layer.outgoing_free().saturating_sub(overhead);
            let wanted = (end - start).min(self.layer.send_limit);
            let n = wanted.min(room);
            // A record of a few octets is not made of the room that happens to be left:
            // what there is not the room for waits for the buffer to be emptied.
            if n < wanted.min(MIN_FLIGHT_RECORD_LEN) {
                return Ok(Sent::Waiting);
            }
            let scratch = self.messages.scratch();
            self.layer.queue(ContentType::Handshake, &scratch[start..start + n])?;
            // What has gone is cleared, and nothing before it: after the handshake that
            // is what the connection keeps.
            scratch[start..start + n].fill(0);
            if start + n < end {
                self.flight = Some((start + n, end));
            } else {
                self.flight = None;
                if self.driver.flight_sent(&mut self.layer)? {
                    sent = Sent::Established;
                }
            }
        }
        Ok(sent)
    }

    /// Sends the KeyUpdate that is owed, or that the write key's use calls for where
    /// `records` more are to go under one key, and moves to the next write key. `false`
    /// if there was not the room.
    ///
    /// # Errors
    /// [`TLSError::KeyUpdatesExhausted`] where the key has not `records` left and no
    /// KeyUpdate may follow the ones sent: "Implementations MUST either close the
    /// connection or do a key update as described in Section 4.7.3 prior to reaching these
    /// limits" (Section 5.5).
    fn update_write_key(&mut self, records: u64) -> Result<bool, TLSError> {
        // Nothing is written while a flight is going, application data included, which
        // waits on this: its Finished is under the secret the direction had when it was
        // written, "[sender]_application_traffic_secret_N" (Section 4.5), its messages
        // "MUST appear consecutively on the wire with no intervening messages of other
        // type" (Section 4.7.2), and no record of another type comes within a handshake
        // message (Section 5.1).
        if self.flight.is_some() {
            return Ok(false);
        }
        let layer = &mut self.layer;
        let keys = layer.keys.as_mut().ok_or(NO_KEYS)?.protection();
        let spent = keys.write_key_is_short_of(records);
        if self.key_update.is_none() && !spent {
            return Ok(true);
        }
        // One that the peer asked for is not sent either: "it MUST NOT send its own
        // KeyUpdate if that would cause it to exceed these limits and SHOULD instead
        // ignore the "update_requested" flag" (Section 4.7.3).
        if self.key_updates_sent >= MAX_KEY_UPDATES {
            self.key_update = None;
            if !spent {
                return Ok(true);
            }
            // The closure is the one record more that the key protects, where there is
            // the room for it.
            let _ = layer.queue_alert(AlertDescription::CloseNotify);
            return Err(TLSError::KeyUpdatesExhausted);
        }
        // "Until receiving a subsequent KeyUpdate from the peer, the sender MUST NOT send
        // another KeyUpdate with request_update set to "update_requested"" (Section
        // 4.7.3): the key still moves on, and the peer's answer to the one that asked is
        // on its way.
        let request = match self.key_update {
            Some(KeyUpdate::Requested) if !self.key_update_asked => KeyUpdate::Requested,
            _ => KeyUpdate::NotRequested,
        };
        let mut message = [0u8; handshake::HEADER_LEN + 1];
        let mut writer = Writer::new(&mut message);
        request.write(&mut writer)?;
        if layer.record_len(message.len()) > layer.outgoing_free() {
            return Ok(false);
        }
        // "Both sender and receiver MUST encrypt their KeyUpdate messages with the old
        // keys" (Section 4.7.3).
        layer.queue(ContentType::Handshake, &message)?;
        layer.keys.as_mut().ok_or(NO_KEYS)?.protection().update_write()?;
        self.key_update = None;
        self.key_update_asked |= request == KeyUpdate::Requested;
        self.key_updates_sent += 1;
        Ok(true)
    }

    /// Changes the write key before a flight of `records` if it has not that many left.
    ///
    /// # Errors
    /// What [`update_write_key`](Self::update_write_key) fails with, and
    /// [`TLSError::KeySchedule`] where the key was not changed, so that no flight begins
    /// under a key that is short of its records.
    fn change_write_key_short_of(&mut self, records: u64) -> Result<(), TLSError> {
        let changed = self.update_write_key(records)?;
        let keys = self.layer.keys.as_ref().ok_or(NO_KEYS)?.protection_ref();
        if !changed && keys.write_key_is_short_of(records) {
            return Err(TLSError::KeySchedule("a flight's key has not its records left"));
        }
        Ok(())
    }

    /// One KeyUpdate is owed, and it asks for the peer's if any reason for it does.
    fn owe_key_update(&mut self, request: KeyUpdate) {
        let asked = self.key_update == Some(KeyUpdate::Requested);
        self.key_update = Some(if asked { KeyUpdate::Requested } else { request });
    }

    pub(crate) fn update_keys(&mut self, request: KeyUpdate) -> Result<(), TLSError> {
        if let Some(error) = self.failed.get() {
            return Err(error);
        }
        if self.closed {
            return Err(TLSError::Closed);
        }
        // "Implementations that receive a KeyUpdate message prior to receiving a Finished
        // message MUST terminate the connection with an "unexpected_message" alert"
        // (Section 4.7.3), so none is sent before this side's own has gone or come.
        if !self.driver.is_connected() {
            return Err(TLSError::InvalidInput("a key update before the handshake is done"));
        }
        if self.key_updates_sent >= MAX_KEY_UPDATES {
            return Err(TLSError::KeyUpdatesExhausted);
        }
        self.owe_key_update(request);
        let sent = self.update_write_key(1);
        sent.map(drop).map_err(|error| self.fail(error))
    }

    pub(crate) fn send(&mut self, data: &[u8]) -> Result<usize, TLSError> {
        if let Some(error) = self.failed.get() {
            return Err(error);
        }
        if self.closed {
            return Err(TLSError::Closed);
        }
        if !self.driver.is_connected() {
            return Err(TLSError::InvalidInput("application data before the handshake is done"));
        }
        let mut sent = 0;
        let result = (|| {
            // A flight that is going goes first, as far as there is the room: the data
            // waits for the last of it, and a caller that empties the buffer between
            // calls sees it go.
            if self.send_flight()? == Sent::Waiting {
                return Ok(0);
            }
            // One record at a time, so that a key at its limit is changed between two.
            while sent < data.len() {
                if !self.update_write_key(1)? {
                    break;
                }
                let n = (data.len() - sent).min(self.layer.send_limit);
                let n = self.layer.send(&data[sent..sent + n])?;
                if n == 0 {
                    break;
                }
                sent += n;
            }
            Ok(sent)
        })();
        result.map_err(|error| self.fail(error))
    }

    pub(crate) fn export_keying_material_out(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
        out: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, TLSError> {
        out.zeroize();
        if let Some(error) = self.failed.get() {
            return Err(error);
        }
        if self.closed {
            return Err(TLSError::Closed);
        }
        if !self.driver.is_connected() {
            return Err(TLSError::InvalidInput("keying material before the handshake is done"));
        }
        let keys = self.layer.keys.as_ref().ok_or(NO_KEYS)?.protection_ref();
        if !keys.has_exporter() {
            return Err(TLSError::InvalidInput("the connection's device gives no exporter secret"));
        }
        // What is refused here is the label, the context or the length: the connection is
        // as it was.
        keys.export_key_out(label, context, len, out).map_err(|_| {
            TLSError::InvalidInput("a label, a context or a length the exporter does not take")
        })
    }

    pub(crate) fn close(&mut self) -> Result<(), TLSError> {
        if self.closed {
            return match self.failed.get() {
                Some(error) if error != TLSError::Closed => Err(error),
                _ => Ok(()),
            };
        }
        if let Some(error) = self.failed.get() {
            return Err(error);
        }
        if self.driver.is_connected() {
            // The closure follows a flight that is going, and does not cut it short.
            match self.send_flight() {
                Ok(Sent::Waiting) => {
                    return Err(TLSError::OutputTooShort { required: OUTGOING_RESERVE });
                }
                Ok(_) => {}
                Err(error) => return Err(self.fail(error)),
            }
            self.layer.queue_alert(AlertDescription::CloseNotify)?;
            self.closed = true;
            if let Some(keys) = self.layer.keys.as_mut() {
                keys.protection().forget_exporter();
            }
            return Ok(());
        }
        let required = 2 * self.layer.record_len(Alert::LEN);
        if required > self.layer.outgoing_free() {
            return Err(TLSError::OutputTooShort { required });
        }
        self.layer.queue_alert(AlertDescription::UserCanceled)?;
        self.layer.queue_alert(AlertDescription::CloseNotify)?;
        self.closed = true;
        self.wipe();
        self.failed = Failure::of(TLSError::Closed);
        Ok(())
    }
}

impl<D: Driver> Drop for Connection<'_, D> {
    fn drop(&mut self) {
        self.wipe();
    }
}

// What `Clock` says of threads.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    fn moved<T: Send>() {}
    shared::<crate::client::ClientConfig<'_>>();
    shared::<crate::server::ServerConfig<'_>>();
    moved::<crate::client::ClientConnection<'_, '_>>();
    moved::<crate::server::ServerConnection<'_, '_>>();
};

#[cfg(test)]
mod tests {
    use super::*;

    /// What a message leaves in the buffer when it is dropped is cleared, whether a
    /// message is kept before it or goes with it.
    #[test]
    fn a_message_that_is_dropped_is_cleared_from_the_buffer() {
        let mut buffer = [0u8; 16];
        let mut messages = Reassembly::new(&mut buffer);
        messages.push(&[1, 0, 0, 1, 0xAA, 2, 0, 0, 2, 0xBB, 0xCC, 3, 0]).unwrap();
        messages.hold(5);
        messages.consume_next(6);
        assert_eq!(messages.held(), [1, 0, 0, 1, 0xAA]);
        assert_eq!(messages.buffer, [1, 0, 0, 1, 0xAA, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        messages.push(&[0, 1, 0xDD]).unwrap();
        let (message, last) = messages.next(false).unwrap().unwrap();
        assert_eq!((message.encoded, last), (&[3, 0, 0, 1, 0xDD][..], true));
        messages.consume(5);
        assert!(messages.held().is_empty());
        assert_eq!(messages.buffer, [0; 16]);
    }

    /// A message kept after the handshake has the time it came at after it, the next
    /// message stays where it is read from, and a message that would leave less than the
    /// reserve with its time is passed over.
    #[test]
    fn a_message_kept_after_the_handshake_has_its_time_after_it() {
        let ticket =
            Some(PassedOver { msg_type: HandshakeType::NEW_SESSION_TICKET, kept_if_it_fits: true });
        let room = handshake::HEADER_LEN + 2 + KEPT_STAMP_LEN + KEPT_RESERVE;
        let mut buffer = [0u8; 64];
        let mut messages = Reassembly::new(&mut buffer[..room]);
        assert_eq!(messages.push_next(&[4, 0, 0, 2, 0xAA, 0xBB, 3, 0], ticket), Ok(6));
        messages.push(&[3, 0]).unwrap();
        messages.keep(6, 0x0102_0304_0506_0708).unwrap();
        assert_eq!(messages.held(), [4, 0, 0, 2, 0xAA, 0xBB, 1, 2, 3, 4, 5, 6, 7, 8]);
        messages.push(&[0, 1, 0xDD]).unwrap();
        let (message, _) = messages.next(false).unwrap().unwrap();
        assert_eq!(message.encoded, [3, 0, 0, 1, 0xDD]);
        messages.consume_next(5);
        messages.release_held(14);
        assert!(messages.held().is_empty() && !messages.is_partial());
        // One of those kept is dropped from between the others.
        for message in [[1, 0, 0, 1, 0xAA], [2, 0, 0, 1, 0xBB], [3, 0, 0, 1, 0xCC]] {
            assert_eq!(messages.push_next(&message, None).unwrap(), 5);
            messages.hold(5);
        }
        messages.release_held_at(5, 5);
        assert_eq!(messages.held(), [1, 0, 0, 1, 0xAA, 3, 0, 0, 1, 0xCC]);
        messages.release_held_at(5, 50);
        assert_eq!(messages.held(), [1, 0, 0, 1, 0xAA]);
        messages.release_held_at(9, 1);
        assert_eq!(messages.held(), [1, 0, 0, 1, 0xAA]);
        assert!(!messages.is_partial());
        // One octet less of room, and the same ticket is counted off unread.
        let mut messages = Reassembly::new(&mut buffer[..room - 1]);
        assert_eq!(messages.push_next(&[4, 0, 0, 2, 0xAA, 0xBB], ticket), Ok(6));
        assert!(messages.next(false).unwrap().is_none());
        assert!(!messages.is_partial());
        // And a buffer with no room for the time refuses to keep.
        let mut small = [0u8; 8];
        let mut messages = Reassembly::new(&mut small);
        messages.push(&[4, 0, 0, 2, 0xAA, 0xBB]).unwrap();
        assert!(messages.keep(6, 1).is_err());
    }

    /// A connection that ends inside a message that is passed over leaves nothing of it
    /// to be counted off.
    #[test]
    fn shutting_forgets_what_was_left_of_a_message_passed_over() {
        let mut buffer = [0u8; 16];
        let mut messages = Reassembly::new(&mut buffer);
        let ticket = Some(PassedOver {
            msg_type: HandshakeType::NEW_SESSION_TICKET,
            kept_if_it_fits: false,
        });
        assert_eq!(messages.push_next(&[4, 0, 0, 9, 0xAA, 0xBB], ticket), Ok(6));
        assert!(messages.is_partial());
        messages.shut();
        assert!(!messages.is_partial());
        // What comes next is a message from its first octet, not the ticket's other seven.
        assert_eq!(messages.push_next(&[3, 0, 0, 1, 0xDD], ticket), Ok(5));
        let (message, last) = messages.next(false).unwrap().unwrap();
        assert_eq!((message.encoded, last), (&[3, 0, 0, 1, 0xDD][..], true));
    }
}
