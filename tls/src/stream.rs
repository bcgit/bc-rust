//! A connection over a transport, as a [`Read`] and [`Write`]: the loop of `read_tls`,
//! `process` and `write_tls_out` that [`client`](crate::client) and
//! [`server`](crate::server) leave to their caller, for a caller whose transport is a
//! [`std::io`] one.
//!
//! A [`Stream`] borrows a connection and an RNG and holds the transport, which may itself
//! be a borrow (`&mut TcpStream`). The connection is still the caller's, with its
//! buffers, and is reached through [`connection`](Stream::connection) for what it
//! negotiated, for exporters, and for the
//! [sessions](crate::client::ClientConnection::session_out) of the tickets a server
//! sent, which a client's stream takes in as it reads. A key update and a server's
//! request for its client's certificate are the stream's own
//! [`update_keys`](Stream::update_keys) and
//! [`request_client_authentication`](Stream::request_client_authentication), which send
//! them, and [`await_client_authentication`](Stream::await_client_authentication) reads
//! to the client's answer.
//!
//! # Usage Examples
//!
//! A client:
//!
//! ```no_run
//! # use bouncycastle_tls::client::{ClientConfig, ClientConnection};
//! # use bouncycastle_tls::connection::{ConnectionBuffers, RECOMMENDED_HANDSHAKE_LEN};
//! # use bouncycastle_tls::stream::Stream;
//! # use bouncycastle_tls::verify::PKIXServerVerifier;
//! # use std::io::{Read, Write};
//! # fn run(
//! #     verifier: &PKIXServerVerifier<'_>,
//! #     rng: &mut dyn bouncycastle_core::traits::RNG,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let config = ClientConfig::new("example.com", verifier)?;
//! let (mut incoming, mut outgoing) = (vec![0; 17000], vec![0; 17000]);
//! let mut handshake = vec![0; RECOMMENDED_HANDSHAKE_LEN];
//! let buffers = ConnectionBuffers {
//!     incoming: &mut incoming,
//!     outgoing: &mut outgoing,
//!     handshake: &mut handshake,
//! };
//! let mut client = ClientConnection::new(&config, buffers, &mut *rng)?;
//! let socket = std::net::TcpStream::connect("example.com:443")?;
//! let mut stream = Stream::new(&mut client, socket, rng);
//! stream.write_all(b"ping")?;
//! let mut answer = [0u8; 4];
//! stream.read_exact(&mut answer)?;
//! stream.close()?;
//! # Ok(())
//! # }
//! ```
//!
//! A server, for one connection:
//!
//! ```no_run
//! # use bouncycastle_tls::connection::{ConnectionBuffers, RECOMMENDED_HANDSHAKE_LEN};
//! # use bouncycastle_tls::server::{ServerConfig, ServerConnection};
//! # use bouncycastle_tls::stream::Stream;
//! # use std::io::{Read, Write};
//! # fn run(
//! #     config: &ServerConfig<'_>,
//! #     rng: &mut dyn bouncycastle_core::traits::RNG,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let listener = std::net::TcpListener::bind("[::]:443")?;
//! let (socket, _) = listener.accept()?;
//! let (mut incoming, mut outgoing) = (vec![0; 17000], vec![0; 17000]);
//! let mut handshake = vec![0; RECOMMENDED_HANDSHAKE_LEN];
//! let buffers = ConnectionBuffers {
//!     incoming: &mut incoming,
//!     outgoing: &mut outgoing,
//!     handshake: &mut handshake,
//! };
//! let mut server = ServerConnection::new(config, buffers)?;
//! let mut stream = Stream::new(&mut server, socket, rng);
//! // To the client's close_notify: `Ok(0)` is that, and nothing else is.
//! let mut request = Vec::new();
//! stream.read_to_end(&mut request)?;
//! stream.write_all(b"pong")?;
//! stream.close()?;
//! # Ok(())
//! # }
//! ```
//!
//! # 🚨 Security Considerations 🚨
//! Those of [`client`](crate::client) and [`server`](crate::server) hold for a connection
//! under a stream. Of the stream itself:
//! - **`read` returns `Ok(0)` only for the peer's `close_notify`.** A transport that ends
//!   without it is the error [`ErrorKind::UnexpectedEof`], carrying
//!   [`TLSError::Truncated`]: what was read until then may have been cut short by an
//!   attacker (RFC 9846 Section 6.1) and is not to be taken for the whole.
//! - **The first `write` or `read` runs the handshake** if [`handshake`](Stream::handshake)
//!   has not. A client's `write` returning says the server was authenticated; it does not
//!   say the server took the client's credential, which a server answers after the
//!   client's first data may have gone (see [`client`](crate::client)).
//! - **A `write` that returns `Ok(n)` has put `n` octets in records, and may not have sent
//!   them**: [`flush`](Write::flush) sends what is waiting. Once the octets are taken,
//!   whatever the transport then fails with is returned by the next call and not by this
//!   one, so that a caller who writes again after an error repeats nothing.
//! - **A `read` writes first what the connection has for the peer** (a KeyUpdate's
//!   answer, the rest of a flight), and over a transport that waits it waits for that. Two
//!   ends that each write without reading then wait on each other once the transport
//!   between them is full, as they would without TLS. A transport that does not wait
//!   ([`ErrorKind::WouldBlock`], or a time-out) is read from whether or not it took what
//!   was waiting, so a caller that goes between `write` and `read` moves data both ways;
//!   one with a time-out for its writes wants one for its reads.
//! - **[`close`](Stream::close) sends this side's `close_notify` and does not wait for the
//!   peer's**, nor shut the transport down, which is the caller's. A peer told to expect
//!   a `close_notify` needs it: dropping the stream sends nothing.
//! - **Octets read from the transport after the peer's `close_notify` are discarded**: a
//!   transport that carries something else afterwards is not read through a stream.
//! - **An error from the connection ends it.** Its alert is written to the transport if
//!   the transport takes it, without waiting on one that would block, and every later
//!   call returns the same error, before the transport is asked for anything.
//! - **The RNG is the caller's**, as for the connection: the stream has no other.

use crate::TLSError;
use crate::connection::{KeyUpdate, Status};
use crate::server::{ClientAuthentication, ClientCertificate, ServerConnection};
use bouncycastle_core::traits::RNG;
use std::io::{self, ErrorKind, Read, Write};

/// The octets of records a stream keeps of its own in each direction, between the
/// connection's buffers and the transport.
const CHUNK_LEN: usize = 1024;

pub use crate::connection::Endpoint;

/// The [`io::Error`] a connection's error is returned as: [`ErrorKind::UnexpectedEof`] for
/// a transport that ended before the peer's `close_notify`, [`ErrorKind::InvalidInput`]
/// for what the caller may not do yet or any more, [`ErrorKind::Other`] for a failure of
/// this end's own (its RNG, its signing key, its key schedule, a limit of its keys), and
/// [`ErrorKind::InvalidData`] for the rest. The [`TLSError`] is inside it.
fn io_error(error: TLSError) -> io::Error {
    let kind = match error {
        TLSError::Truncated => ErrorKind::UnexpectedEof,
        TLSError::Closed | TLSError::InvalidInput(_) => ErrorKind::InvalidInput,
        TLSError::Signing(_)
        | TLSError::KeySchedule(_)
        | TLSError::KeyExchange(_)
        | TLSError::RecordProtection(_)
        | TLSError::TicketProtection(_)
        | TLSError::SequenceExhausted
        | TLSError::KeyUpdatesExhausted
        | TLSError::BufferTooShort { .. }
        | TLSError::OutputTooShort { .. } => ErrorKind::Other,
        _ => ErrorKind::InvalidData,
    };
    io::Error::new(kind, error)
}

/// The [`TLSError`] in an error a [`Stream`] returned, if it came from the connection and
/// not from the transport.
pub fn tls_error(error: &io::Error) -> Option<TLSError> {
    error.get_ref()?.downcast_ref::<TLSError>().copied()
}

/// A connection over a transport: see [the module](self).
pub struct Stream<'s, C: Endpoint, T: Read + Write> {
    connection: &'s mut C,
    transport: T,
    rng: &'s mut dyn RNG,
    /// Octets read from the transport that the connection has not had the room for yet:
    /// `input[taken..read]`.
    input: [u8; CHUNK_LEN],
    taken: usize,
    read: usize,
    /// Octets taken from the connection that the transport has not taken yet:
    /// `output[written..waiting]`.
    output: [u8; CHUNK_LEN],
    written: usize,
    waiting: usize,
}

impl<C: Endpoint, T: Read + Write> core::fmt::Debug for Stream<'_, C, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stream")
            .field("unprocessed", &(self.read - self.taken))
            .field("unsent", &(self.waiting - self.written))
            .finish_non_exhaustive()
    }
}

impl<'s, C: Endpoint, T: Read + Write> Stream<'s, C, T> {
    /// A stream that runs `connection` over `transport`, drawing what the connection
    /// needs from `rng`. Nothing is read or written yet.
    pub fn new(connection: &'s mut C, transport: T, rng: &'s mut dyn RNG) -> Self {
        Stream {
            connection,
            transport,
            rng,
            input: [0; CHUNK_LEN],
            taken: 0,
            read: 0,
            output: [0; CHUNK_LEN],
            written: 0,
            waiting: 0,
        }
    }

    /// The connection: what was negotiated, and its exporter.
    pub fn connection(&self) -> &C {
        self.connection
    }

    /// The connection, for what changes it, such as taking a session. A key update or a
    /// request for the client's certificate made through it draws from an RNG of the
    /// caller's and goes out with the next [`write`](Write::write):
    /// [`update_keys`](Self::update_keys) and
    /// [`request_client_authentication`](Self::request_client_authentication) do both.
    pub fn connection_mut(&mut self) -> &mut C {
        self.connection
    }

    /// Whether anything for the peer has not gone to the transport: what the connection
    /// has waiting, and what the stream took from it that the transport has not taken.
    /// It is so after a call that returned while the transport
    /// [would block](ErrorKind::WouldBlock), [`update_keys`](Self::update_keys) and
    /// [`request_client_authentication`](Self::request_client_authentication) among
    /// them, and a [`flush`](Write::flush) writes it. Never of a connection that has
    /// failed, whose alert no call writes once the call that failed has not, unless it
    /// was closed in its handshake, whose alerts may still be waiting.
    pub fn wants_write(&self) -> bool {
        // A closed connection is not a failed one here: its alerts may still be waiting.
        matches!(self.connection.failed(), None | Some(TLSError::Closed))
            && (self.written < self.waiting || self.connection.wants_write())
    }

    /// The transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// The transport, to set it up or shut it down: what is read from it or written to it
    /// directly is not the connection's.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// What ended the connection, if anything has: it is what a call returns from then
    /// on, before the transport is asked for anything.
    fn live(&self) -> io::Result<()> {
        self.connection.failed().map_or(Ok(()), |error| Err(io_error(error)))
    }

    /// Writes to the transport everything the connection has for the peer.
    fn send_waiting(&mut self) -> io::Result<()> {
        loop {
            if self.written == self.waiting {
                if !self.connection.wants_write() {
                    return Ok(());
                }
                self.written = 0;
                self.waiting = self.connection.write_tls_out(&mut self.output);
            }
            match self.transport.write(&self.output[self.written..self.waiting]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => self.written += n,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Flushes the transport: one that keeps what it is given until then has a peer
    /// waiting for it.
    fn flush_transport(&mut self) -> io::Result<()> {
        loop {
            match self.transport.flush() {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    /// Writes to the transport everything the connection has for the peer, the rest of a
    /// flight it had not the room for included, which sending nothing moves on. A
    /// connection that may not send, before its handshake is done or once it is closed,
    /// has no such flight.
    fn send_flights(&mut self) -> io::Result<()> {
        loop {
            self.send_waiting()?;
            match self.connection.send(&[]) {
                Ok(_) if self.connection.wants_write() => {}
                Ok(_) | Err(TLSError::Closed | TLSError::InvalidInput(_)) => return Ok(()),
                Err(error) => return Err(self.failed(error)),
            }
        }
    }

    /// Begins a flight of this end's with `begin`, running the handshake first if it has
    /// not been, and writes it to the transport. Everything waiting goes first, so that
    /// no flight is going and the outgoing buffer is empty when `begin` is called: it
    /// then has the room for a KeyUpdate, whatever its length.
    ///
    /// What the transport fails with once `begin` has returned is the next call's, as
    /// for a [`write`](Write::write): a caller told of it here would begin again.
    fn begin(
        &mut self,
        begin: impl FnOnce(&mut C, &mut dyn RNG) -> Result<(), TLSError>,
    ) -> io::Result<()> {
        self.live()?;
        if self.connection.is_handshaking() {
            self.handshake()?;
        }
        self.send_flights()?;
        if let Err(error) = begin(self.connection, self.rng) {
            return Err(match self.connection.failed() {
                Some(_) => self.failed(error),
                None => io_error(error),
            });
        }
        if self.send_flights().is_ok() {
            let _ = self.flush_transport();
        }
        Ok(())
    }

    /// Sends a KeyUpdate, running the handshake first if it has not been: this end's
    /// write key is the next one for everything written afterwards, and with
    /// [`KeyUpdate::Requested`] the peer is asked for its own. The KeyUpdate goes to the
    /// transport after everything that was waiting, and is flushed.
    ///
    /// # Errors
    /// What the transport fails with before the KeyUpdate is made,
    /// [`ErrorKind::WouldBlock`] included, after which the call is made again; what the
    /// connection's [`update_keys`](Endpoint::update_keys) refuses; and what ended the
    /// connection if it has failed. A transport that fails once the KeyUpdate is made
    /// says so to the next call, which writes it first: the call has returned `Ok`, and
    /// [`wants_write`](Self::wants_write) says that it has not all gone.
    pub fn update_keys(&mut self, request: KeyUpdate) -> io::Result<()> {
        self.begin(|connection, _| connection.update_keys(request))
    }

    /// Ends with the connection's error: its alert goes to the transport if the transport
    /// takes it now.
    fn failed(&mut self, error: TLSError) -> io::Error {
        let _ = self.send_waiting();
        let _ = self.flush_transport();
        io_error(error)
    }

    /// Runs the connection until it has something to say. This is the one place the
    /// transport is waited on for the peer, and it is not while the connection has
    /// anything for the peer that the transport will take: a flight longer than the
    /// outgoing buffer leaves its rest there with [`Status::WantsRead`], and a peer that
    /// has not had it sends nothing. A transport that will not take it now is still read
    /// from, since the peer may be waiting in its turn for its own to be read.
    /// Never [`Status::WantsRead`] or [`Status::WantsWrite`], which are seen to here.
    fn step(&mut self) -> io::Result<Status> {
        let mut stalled = false;
        loop {
            let blocked = match self.send_waiting() {
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    Some(error)
                }
                other => other.map(|()| None)?,
            };
            let given = self.connection.read_tls(&self.input[self.taken..self.read]);
            self.taken += given;
            let status = match self.connection.process(self.rng) {
                Ok(status) => status,
                Err(error) => return Err(self.failed(error)),
            };
            match (status, blocked) {
                // No room to go on in until the transport takes something.
                (Status::WantsWrite, Some(error)) => return Err(error),
                (Status::WantsWrite, None) => {}
                (Status::WantsRead, None) if self.connection.wants_write() => {}
                // The room for more of what was read was made by processing.
                (Status::WantsRead, _) if self.taken < self.read => {
                    if given == 0 && stalled {
                        // No room and no record, twice: a connection does not come to
                        // this, and the loop is not left to turn on it.
                        return Err(io::Error::other("the connection takes no more input"));
                    }
                    stalled = given == 0;
                }
                (Status::WantsRead, blocked) => {
                    if blocked.is_none() {
                        self.flush_transport()?;
                    }
                    let n = loop {
                        match self.transport.read(&mut self.input) {
                            Err(error) if error.kind() == ErrorKind::Interrupted => {}
                            other => break other?,
                        }
                    };
                    (self.taken, self.read) = (0, n);
                    if n == 0 {
                        return match self.connection.end_of_input() {
                            Ok(()) => Ok(Status::PeerClosed),
                            Err(error) => Err(self.failed(error)),
                        };
                    }
                }
                (status, _) => {
                    // What a record called for, a KeyUpdate's answer, goes now and not
                    // with whatever this side next sends. The status is the caller's
                    // whatever the transport says of it, which it says to the next call.
                    if self.connection.wants_write() && self.send_waiting().is_ok() {
                        let _ = self.flush_transport();
                    }
                    return Ok(status);
                }
            }
        }
    }

    /// Runs the handshake to its end, if it is not there: both ends' Finished have been
    /// verified, and what this end had to send for it has gone to the transport.
    ///
    /// # Errors
    /// What the transport fails with, [`ErrorKind::WouldBlock`] included, after which the
    /// call is made again when the transport is ready; and what ends the connection, as
    /// an error [`tls_error`] finds the [`TLSError`] in.
    pub fn handshake(&mut self) -> io::Result<()> {
        self.live()?;
        while self.connection.is_handshaking() {
            self.step()?;
        }
        self.send_waiting()?;
        self.flush_transport()
    }

    /// Closes this side: the connection's `close_notify` (or, in the handshake, its
    /// cancelling of it) is written to the transport with everything waiting before it.
    /// Nothing can be written afterwards; reading goes on until the peer closes its side.
    ///
    /// A handshake is cancelled with a `user_canceled` and a `close_notify` under the
    /// keys this side has. A client that has not read the ServerHello has none, and a
    /// server that has sent it takes them for records that are not protected: its error,
    /// and not a closure.
    ///
    /// # Errors
    /// What the transport fails with, and what ended the connection if it has failed.
    pub fn close(&mut self) -> io::Result<()> {
        loop {
            match self.connection.close() {
                Ok(()) => break,
                // No room for the alert: there is, once what is waiting has gone.
                Err(TLSError::OutputTooShort { .. }) if self.connection.wants_write() => {
                    self.send_waiting()?;
                }
                Err(error) => return Err(io_error(error)),
            }
        }
        self.send_waiting()?;
        self.flush_transport()
    }
}

impl<T: Read + Write> Stream<'_, ServerConnection<'_, '_>, T> {
    /// Asks the client for a certificate, running the handshake first if it has not been:
    /// the connection's
    /// [`request_client_authentication`](ServerConnection::request_client_authentication),
    /// drawing from the stream's RNG, with the request written to the transport after
    /// everything that was waiting, and flushed. The answer is taken as the stream
    /// reads, which a [`read`](Read::read) does not return for: it returns with the
    /// client's next application data, and
    /// [`await_client_authentication`](Self::await_client_authentication) with the answer.
    ///
    /// # Errors
    /// What the transport fails with before the request is made,
    /// [`ErrorKind::WouldBlock`] included, after which the call is made again; what the
    /// connection's method refuses, the [`TLSError::OutputTooShort`] of a handshake
    /// buffer that does not hold the request among it; and what ended the connection if
    /// it has failed. A transport that fails once the request is made says so to the
    /// next call, which writes it first: the call has returned `Ok`, and
    /// [`wants_write`](Self::wants_write) says that it has not all gone.
    pub fn request_client_authentication(
        &mut self,
        certificate: ClientCertificate,
    ) -> io::Result<()> {
        self.begin(|connection, rng| connection.request_client_authentication(certificate, rng))
    }

    /// Reads until the client has answered the request for its certificate, and returns
    /// what [`client_authentication`](ServerConnection::client_authentication) then
    /// says: at once if no request is [`Pending`](ClientAuthentication::Pending), `None`
    /// if none was made.
    ///
    /// Application data may come before the answer, from a client that sent it before
    /// it read the request, and a stream keeps none: the call then returns
    /// [`Pending`](ClientAuthentication::Pending) with that data waiting for
    /// [`read`](Read::read), and is made again when it has been read. That data was sent
    /// before the certificate, and is not the authenticated client's: what it asks for
    /// is not authorized by an answer that comes after it. The call returns
    /// `Pending` as well for a client that closed its side without answering, which the
    /// next `read` reports as `Ok(0)`. A client is not obliged to answer in any time:
    /// how long to wait is the transport's time-out.
    ///
    /// # Errors
    /// What the transport fails with, [`ErrorKind::WouldBlock`] included, after which
    /// the call is made again; and what ends the connection, an answer the verifier
    /// refuses or that has no certificate where one was
    /// [required](ClientCertificate::Required) among it.
    pub fn await_client_authentication(&mut self) -> io::Result<Option<ClientAuthentication>> {
        self.live()?;
        loop {
            let answered = self.connection.client_authentication();
            if answered != Some(ClientAuthentication::Pending) {
                return Ok(answered);
            }
            if matches!(self.step()?, Status::Data | Status::PeerClosed) {
                return Ok(answered);
            }
        }
    }
}

impl<C: Endpoint, T: Read + Write> Read for Stream<'_, C, T> {
    /// Application data the peer sent, running the handshake first if it has not been.
    /// `Ok(0)` for a `buf` that is not empty is the peer's `close_notify`, and for an
    /// empty one says nothing: the transport is not touched for it.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.live()?;
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.connection.recv_out(buf);
            if n > 0 {
                return Ok(n);
            }
            if self.connection.is_handshaking() {
                self.handshake()?;
            }
            if self.step()? == Status::PeerClosed {
                return Ok(0);
            }
        }
    }
}

impl<C: Endpoint, T: Read + Write> Write for Stream<'_, C, T> {
    /// Puts as much of `buf` as the connection has room for into records, running the
    /// handshake first if it has not been, and writes what it can of them to the
    /// transport.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.live()?;
        if self.connection.is_handshaking() {
            self.handshake()?;
        }
        // Room is made first, so that a transport that would block, or fails, says so
        // before any of `buf` has been taken. A connection that takes none of it and has
        // something for the transport is sending the rest of a flight, which `buf`
        // follows: it is asked again when that has gone.
        let n = loop {
            self.send_waiting()?;
            let n = self.connection.send(buf).map_err(|error| self.failed(error))?;
            if n > 0 || !self.connection.wants_write() {
                break n;
            }
        };
        if n == 0 && !buf.is_empty() {
            return Err(ErrorKind::WriteZero.into());
        }
        // What was taken is the connection's now, in records: a caller told of an error
        // here would give it again. Whatever the transport says of them it says to the
        // next call, which writes them first.
        let _ = self.send_waiting();
        Ok(n)
    }

    /// Writes to the transport everything that is waiting, and flushes it.
    fn flush(&mut self) -> io::Result<()> {
        // A side that closed in the handshake has ended its connection, and its alerts
        // are still what is waiting.
        if self.connection.failed() != Some(TLSError::Closed) {
            self.live()?;
        }
        self.send_flights()?;
        self.flush_transport()
    }
}
