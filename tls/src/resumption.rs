//! Session resumption (RFC 9846 Sections 2.2 and 4.7.1): what a client keeps of a
//! connection to offer on the next, and what a server needs to take one back.
//!
//! A client's session is a record the application takes from a connection with
//! [`session_out`](crate::client::ClientConnection::session_out), keeps, and gives as a
//! [`ClientSession`] to
//! [`ClientConnection::new_resuming`](crate::client::ClientConnection::new_resuming). A
//! server keeps nothing: what it needs is in the tickets it sends, sealed by the
//! [`TicketProtector`] of its
//! [configuration](crate::server::ServerConfig::with_tickets). Both tell a ticket's age
//! by the [`Clock`](crate::clock::Clock) of their configuration. A resumed handshake has
//! a key exchange of its own (`psk_dhe_ke`, the one mode there is here), and no early
//! data.
//!
//! # Usage Examples
//! A client that keeps the session of one connection and offers it on the next:
//!
//! ```no_run
//! # use bouncycastle_tls::client::{ClientConfig, ClientConnection};
//! # use bouncycastle_tls::connection::{ConnectionBuffers, Status};
//! # use bouncycastle_tls::clock::Clock;
//! # use bouncycastle_tls::resumption::{ClientSession, MAX_SESSION_LEN};
//! # use bouncycastle_tls::verify::PKIXServerVerifier;
//! use bouncycastle_tls::connection::Endpoint;
//! # fn run(
//! #     verifier: &PKIXServerVerifier<'_>,
//! #     clock: &dyn Clock,
//! #     rng: &mut dyn bouncycastle_core::traits::RNG,
//! #     buffers: [ConnectionBuffers<'_>; 2],
//! # ) -> Result<(), bouncycastle_tls::TLSError> {
//! # let [first, second] = buffers;
//! let config = ClientConfig::new("example.com", verifier)?.with_resumption(clock);
//! let mut client = ClientConnection::new(&config, first, &mut *rng)?;
//! // The record holds the session's key: it is kept as a key is, and cleared after use.
//! let mut record = vec![0u8; MAX_SESSION_LEN];
//! let mut len = 0;
//! // ... the connection is driven as any other is, and where `process` says a ticket
//! // has come its session is taken. A record may hold several: here the first is kept.
//! if client.process(rng)? == Status::SessionReceived && len == 0 {
//!     len = client.session_out(&mut record)?;
//! }
//! // Later, once: a server that does not take the session is authenticated by its
//! // certificate, as on a first connection.
//! let session = ClientSession::from_bytes(&record[..len])?;
//! let client = ClientConnection::new_resuming(&config, second, rng, &session)?;
//! // ... and when the handshake is complete, `client.is_resumed()` says which it was.
//! # let _ = client;
//! # Ok(())
//! # }
//! ```
//!
//! A server that sends tickets and resumes their sessions:
//!
//! ```no_run
//! # use bouncycastle_core::key_material::KeyMaterial;
//! # use bouncycastle_tls::clock::Clock;
//! # use bouncycastle_tls::resumption::AESGCMTicketProtector;
//! # use bouncycastle_tls::server::ServerConfig;
//! # fn run(
//! #     credentials: &[bouncycastle_pkix::operator::Credential<'_>],
//! #     clock: &dyn Clock,
//! #     [key, old_key]: [&KeyMaterial<32>; 2],
//! # ) -> Result<(), bouncycastle_tls::TLSError> {
//! // The keys are AES-256 keys from the server's RNG, and their identifiers are its own.
//! let protector =
//!     AESGCMTicketProtector::new(*b"2031-w07", key)?.with_previous(*b"2031-w06", old_key)?;
//! let config = ServerConfig::new(credentials)?.with_tickets(&protector, clock);
//! // ... each connection of the configuration is sent tickets, and `is_resumed()` says
//! // whether it came of one.
//! # let _ = config;
//! # Ok(())
//! # }
//! ```
//!
//! # 🚨 Security Considerations 🚨
//! - **A session's record holds its pre-shared key**, which authenticates the server on
//!   the connection it is offered on: whoever reads the record can be that server to this
//!   client. It is the application's to keep secret and to clear.
//! - **A session is for one connection.** "Clients SHOULD NOT reuse a ticket for multiple
//!   connections" (Appendix C.4): a ticket seen twice links the two connections to anyone
//!   watching. Nothing here counts its uses.
//! - **A resumed connection rests on the authentication of the first.** The server's
//!   certificate is not asked for again, nor its revocation status, for as long as the
//!   ticket lives and no longer than seven days after that authentication.
//! - **A ticket's key is its own.** It comes of the connection's resumption secret and
//!   the ticket's nonce, so "compromise of the PSK associated with one ticket does not
//!   lead to the compromise of connections established with PSKs associated with other
//!   tickets" (Appendix F.1), and it is no key of the connection it was sent on. A
//!   resumed connection has a key exchange besides: "If PSK with asymmetric key
//!   establishment is used, these session keys will also be forward secret". A server
//!   forgets the resumption secret when its tickets have gone; a client [with
//!   resumption](crate::client::ClientConfig::with_resumption) holds it while the
//!   connection lives, for the tickets that may still come.
//! - **A server links the connections a client offers its tickets on**, reused or not:
//!   "Client applications SHOULD NOT offer tickets across connections that are meant to
//!   be uncorrelated" (Appendix C.4).
//! - **A [`TicketProtector`] is the server's whole defence of its tickets.** One that can
//!   be made to open a ticket it did not seal gives the connection to whoever made the
//!   ticket. [`AESGCMTicketProtector`] is the one of this crate, and its keys are the
//!   server's to keep and to replace: whoever reads a ticket key holds the keys of the
//!   tickets under it, and can be either end of their sessions to the other. What
//!   connections already made have carried stays secret, each having a key exchange of
//!   its own.

use crate::TLSError;
use crate::codec::{Prefix, Reader, Writer};
use crate::codepoint::CipherSuite;
use crate::handshake::transcript::SuiteHash;
use crate::suite::{AnyPSK, suite_hash};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_pkix::x509::ServerName;
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use core::net::IpAddr;

mod protector;
pub use protector::{
    AESGCMTicketProtector, DEFAULT_SEAL_LIMIT, MAX_SEALS_PER_KEY, MAX_TICKET_LEN,
    TICKET_KEY_ID_LEN, TICKET_OVERHEAD,
};

/// Seals what a server needs of a session into a ticket, and opens the tickets it is
/// offered. The state is a pre-shared key and what it is bound to, at most
/// [`MAX_TICKET_STATE_LEN`] octets. A ticket has to keep the state secret and whole: a
/// server acts on what a ticket opens to, having checked only that the client holds the
/// key in it.
pub trait TicketProtector: Sync {
    /// Seals `state` into the front of `out` and returns the ticket's length, which is at
    /// most 2^16-1, or `None` if the protector has no ticket to give now, as when its key
    /// has sealed all it may: the connection then goes on with the tickets it has. `rng`
    /// is the one the connection was given. A ticket is some tens of octets longer than
    /// its state, by what the sealing adds, and a server's tickets are written to
    /// [`ConnectionBuffers::handshake`](crate::connection::ConnectionBuffers::handshake)
    /// together: those there is not the room for are not sent.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] if `out` does not hold the ticket, which is no more
    /// than a ticket not sent, and whatever the sealing fails with, which ends the
    /// connection.
    fn seal_out(
        &self,
        rng: &mut dyn RNG,
        state: &[u8],
        out: &mut [u8],
    ) -> Result<Option<usize>, TLSError>;

    /// Opens `ticket`, which a client sent and anyone may have made, writes the state it
    /// was sealed from into the front of `out` and returns its length, or `None` if the
    /// ticket is not one this protector sealed: the handshake is then a full one. `out`
    /// is [`MAX_TICKET_STATE_LEN`] octets.
    ///
    /// # Errors
    /// Whatever ends the connection, [`TLSError::OutputTooShort`] among it if `out` does
    /// not hold the state: a ticket that does not open is not an error.
    fn open_out(&self, ticket: &[u8], out: &mut [u8]) -> Result<Option<usize>, TLSError>;
}

/// The longest state a [`TicketProtector`] is given to seal.
pub const MAX_TICKET_STATE_LEN: usize = 128;

/// "Servers MUST NOT use any value greater than 604800 seconds (7 days)" as a ticket's
/// lifetime, and "Clients MUST NOT use tickets for longer than 7 days after issuance,
/// regardless of the ticket_lifetime" (Section 4.7.1).
pub(crate) const MAX_TICKET_LIFETIME: u32 = 604_800;

/// The version of a ticket's state.
const TICKET_STATE_VERSION: u8 = 1;

/// The length of the digest a ticket's state names its server by.
pub(crate) const NAME_DIGEST_LEN: usize = 32;

/// What a ticket was sealed from: a pre-shared key and what it is bound to.
pub(crate) struct TicketState {
    /// The suite the key was established under, and its hash.
    pub(crate) suite: CipherSuite,
    pub(crate) hash: SuiteHash,
    pub(crate) psk: AnyPSK,
    /// When the ticket was issued, in milliseconds.
    pub(crate) issued_at: u64,
    /// When the client's server was authenticated by its certificate, in milliseconds.
    pub(crate) authenticated_at: u64,
    /// The `ticket_lifetime` it was sent with, in seconds.
    pub(crate) lifetime: u32,
    /// The `ticket_age_add` it was sent with, which a client's `obfuscated_ticket_age` is
    /// under (Section 4.3.11.1).
    pub(crate) age_add: u32,
    /// SHA-256 over the name the client asked for, in lower case, or over nothing.
    pub(crate) name: [u8; NAME_DIGEST_LEN],
}

impl TicketState {
    /// The state of `encoded`, which a [`TicketProtector`] opened, or `None` if it is
    /// not one this crate wrote: the version, the suite, the strength, the two times, the
    /// lifetime, `ticket_age_add`, the name's digest and the key with its length.
    pub(crate) fn decode(encoded: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(encoded);
        if reader.u8().ok()? != TICKET_STATE_VERSION {
            return None;
        }
        let suite = CipherSuite(reader.u16().ok()?);
        let hash = suite_hash(suite)?;
        let strength = SecurityStrength::try_from(reader.u8().ok()?).ok()?;
        let issued_at = u64_of(&mut reader).ok()?;
        let authenticated_at = u64_of(&mut reader).ok()?;
        let lifetime = reader.u32().ok()?;
        let age_add = reader.u32().ok()?;
        let name = reader.array().ok()?;
        let psk = reader.vector(Prefix::U8, 1..=SuiteHash::SHA384.len()).ok()?;
        reader.finish().ok()?;
        let psk = AnyPSK::new(hash, psk, strength).ok()?;
        Some(TicketState { suite, hash, psk, issued_at, authenticated_at, lifetime, age_add, name })
    }

    /// Writes the state, as [`decode`](Self::decode) reads it, into the front of `out`
    /// and returns its length.
    pub(crate) fn encode_out(
        &self,
        out: &mut [u8; MAX_TICKET_STATE_LEN],
    ) -> Result<usize, TLSError> {
        out.fill(0);
        let mut writer = Writer::new(out);
        writer.u8(TICKET_STATE_VERSION)?;
        writer.u16(self.suite.0)?;
        writer.u8(self.psk.security_strength() as u8)?;
        writer.bytes(&self.issued_at.to_be_bytes())?;
        writer.bytes(&self.authenticated_at.to_be_bytes())?;
        writer.u32(self.lifetime)?;
        writer.u32(self.age_add)?;
        writer.bytes(&self.name)?;
        writer
            .vector(Prefix::U8, 1..=SuiteHash::SHA384.len(), |out| out.bytes(self.psk.bytes()))?;
        Ok(writer.len())
    }

    /// Whether the ticket is still one to take at `now`, under a server that gives its
    /// tickets `lifetime` seconds, which are no more than seven days: within the lifetime
    /// it was sent with and the server's own, by the time it was issued, and within seven
    /// days of the authentication it rests on (Section 4.7.1).
    pub(crate) fn is_live(&self, now: u64, lifetime: u32) -> bool {
        let lifetime = self.lifetime.min(lifetime);
        let week = u64::from(MAX_TICKET_LIFETIME) * 1000;
        let age = now.checked_sub(self.issued_at);
        let authenticated = now.checked_sub(self.authenticated_at);
        age.is_some_and(|age| age <= u64::from(lifetime) * 1000)
            && authenticated.is_some_and(|authenticated| authenticated <= week)
    }
}

/// The version, the suite, the strength, the two times, the lifetime, `ticket_age_add`,
/// the kind of the name and the three lengths.
const SESSION_FIXED_LEN: usize = 1 + 2 + 1 + 8 + 8 + 4 + 4 + 1 + 1 + 1 + 2;

/// The longest record of a [`ClientSession`]: one with the longest name, a key of
/// SHA-384's length and the longest ticket a NewSessionTicket carries, `opaque
/// ticket<1..2^16-1>`.
pub const MAX_SESSION_LEN: usize = SESSION_FIXED_LEN + 255 + SuiteHash::SHA384.len() + 0xFFFF;

/// The version of the record's encoding.
const SESSION_VERSION: u8 = 1;

/// What the stack wipe overwrites after a session's key is checked, in 64-bit words: 768
/// bytes. The least that `dev_scripts/tls_stack_harness` passes with, the wipe's margin
/// taken out, is 512 bytes (x86-64 release builds by rustc 1.88, 1.100 and 1.97 nightly).
const SESSION_STACK_WORDS: usize = 96;

/// Who a session was with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionName<'a> {
    Dns(&'a [u8]),
    Ip(&'a [u8]),
}

/// A session to resume: a server's ticket, the pre-shared key it stands for, and what the
/// two are bound to. It is a view of the record it was read from, which outlives the
/// connection it is offered on.
#[derive(Clone, Copy)]
pub struct ClientSession<'a> {
    suite: CipherSuite,
    hash: SuiteHash,
    strength: SecurityStrength,
    received_at: u64,
    authenticated_at: u64,
    lifetime: u32,
    age_add: u32,
    name: SessionName<'a>,
    psk: &'a [u8],
    ticket: &'a [u8],
}

/// Nothing of the key or the ticket.
impl core::fmt::Debug for ClientSession<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientSession")
            .field("suite", &self.suite)
            .field("strength", &self.strength)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

fn u64_of(reader: &mut Reader<'_>) -> Result<u64, TLSError> {
    Ok(u64::from_be_bytes(reader.array()?))
}

/// What a session's record is written from.
pub(crate) struct NewSession<'a> {
    pub(crate) suite: CipherSuite,
    pub(crate) psk: &'a AnyPSK,
    pub(crate) received_at: u64,
    pub(crate) authenticated_at: u64,
    pub(crate) lifetime: u32,
    pub(crate) age_add: u32,
    pub(crate) server: &'a ServerName<'a>,
    pub(crate) ticket: &'a [u8],
}

impl NewSession<'_> {
    /// Writes the record [`ClientSession::from_bytes`] reads into the front of `out`,
    /// which is cleared first, and returns its length.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`], with the length the record has, if `out` does not
    /// hold it.
    pub(crate) fn record_out(&self, out: &mut [u8]) -> Result<usize, TLSError> {
        out.fill(0);
        let (v4, v6);
        let (kind, name): (u8, &[u8]) = match self.server {
            ServerName::DNS(name) => (0, name.as_str().as_bytes()),
            ServerName::IP(IpAddr::V4(address)) => {
                v4 = address.octets();
                (1, &v4)
            }
            ServerName::IP(IpAddr::V6(address)) => {
                v6 = address.octets();
                (1, &v6)
            }
        };
        let psk = self.psk.bytes();
        let required = SESSION_FIXED_LEN + name.len() + psk.len() + self.ticket.len();
        if out.len() < required {
            return Err(TLSError::OutputTooShort { required });
        }
        let mut writer = Writer::new(out);
        writer.u8(SESSION_VERSION)?;
        writer.u16(self.suite.0)?;
        writer.u8(self.psk.security_strength() as u8)?;
        writer.bytes(&self.received_at.to_be_bytes())?;
        writer.bytes(&self.authenticated_at.to_be_bytes())?;
        // "Clients MUST NOT use tickets for longer than 7 days after issuance, regardless
        // of the ticket_lifetime" (Section 4.7.1).
        writer.u32(self.lifetime.min(MAX_TICKET_LIFETIME))?;
        writer.u32(self.age_add)?;
        writer.u8(kind)?;
        writer.vector(Prefix::U8, 1..=255, |out| out.bytes(name))?;
        writer.vector(Prefix::U8, 1..=SuiteHash::SHA384.len(), |out| out.bytes(psk))?;
        writer.vector(Prefix::U16, 1..=0xFFFF, |out| out.bytes(self.ticket))?;
        Ok(writer.len())
    }
}

impl<'a> ClientSession<'a> {
    /// The session of `record`, which a connection wrote and the application kept.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] if `record` is not a session's record, whole and of the
    /// version this crate writes.
    pub fn from_bytes(record: &'a [u8]) -> Result<Self, TLSError> {
        Self::decode(record).map_err(|_| TLSError::InvalidInput("not a session's record"))
    }

    fn decode(record: &'a [u8]) -> Result<Self, TLSError> {
        const NOT_ONE: TLSError = TLSError::InvalidInput("not a session's record");
        let mut reader = Reader::new(record);
        if reader.u8()? != SESSION_VERSION {
            return Err(NOT_ONE);
        }
        let suite = CipherSuite(reader.u16()?);
        let hash = suite_hash(suite).ok_or(NOT_ONE)?;
        let strength = SecurityStrength::try_from(reader.u8()?).map_err(|_| NOT_ONE)?;
        let received_at = u64_of(&mut reader)?;
        let authenticated_at = u64_of(&mut reader)?;
        let lifetime = reader.u32()?;
        let age_add = reader.u32()?;
        let kind = reader.u8()?;
        let name = reader.vector(Prefix::U8, 1..=255)?;
        let name = match (kind, name.len()) {
            (0, _) => SessionName::Dns(name),
            (1, 4 | 16) => SessionName::Ip(name),
            _ => return Err(NOT_ONE),
        };
        let psk = reader.vector(Prefix::U8, 1..=SuiteHash::SHA384.len())?;
        let ticket = reader.vector(Prefix::U16, 1..=0xFFFF)?;
        reader.finish()?;
        // The key is one of the suite's hash, with a strength.
        // In a frame whose stack is overwritten afterwards: the key is made, and
        // returned by value, to be checked.
        in_wiped_frame::<SESSION_STACK_WORDS, _>(|| AnyPSK::new(hash, psk, strength).map(drop))
            .map_err(|_| NOT_ONE)?;
        Ok(ClientSession {
            suite,
            hash,
            strength,
            received_at,
            authenticated_at,
            lifetime,
            age_add,
            name,
            psk,
            ticket,
        })
    }

    /// When the server of the session was authenticated by its certificate, in
    /// milliseconds.
    pub(crate) const fn authenticated_at(&self) -> u64 {
        self.authenticated_at
    }

    /// The hash of the suite the session's connection was under, which its pre-shared key
    /// is for.
    pub(crate) const fn hash(&self) -> SuiteHash {
        self.hash
    }

    /// The ticket: the identity the pre-shared key is offered under.
    pub(crate) const fn ticket(&self) -> &'a [u8] {
        self.ticket
    }

    /// The pre-shared key, as a key.
    pub(crate) fn psk(&self) -> Result<AnyPSK, TLSError> {
        AnyPSK::new(self.hash, self.psk, self.strength)
    }

    /// Whether the session was with `server`. Clients "SHOULD only resume if the SNI
    /// value matches the one used in the original session" (Section 4.7.1): here a
    /// session is offered only to the name it was made with, which also keeps the rule
    /// that "the new SNI value is valid for the server certificate presented in the
    /// original session".
    pub(crate) fn is_with(&self, server: &ServerName<'_>) -> bool {
        match (self.name, server) {
            (SessionName::Dns(name), ServerName::DNS(server)) => {
                name.eq_ignore_ascii_case(server.as_str().as_bytes())
            }
            (SessionName::Ip(name), ServerName::IP(IpAddr::V4(server))) => name == server.octets(),
            (SessionName::Ip(name), ServerName::IP(IpAddr::V6(server))) => name == server.octets(),
            _ => false,
        }
    }

    /// The `obfuscated_ticket_age` at `now`, or `None` if the session is no longer one to
    /// offer: "The client's view of the age of a ticket is the time since the receipt of
    /// the NewSessionTicket message. Clients MUST NOT attempt to use tickets which have
    /// ages greater than the "ticket_lifetime" value which was provided with the ticket",
    /// and the age goes out "in milliseconds, with "ticket_age_add" ... modulo 2^32"
    /// (Section 4.3.11.1). Nor is one offered that the clock puts in the future, that has
    /// a lifetime of zero, "the ticket should be discarded immediately", or that is over
    /// seven days from the authentication it rests on (Section 4.7.1).
    pub(crate) fn obfuscated_age(&self, now: u64) -> Option<u32> {
        let age = now.checked_sub(self.received_at)?;
        let authenticated = now.checked_sub(self.authenticated_at)?;
        let lifetime = self.lifetime.min(MAX_TICKET_LIFETIME);
        let week = u64::from(MAX_TICKET_LIFETIME) * 1000;
        if lifetime == 0 || age > u64::from(lifetime) * 1000 || authenticated > week {
            return None;
        }
        // Under 2^32: seven days are 604,800,000 milliseconds.
        Some(u32::try_from(age).ok()?.wrapping_add(self.age_add))
    }
}
