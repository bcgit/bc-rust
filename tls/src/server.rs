//! The TLS 1.3 server (RFC 9846 Appendix A.2): a full handshake in which the server
//! authenticates with a certificate, then application data.
//!
//! A [`ServerConnection`] is made from a [`ServerConfig`] and the caller's buffers, and
//! from then on is given the octets the client sends and asked for the octets to send it;
//! it reads and writes no socket. The RNG is the caller's on every call of
//! [`process`](Endpoint::process): the ServerHello's random, the key exchange and
//! the signature are drawn from it, and the connection keeps none.
//!
//! ```no_run
//! # use bouncycastle_pkix::operator::Credential;
//! # use bouncycastle_tls::connection::{ConnectionBuffers, Status};
//! # use bouncycastle_tls::server::{ServerConfig, ServerConnection};
//! use bouncycastle_tls::connection::Endpoint;
//! # fn run(
//! #     credential: Credential<'_>,
//! #     rng: &mut dyn bouncycastle_core::traits::RNG,
//! #     mut socket: impl std::io::Read + std::io::Write,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let credentials = [credential];
//! let config = ServerConfig::new(&credentials)?;
//! let (mut incoming, mut outgoing) = (vec![0; 17000], vec![0; 17000]);
//! let mut handshake = vec![0; config.flight_len().max(8192)];
//! let buffers = ConnectionBuffers {
//!     incoming: &mut incoming,
//!     outgoing: &mut outgoing,
//!     handshake: &mut handshake,
//! };
//! let mut server = ServerConnection::new(&config, buffers)?;
//! let (mut input, mut taken, mut read) = ([0u8; 4096], 0, 0);
//! let (mut output, mut wire) = ([0u8; 4096], [0u8; 4096]);
//! loop {
//!     while server.wants_write() {
//!         let n = server.write_tls_out(&mut output);
//!         socket.write_all(&output[..n])?;
//!     }
//!     taken += server.read_tls(&input[taken..read]);
//!     match server.process(rng)? {
//!         Status::WantsRead if taken < read => {}
//!         Status::WantsRead => {
//!             (taken, read) = (0, socket.read(&mut input)?);
//!             if read == 0 {
//!                 server.end_of_input()?;
//!             }
//!         }
//!         Status::Data => {
//!             let n = server.recv_out(&mut output);
//!             let mut sent = 0;
//!             // `send` takes what the outgoing buffer has the room for.
//!             while sent < n {
//!                 sent += server.send(&output[sent..n])?;
//!                 while server.wants_write() {
//!                     let n = server.write_tls_out(&mut wire);
//!                     socket.write_all(&wire[..n])?;
//!                 }
//!             }
//!         }
//!         Status::PeerClosed => break,
//!         Status::Established | Status::WantsWrite | Status::Progressed => {}
//!         Status::SessionReceived => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! An error from [`process`](Endpoint::process) ends the connection: its alert, if
//! it has one, is waiting to be written, and every later call returns the same error.
//!
//! A client that lists a group of the configuration and sends no key share for one is
//! sent a HelloRetryRequest for the first such group, once, with no cookie: what the
//! second ClientHello is checked against is kept in the connection.
//!
//! With [`with_tickets`](ServerConfig::with_tickets) a client is sent tickets once its
//! Finished has been checked, and one that offers a ticket the
//! configuration's [`TicketProtector`] opens, and holds the key in it, resumes its
//! session: the flight is EncryptedExtensions and Finished, with a key exchange as ever,
//! and [`is_resumed`](Endpoint::is_resumed) says so. Any other ticket is passed
//! over and the handshake is a full one. A pre-shared key without a key exchange
//! (`psk_ke`) is never taken.
//!
//! The client is asked for a certificate if the configuration has a
//! [`ClientCertificateVerifier`]: in the handshake, or after it when
//! [`request_client_authentication`](ServerConnection::request_client_authentication)
//! is called, of a client that offered `post_handshake_auth` (Section 4.7.2). The
//! certificate it authenticated with is then
//! [`peer_end_entity`](ServerConnection::peer_end_entity), and its whole Certificate
//! message [`peer_certificates`](ServerConnection::peer_certificates), which stays in
//! [`ConnectionBuffers::handshake`] for as long as the connection lasts, so that buffer
//! has to hold the client's Certificate message and one more message after it, and
//! while a client that has authenticated answers another request, the two Certificate
//! messages together.
//!
//! ```no_run
//! # use bouncycastle_tls::server::{ClientAuthentication, ClientCertificate, ServerConnection};
//! # fn run(
//! #     server: &mut ServerConnection<'_, '_>,
//! #     rng: &mut dyn bouncycastle_core::traits::RNG,
//! # ) -> Result<(), bouncycastle_tls::TLSError> {
//! // Established, with a configuration `with_client_certificate_on_request`.
//! server.request_client_authentication(ClientCertificate::Required, rng)?;
//! // ... the loop above goes on, until:
//! if server.client_authentication() == Some(ClientAuthentication::Authenticated) {
//!     let certificate = server.peer_end_entity();
//! }
//! # Ok(())
//! # }
//! ```
//!
//! A credential whose key does not sign ends the handshake after the ServerHello has
//! gone: the client is sent `internal_error` under the handshake keys.
//!
//! # 🚨 Security Considerations 🚨
//! - **The client is not authenticated unless the configuration asks for it**, and is
//!   then whoever the [`ClientCertificateVerifier`] accepts: what such a client may do is
//!   the application's to decide from its certificate. With
//!   [`with_client_certificate_requested`](ServerConfig::with_client_certificate_requested)
//!   a client may still send none.
//! - **A client authenticated after the handshake is the handshake's client**, or "one
//!   to whom the original client delegated the traffic key" (Appendix F.1.2): what it
//!   sent before it answered was sent by whoever it was until then, and a request it
//!   has not answered, which it may never do, has authenticated nobody. The client is
//!   not told what the server concluded.
//! - **Nothing is sent before the client's Finished has been checked**: application data
//!   is refused by [`send`](Endpoint::send) until [`Status::Established`]. The
//!   protocol lets a server send after its own Finished, to a client that has then
//!   proved nothing of having taken part in the handshake.
//! - **The end of the data is the client's `close_notify`**, as for a client: see
//!   [`end_of_input`](Endpoint::end_of_input).
//! - **The strength reported** by
//!   [`security_strength`](Endpoint::security_strength) is the key exchange's,
//!   capped by the suite's hash (128 bits under SHA-256 or SM3, 192 under SHA-384), or
//!   on a resumed connection the weaker of that and the session's. That of the
//!   certificate's key is not in it.
//! - **A resumed connection's client is whoever holds the ticket's key**, which is the
//!   client of the connection the ticket was issued on and anyone it gave its session
//!   to. It sent no certificate in that handshake and is asked for none in this one,
//!   and a certificate it sent after the handshake is not in the ticket: see the
//!   Security Considerations of [`resumption`](crate::resumption).
//! - **A client can make the server work before it has proved anything**: a ClientHello
//!   costs a key exchange and a signature. Limiting how often is the caller's to do.
//! - **Early data is never taken.** A client that sends it has it passed over, up to
//!   [`MAX_EARLY_DATA_SKIPPED`] octets of records.
//! - The private key is reached only through its
//!   [`PrivateKeyHandle`](bouncycastle_pkix::operator::PrivateKeyHandle), so it may be in
//!   a token or an HSM; the connection holds none of it.

use crate::TLSError;
use crate::clock::Clock;
use crate::codec::Writer;
use crate::codepoint::{
    CipherSuite, CodeList, ExtensionType, HandshakeType, NamedGroup, ProtocolVersion,
    SignatureScheme,
};
use crate::connection::{
    BufferLens, Connection, ConnectionBuffers, Driver, Endpoint, NO_KEYS, OUTGOING_RESERVE,
    Outcome, RecordLayer, Status, aligned, held_after, held_certificate,
};
use crate::device::{HandshakeDevice, Held};
use crate::group::{SharedSecret, SupportedGroup, any_server_share_out};
use crate::handshake::extensions::{KeyShareEntry, KeyShares, PskKeyExchangeMode};
use crate::handshake::messages::{
    Certificate, CertificateRequest, CertificateVerify, ClientHello, EncryptedExtensions, Finished,
    HELLO_RETRY_REQUEST_RANDOM, KeyUpdate, MAX_SERVER_HELLO_LEN, NewSessionTicket, RANDOM_LEN,
    ServerHello, random_is_reserved,
};
use crate::handshake::transcript::Transcript;
use crate::handshake::{self, RawMessage};
use crate::hazmat::key_schedule::MAX_HASH_LEN;
use crate::hazmat::record::TAG_LEN;
use crate::record::{HEADER_LEN, MAX_FRAGMENT_LEN};
use crate::resumption::{
    MAX_TICKET_LIFETIME, MAX_TICKET_STATE_LEN, NAME_DIGEST_LEN, TicketProtector, TicketState,
};
use crate::shangmi::{self, Profile};
use crate::suite::{AnyPSK, Keys, Role, suite_hash};
use crate::verify::{
    CLIENT_CONTEXT, ClientCertificateVerifier, SERVER_CONTEXT, SIGNED_CONTENT_LEN,
    certificate_verify_out, check_certificate_verify_scheme, check_credential, end_entity,
    is_distinguished_name, scheme_algorithm, schemes_to_offer, signed_content_out, signs_under,
};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Hash, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::operator::Credential;
use bouncycastle_pkix::x509::{Certificate as X509Certificate, ServerName};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::in_wiped_frame;

pub use crate::client::MAX_RECORD_SIZE_LIMIT;
pub use crate::verify::MAX_SIGNATURE_LEN;

/// The least [`ConnectionBuffers::incoming`] may be for a server: a record of 2048
/// octets, which is the longest record a ClientHello, or a part of one, is taken in when
/// the configuration's record size limit asks for no more. This crate's client sends its
/// ClientHello in one record: about 1400 octets with the default key shares and 1720 with
/// one for ML-KEM-1024, and more than this with an ML-KEM share beside the hybrid's (2550
/// with ML-KEM-768's), which a server of such clients needs the room for.
pub const MIN_INCOMING_LEN: usize = HEADER_LEN + 2048;

/// The least [`ConnectionBuffers::outgoing`] may be for a server: the longest ServerHello,
/// the `change_cipher_spec` after it, and the room a connection keeps.
pub const MIN_OUTGOING_LEN: usize = HEADER_LEN + MAX_SERVER_HELLO_LEN + 6 + 2 * OUTGOING_RESERVE;

/// The octets of records a client's early data is passed over for: the
/// `max_early_data_size` of RFC 9846 Section 4.3.10 for a server that takes none, counted
/// in records as they are read, since what does not open has no plaintext to count. A
/// record that is passed over has to fit [`ConnectionBuffers::incoming`] like any other:
/// one longer than the buffer ends the connection with `record_overflow`.
pub const MAX_EARLY_DATA_SKIPPED: usize = 1 << 14;

/// The most identities of a ClientHello's `pre_shared_key` whose tickets are opened, so
/// that what a ClientHello can cost the [`TicketProtector`] is bounded: those after are
/// not looked at.
const MAX_IDENTITIES_OPENED: usize = 4;

/// The longest host name kept from a ClientHello's `server_name`: a DNS name in text form
/// is at most 253 octets.
const MAX_HOST_NAME_LEN: usize = 253;

/// The schemes a server signs its CertificateVerify under by default, in its order of
/// preference: ML-DSA's (draft-ietf-tls-mldsa-06), then those of RFC 9846 Section 4.3.3
/// that are for a CertificateVerify and that this crate signs, then RFC 8998's
/// `sm2sig_sm3`. A key signs under the one scheme of its kind, or for RSA one of three, so
/// the order chooses only an RSA key's scheme: which credential answers a client that
/// offers schemes for several is the order of the credentials (see [`ServerConfig::new`]).
pub const DEFAULT_SIGNATURE_SCHEMES: [SignatureScheme; 10] = [
    SignatureScheme::MLDSA44,
    SignatureScheme::MLDSA65,
    SignatureScheme::MLDSA87,
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_RSAE_SHA256,
    SignatureScheme::RSA_PSS_RSAE_SHA384,
    SignatureScheme::RSA_PSS_RSAE_SHA512,
    SignatureScheme::SM2SIG_SM3,
];

/// What a server accepts and what it authenticates with. A configuration is checked as it
/// is built, and one serves any number of connections; on which threads is said on
/// [`Clock`].
///
/// The credentials are [`pkix`](bouncycastle_pkix)'s: a private key as a
/// [`PrivateKeyHandle`](bouncycastle_pkix::operator::PrivateKeyHandle) and its certificate
/// chain as the caller's DER, the key's own certificate first. Both are borrowed, so a
/// configuration allocates nothing and copies no key or certificate.
#[derive(Clone, Copy)]
pub struct ServerConfig<'a> {
    credentials: &'a [Credential<'a>],
    cipher_suites: &'a [CipherSuite],
    groups: &'a [SupportedGroup],
    signature_schemes: &'a [SignatureScheme],
    alpn_protocols: &'a [&'a [u8]],
    record_size_limit: Option<u16>,
    client_verifier: Option<ClientVerifier<'a>>,
    group_order_enforced: bool,
    tickets: Option<Tickets<'a>>,
    ticket_lifetime: u32,
    ticket_count: u8,
    profile: Profile,
    device: Option<&'a dyn HandshakeDevice>,
}

/// What tickets are opened by, and what tells their age.
#[derive(Clone, Copy)]
struct Tickets<'a> {
    protector: &'a dyn TicketProtector,
    clock: &'a dyn Clock,
}

const NO_GROUP_SERVED: TLSError =
    TLSError::InvalidInput("the device serves no group of the configuration");

const DEVICE_WITH_TICKETS: TLSError =
    TLSError::InvalidInput("a configuration with a handshake device gives no tickets");

/// The lifetime of a ticket unless the configuration says another: two hours.
const DEFAULT_TICKET_LIFETIME: u32 = 7200;

/// The tickets sent on a connection unless the configuration says another number.
const DEFAULT_TICKET_COUNT: u8 = 2;

/// How a client is asked for a certificate.
#[derive(Clone, Copy)]
struct ClientVerifier<'a> {
    verifier: &'a dyn ClientCertificateVerifier,
    /// A client that sends none is refused.
    required: bool,
    /// Each client is asked in the handshake, and not only when the application asks.
    in_handshake: bool,
}

impl core::fmt::Debug for ServerConfig<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("credentials", &self.credentials)
            .field("cipher_suites", &self.cipher_suites)
            .field("groups", &self.groups)
            .field("signature_schemes", &self.signature_schemes)
            .field("alpn_protocols", &self.alpn_protocols)
            .field("record_size_limit", &self.record_size_limit)
            .field("client_certificate_required", &self.client_verifier.map(|v| v.required))
            .field("group_order_enforced", &self.group_order_enforced)
            .field("tickets", &self.tickets.is_some())
            .field("ticket_lifetime", &self.ticket_lifetime)
            .field("ticket_count", &self.ticket_count)
            .field("device", &self.device.is_some())
            .finish()
    }
}

fn distinct<T: PartialEq>(list: &[T]) -> bool {
    list.iter().enumerate().all(|(i, item)| !list[..i].contains(item))
}

impl<'a> ServerConfig<'a> {
    /// A configuration that authenticates with one of `credentials`: the first whose key
    /// signs under a scheme the client offers, one whose certificate is for the name the
    /// client asks for before one that is not. A `server_name` that is not a DNS host
    /// name (an address, a name with an underscore) is ignored, as RFC 6066 Section 3
    /// allows for a name a server "does not recognize": that client is one that asks for
    /// no name, here and for a [ticket](Self::with_tickets).
    ///
    /// It takes the three cipher suites and the groups of
    /// [`DEFAULT_SUPPORTED_GROUPS`](crate::group::DEFAULT_SUPPORTED_GROUPS), in that order
    /// of preference, signs under
    /// [`DEFAULT_SIGNATURE_SCHEMES`], selects no application protocol, and sends a
    /// `record_size_limit` of [`MAX_RECORD_SIZE_LIMIT`] to a client that sends one. It
    /// takes no [tickets](Self::with_tickets). An SM2 key is to be given through
    /// [`shangmi::private_key_handle`], as [`shangmi`](Self::shangmi) has it.
    ///
    /// An ECDSA key signs with the RNG a connection's `process` is given, which must offer at
    /// least the security strength of the key's curve (192 bits for P-384, 256 for P-521):
    /// under a weaker one the handshake fails with [`TLSError::Signing`] where the
    /// CertificateVerify would be made. This does not check it;
    /// [`check_credential_key`](crate::verify::check_credential_key) under the same RNG does.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] if there is no credential, or one has no certificate,
    /// a first certificate that does not decode or is not for its key's algorithm, a key
    /// that signs under none of the schemes, or one whose signatures are over
    /// [`MAX_SIGNATURE_LEN`], an ML-DSA-87 signature's.
    pub fn new(credentials: &'a [Credential<'a>]) -> Result<Self, TLSError> {
        Self::of_profile(Profile::Standard, credentials)
    }

    /// A configuration of RFC 8998's profile ([`shangmi`]), as [`new`](Self::new) but for
    /// what it takes: the two suites of [`shangmi::CIPHER_SUITES`], `curveSM2` as its one
    /// group and `sm2sig_sm3` as its one scheme. A server that selects one of the suites
    /// "MUST put one of the new cipher suites defined in this document into its
    /// ServerHello" and its key share is to be for the group (RFC 8998 Section 3.3.1.2),
    /// which is all this configuration has to select: a client that offers none of the
    /// suites, does not list the group or does not offer the scheme has its handshake
    /// ended with `handshake_failure`, and one that lists the group without a key share
    /// for it is sent a HelloRetryRequest.
    ///
    /// Each credential's key is to be given through [`shangmi::private_key_handle`]. One
    /// that is not, a key read as an
    /// [`AnyPrivateKey`](bouncycastle_pkix::operator::AnyPrivateKey) or one in a device
    /// among them, is not refused here: it signs under the identifier of certificates,
    /// and a client ends the handshake.
    /// [`check_credential_key`](crate::verify::check_credential_key) finds it; see the
    /// Security Considerations of [`shangmi`].
    ///
    /// # Errors
    /// As [`new`](Self::new), and [`TLSError::InvalidInput`] if a credential's certificate
    /// is not one of the profile ([`shangmi::check_certificate`]).
    pub fn shangmi(credentials: &'a [Credential<'a>]) -> Result<Self, TLSError> {
        Self::of_profile(Profile::ShangMi, credentials)
    }

    fn of_profile(profile: Profile, credentials: &'a [Credential<'a>]) -> Result<Self, TLSError> {
        let config = ServerConfig {
            credentials,
            cipher_suites: profile.suites(),
            groups: profile.groups(),
            signature_schemes: match profile {
                Profile::Standard => &DEFAULT_SIGNATURE_SCHEMES,
                Profile::ShangMi => &shangmi::SIGNATURE_SCHEMES,
            },
            alpn_protocols: &[],
            record_size_limit: Some(MAX_RECORD_SIZE_LIMIT),
            client_verifier: None,
            group_order_enforced: false,
            tickets: None,
            ticket_lifetime: DEFAULT_TICKET_LIFETIME,
            ticket_count: DEFAULT_TICKET_COUNT,
            profile,
            device: None,
        };
        if credentials.is_empty() {
            return Err(TLSError::InvalidInput("there is no credential"));
        }
        credentials.iter().try_for_each(check_credential)?;
        if profile == Profile::ShangMi {
            credentials.iter().try_for_each(shangmi::check_own_certificate)?;
        }
        config.check_credentials()?;
        Ok(config)
    }

    fn check_credentials(&self) -> Result<(), TLSError> {
        let signs = |credential| {
            self.signature_schemes.iter().any(|scheme| signs_under(credential, *scheme))
        };
        if self.credentials.iter().all(signs) {
            Ok(())
        } else {
            Err(TLSError::InvalidInput("a credential's key signs under none of the schemes"))
        }
    }

    /// Takes `suites`, in the server's order of preference: the first of them that a
    /// client offers is the one selected.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for an empty list, a suite twice, or one this crate does
    /// not have for the configuration: RFC 8998's are for one made by
    /// [`shangmi`](Self::shangmi), which has no others.
    pub fn with_cipher_suites(mut self, suites: &'a [CipherSuite]) -> Result<Self, TLSError> {
        if suites.is_empty()
            || !distinct(suites)
            || !suites.iter().all(|suite| self.profile.suites().contains(suite))
        {
            return Err(TLSError::InvalidInput("the cipher suites are not ones to take"));
        }
        self.cipher_suites = suites;
        Ok(self)
    }

    /// Takes `groups`, in the server's order of preference among the groups a client
    /// sent a key share for: the first of them that it sent one for is the one selected,
    /// even when a group earlier in `groups` is in the client's `supported_groups`
    /// without a share. A HelloRetryRequest, for the first of `groups` that the client
    /// lists, is sent only to a client with a share for none of them;
    /// [`with_group_order_enforced`](Self::with_group_order_enforced) changes that. A
    /// group whose RNG strength ([`SupportedGroup::rng_strength`]) the RNG given to
    /// [`process`](Endpoint::process) does not have is passed over.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for an empty list, a group twice, or `curveSM2` in any
    /// configuration but one made by [`shangmi`](Self::shangmi), which has no other.
    pub fn with_groups(mut self, groups: &'a [SupportedGroup]) -> Result<Self, TLSError> {
        if groups.is_empty()
            || !distinct(groups)
            || !groups.iter().all(|group| self.profile.has_group(*group))
        {
            return Err(TLSError::InvalidInput("the groups are not ones to take"));
        }
        self.groups = groups;
        Ok(self)
    }

    /// With `enforced`, the group selected is the first of the server's groups that the
    /// client lists in `supported_groups`, whether or not it sent a key share for it: a
    /// client that sent none is sent a HelloRetryRequest for that group, which costs the
    /// handshake a round trip. A server that would rather have its hybrid group than save
    /// the round trip sets this, since "the omission of a share for group A and inclusion
    /// of one for group B does not mean that the client prefers B to A" (RFC 9846 Section
    /// 4.3.8). Without it, which is the default, a group the client sent a share for is
    /// selected before one it only lists (see [`with_groups`](Self::with_groups)). Either
    /// way a group the RNG is not strong enough for is passed over, so the first group is
    /// enforced only under an RNG that serves it.
    pub const fn with_group_order_enforced(mut self, enforced: bool) -> Self {
        self.group_order_enforced = enforced;
        self
    }

    /// Signs the CertificateVerify under one of `schemes`. Their order chooses among the
    /// schemes of one key, an RSA key's three, and not among credentials: see
    /// [`DEFAULT_SIGNATURE_SCHEMES`].
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for an empty list, a scheme twice, one that is not for a
    /// CertificateVerify (the RSASSA-PKCS1-v1_5 and SHA-1 ones among them) or that this
    /// crate does not sign, a list that leaves a credential with no scheme, or any but
    /// `sm2sig_sm3` in a configuration made by [`shangmi`](Self::shangmi).
    pub fn with_signature_schemes(
        mut self,
        schemes: &'a [SignatureScheme],
    ) -> Result<Self, TLSError> {
        let signed = |scheme: &SignatureScheme| {
            scheme_algorithm(*scheme).is_some() && self.profile.has_scheme(*scheme)
        };
        if schemes.is_empty() || !distinct(schemes) || !schemes.iter().all(signed) {
            return Err(TLSError::InvalidInput("the signature schemes are not ones to sign with"));
        }
        self.signature_schemes = schemes;
        self.check_credentials()?;
        Ok(self)
    }

    /// Selects an application protocol (RFC 7301) from `protocols`, in the server's order
    /// of preference, for a client that offers any; none to select none, whatever a client
    /// offers.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for a name that is empty or over 255 octets, or twice.
    pub fn with_alpn_protocols(mut self, protocols: &'a [&'a [u8]]) -> Result<Self, TLSError> {
        if !distinct(protocols) || !protocols.iter().all(|name| (1..=255).contains(&name.len())) {
            return Err(TLSError::InvalidInput("the protocol names are not ones to select"));
        }
        self.alpn_protocols = protocols;
        Ok(self)
    }

    /// Tells a client that sends a `record_size_limit` the longest record plaintext to
    /// send, content type and padding included (RFC 8449), or with `None` nothing: the
    /// client's own limit is then not kept to either, the extension not being negotiated.
    /// With a limit, [`ConnectionBuffers::incoming`] has to hold a record of it. Without
    /// one a client may send records of 2^14 octets, and one longer than the buffer ends
    /// the connection with `record_overflow`, though the client broke no rule.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for a limit under 64 or over [`MAX_RECORD_SIZE_LIMIT`].
    pub fn with_record_size_limit(mut self, limit: Option<u16>) -> Result<Self, TLSError> {
        if limit.is_some_and(|limit| !(64..=MAX_RECORD_SIZE_LIMIT).contains(&limit)) {
            return Err(TLSError::InvalidInput("the record size limit is not one to send"));
        }
        self.record_size_limit = limit;
        Ok(self)
    }

    /// Asks each client for a certificate, which `verifier` decides on, and goes on with
    /// a client that sends none: "the server MAY at its discretion either continue the
    /// handshake without client authentication, or abort the handshake with a
    /// "certificate_required" alert" (Section 4.5.1.3).
    /// [`peer_certificates`](ServerConnection::peer_certificates) says which it was.
    ///
    /// A client's Certificate and CertificateVerify are held in
    /// [`ConnectionBuffers::handshake`], which for a verifier that lists ML-DSA's schemes
    /// wants [`RECOMMENDED_HANDSHAKE_LEN`](crate::connection::RECOMMENDED_HANDSHAKE_LEN).
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] if the verifier's schemes are not a list to send in
    /// `signature_algorithms`, by the rules of
    /// [`ClientConfig::with_signature_schemes`](crate::client::ClientConfig::with_signature_schemes),
    /// or for a configuration of RFC 8998's profile do not have `sm2sig_sm3`, the one it
    /// lists (its Section 3.3.2), or one of its certificate authorities is not the
    /// DER encoding of one SEQUENCE of at most 65535 octets, or they are longer than the
    /// extension holds.
    pub fn with_client_certificate_requested(
        self,
        verifier: &'a dyn ClientCertificateVerifier,
    ) -> Result<Self, TLSError> {
        self.with_client_verifier(ClientVerifier { verifier, required: false, in_handshake: true })
    }

    /// Asks each client for a certificate, which `verifier` decides on, and ends the
    /// handshake of a client that sends none with `certificate_required`. The handshake
    /// buffer is as
    /// [`with_client_certificate_requested`](Self::with_client_certificate_requested) says.
    ///
    /// # Errors
    /// As [`with_client_certificate_requested`](Self::with_client_certificate_requested).
    pub fn with_client_certificate_required(
        self,
        verifier: &'a dyn ClientCertificateVerifier,
    ) -> Result<Self, TLSError> {
        self.with_client_verifier(ClientVerifier { verifier, required: true, in_handshake: true })
    }

    /// Asks no client for a certificate in the handshake, and has `verifier` decide on
    /// the one a client sends when
    /// [`request_client_authentication`](ServerConnection::request_client_authentication)
    /// asks for it afterwards, which it also does with the verifier of
    /// [`with_client_certificate_requested`](Self::with_client_certificate_requested).
    /// The handshake buffer has to hold the client's Certificate message, as there, and
    /// the request after the Certificate of an earlier answer: a request it has not the
    /// room for is refused when it is made.
    ///
    /// # Errors
    /// As [`with_client_certificate_requested`](Self::with_client_certificate_requested).
    pub fn with_client_certificate_on_request(
        self,
        verifier: &'a dyn ClientCertificateVerifier,
    ) -> Result<Self, TLSError> {
        self.with_client_verifier(ClientVerifier { verifier, required: false, in_handshake: false })
    }

    /// How each client is asked for a certificate in the handshake, if it is.
    fn handshake_verifier(&self) -> Option<ClientVerifier<'a>> {
        self.client_verifier.filter(|client| client.in_handshake)
    }

    /// The schemes a CertificateRequest for `client` lists: the verifier's, and of them
    /// `sm2sig_sm3` alone under RFC 8998's profile (its Section 3.3.2), or none if the
    /// verifier does not serve it.
    fn request_schemes(&self, client: &ClientVerifier<'a>) -> &'a [SignatureScheme] {
        let served = client.verifier.supported_schemes();
        match self.profile {
            Profile::Standard => served,
            Profile::ShangMi if served.contains(&SignatureScheme::SM2SIG_SM3) => {
                &shangmi::SIGNATURE_SCHEMES
            }
            Profile::ShangMi => &[],
        }
    }

    fn with_client_verifier(mut self, client: ClientVerifier<'a>) -> Result<Self, TLSError> {
        // `SignatureScheme supported_signature_algorithms<2..2^16-2>` (Section 4.3.3) and
        // `DistinguishedName authorities<3..2^16-1>` of `opaque DistinguishedName<1..2^16-1>`
        // (Section 4.3.4).
        let schemes = client.verifier.supported_schemes();
        let names = client.verifier.certificate_authorities();
        let names_len: usize = names.iter().map(|name| 2 + name.len()).sum();
        if !schemes_to_offer(schemes) || !schemes_to_offer(self.request_schemes(&client)) {
            return Err(TLSError::InvalidInput("the verifier's schemes are not ones to list"));
        }
        // `Name ::= CHOICE { rdnSequence RDNSequence }` (RFC 5280 Section 4.1.2.4): a
        // SEQUENCE, and what is sent is not looked into further.
        let is_name = |name: &&[u8]| name.len() <= 0xFFFF && is_distinguished_name(name);
        if !names.iter().all(is_name) || names_len > 0xFFFF {
            return Err(TLSError::InvalidInput("the certificate authorities are not ones to list"));
        }
        self.client_verifier = Some(client);
        Ok(self)
    }

    /// Has `device` do the key exchange and the key schedule of every connection of the
    /// configuration, down to the traffic secrets: see [`device`](crate::device). A group
    /// the device does not serve is not one a connection selects.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for a configuration [with tickets](Self::with_tickets),
    /// which a connection of one made in the other order is refused with, or if the
    /// device serves none of the configuration's groups.
    pub fn with_handshake_device(
        mut self,
        device: &'a dyn HandshakeDevice,
    ) -> Result<Self, TLSError> {
        if self.tickets.is_some() {
            return Err(DEVICE_WITH_TICKETS);
        }
        if !self.groups.iter().any(|group| device.serves(*group)) {
            return Err(NO_GROUP_SERVED);
        }
        self.device = Some(device);
        Ok(self)
    }

    /// Sends tickets sealed by `protector` (see
    /// [`with_ticket_count`](Self::with_ticket_count)), and resumes the session of a
    /// client that offers one `protector` opens and that
    /// holds the key in it, with a key exchange (`psk_dhe_ke`), while the ticket lives by
    /// `clock`: for its own lifetime and the configuration's
    /// ([`with_ticket_lifetime`](Self::with_ticket_lifetime)), and no more than seven days
    /// from when its client's server was authenticated. Of the tickets a ClientHello
    /// offers, the one taken is the first, among its first four, that opens and is for
    /// the hash of the suite selected; that one's binder is the only one checked. If
    /// none is, or the one taken has expired or is for another server name, the
    /// handshake is a full one.
    ///
    /// A resumed client is asked for no certificate. Where the configuration
    /// [requires](Self::with_client_certificate_required) one, no session is resumed.
    ///
    /// A ticket says nothing of the configuration it came of but the server name, so
    /// configurations that share a protector resume each other's sessions for the same
    /// name, whatever their credentials: a protector is shared only among configurations
    /// that are one server to their clients.
    ///
    /// A ClientHello is longer by its ticket, and [`ConnectionBuffers::incoming`] and
    /// [`ConnectionBuffers::handshake`] have to hold it: one that does not fit ends the
    /// handshake.
    pub const fn with_tickets(
        mut self,
        protector: &'a dyn TicketProtector,
        clock: &'a dyn Clock,
    ) -> Self {
        self.tickets = Some(Tickets { protector, clock });
        self
    }

    /// The tickets sent to a client once its Finished has been checked, where the
    /// configuration has [tickets](Self::with_tickets): two unless this says another
    /// number, and with zero none, which leaves tickets sent before to be taken. Each is
    /// for one connection: "Clients SHOULD NOT reuse a ticket for multiple connections"
    /// (Appendix C.4). They go before [`Status::Established`] is reported, as there is
    /// the room.
    ///
    /// None is sent to a client that did not list `psk_dhe_ke`, to one whose certificate
    /// was verified, where a certificate is
    /// [required](Self::with_client_certificate_required), or on a resumed connection
    /// whose session is seven days from the authentication it rests on. The tickets are
    /// written in [`ConnectionBuffers::handshake`], together, before they are protected,
    /// each a message of 18 octets and the ticket, which is as long as the
    /// [`TicketProtector`] makes it of a state of at most
    /// [`MAX_TICKET_STATE_LEN`] octets
    /// ([`MAX_TICKET_LEN`](crate::resumption::MAX_TICKET_LEN) at most under
    /// [`AESGCMTicketProtector`](crate::resumption::AESGCMTicketProtector)): those the
    /// buffer does not hold, that the protector has not the room to seal, or that it
    /// has not to give, are not sent, and the connection goes on without them. Anything
    /// else the protector or the RNG fails with ends the connection.
    pub const fn with_ticket_count(mut self, count: u8) -> Self {
        self.ticket_count = count;
        self
    }

    /// The seconds a ticket is sent with as its lifetime, and is taken for after it was
    /// issued, where its own lifetime is not shorter: 7200 unless this says another.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for zero, and for more than 604800: "Servers MUST NOT
    /// use any value greater than 604800 seconds (7 days)" (Section 4.7.1).
    pub const fn with_ticket_lifetime(mut self, seconds: u32) -> Result<Self, TLSError> {
        if seconds == 0 || seconds > MAX_TICKET_LIFETIME {
            return Err(TLSError::InvalidInput("a ticket lifetime that is not 1 to 604800"));
        }
        self.ticket_lifetime = seconds;
        Ok(self)
    }

    /// The least lengths of the buffers of a connection of this configuration whose
    /// longest message from a client takes `peer_message_len` of the handshake buffer: the
    /// longest ClientHello to be taken, or a client's Certificate and CertificateVerify
    /// ([`peer_authentication_len`](crate::connection::peer_authentication_len)) if that
    /// is longer; [`RECOMMENDED_HANDSHAKE_LEN`](crate::connection::RECOMMENDED_HANDSHAKE_LEN)
    /// for any client, or 0 for the least a connection is made with. [`BufferLens`] has
    /// what is left to the caller.
    pub fn min_buffer_lens(&self, peer_message_len: usize) -> BufferLens {
        let protected =
            self.record_size_limit.map_or(0, |limit| HEADER_LEN + usize::from(limit) + TAG_LEN);
        BufferLens {
            incoming: MIN_INCOMING_LEN.max(protected),
            outgoing: MIN_OUTGOING_LEN,
            handshake: self.flight_len().max(peer_message_len),
        }
    }

    /// A length of [`ConnectionBuffers::handshake`] that holds the server's
    /// EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and
    /// Finished under any of the credentials, which are written there before they are
    /// protected. The buffer has to be this long, and as long as the longest ClientHello
    /// that is to be taken; a client's certificates are kept in it too.
    pub fn flight_len(&self) -> usize {
        let protocol = self.alpn_protocols.iter().map(|name| name.len()).max().unwrap_or(0);
        let encrypted_extensions = handshake::HEADER_LEN + 2 + 4 + (4 + 2 + 1 + protocol) + (4 + 2);
        let certificate = |credential: &Credential<'_>| {
            let entries: usize = credential.iter_der().map(|der| 3 + der.len() + 2).sum();
            handshake::HEADER_LEN + 1 + 3 + entries
        };
        let certificate = self.credentials.iter().map(certificate).max().unwrap_or(0);
        let signature =
            self.credentials.iter().map(|c| c.key().max_signature_len()).max().unwrap_or(0);
        let certificate_verify = handshake::HEADER_LEN + 2 + 2 + signature;
        let finished = handshake::HEADER_LEN + MAX_HASH_LEN;
        let certificate_request = self.handshake_verifier().map_or(0, |client| {
            let schemes = 4 + 2 + 2 * self.request_schemes(&client).len();
            let names = client.verifier.certificate_authorities();
            let names_len: usize = names.iter().map(|name| 2 + name.len()).sum();
            let authorities = if names.is_empty() { 0 } else { 4 + 2 + names_len };
            handshake::HEADER_LEN + 1 + 2 + schemes + authorities
        });
        encrypted_extensions + certificate_request + certificate + certificate_verify + finished
    }

    /// The credential to authenticate with and the scheme to sign under, for a client
    /// that offers `offered` and asks for `name`, and whether the name chose it.
    ///
    /// "the signature algorithm MUST be one offered in the client's "signature_algorithms"
    /// extension" and "MUST be compatible with the key in the sender's end-entity
    /// certificate"; "The SHA-1 algorithm MUST NOT be used" (Section 4.5.2), and the
    /// RSASSA-PKCS1-v1_5 schemes "are not defined for use in signed TLS handshake
    /// messages" (Section 4.3.3): the configuration's schemes are none of those.
    fn select_credential(
        &self,
        offered: impl Fn(SignatureScheme) -> bool,
        name: Option<&ServerName<'_>>,
    ) -> Option<(usize, SignatureScheme, bool)> {
        let scheme_of = |credential: &Credential<'_>| {
            self.signature_schemes
                .iter()
                .copied()
                .find(|scheme| offered(*scheme) && signs_under(credential, *scheme))
        };
        let named = |credential: &Credential<'_>| {
            let certificate =
                end_entity(credential).and_then(|der| X509Certificate::from_der(der).ok());
            name.zip(certificate)
                .is_some_and(|(name, certificate)| certificate.verify_server_name(name).is_ok())
        };
        let candidates = || self.credentials.iter().enumerate();
        candidates()
            .filter(|(_, credential)| named(credential))
            .find_map(|(i, credential)| Some((i, scheme_of(credential)?, true)))
            .or_else(|| {
                candidates().find_map(|(i, credential)| Some((i, scheme_of(credential)?, false)))
            })
    }
}

/// Where the handshake is (Appendix A.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// START.
    WaitClientHello,
    /// NEGOTIATED: the ServerHello has gone, and the rest of the flight is going.
    Negotiated,
    /// WAIT_CERT: a certificate was asked for.
    WaitCertificate,
    /// WAIT_CV: the client's certificates are held.
    WaitCertificateVerify,
    /// WAIT_FINISHED.
    WaitFinished,
    /// The client's Finished has been checked, and the tickets are going.
    Tickets,
    /// CONNECTED.
    Connected,
}

/// What the ClientHello settled for the server's flight.
#[derive(Clone, Copy, Debug)]
struct Selected {
    /// The credential to authenticate with and the scheme to sign under; none in a
    /// resumed handshake.
    credential: Option<(usize, SignatureScheme)>,
    /// The client's name chose the credential, and is acknowledged.
    named: bool,
    /// A `record_size_limit` answers the client's.
    limit: Option<u16>,
}

/// The handshake's own state.
struct Handshake<'c> {
    config: &'c ServerConfig<'c>,
    /// The secrets a device holds.
    device: Option<Held<'c>>,
    state: State,
    transcript: Transcript,
    group: Option<SupportedGroup>,
    alpn: Option<usize>,
    selected: Option<Selected>,
    host_name: [u8; MAX_HOST_NAME_LEN],
    host_name_len: usize,
    /// What a HelloRetryRequest asked for, once one has gone.
    retry: Option<Retry>,
    /// The client's Certificate message is held, and it authenticated with it.
    client_certificate: bool,
    /// The ServerHello selected the pre-shared key of the client's ticket, and the keys
    /// are under it.
    resumed: bool,
    /// When the session resumed was authenticated by a certificate, in milliseconds.
    authenticated_at: Option<u64>,
    /// The ClientHello listed `psk_dhe_ke`: tickets are of use to the client.
    takes_tickets: bool,
    /// The ClientHello had `post_handshake_auth`.
    post_handshake_auth: bool,
    /// The request made after the handshake that is waiting for its answer.
    request: Option<Request>,
    /// How many such requests have been made, and what the last came to.
    requests: u32,
    answered: Option<ClientAuthentication>,
}

/// A CertificateRequest under `context` for a certificate `verifier` decides on: "The
/// "signature_algorithms" extension MUST be specified" (Section 4.4.2).
fn certificate_request_out(
    writer: &mut Writer<'_>,
    context: &[u8],
    schemes: &[SignatureScheme],
    verifier: &dyn ClientCertificateVerifier,
) -> Result<(), TLSError> {
    CertificateRequest::write(writer, context, |e| {
        e.signature_algorithms(schemes.iter().copied())?;
        let names = verifier.certificate_authorities();
        if !names.is_empty() {
            e.certificate_authorities(names.iter().copied())?;
        }
        Ok(())
    })
}

/// The length of a `certificate_request_context` that is sent after the handshake.
const REQUEST_CONTEXT_LEN: usize = 32;

/// A request for the client's certificate that was sent after the handshake and has not
/// been answered.
struct Request {
    context: [u8; REQUEST_CONTEXT_LEN],
    /// An answer without a certificate ends the connection.
    required: bool,
    /// "ClientHello ... client Finished + CertificateRequest" (Section 4.5), and what
    /// has come of the answer.
    transcript: Transcript,
    awaits: Awaits,
}

/// The message of the answer that is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Awaits {
    Certificate,
    CertificateVerify,
    Finished {
        /// The client sent certificates, and signed with the key of the first.
        authenticated: bool,
    },
}

/// Whether a client that is asked for a certificate after the handshake has to send one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientCertificate {
    /// A client that answers with none goes on unauthenticated
    /// ([`ClientAuthentication::Declined`]).
    Requested,
    /// A client that answers with none is refused with `certificate_required`.
    Required,
}

/// What became of a request for the client's certificate that was made after the
/// handshake, by
/// [`request_client_authentication`](ServerConnection::request_client_authentication).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthentication {
    /// The client has not answered, or not with all of its answer. It stays so for a
    /// client that closed its side without answering, which is not obliged to answer:
    /// the closure, [`Status::PeerClosed`] from [`process`](Endpoint::process), is what
    /// says that no answer is coming.
    Pending,
    /// The client sent a certificate the verifier accepted and signed with its key:
    /// [`peer_certificates`](ServerConnection::peer_certificates) are the ones it sent.
    Authenticated,
    /// The client answered with no certificate, and was not required to send one: a
    /// client that had authenticated before is still the one
    /// [`peer_end_entity`](ServerConnection::peer_end_entity) reports.
    Declined,
}

/// The session a ClientHello resumes.
struct Resumed {
    /// The session's pre-shared key.
    psk: AnyPSK,
    /// When its client's server was authenticated, in Unix milliseconds.
    authenticated_at: u64,
    /// The place of its ticket among the identities the client offered.
    identity: u16,
}

/// What a HelloRetryRequest leaves for the second ClientHello to be checked against.
#[derive(Clone, Copy, Debug)]
struct Retry {
    suite: CipherSuite,
    group: SupportedGroup,
    /// The digest of what the first ClientHello had that the second has to repeat.
    repeated: [u8; REPEATED_LEN],
}

const REPEATED_LEN: usize = 32;

/// SHA-256 over what of a ClientHello a second one repeats: "the client MUST send the same
/// ClientHello without modification, except as follows" (Section 4.2.2), which is all of
/// it but `key_share`, `early_data`, `pre_shared_key` and `padding`, and a `cookie`,
/// which this server does not send and so has no place in either. The first ClientHello
/// is not kept, and this is what stands for it.
fn repeated_digest(body: &[u8], hello: &ClientHello<'_>) -> [u8; REPEATED_LEN] {
    let varies = [
        ExtensionType::KEY_SHARE,
        ExtensionType::EARLY_DATA,
        ExtensionType::PRE_SHARED_KEY,
        ExtensionType::PADDING,
    ];
    let block = hello.extensions.block();
    let mut hash = SHA256::default();
    // What comes before the extensions and their length.
    hash.do_update(&body[..body.len().saturating_sub(block.len() + 2)]);
    for extension in hello.extensions.iter() {
        if !varies.contains(&extension.extension_type) {
            hash.do_update(&extension.extension_type.0.to_be_bytes());
            hash.do_update(&(extension.data.len() as u64).to_be_bytes());
            hash.do_update(extension.data);
        }
    }
    let mut digest = [0u8; REPEATED_LEN];
    hash.do_final_out(&mut digest);
    digest
}

const NOT_NEGOTIATED: TLSError = TLSError::KeySchedule("the flight's choices are not there");

impl Handshake<'_> {
    /// The name of the ClientHello's `server_name`, kept.
    fn host_name(&self) -> Option<&str> {
        let name = self.host_name.get(..self.host_name_len).filter(|name| !name.is_empty())?;
        core::str::from_utf8(name).ok()
    }

    /// The checks of a ClientHello (Section 4.2.2) and the choices it leaves the server,
    /// then the ServerHello and the handshake keys.
    fn client_hello(
        &mut self,
        layer: &mut RecordLayer<'_>,
        message: RawMessage<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Outcome, TLSError> {
        let config = self.config;
        let hello = ClientHello::decode(message.body)?;
        let extensions = &hello.extensions;
        // "A server which receives a legacy_version value not equal to 0x0303 MUST abort
        // the handshake with a "protocol_version" alert" (Section 4.2.2), whatever its
        // extensions offer.
        if hello.legacy_version != ProtocolVersion::TLS_1_2 {
            return Err(TLSError::ProtocolVersion("a ClientHello's legacy_version is not 0x0303"));
        }
        // "If the "supported_versions" extension is absent and the server only supports
        // versions greater than ClientHello.legacy_version, the server MUST abort the
        // handshake with a "protocol_version" alert" (Appendix E.2); and with the
        // extension, "Servers MUST only select a version of TLS present in that
        // extension" (Section 4.3.1), which for this server leaves none.
        if !hello.offers_tls13() {
            return Err(TLSError::ProtocolVersion("the client does not offer TLS 1.3"));
        }
        // "If clients offer "pre_shared_key" without a "psk_key_exchange_modes" extension,
        // servers MUST abort the handshake" (Section 4.3.9).
        if extensions.contains(ExtensionType::PRE_SHARED_KEY)
            && !extensions.contains(ExtensionType::PSK_KEY_EXCHANGE_MODES)
        {
            return Err(TLSError::MissingExtension("psk_key_exchange_modes"));
        }
        // The key exchange is (EC)DHE with a pre-shared key and without: ""supported_groups"
        // is REQUIRED for ClientHello messages using DHE or ECDHE key exchange", and
        // ""key_share" is REQUIRED for DHE or ECDHE key exchange" (Section 9.2).
        let groups =
            extensions.supported_groups().ok_or(TLSError::MissingExtension("supported_groups"))?;
        let shares = extensions.key_shares().ok_or(TLSError::MissingExtension("key_share"))?;

        // "If the list contains cipher suites that the server does not recognize, support,
        // or wish to use, the server MUST ignore those cipher suites and process the
        // remaining ones as usual" (Section 4.2.2). With none left, "the server is unable
        // to negotiate a supported set of parameters ..., it MUST abort the handshake
        // with either a "handshake_failure" or "insufficient_security" fatal alert"
        // (Section 4.2.1).
        let suite = config
            .cipher_suites
            .iter()
            .copied()
            .find(|suite| hello.cipher_suites.contains(*suite))
            .ok_or(TLSError::HandshakeFailure("no cipher suite in common"))?;

        // "Servers MUST ensure that they negotiate the same cipher suite when receiving a
        // conformant updated ClientHello" (Section 4.2.4), and a second ClientHello is
        // the first but for what Section 4.2.2 lists. In one that is not, "A field in the
        // handshake was incorrect or inconsistent with other fields" (Section 6.2,
        // illegal_parameter).
        if let Some(retry) = self.retry {
            if repeated_digest(message.body, &hello) != retry.repeated || suite != retry.suite {
                return Err(TLSError::IllegalParameter(
                    "a second ClientHello that is not the first with its key share replaced",
                ));
            }
            // "A client MUST NOT include the "early_data" extension in its followup
            // ClientHello" (Section 4.3.10).
            if extensions.contains(ExtensionType::EARLY_DATA) {
                return Err(TLSError::IllegalParameter("early data after a HelloRetryRequest"));
            }
            // What was sent before the HelloRetryRequest has been passed over, and what
            // follows the second ClientHello is the client's flight.
            layer.early_data_skip = 0;
        }
        let (group, share) = self.select_group(rng, &groups, shares)?;

        let mut name = None;
        if let Some(host_name) = extensions.host_name() {
            // "HostName" is "a byte string using ASCII encoding without a trailing dot"
            // (RFC 6066 Section 3): one that is not text, holds a zero octet or is longer
            // than a DNS name can be is no encoding of a name. Text that is not ASCII is
            // not refused here: it is no DNS name, and is passed over below.
            let not_text = TLSError::IllegalParameter(
                "the server name is not UTF-8, has a zero octet or is over 253 octets",
            );
            let text = core::str::from_utf8(host_name).map_err(|_| not_text)?;
            let kept = self.host_name.get_mut(..text.len()).ok_or(not_text)?;
            if host_name.contains(&0) {
                return Err(not_text);
            }
            // Text that is not a DNS name (an address, an underscore) is not kept, and its
            // client is served as one that sent no name: a server that "does not
            // recognize the server name" may "continue the handshake".
            if let Ok(dns @ ServerName::DNS(_)) = ServerName::new(text) {
                name = Some(dns);
                kept.copy_from_slice(host_name);
                self.host_name_len = host_name.len();
            }
        }

        // RFC 7301 Section 3.2: "the server SHOULD select the most highly preferred
        // protocol that it supports and that is also advertised by the client. In the
        // event that the server supports no protocols that the client advertises, then the
        // server SHALL respond with a fatal "no_application_protocol" alert."
        if let Some(offered) =
            extensions.alpn_protocols().filter(|_| !config.alpn_protocols.is_empty())
        {
            let index = config
                .alpn_protocols
                .iter()
                .position(|name| offered.iter().any(|offered| offered == *name))
                .ok_or(TLSError::NoApplicationProtocol)?;
            self.alpn = Some(index);
        }

        // RFC 8449 Section 4. A value under 64 was refused when the extension was read; one
        // over the protocol's is the client's to send: "A server MUST NOT enforce this
        // restriction".
        let limit = config.record_size_limit.zip(extensions.record_size_limit());
        if let Some((mine, theirs)) = limit {
            // "an endpoint MUST NOT generate a protected record with plaintext that is
            // larger than the RecordSizeLimit value it receives from its peer", the
            // content type included.
            layer.send_limit = (usize::from(theirs) - 1).min(MAX_FRAGMENT_LEN);
            layer.receive_limit = Some(usize::from(mine));
        }

        // On both ClientHellos where there are two: the second's binder is over the
        // first's hash and the HelloRetryRequest, and a client may leave out in the
        // second what it offered in the first.
        // In a wiped frame of its own: the keys and what else the connection is given from
        // here on are put together over the stack this used.
        let resumption = in_wiped_frame::<RESUMPTION_STACK_WORDS, _>(|| {
            self.resumption(message, &hello, suite)
        })?;
        let authenticated_at = resumption.as_ref().map(|resumed| resumed.authenticated_at);
        let selected = resumption.as_ref().map(|resumed| resumed.identity);
        let psk = resumption.map(|resumed| resumed.psk);
        self.post_handshake_auth = extensions.post_handshake_auth();
        // "If the client's hello contained a suitable "psk_key_exchange_modes" extension,
        // the server MAY send a NewSessionTicket message" (Section 4.7.1).
        self.takes_tickets = extensions
            .psk_key_exchange_modes()
            .is_some_and(|modes| modes.contains(PskKeyExchangeMode::PSK_DHE_KE));
        let (credential, named) = match psk {
            Some(_) => (None, false),
            None => {
                // "If a server is authenticating via a certificate and the client has not
                // sent a "signature_algorithms" extension, then the server MUST abort the
                // handshake with a "missing_extension" alert" (Section 4.3.3).
                let schemes = extensions
                    .signature_algorithms()
                    .ok_or(TLSError::MissingExtension("signature_algorithms"))?;
                // Without a credential whose key signs under a scheme the client offers
                // there is no "signature algorithm/certificate pair to authenticate
                // itself to the client" (Section 4.2.1), and the handshake ends as for
                // any set of parameters that cannot be negotiated.
                let (credential, scheme, named) = config
                    .select_credential(|scheme| schemes.contains(scheme), name.as_ref())
                    .ok_or(TLSError::HandshakeFailure("no signature scheme in common"))?;
                (Some((credential, scheme)), named)
            }
        };
        self.selected = Some(Selected { credential, named, limit: limit.map(|(mine, _)| mine) });

        let Some(share) = share else {
            return self.hello_retry_request(layer, message, &hello, suite, group);
        };

        let mut random = [0u8; RANDOM_LEN];
        rng.next_bytes_out(&mut random)
            .ok()
            .filter(|n| *n == RANDOM_LEN)
            .ok_or(TLSError::KeyExchange("the RNG failed"))?;
        // The values of Section 4.2.3 are a server's that negotiated an earlier version,
        // and a HelloRetryRequest's: a random that is one of them is not sent.
        if random_is_reserved(&random) {
            return Err(TLSError::KeyExchange("the RNG gave a random with a reserved value"));
        }
        let mut shared_secret = SharedSecret::default();
        let device = &mut self.device;
        // "legacy_session_id_echo: The contents of the client's legacy_session_id field"
        // (Section 4.2.3). The ServerHello is written where it is sent from, and the
        // server's share is made in it.
        let server_hello =
            layer.queue_handshake_with(MAX_SERVER_HELLO_LEN, |out| {
                let mut writer = Writer::new(out);
                ServerHello::write(&mut writer, &random, hello.legacy_session_id, suite, |e| {
                    e.key_share_with(group.named_group(), group.server_share_len(), |out| {
                        match device {
                            Some(device) => device.server_agree_out(group, share.key_exchange, out),
                            None => any_server_share_out(
                                group, rng, share.key_exchange, out, &mut shared_secret,
                            ),
                        }
                    })?;
                    // "the server sends a "pre_shared_key" extension indicating the selected
                    // identity" (Section 4.3.11), "as a (0-based) index into the identities
                    // in the client's list".
                    if let Some(selected) = selected {
                        e.selected_identity(selected)?;
                    }
                    e.selected_version(ProtocolVersion::TLS_1_3)
                })?;
                Ok(writer.written().len())
            })?;
        self.group = Some(group);
        self.transcript.update(message.encoded);
        self.transcript.update(server_hello);
        // "if the client sends a non-empty session ID, the server MUST send the
        // change_cipher_spec as described in this appendix": "immediately after its first
        // handshake message. This may either be after a ServerHello or a
        // HelloRetryRequest" (Appendix E.4).
        if !hello.legacy_session_id.is_empty() && self.retry.is_none() {
            layer.queue_change_cipher_spec()?;
        }
        // A client that sent early data is answered as one that sent none, and what it
        // sent under a key this server has not is passed over (Section 4.3.10).
        if extensions.contains(ExtensionType::EARLY_DATA) {
            layer.early_data_skip = MAX_EARLY_DATA_SKIPPED;
        }

        self.state = State::Negotiated;
        // The keys are made and derived where they are kept, so that no copy of them is
        // left where they were made.
        let keys = Keys::new_in(&mut layer.keys, suite, Role::Server).ok_or(NO_KEYS)?;
        self.transcript.select(keys.hash());
        let mut hash = [0u8; MAX_HASH_LEN];
        let n = self.transcript.current_out(&mut hash);
        match &mut self.device {
            Some(device) => device.start_handshake(group, keys, &hash[..n])?,
            None => {
                keys.protection().start_handshake(psk.as_ref(), &shared_secret, &hash[..n])?;
            }
        }
        self.resumed = psk.is_some();
        self.authenticated_at = authenticated_at;
        Ok(Outcome::Flight)
    }

    /// SHA-256 over the name the client asked for, in lower case, or over nothing: what
    /// a ticket names its server by.
    fn name_digest(&self) -> [u8; NAME_DIGEST_LEN] {
        let mut name = SHA256::default();
        for octet in self.host_name.get(..self.host_name_len).unwrap_or(&[]) {
            name.do_update(&[octet.to_ascii_lowercase()]);
        }
        let mut digest = [0u8; NAME_DIGEST_LEN];
        name.do_final_out(&mut digest);
        digest
    }

    /// Whether tickets go to the client once its Finished has been checked.
    fn issues_tickets(&self) -> bool {
        let config = self.config;
        config.tickets.is_some()
            && config.ticket_count > 0
            && self.takes_tickets
            // A resumed client is asked for no certificate, and one that authenticated
            // with one would be resumed without it: every client has, where one is
            // required.
            && !self.client_certificate
    }

    /// The connection's NewSessionTickets (Section 4.7.1), as many of the
    /// configuration's number as `scratch` holds: none is not an error.
    fn tickets_out(
        &self,
        layer: &RecordLayer<'_>,
        scratch: &mut [u8],
        rng: &mut dyn RNG,
    ) -> Result<usize, TLSError> {
        let config = self.config;
        let tickets = config.tickets.ok_or(NOT_NEGOTIATED)?;
        let keys = layer.keys.as_ref().ok_or(NO_KEYS)?;
        let (suite, hash) = (keys.suite(), keys.hash());
        let now = tickets.clock.unix_millis();
        // "It is RECOMMENDED that implementations place limits on the total lifetime of
        // such keying material" (Section 4.7.1): a ticket of a resumed connection rests
        // on the authentication its session did, and lives no longer than seven days
        // from that.
        let authenticated_at = self.authenticated_at.unwrap_or(now);
        let week = u64::from(MAX_TICKET_LIFETIME) * 1000;
        let left =
            now.checked_sub(authenticated_at).map_or(0, |since| week.saturating_sub(since) / 1000);
        let lifetime = u32::try_from(left).unwrap_or(u32::MAX).min(config.ticket_lifetime);
        if lifetime == 0 {
            return Ok(0);
        }
        let name = self.name_digest();
        let mut writer = Writer::new(scratch);
        // "ticket_nonce: A per-ticket value that is unique across all tickets issued on
        // this connection": the ticket's number.
        for nonce in 0..config.ticket_count {
            // In a frame whose stack is overwritten afterwards, as a client's taking of a
            // session is: the ticket's key is derived in it and returned by value.
            let written = in_wiped_frame::<TICKET_STACK_WORDS, _>(|| {
                // "The server MUST generate a fresh value for each ticket it sends".
                let mut age_add = [0u8; 4];
                rng.next_bytes_out(&mut age_add)
                    .ok()
                    .filter(|n| *n == age_add.len())
                    .ok_or(TLSError::KeyExchange("the RNG failed"))?;
                let age_add = u32::from_be_bytes(age_add);
                let state = TicketState {
                    suite,
                    hash,
                    psk: keys.protection_ref().ticket_psk(&[nonce])?,
                    issued_at: now,
                    authenticated_at,
                    lifetime,
                    age_add,
                    name,
                };
                // The state has the ticket's key in it, and is cleared when it has been sealed.
                let mut encoded = Secret::<[u8; MAX_TICKET_STATE_LEN]>::new();
                let len = state.encode_out(&mut encoded)?;
                // A protector with no ticket to give is as one whose ticket does not fit:
                // what was written of the message is taken back.
                Ok(NewSessionTicket::write_with(&mut writer, lifetime, age_add, &[nonce], |out| {
                    tickets
                        .protector
                        .seal_out(rng, &encoded[..len], out)?
                        .ok_or(TLSError::OutputTooShort { required: 0 })
                }))
            })?;
            match written {
                Ok(()) => {}
                // The ticket does not fit or is not to be had, and nor will the next.
                Err(TLSError::OutputTooShort { .. }) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(writer.len())
    }

    /// The pre-shared key of the session the ClientHello offers to resume, if it is one
    /// to resume under `suite`, and when the session was authenticated; `None` is a full
    /// handshake.
    ///
    /// # Errors
    /// [`TLSError::BinderMismatch`] if the ticket opens and the client's binder is not
    /// its key's, and what the [`TicketProtector`] fails with.
    fn resumption(
        &self,
        message: RawMessage<'_>,
        hello: &ClientHello<'_>,
        suite: CipherSuite,
    ) -> Result<Option<Resumed>, TLSError> {
        let config = self.config;
        let extensions = &hello.extensions;
        let (Some(tickets), Some(offered), Some(modes)) =
            (config.tickets, extensions.offered_psks(), extensions.psk_key_exchange_modes())
        else {
            return Ok(None);
        };
        // "If the server selects a PSK ... servers MUST NOT select a key exchange mode
        // that is not listed by the client" (Section 4.3.9), and the one mode here is the
        // one with a key exchange.
        if !modes.contains(PskKeyExchangeMode::PSK_DHE_KE) {
            return Ok(None);
        }
        // A resumed client is asked for no certificate, so where one is required there
        // is nothing to resume.
        if config.client_verifier.is_some_and(|client| client.required) {
            return Ok(None);
        }
        // "they SHOULD select a single PSK and validate solely the binder that
        // corresponds to that PSK" (Section 4.3.11): the first of the client's, among
        // the `MAX_IDENTITIES_OPENED` it lists first, that is known and compatible.
        // "Any unknown PSKs (e.g., ones not in the PSK database or encrypted with an
        // unknown key) SHOULD simply be ignored. If no acceptable PSKs are found, the
        // server SHOULD perform a non-PSK handshake if possible": unknown is a ticket
        // that does not open, or opens to what this crate did not write. "The server
        // MUST ensure that it selects a compatible PSK (if any) and cipher suite"
        // (Section 4.2.2): "Any ticket MUST only be resumed with a cipher suite that has
        // the same KDF hash algorithm as that used to establish the original connection"
        // (Section 4.7.1).
        // What a ticket opens to has its key in it, and is cleared when it has been read.
        let mut state = Secret::<[u8; MAX_TICKET_STATE_LEN]>::new();
        let mut selected = None;
        let offers = offered.identities().zip(offered.binders()).take(MAX_IDENTITIES_OPENED);
        for (index, (identity, binder)) in (0u16..).zip(offers) {
            let opened = tickets.protector.open_out(identity.identity, &mut state[..])?;
            let ticket = opened.and_then(|len| state.get(..len)).and_then(TicketState::decode);
            if let Some(ticket) = ticket.filter(|ticket| suite_hash(suite) == Some(ticket.hash)) {
                selected = Some((index, ticket, binder));
                break;
            }
        }
        drop(state);
        let Some((identity, ticket, binder)) = selected else {
            return Ok(None);
        };
        // "Prior to accepting PSK key establishment, the server MUST validate the
        // corresponding binder value ... If this value is not present or does not
        // validate, the server MUST abort the handshake" (Section 4.3.11), with
        // `decrypt_error` (Section 6.2). It is over the ClientHello without its binders,
        // which are its last octets, after the first ClientHello's hash and the
        // HelloRetryRequest if there were those (Section 4.3.11.2), and is checked before
        // anything else of the ticket is acted on.
        let truncated = message
            .encoded
            .len()
            .checked_sub(offered.binders_len())
            .and_then(|len| message.encoded.get(..len))
            .ok_or(NOT_NEGOTIATED)?;
        let mut digest = [0u8; MAX_HASH_LEN];
        let n = self
            .transcript
            .hash_with_out(ticket.hash, truncated, &mut digest)
            .ok_or(NOT_NEGOTIATED)?;
        ticket.psk.verify_binder(&digest[..n], binder)?;

        if !ticket.is_live(tickets.clock.unix_millis(), config.ticket_lifetime) {
            return Ok(None);
        }
        // The session is for the name it was made under: a client that asks for another,
        // or for none where it asked for one, is another server's.
        if self.name_digest() != ticket.name {
            return Ok(None);
        }
        Ok(Some(Resumed { psk: ticket.psk, authenticated_at: ticket.authenticated_at, identity }))
    }

    /// Sends a HelloRetryRequest for `group` (Section 4.2.4) in answer to a first
    /// ClientHello, which the transcript then holds as its hash (Section 4.1). Nothing
    /// of the ClientHello is kept but a digest of what the second has to repeat, and no
    /// cookie is sent: the state is the connection's, which is there for the second
    /// ClientHello to come to.
    fn hello_retry_request(
        &mut self,
        layer: &mut RecordLayer<'_>,
        message: RawMessage<'_>,
        hello: &ClientHello<'_>,
        suite: CipherSuite,
        group: SupportedGroup,
    ) -> Result<Outcome, TLSError> {
        // "The server's extensions MUST contain "supported_versions". Additionally, it
        // SHOULD contain the minimal set of extensions necessary for the client to
        // generate a correct ClientHello pair."
        let random = &HELLO_RETRY_REQUEST_RANDOM;
        let request = layer.queue_handshake_with(MAX_SERVER_HELLO_LEN, |out| {
            let mut writer = Writer::new(out);
            ServerHello::write(&mut writer, random, hello.legacy_session_id, suite, |e| {
                e.selected_group(group.named_group())?;
                e.selected_version(ProtocolVersion::TLS_1_3)
            })?;
            Ok(writer.written().len())
        })?;
        let hash = Keys::new(suite, Role::Server).ok_or(NO_KEYS)?.hash();
        self.transcript.update(message.encoded);
        self.transcript.hello_retry(hash);
        self.transcript.update(request);
        // Appendix E.4, as after a ServerHello.
        if !hello.legacy_session_id.is_empty() {
            layer.queue_change_cipher_spec()?;
        }
        // "The server then ignores early data by skipping all records with an external
        // content type of "application_data" (indicating that they are encrypted), up to
        // the configured max_early_data_size" (Section 4.3.10).
        if hello.extensions.contains(ExtensionType::EARLY_DATA) {
            layer.early_data_skip = MAX_EARLY_DATA_SKIPPED;
        }
        self.retry = Some(Retry { suite, group, repeated: repeated_digest(message.body, hello) });
        Ok(Outcome::Done)
    }

    /// The group of the key exchange and the client's share for it: the first group of
    /// the configuration that the client sent a share for. With no share for any of
    /// them, or with the configuration's order enforced, the first that the client
    /// lists, with no share when a HelloRetryRequest has to ask for one.
    fn select_group<'h>(
        &self,
        rng: &mut dyn RNG,
        groups: &CodeList<'h, NamedGroup>,
        shares: KeyShares<'h>,
    ) -> Result<(SupportedGroup, Option<KeyShareEntry<'h>>), TLSError> {
        // "Each KeyShareEntry value MUST correspond to a group offered in the
        // "supported_groups" extension and MUST appear in the same order ... Clients MUST
        // NOT offer multiple KeyShareEntry values for the same group. Clients MUST NOT
        // offer any KeyShareEntry values for groups not listed in the client's
        // "supported_groups" extension. Servers MAY check for violations of these rules
        // and abort the handshake with an "illegal_parameter" alert if one is violated"
        // (Section 4.3.8). The shares are looked for in the groups in one pass, each from
        // where the one before it was found.
        let mut listed = groups.iter();
        for share in shares.iter() {
            if !listed.any(|group| group == share.group) {
                return Err(TLSError::IllegalParameter(
                    "a key share that is not for the next of the supported groups",
                ));
            }
        }
        let strength = rng.security_strength();
        // A group whose key exchange the RNG is too weak for is not one this server has.
        // Nor is one the device that is to do the exchange does not serve.
        let device = self.device.as_ref();
        let served = |group: &SupportedGroup| match device {
            Some(device) => device.serves(*group),
            None => group.rng_strength() <= strength,
        };
        let mine = || self.config.groups.iter().copied().filter(served);
        if let Some(retry) = self.retry {
            // "the client MUST replace the original "key_share" extension with one
            // containing only a new KeyShareEntry for the group indicated in the
            // selected_group field of the triggering HelloRetryRequest" (Section 4.3.8).
            // A second ClientHello that does not is not answered with a second
            // HelloRetryRequest, which a client takes none of (Section 4.2.4).
            let mut sent = shares.iter();
            let share = sent.next().filter(|share| share.group == retry.group.named_group());
            let (Some(share), None) = (share, sent.next()) else {
                return Err(TLSError::IllegalParameter(
                    "a second ClientHello without the one key share asked for",
                ));
            };
            // The RNG is this call's, and may not be the one the group was chosen under:
            // the key exchange refuses one too weak for the group.
            return Ok((retry.group, Some(share)));
        }
        if !self.config.group_order_enforced
            && let Some((group, share)) = mine().find_map(|group| {
                let share = shares.find(group.named_group())?;
                Some((group, share))
            })
        {
            return Ok((group, Some(share)));
        }
        // "If there is no overlap between the received "supported_groups" and the groups
        // supported by the server, then the server MUST abort the handshake with a
        // "handshake_failure" or an "insufficient_security" alert" (Section 4.2.1). With a
        // group in common and no share for it, the server "is able to find an acceptable
        // set of parameters but the ClientHello does not contain sufficient information
        // to proceed with the handshake" (Section 4.2.4), and asks for a share for the
        // one it would rather have.
        mine()
            .find(|group| groups.contains(group.named_group()))
            .map(|group| (group, shares.find(group.named_group())))
            .ok_or(TLSError::HandshakeFailure("no group in common"))
    }
}

impl<'c> Handshake<'c> {
    /// The verifier a request for the client's certificate would be made with.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] where no request may be made.
    fn requestable(&self) -> Result<ClientVerifier<'c>, TLSError> {
        // "Servers MUST NOT send a post-handshake CertificateRequest to clients which do
        // not offer this extension" (Section 4.3.6).
        if !self.post_handshake_auth {
            return Err(TLSError::InvalidInput("the client did not offer post_handshake_auth"));
        }
        let client = self
            .config
            .client_verifier
            .ok_or(TLSError::InvalidInput("no verifier for a client's certificate"))?;
        if self.request.is_some() {
            return Err(TLSError::InvalidInput("a request is waiting for its answer"));
        }
        Ok(client)
    }

    /// Writes a CertificateRequest for after the handshake, and waits for its answer.
    fn request_out(
        &mut self,
        required: bool,
        scratch: &mut [u8],
        rng: &mut dyn RNG,
    ) -> Result<usize, TLSError> {
        let client = self.requestable()?;
        // "The certificate_request_context MUST be unique within the scope of this
        // connection", which the count of the requests makes it, and "the server SHOULD
        // make the context unpredictable to the client (e.g., by randomly generating
        // it)" (Section 4.4.2), which the rest of it is for.
        let count = self
            .requests
            .checked_add(1)
            .ok_or(TLSError::InvalidInput("no more requests on this connection"))?;
        let mut context = [0u8; REQUEST_CONTEXT_LEN];
        let (counted, random) = context.split_at_mut(size_of::<u32>());
        counted.copy_from_slice(&count.to_be_bytes());
        let drawn = rng.next_bytes_out(random).ok();
        if drawn != Some(random.len()) {
            return Err(TLSError::KeyExchange("the RNG failed"));
        }
        let mut writer = Writer::new(scratch);
        let schemes = self.config.request_schemes(&client);
        certificate_request_out(&mut writer, &context, schemes, client.verifier)?;
        let mut transcript = self.transcript.fork();
        transcript.update(writer.written());
        self.requests = count;
        self.answered = Some(ClientAuthentication::Pending);
        self.request = Some(Request { context, required, transcript, awaits: Awaits::Certificate });
        Ok(writer.len())
    }
}

/// What the stack wipe overwrites after a ClientHello is answered, in 64-bit words: 7424
/// bytes. The least that `dev_scripts/tls_stack_harness` passes with, the wipe's margin
/// taken out, is 5760 bytes (x86-64 release builds by rustc 1.88, 1.100 and 1.97 nightly).
const CLIENT_HELLO_STACK_WORDS: usize = 928;

/// The same after a ticket is opened and its binder checked, before the keys are made: 512
/// bytes, the least the harness finds no octet of the pre-shared key in the connection
/// with, the wipe's margin taken out and the keys made over what stack there is, being
/// over 256 and no more than 384 (x86-64, rustc 1.88; none is needed under 1.100 and 1.97
/// nightly; arm64 is not measured).
const RESUMPTION_STACK_WORDS: usize = 64;

/// The same after a ticket is made, its key derived and its state sealed: 1280 bytes, the
/// size a client's taking of a session, the same derivation, is wiped with. The harness finds
/// nothing there without it (x86-64, rustc 1.88, 1.100 and 1.97 nightly, the wipe under
/// `process` taken out as well; arm64 is not measured): the sealing overwrites what the
/// derivation left, and the wipe is so that a ticket's key does not rest on that.
const TICKET_STACK_WORDS: usize = 160;

impl Driver for Handshake<'_> {
    fn handle(
        &mut self,
        layer: &mut RecordLayer<'_>,
        message: RawMessage<'_>,
        held: &[u8],
        last: bool,
        rng: &mut dyn RNG,
    ) -> Result<Outcome, TLSError> {
        let expected = |msg_type: HandshakeType| {
            if message.msg_type == msg_type {
                Ok(())
            } else {
                Err(TLSError::UnexpectedMessage("a handshake message out of order"))
            }
        };
        match self.state {
            State::WaitClientHello => {
                expected(HandshakeType::CLIENT_HELLO)?;
                // The handshake keys follow the ClientHello.
                aligned(last)?;
                // In a frame whose stack is overwritten afterwards: a session's
                // pre-shared key is opened from its ticket, moved by value and its binder
                // checked in it.
                in_wiped_frame::<CLIENT_HELLO_STACK_WORDS, _>(|| {
                    self.client_hello(layer, message, rng)
                })
            }
            // The flight is sent before anything more is read.
            State::Negotiated => Err(NOT_NEGOTIATED),
            State::WaitCertificate => {
                expected(HandshakeType::CERTIFICATE)?;
                let client = self.config.client_verifier.ok_or(NOT_NEGOTIATED)?;
                let certificate = Certificate::decode(message.body)?;
                // "certificate_request_context: If this message is in response to a
                // CertificateRequest, the value of certificate_request_context in that
                // message" (Section 4.5.1), which was of zero length.
                if !certificate.certificate_request_context.is_empty() {
                    return Err(TLSError::IllegalParameter(
                        "a certificate request context that was not sent",
                    ));
                }
                // "Extensions in the Certificate message from the client MUST correspond
                // to extensions in the CertificateRequest message from the server"
                // (Section 4.5.1), which has none that a certificate answers.
                if certificate.entries().any(|entry| !entry.extensions.is_empty()) {
                    return Err(TLSError::UnsupportedExtension(
                        "a certificate extension that was not asked for",
                    ));
                }
                self.transcript.update(message.encoded);
                if certificate.is_empty() {
                    // "If the client does not send any certificates (i.e., it sends an
                    // empty Certificate message), the server MAY at its discretion either
                    // continue the handshake without client authentication, or abort the
                    // handshake with a "certificate_required" alert" (Section 4.5.1.3).
                    if client.required {
                        return Err(TLSError::CertificateRequired);
                    }
                    self.state = State::WaitFinished;
                    return Ok(Outcome::Done);
                }
                // RFC 8998 Section 3.3.2 has a client's certificate be as Section 3.3.3
                // has a server's.
                if self.config.profile == Profile::ShangMi {
                    let first = certificate.entries().next().ok_or(NOT_NEGOTIATED)?;
                    shangmi::check_certificate(first.cert_data)?;
                }
                client.verifier.verify_certificates(&certificate)?;
                self.state = State::WaitCertificateVerify;
                Ok(Outcome::Hold)
            }
            State::WaitCertificateVerify => {
                // "Clients MUST send this message whenever authenticating via a
                // certificate (i.e., when the Certificate message is non-empty)" (Section
                // 4.5.2).
                expected(HandshakeType::CERTIFICATE_VERIFY)?;
                let client = self.config.client_verifier.ok_or(NOT_NEGOTIATED)?;
                let verify = CertificateVerify::decode(message.body)?;
                let end_entity = held_certificate(held)
                    .and_then(|certificate| certificate.entries().next())
                    .ok_or(NOT_NEGOTIATED)?
                    .cert_data;
                // "If sent by a client, the signature algorithm used in the signature
                // MUST be one of those present in the supported_signature_algorithms field
                // of the "signature_algorithms" extension in the CertificateRequest
                // message" (Section 4.5.2).
                if !self.config.request_schemes(&client).contains(&verify.algorithm) {
                    return Err(TLSError::IllegalParameter("a scheme that was not listed"));
                }
                check_certificate_verify_scheme(verify.algorithm, end_entity)?;
                let mut hash = [0u8; MAX_HASH_LEN];
                let n = self.transcript.current_out(&mut hash);
                let mut content = [0u8; SIGNED_CONTENT_LEN];
                let content_len = signed_content_out(CLIENT_CONTEXT, &hash[..n], &mut content);
                // "If the verification fails, the receiver MUST terminate the handshake
                // with a "decrypt_error" alert" (Section 4.5.2).
                client.verifier.verify_signature(
                    end_entity,
                    verify.algorithm,
                    &content[..content_len],
                    verify.signature,
                )?;
                self.transcript.update(message.encoded);
                self.client_certificate = true;
                self.state = State::WaitFinished;
                Ok(Outcome::Done)
            }
            State::WaitFinished => {
                // A second ClientHello among them: "if a server has negotiated TLS 1.3 and
                // receives a ClientHello at any other time, it MUST terminate the
                // connection with an "unexpected_message" alert" (Section 4.2.2).
                expected(HandshakeType::FINISHED)?;
                let finished = Finished::decode(message.body);
                let keys = layer.keys.as_mut().ok_or(NO_KEYS)?.protection();
                let mut hash = [0u8; MAX_HASH_LEN];
                let n = self.transcript.current_out(&mut hash);
                // "Recipients of Finished messages MUST verify that the contents are
                // correct and if incorrect MUST terminate the connection with a
                // "decrypt_error" alert" (Section 4.5.3).
                keys.verify_peer_finished(&hash[..n], finished.verify_data)?;
                aligned(last)?;
                self.transcript.update(message.encoded);
                // "the server MAY send a NewSessionTicket message at any time after it
                // has received the client Finished message" (Section 4.7.1): here, as
                // the flight that ends the handshake.
                if self.issues_tickets() {
                    let n = self.transcript.current_out(&mut hash);
                    keys.finish_handshake(Some(&hash[..n]))?;
                    self.state = State::Tickets;
                    return Ok(Outcome::Flight);
                }
                keys.finish_handshake(None)?;
                self.state = State::Connected;
                Ok(Outcome::Established)
            }
            // The tickets are sent before anything more is read.
            State::Tickets => Err(NOT_NEGOTIATED),
            State::Connected => Err(NO_KEYS),
        }
    }

    /// EncryptedExtensions, a CertificateRequest if the client is to authenticate,
    /// Certificate, CertificateVerify and Finished; or in a resumed handshake
    /// EncryptedExtensions and Finished. After the client's Finished, the tickets.
    fn flight_out(
        &mut self,
        layer: &mut RecordLayer<'_>,
        _kept: &[u8],
        scratch: &mut [u8],
        rng: &mut dyn RNG,
    ) -> Result<usize, TLSError> {
        if self.state == State::Tickets {
            return self.tickets_out(layer, scratch, rng);
        }
        let config = self.config;
        let selected = self.selected.ok_or(NOT_NEGOTIATED)?;
        let mut writer = Writer::new(scratch);
        EncryptedExtensions::write(&mut writer, |e| {
            // "the server SHALL include an extension of type "server_name" in the
            // (extended) server hello. The "extension_data" field of this extension SHALL
            // be empty" (RFC 6066 Section 3), when the name guided the choice of
            // certificate; in TLS 1.3 it goes here (RFC 9846 Section 4.3).
            if selected.named {
                e.raw(ExtensionType::SERVER_NAME, &[])?;
            }
            if let Some(name) = self.alpn.and_then(|i| config.alpn_protocols.get(i)) {
                e.alpn_protocols([*name])?;
            }
            if let Some(limit) = selected.limit {
                e.record_size_limit(limit)?;
            }
            Ok(())
        })?;
        let mut hash = [0u8; MAX_HASH_LEN];
        match selected.credential {
            // "As the server is authenticating via a PSK, it does not send a Certificate
            // or a CertificateVerify message" (Section 2.2), and a CertificateRequest is
            // for "A server which is authenticating with a certificate" (Section 4.4.2).
            _ if self.resumed => self.transcript.update(writer.written()),
            None => return Err(NOT_NEGOTIATED),
            Some((credential, scheme)) => {
                let credential = config.credentials.get(credential).ok_or(NOT_NEGOTIATED)?;
                if let Some(client) = config.handshake_verifier() {
                    // "This field SHALL be zero length unless used for the post-handshake
                    // authentication exchanges", and "The "signature_algorithms" extension
                    // MUST be specified" (Section 4.4.2).
                    let schemes = self.config.request_schemes(&client);
                    certificate_request_out(&mut writer, &[], schemes, client.verifier)?;
                }
                // "in the case of server authentication), this field SHALL be zero
                // length", and no extension of an entry was asked for (Section 4.5.1).
                Certificate::write(&mut writer, &[], |list| {
                    credential.iter_der().try_for_each(|der| list.entry(der, |_| Ok(())))
                })?;
                self.transcript.update(writer.written());

                let n = self.transcript.current_out(&mut hash);
                let mut content = [0u8; SIGNED_CONTENT_LEN];
                let content_len = signed_content_out(SERVER_CONTEXT, &hash[..n], &mut content);
                let start = writer.len();
                certificate_verify_out(
                    &mut writer,
                    credential,
                    scheme,
                    &content[..content_len],
                    rng,
                )?;
                self.transcript.update(&writer.written()[start..]);
            }
        }

        let n = self.transcript.current_out(&mut hash);
        let mut verify_data = [0u8; MAX_HASH_LEN];
        let keys = layer.keys.as_mut().ok_or(NO_KEYS)?.protection();
        let len = keys.own_finished_out(&hash[..n], &mut verify_data)?;
        let start = writer.len();
        Finished::write(&mut writer, &verify_data[..len])?;
        self.transcript.update(&writer.written()[start..]);
        Ok(writer.len())
    }

    /// The server's Finished has gone under the handshake keys: what it sends from here
    /// is under the application's.
    fn flight_sent(&mut self, layer: &mut RecordLayer<'_>) -> Result<bool, TLSError> {
        // The tickets have gone, and the handshake is complete with them.
        if self.state == State::Tickets {
            layer.keys.as_mut().ok_or(NO_KEYS)?.protection().forget_resumption();
            self.state = State::Connected;
            return Ok(true);
        }
        // A request made after the handshake has gone, and changes no key.
        if self.state == State::Connected {
            return Ok(false);
        }
        let mut hash = [0u8; MAX_HASH_LEN];
        let n = self.transcript.current_out(&mut hash);
        let keys = layer.keys.as_mut().ok_or(NO_KEYS)?;
        match &mut self.device {
            Some(device) => device.start_application(keys, &hash[..n])?,
            None => keys.protection().start_application(&hash[..n])?,
        }
        // A resumed client was asked for no certificate.
        self.state = match self.config.handshake_verifier() {
            Some(_) if !self.resumed => State::WaitCertificate,
            _ => State::WaitFinished,
        };
        Ok(false)
    }

    fn keeps_held(&self) -> bool {
        self.client_certificate || self.request.is_some()
    }

    /// A handshake message after the handshake (Section 4.7): none but a KeyUpdate is a
    /// client's to send, a ClientHello least of all (Section 4.2.2), unless it is the
    /// next of the answer to a request that is waiting for one (Section 4.7.2).
    fn post_handshake(
        &mut self,
        layer: &mut RecordLayer<'_>,
        message: RawMessage<'_>,
        held: &[u8],
        _closed: bool,
    ) -> Result<Outcome, TLSError> {
        const UNEXPECTED: TLSError =
            TLSError::UnexpectedMessage("a handshake message after the handshake");
        let client = self.config.client_verifier.ok_or(UNEXPECTED)?;
        let earlier = self.client_certificate;
        let request = self.request.as_mut().ok_or(UNEXPECTED)?;
        match (request.awaits, message.msg_type) {
            (Awaits::Certificate, HandshakeType::CERTIFICATE) => {
                let certificate = Certificate::decode(message.body)?;
                // "certificate_request_context: If this message is in response to a
                // CertificateRequest, the value of certificate_request_context in that
                // message" (Section 4.5.1): an answer to another request than the one
                // that is waiting, an earlier one's among them, is not taken.
                if certificate.certificate_request_context != request.context {
                    return Err(TLSError::IllegalParameter(
                        "a certificate request context that is not the request's",
                    ));
                }
                // As in the handshake: the request has no extension a certificate
                // answers (Section 4.5.1).
                if certificate.entries().any(|entry| !entry.extensions.is_empty()) {
                    return Err(TLSError::UnsupportedExtension(
                        "a certificate extension that was not asked for",
                    ));
                }
                request.transcript.update(message.encoded);
                if certificate.is_empty() {
                    // "If it declines, it MUST send a Certificate message containing no
                    // certificates followed by Finished" (Section 4.7.2), and the server
                    // may "abort the handshake with a "certificate_required" alert"
                    // (Section 4.5.1.3).
                    if request.required {
                        return Err(TLSError::CertificateRequired);
                    }
                    request.awaits = Awaits::Finished { authenticated: false };
                    return Ok(Outcome::Done);
                }
                if self.config.profile == Profile::ShangMi {
                    let first = certificate.entries().next().ok_or(NOT_NEGOTIATED)?;
                    shangmi::check_certificate(first.cert_data)?;
                }
                client.verifier.verify_certificates(&certificate)?;
                request.awaits = Awaits::CertificateVerify;
                Ok(Outcome::Hold)
            }
            (Awaits::CertificateVerify, HandshakeType::CERTIFICATE_VERIFY) => {
                let verify = CertificateVerify::decode(message.body)?;
                let end_entity = held_after(held, earlier)
                    .and_then(held_certificate)
                    .and_then(|certificate| certificate.entries().next())
                    .ok_or(NOT_NEGOTIATED)?
                    .cert_data;
                // The schemes of the request are the only ones (Section 4.5.2).
                if !self.config.request_schemes(&client).contains(&verify.algorithm) {
                    return Err(TLSError::IllegalParameter("a scheme that was not listed"));
                }
                check_certificate_verify_scheme(verify.algorithm, end_entity)?;
                let mut hash = [0u8; MAX_HASH_LEN];
                let n = request.transcript.current_out(&mut hash);
                let mut content = [0u8; SIGNED_CONTENT_LEN];
                let content_len = signed_content_out(CLIENT_CONTEXT, &hash[..n], &mut content);
                client.verifier.verify_signature(
                    end_entity,
                    verify.algorithm,
                    &content[..content_len],
                    verify.signature,
                )?;
                request.transcript.update(message.encoded);
                request.awaits = Awaits::Finished { authenticated: true };
                Ok(Outcome::Done)
            }
            (Awaits::Finished { authenticated }, HandshakeType::FINISHED) => {
                let finished = Finished::decode(message.body);
                let mut hash = [0u8; MAX_HASH_LEN];
                let n = request.transcript.current_out(&mut hash);
                // The base key is "[sender]_application_traffic_secret_N" (Section 4.5):
                // the secret the client's records are read under, whichever generation
                // of it that is when the Finished comes.
                let keys = layer.keys.as_mut().ok_or(NO_KEYS)?.protection();
                keys.verify_peer_finished(&hash[..n], finished.verify_data)?;
                self.request = None;
                if !authenticated {
                    self.answered = Some(ClientAuthentication::Declined);
                    return Ok(Outcome::Done);
                }
                self.answered = Some(ClientAuthentication::Authenticated);
                self.client_certificate = true;
                if !earlier {
                    return Ok(Outcome::Done);
                }
                // The certificate the client authenticated with before gives way to
                // this one.
                match handshake::next_message(held, handshake::MAX_BODY_LEN)? {
                    handshake::Next::Message { message, .. } => {
                        Ok(Outcome::Release(message.encoded.len()))
                    }
                    handshake::Next::Incomplete { .. } => Err(NOT_NEGOTIATED),
                }
            }
            // "If the client chooses to authenticate, it MUST send Certificate,
            // CertificateVerify, and Finished. If it declines, it MUST send a
            // Certificate message containing no certificates followed by Finished"
            // (Section 4.7.2).
            _ => Err(TLSError::UnexpectedMessage("a handshake message out of order")),
        }
    }

    /// "All of the client's messages for a given response MUST appear consecutively on
    /// the wire with no intervening messages of other type" (Section 4.7.2).
    fn mid_exchange(&self) -> bool {
        self.request.as_ref().is_some_and(|request| request.awaits != Awaits::Certificate)
    }

    fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    fn drops_change_cipher_spec(&self) -> bool {
        // "at any time after the first ClientHello message has been sent or received and
        // before the peer's Finished message has been received" (Section 5).
        match self.state {
            State::WaitClientHello => self.retry.is_some(),
            State::Tickets | State::Connected => false,
            _ => true,
        }
    }

    fn wipe(&mut self) {
        if let Some(device) = &mut self.device {
            device.release_all();
        }
    }
}

/// One TLS 1.3 connection, the server's end of it. It is not `Clone`, and it holds its
/// keys until it is dropped, fails, or is closed before the handshake is done; what it
/// read into the caller's buffers and has not given out is cleared then too.
pub struct ServerConnection<'c, 'b> {
    inner: Connection<'b, Handshake<'c>>,
}

/// The state of the handshake, and nothing of the keys.
impl core::fmt::Debug for ServerConnection<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConnection")
            .field("state", &self.inner.driver.state)
            .field("failed", &self.inner.failed())
            .finish_non_exhaustive()
    }
}

impl<'c, 'b> ServerConnection<'c, 'b> {
    /// A connection waiting for a ClientHello.
    ///
    /// # Errors
    /// [`TLSError::BufferTooShort`], naming the buffer and its least length, for one under
    /// the configuration's [`min_buffer_lens`](ServerConfig::min_buffer_lens);
    /// [`TLSError::InvalidInput`] for a configuration with a
    /// [device](ServerConfig::with_handshake_device) and tickets, or none of whose groups
    /// the device serves.
    pub fn new(
        config: &'c ServerConfig<'c>,
        buffers: ConnectionBuffers<'b>,
    ) -> Result<Self, TLSError> {
        config.min_buffer_lens(0).check(&buffers)?;
        if let Some(device) = config.device {
            if config.tickets.is_some() {
                return Err(DEVICE_WITH_TICKETS);
            }
            if !config.groups.iter().any(|group| device.serves(*group)) {
                return Err(NO_GROUP_SERVED);
            }
        }
        let handshake = Handshake {
            config,
            device: config.device.map(Held::new),
            state: State::WaitClientHello,
            transcript: Transcript::new(config.profile),
            group: None,
            alpn: None,
            selected: None,
            host_name: [0; MAX_HOST_NAME_LEN],
            host_name_len: 0,
            retry: None,
            client_certificate: false,
            resumed: false,
            authenticated_at: None,
            takes_tickets: false,
            post_handshake_auth: false,
            request: None,
            requests: 0,
            answered: None,
        };
        Ok(ServerConnection { inner: Connection::new(handshake, buffers) })
    }

    /// What ended the connection, if anything has.
    #[cfg(feature = "std")]
    pub(crate) const fn failed(&self) -> Option<TLSError> {
        self.inner.failed()
    }

    /// Asks the client for a certificate now, the handshake being complete (Section
    /// 4.7.2): a CertificateRequest goes out, under a `certificate_request_context` that
    /// is this request's alone and has 28 octets drawn from `rng`, for a certificate the
    /// configuration's verifier decides on
    /// ([`with_client_certificate_on_request`](ServerConfig::with_client_certificate_on_request)).
    /// [`process`](Endpoint::process) takes the answer, which may come after any amount of
    /// application data and key updates, though not with either between its messages,
    /// which ends the connection, or never: how long to wait is the caller's to
    /// decide, and [`client_authentication`](Self::client_authentication) says what has
    /// come of it. With [`ClientCertificate::Required`], an answer without a certificate
    /// ends the connection with `certificate_required`; any other answer that is not as
    /// Section 4.7.2 has
    /// it ends the connection with its alert.
    ///
    /// One request waits at a time. A resumed client may be asked. No ticket carries
    /// what a request established, and a resumed connection has no authenticated client
    /// until it is asked.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] before the handshake is complete, after the client's
    /// `close_notify`, for a client that did not offer `post_handshake_auth` ("Servers
    /// MUST NOT send a post-handshake CertificateRequest to clients which do not offer
    /// this extension", Section 4.3.6), without a verifier, and while a request is
    /// waiting for its answer, each of which is said before any want of room;
    /// [`TLSError::OutputTooShort`] for a handshake buffer that does not hold the
    /// request, or an outgoing buffer without the room for a KeyUpdate where the key
    /// has not the records left for the request (Section 5.5) and is changed first,
    /// [`TLSError::KeyExchange`] if the RNG fails, [`TLSError::Closed`] after
    /// [`close`](Endpoint::close): nothing is sent, and the connection is as it was. What
    /// ended the connection if it has failed, which [`TLSError::KeyUpdatesExhausted`]
    /// does where that key can no longer be changed.
    pub fn request_client_authentication(
        &mut self,
        certificate: ClientCertificate,
        rng: &mut dyn RNG,
    ) -> Result<(), TLSError> {
        let required = certificate == ClientCertificate::Required;
        self.inner.start_flight(
            |driver| driver.requestable().map(|_| ()),
            |driver, _, _, scratch| driver.request_out(required, scratch, rng),
        )
    }

    /// What became of the last
    /// [`request_client_authentication`](Self::request_client_authentication), and
    /// `None` if there has been none or the connection has failed.
    pub fn client_authentication(&self) -> Option<ClientAuthentication> {
        self.inner.driver.answered.filter(|_| self.inner.failed().is_none())
    }

    /// The certificate the client authenticated with, as DER, once the handshake is
    /// complete: `None` before [`Status::Established`], for a client that was not asked
    /// or sent none, and after the connection has failed. The
    /// [`ClientCertificateVerifier`] accepted it, and the client signed the handshake
    /// with its key, or its answer to the last
    /// [request](Self::request_client_authentication) that it answered with one. It is
    /// borrowed from [`ConnectionBuffers::handshake`].
    pub fn peer_end_entity(&self) -> Option<&[u8]> {
        Some(self.peer_certificates()?.entries().next()?.cert_data)
    }

    /// The whole Certificate message the client sent, its own certificate first, when
    /// [`peer_end_entity`](Self::peer_end_entity) is not `None`. The certificates are
    /// read where they lie in [`ConnectionBuffers::handshake`], so they are borrowed from
    /// the connection and are copied by a caller that wants them longer.
    ///
    /// # 🚨 Security Considerations 🚨
    /// Only the first entry is authenticated: the client proved it holds that
    /// certificate's key. The entries after it are whatever the client chose to send to
    /// help build a path, in any order, and the verifier may have used none of them:
    /// nothing is to be concluded from their being there.
    pub fn peer_certificates(&self) -> Option<Certificate<'_>> {
        let driver = &self.inner.driver;
        if driver.state != State::Connected || !driver.client_certificate {
            return None;
        }
        held_certificate(self.inner.messages.held())
    }

    /// The DNS name the client asked for in `server_name`, as it sent it, if it sent one.
    /// What a client sent that is not a DNS host name is not given: see
    /// [`ServerConfig::new`].
    /// It is what the client says, and before [`Status::Established`] what anyone says.
    pub fn server_name(&self) -> Option<&str> {
        self.inner.driver.host_name()
    }
}

impl crate::connection::sealed::Sealed for ServerConnection<'_, '_> {
    #[cfg(feature = "std")]
    fn failed(&self) -> Option<TLSError> {
        ServerConnection::failed(self)
    }
}

impl Endpoint for ServerConnection<'_, '_> {
    /// Takes octets the client sent, as many as there is room for, and returns how many
    /// that is: fewer than given when the buffer is full, which
    /// [`process`](Endpoint::process) makes room in.
    fn read_tls(&mut self, input: &[u8]) -> usize {
        self.inner.layer.read_tls(input)
    }

    /// Whether there are octets to send the client.
    fn wants_write(&self) -> bool {
        self.inner.layer.wants_write()
    }

    /// Moves octets for the client into `out`, as many as fit, and returns how many. The
    /// whole of `out` is cleared first.
    fn write_tls_out(&mut self, out: &mut [u8]) -> usize {
        self.inner.layer.write_tls_out(out)
    }

    /// Whether the handshake has not been completed, which it is when the client's
    /// Finished has been checked and the tickets for it, if there are any, have been
    /// queued: it stays so on a connection that failed or was closed before it was.
    fn is_handshaking(&self) -> bool {
        !self.inner.driver.is_connected()
    }

    /// Does what the octets read allow: at most one record that opens is taken, and what
    /// is left of the server's flight is sent as there is room. `rng` is where the
    /// ServerHello's random, the key exchange and the signature are drawn from; it is the
    /// caller's on every call, and the connection keeps none.
    ///
    /// # Errors
    /// Whatever ends the connection, as described on [`TLSError`]. The connection is then
    /// dead: the alert is waiting to be written, and this and [`send`](Endpoint::send) return
    /// the same error from then on.
    fn process(&mut self, rng: &mut dyn RNG) -> Result<Status, TLSError> {
        self.inner.process(rng)
    }

    /// Sends application data: as much of `data` as there is room for in the outgoing
    /// buffer goes into records, and the count is returned. Less than all of it, zero
    /// included, means the buffer is to be emptied with
    /// [`write_tls_out`](Endpoint::write_tls_out) before the rest is given.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] before the handshake is complete, [`TLSError::Closed`]
    /// after [`close`](Endpoint::close), and what ended the connection if it has failed.
    /// [`TLSError::KeyUpdatesExhausted`] ends it where the key is at its limit of records
    /// and no KeyUpdate may be sent.
    fn send(&mut self, data: &[u8]) -> Result<usize, TLSError> {
        self.inner.send(data)
    }

    /// Moves application data that was received into `out`, as much as fits, and returns
    /// how much: zero when none is waiting. The whole of `out` is cleared first.
    fn recv_out(&mut self, out: &mut [u8]) -> usize {
        self.inner.layer.recv_out(out)
    }

    /// Tells the connection that the transport has ended: no more octets will come from
    /// the client. To be called when [`process`](Endpoint::process) has returned
    /// [`Status::WantsRead`] and there is nothing more to read.
    ///
    /// # Errors
    /// [`TLSError::Truncated`] unless the client's `close_notify` has been processed: "If
    /// a transport-level close is received prior to a "close_notify", the receiver cannot
    /// know that all the data that was sent has been received" (Section 6.1). The
    /// connection has then failed, as after any error, with no alert. What ended the
    /// connection, if it had failed already.
    fn end_of_input(&mut self) -> Result<(), TLSError> {
        self.inner.end_of_input()
    }

    /// Closes this side: a `close_notify` goes after what is waiting to be written, and
    /// nothing can be sent after it. "This does not have any effect on its read side of
    /// the connection" (Section 6.1), which goes on until the client closes its own.
    ///
    /// Before the handshake is complete this cancels it, as a client's `close` does.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] if there is not the room for the alerts yet, with the
    /// connection as it was, or while a request is still going out, more of which may
    /// have been queued: `required` is then no length that serves, and the call is made
    /// again when what is waiting has been written. What ended the connection if it has
    /// failed. Closing twice does nothing.
    fn close(&mut self) -> Result<(), TLSError> {
        self.inner.close()
    }

    /// Changes the key this side writes under (Section 4.7.3): a KeyUpdate goes after what
    /// is waiting to be written, under the key in use, and what is sent after it is under
    /// the next. With [`KeyUpdate::Requested`] the peer is asked to change its own as
    /// well, and its KeyUpdate is taken by [`process`](Endpoint::process) like any other.
    /// If the outgoing buffer has no room, the KeyUpdate goes when it has, before any
    /// more application data. Several calls before it has gone send one. While the peer
    /// has not answered a KeyUpdate that asked, another changes this side's key and does
    /// not ask again: "Until receiving a subsequent KeyUpdate from the peer, the sender
    /// MUST NOT send another KeyUpdate with request_update set to "update_requested"".
    ///
    /// A key is changed without this when it has protected as many records as its AEAD
    /// allows (Section 5.5), and when the peer asks.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] before the handshake is complete, [`TLSError::Closed`]
    /// after [`close`](Endpoint::close), [`TLSError::KeyUpdatesExhausted`] after 2^48-1 of them,
    /// which leaves the connection as it was, and what ended the connection if it has
    /// failed.
    fn update_keys(&mut self, request: KeyUpdate) -> Result<(), TLSError> {
        self.inner.update_keys(request)
    }

    /// Keying material for the application out of the connection's secrets, which both
    /// ends compute alike and nobody else can: `TLS-Exporter(label, context, len)` of
    /// Section 7.5, from the `exporter_secret`. It is written to `out` as a key of
    /// `len` bytes, typed [`KeyType::CryptographicRandom`](bouncycastle_core::key_material::KeyType)
    /// at the strength of the connection's keys or of `len` bytes, whichever is the less,
    /// and `len` is returned. An empty `context` is no context: "providing no context
    /// computes the same value as providing an empty context".
    ///
    /// The label says what the material is for. "Labels here have the same definition as
    /// in TLS, i.e., an ASCII string with no terminating NULL. Label values beginning with
    /// "EXPERIMENTAL" MAY be used for private use without registration. All other label
    /// values MUST be registered" (RFC 5705 Section 4), which is the application's to see
    /// to: what is checked here is what the key schedule can take.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] before the handshake is complete; on a connection whose
    /// [device](crate::device::HandshakeDevice::exports) gives no exporter secret; for a
    /// `label` that is empty or longer than 249 bytes; and for a `len` that is zero, more than `out`
    /// holds, or more than 255 times the length of the suite's hash. [`TLSError::Closed`]
    /// after [`close`](Endpoint::close), which clears the secret, and what ended the
    /// connection if it has failed. `out` is left zeroized by each, and the connection as
    /// it was.
    fn export_keying_material_out(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
        out: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, TLSError> {
        self.inner.export_keying_material_out(label, context, len, out)
    }

    /// The cipher suite selected, once a ClientHello has been taken.
    fn cipher_suite(&self) -> Option<CipherSuite> {
        self.inner.layer.keys.as_ref().map(Keys::suite)
    }

    /// The group of the key exchange, once a ClientHello has been taken.
    fn group(&self) -> Option<SupportedGroup> {
        self.inner.driver.group
    }

    /// Whether the handshake resumed a session, once it is complete: `false` before
    /// [`Status::Established`], when only a binder has been checked, which a ClientHello
    /// sent again passes. The client offered a ticket of this server's and its Finished
    /// was under the ticket's key; it was sent no certificate and has no
    /// [`peer_end_entity`](Self::peer_end_entity).
    fn is_resumed(&self) -> bool {
        self.inner.driver.resumed && self.inner.driver.state == State::Connected
    }

    /// The strength of the connection's keys, whatever the cipher's key length: the key
    /// exchange's, capped by the suite's hash (128 bits under SHA-256 or SM3, 192 under
    /// SHA-384), or on a [resumed](Endpoint::is_resumed) connection the weaker of that and
    /// the strength of the session's own keys.
    fn security_strength(&self) -> SecurityStrength {
        self.inner.layer.keys.as_ref().map_or(SecurityStrength::None, Keys::security_strength)
    }

    /// The application protocol selected, if the client offered one of the
    /// configuration's.
    fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.driver.config.alpn_protocols.get(self.inner.driver.alpn?).copied()
    }
}

#[cfg(test)]
mod tests;
