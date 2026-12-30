//! The TLS 1.3 client (RFC 9846 Appendix A.1): a full handshake with a server that
//! authenticates with a certificate, then application data.
//!
//! A [`ClientConnection`] is made from a [`ClientConfig`], the caller's buffers and an
//! RNG, and from then on is given the octets the server sends and asked for the octets to
//! send it; it reads and writes no socket.
//!
//! ```no_run
//! # use bouncycastle_tls::client::{ClientConfig, ClientConnection};
//! # use bouncycastle_tls::connection::{ConnectionBuffers, Status};
//! # use bouncycastle_tls::verify::PKIXServerVerifier;
//! use bouncycastle_tls::connection::Endpoint;
//! # fn run(
//! #     verifier: &PKIXServerVerifier<'_>,
//! #     rng: &mut dyn bouncycastle_core::traits::RNG,
//! #     mut socket: impl std::io::Read + std::io::Write,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let config = ClientConfig::new("example.com", verifier)?;
//! let (mut incoming, mut outgoing, mut handshake) = (vec![0; 17000], vec![0; 17000], vec![0; 32768]);
//! let buffers = ConnectionBuffers {
//!     incoming: &mut incoming,
//!     outgoing: &mut outgoing,
//!     handshake: &mut handshake,
//! };
//! let mut client = ClientConnection::new(&config, buffers, &mut *rng)?;
//! let (mut input, mut taken, mut read) = ([0u8; 4096], 0, 0);
//! let mut output = [0u8; 4096];
//! loop {
//!     while client.wants_write() {
//!         let n = client.write_tls_out(&mut output);
//!         socket.write_all(&output[..n])?;
//!     }
//!     taken += client.read_tls(&input[taken..read]);
//!     match client.process(rng)? {
//!         // There is room again for more of what was read.
//!         Status::WantsRead if taken < read => {}
//!         Status::WantsRead => {
//!             (taken, read) = (0, socket.read(&mut input)?);
//!             if read == 0 {
//!                 // The transport has ended without the server's close_notify.
//!                 client.end_of_input()?;
//!             }
//!         }
//!         Status::Established => {
//!             // All of it, the outgoing buffer being empty: `send` returns how much
//!             // it took.
//!             client.send(b"ping")?;
//!         }
//!         Status::Data => {
//!             let n = client.recv_out(&mut output);
//!             // output[..n] is application data
//!         }
//!         Status::PeerClosed => break,
//!         Status::WantsWrite | Status::Progressed | Status::SessionReceived => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! An error from [`process`](Endpoint::process) ends the connection: its alert, if
//! it has one, is waiting to be written, and every later call returns the same error.
//!
//! A HelloRetryRequest is answered once, with a ClientHello that differs from the first as
//! Section 4.2.2 lets it: a key share for the group asked for in the place of those sent,
//! drawn from the RNG given to [`process`](Endpoint::process), and the server's
//! cookie. [`ConnectionBuffers::handshake`] has to hold the two together. A
//! CertificateRequest is answered with the configuration's
//! [credential](ClientConfig::with_credential), if it has one whose key signs under a
//! scheme the request lists, and otherwise with an empty Certificate; the request's
//! `certificate_authorities`, `oid_filters` and `signature_algorithms_cert` are not
//! acted on. A request after the handshake is refused, unless the configuration is
//! [with post-handshake authentication](ClientConfig::with_post_handshake_auth): it is
//! then answered in the same way, by [`process`](Endpoint::process). A
//! NewSessionTicket is passed over unread, whatever its length, unless the configuration
//! is [with resumption](ClientConfig::with_resumption): its session is then waiting for
//! [`session_out`](ClientConnection::session_out).
//!
//! A connection made by [`new_resuming`](ClientConnection::new_resuming) offers a
//! [`ClientSession`] of an earlier connection to the same server, with a key exchange as
//! ever (`psk_dhe_ke`, the one mode offered). A server that takes it is authenticated by
//! the session's pre-shared key and sends no certificate, and
//! [`is_resumed`](Endpoint::is_resumed) says so; one that does not is
//! authenticated by its certificate as on any connection. Early data is never offered.
//!
//! # 🚨 Security Considerations 🚨
//! - **Who the server is** is the [`ServerCertificateVerifier`]'s answer and nothing
//!   else's: see its Security Considerations.
//! - **The end of the data is the server's `close_notify`**, which
//!   [`process`](Endpoint::process) reports as [`Status::PeerClosed`]. A transport
//!   that ends before it may have been cut by an attacker (RFC 9846 Section 6.1): tell
//!   the connection with [`end_of_input`](Endpoint::end_of_input), which is an
//!   error then, and do not treat what was received as complete.
//! - **The strength reported** by
//!   [`security_strength`](Endpoint::security_strength) is the key exchange's,
//!   capped by the suite's hash (128 bits under SHA-256 or SM3, 192 under SHA-384), or
//!   on a resumed connection the weaker of that and the session's, which is the
//!   strength of the connection the session came from. The server's certificate and its
//!   path are the verifier's to judge, and are not in it.
//! - **A resumed connection's server was authenticated when the session was made**, and
//!   the [`ServerCertificateVerifier`] is not asked again: see the Security
//!   Considerations of [`resumption`](crate::resumption).
//! - **A server can make the client work as much as it works itself**, and no more: each
//!   KeyUpdate that asks for one is answered with one, and `change_cipher_spec` records
//!   before the ServerHello, NewSessionTickets and empty application data records are
//!   read and dropped, none of them counted or capped.
//! - **[`Status::Established`] does not say the server took the client's credential.**
//!   The client's Certificate goes with its Finished, and a server that refuses it says
//!   so afterwards, in an alert that [`process`](Endpoint::process) returns as
//!   [`TLSError::AlertReceived`], possibly after application data has been sent.
//! - **A credential is shown to any server that asks for one** and that the
//!   [`ServerCertificateVerifier`] accepted, under the handshake's keys: the certificates
//!   are not seen by anyone else on the path. The private key is reached only through
//!   its [`PrivateKeyHandle`](bouncycastle_pkix::operator::PrivateKeyHandle).
//! - A connection's buffers are the caller's. What was read and not taken is cleared from
//!   them when the connection fails and when it is dropped; application data the caller
//!   has taken is the caller's to clear.

use crate::TLSError;
use crate::clock::Clock;
use crate::codec::Writer;
use crate::codepoint::{
    CipherSuite, ExtensionType, HandshakeType, ProtocolVersion, SignatureScheme,
};
use crate::connection::{
    BufferLens, Connection, ConnectionBuffers, Driver, Endpoint, KEPT_STAMP_LEN, NO_KEYS,
    OUTGOING_RESERVE, Outcome, PassedOver, RecordLayer, Status, aligned, held_after,
    held_certificate,
};
use crate::device::{HandshakeDevice, Held};
use crate::group::{AnyClientKeyShare, SharedSecret, SupportedGroup};
use crate::handshake::extensions::{Extensions, PskIdentity, PskKeyExchangeMode};
use crate::handshake::messages::{
    Certificate, CertificateRequest, CertificateVerify, ClientHello, EncryptedExtensions, Finished,
    KeyUpdate, MAX_SERVER_HELLO_LEN, NewSessionTicket, RANDOM_LEN, ServerHello,
};
use crate::handshake::transcript::{SuiteHash, Transcript};
use crate::handshake::{self, RawMessage};
use crate::hazmat::key_schedule::MAX_HASH_LEN;
use crate::hazmat::record::TAG_LEN;
use crate::record::{HEADER_LEN, MAX_FRAGMENT_LEN};
use crate::resumption::{ClientSession, NewSession};
use crate::shangmi::{self, Profile};
use crate::suite::{AnyPSK, Keys, Role, forget, suite_hash};
use crate::verify::{
    CLIENT_CONTEXT, DEFAULT_SIGNATURE_SCHEMES, SERVER_CONTEXT, SIGNED_CONTENT_LEN,
    ServerCertificateVerifier, certificate_verify_out, check_certificate_verify_scheme,
    check_credential, schemes_to_offer, signed_content_out, signs_under,
};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_pkix::operator::Credential;
use bouncycastle_pkix::x509::ServerName;
use bouncycastle_utils::stack_wipe::in_wiped_frame;

/// The most key shares a ClientHello carries. A connection holds the private half of
/// each until the ServerHello, and one is as large as ML-KEM-1024's.
pub const MAX_KEY_SHARES: usize = 4;

/// The most groups a ClientHello lists: every one a configuration can have.
const MAX_GROUPS: usize = SupportedGroup::ALL.len();
const _: () = assert!(shangmi::GROUPS.len() <= MAX_GROUPS);

/// The largest `record_size_limit`: "TLS 1.3 uses a limit of 2^14+1 octets" (RFC 8449
/// Section 4).
pub const MAX_RECORD_SIZE_LIMIT: u16 = (MAX_FRAGMENT_LEN + 1) as u16;

/// The least [`ConnectionBuffers::incoming`] may be for a client: the record of the
/// longest ServerHello it can be sent, one with a session id and the longest key share.
/// The ServerHello is not protected, and "Unprotected messages are not subject to this
/// limit" (RFC 8449 Section 4), the `record_size_limit`.
pub const MIN_INCOMING_LEN: usize = HEADER_LEN + MAX_SERVER_HELLO_LEN;

/// The least [`ConnectionBuffers::outgoing`] may be for a client: the room a connection
/// keeps. It has to hold the ClientHello's record as well.
pub const MIN_OUTGOING_LEN: usize = 2 * OUTGOING_RESERVE;

/// What a client offers and what it accepts. A configuration is checked as it is built,
/// and one serves any number of connections; on which threads is said on
/// [`Clock`].
#[derive(Clone, Copy)]
pub struct ClientConfig<'a> {
    server_name: ServerName<'a>,
    verifier: &'a dyn ServerCertificateVerifier,
    cipher_suites: &'a [CipherSuite],
    supported_groups: &'a [SupportedGroup],
    key_shares: &'a [SupportedGroup],
    signature_schemes: &'a [SignatureScheme],
    alpn_protocols: &'a [&'a [u8]],
    record_size_limit: Option<u16>,
    compatibility_mode: bool,
    credential: Option<Credential<'a>>,
    resumption: Option<&'a dyn Clock>,
    device: Option<&'a dyn HandshakeDevice>,
    post_handshake_auth: bool,
    server_certificates_kept: bool,
    profile: Profile,
}

impl core::fmt::Debug for ClientConfig<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server_name", &self.server_name)
            .field("cipher_suites", &self.cipher_suites)
            .field("supported_groups", &self.supported_groups)
            .field("key_shares", &self.key_shares)
            .field("signature_schemes", &self.signature_schemes)
            .field("alpn_protocols", &self.alpn_protocols)
            .field("record_size_limit", &self.record_size_limit)
            .field("compatibility_mode", &self.compatibility_mode)
            .field("credential", &self.credential)
            .field("resumption", &self.resumption.is_some())
            .field("device", &self.device.is_some())
            .field("post_handshake_auth", &self.post_handshake_auth)
            .field("server_certificates_kept", &self.server_certificates_kept)
            .finish_non_exhaustive()
    }
}

fn distinct<T: PartialEq>(list: &[T]) -> bool {
    list.iter().enumerate().all(|(i, item)| !list[..i].contains(item))
}

impl<'a> ClientConfig<'a> {
    /// A configuration for connections to `server_name`, a DNS name or an IP address in
    /// text form, whose certificates `verifier` decides on. The name is what the
    /// certificate must be for. A DNS name is sent in the `server_name` extension, as "a
    /// byte string using ASCII encoding without a trailing dot"; an address is not:
    /// "Literal IPv4 and IPv6 addresses are not permitted in "HostName"" (RFC 6066
    /// Section 3).
    ///
    /// It offers the three cipher suites, the groups of
    /// [`DEFAULT_SUPPORTED_GROUPS`](crate::group::DEFAULT_SUPPORTED_GROUPS) with key shares
    /// for [`DEFAULT_KEY_SHARES`](crate::group::DEFAULT_KEY_SHARES), the
    /// verifier's signature schemes
    /// ([`supported_schemes`](ServerCertificateVerifier::supported_schemes)), no
    /// application protocol, and a `record_size_limit` of [`MAX_RECORD_SIZE_LIMIT`], in
    /// the middlebox [compatibility mode](Self::with_compatibility_mode), without
    /// [resumption](Self::with_resumption).
    ///
    /// [`PKIXServerVerifier`](crate::verify::PKIXServerVerifier)'s schemes have ML-DSA's
    /// first, and a server that answers with an ML-DSA chain sends tens of kilobytes:
    /// [`ConnectionBuffers::handshake`] wants
    /// [`RECOMMENDED_HANDSHAKE_LEN`](crate::connection::RECOMMENDED_HANDSHAKE_LEN) for
    /// it. A client with less to give offers schemes without them, through
    /// [`with_signature_schemes`](Self::with_signature_schemes), or its handshake with a
    /// server that has both kinds of credential fails for want of room.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] if `server_name` is neither a DNS name nor an address,
    /// or the verifier's schemes are not a list to offer, as
    /// [`with_signature_schemes`](Self::with_signature_schemes) has it.
    pub fn new(
        server_name: &'a str,
        verifier: &'a dyn ServerCertificateVerifier,
    ) -> Result<Self, TLSError> {
        Self::of_profile(Profile::Standard, server_name, verifier)
    }

    /// A configuration of RFC 8998's profile ([`shangmi`]) for connections to
    /// `server_name`, as [`new`](Self::new) but for what it offers: the two suites of
    /// [`shangmi::CIPHER_SUITES`], `curveSM2` as its one group and key share, and
    /// `sm2sig_sm3` as its one signature scheme, which are what a ClientHello of the
    /// profile is to have (RFC 8998 Section 3.3.1.1). It offers nothing else and can be
    /// given nothing else, and a server that selects none of it ends the handshake.
    ///
    /// The server's certificate is to have an SM2 key and an SM2 signature
    /// ([`shangmi::check_certificate`]), whatever `verifier` would accept.
    ///
    /// # Errors
    /// As [`new`](Self::new), and [`TLSError::InvalidInput`] if `sm2sig_sm3` is not a
    /// scheme the verifier serves.
    pub fn shangmi(
        server_name: &'a str,
        verifier: &'a dyn ServerCertificateVerifier,
    ) -> Result<Self, TLSError> {
        Self::of_profile(Profile::ShangMi, server_name, verifier)
    }

    fn of_profile(
        profile: Profile,
        server_name: &'a str,
        verifier: &'a dyn ServerCertificateVerifier,
    ) -> Result<Self, TLSError> {
        let server_name = ServerName::new(server_name)
            .map_err(|_| TLSError::InvalidInput("the server name is not a name"))?;
        let served = verifier.supported_schemes();
        if !schemes_to_offer(served) {
            return Err(TLSError::InvalidInput("the verifier's schemes are not ones to offer"));
        }
        // The profile is the configuration's: of what the verifier serves it offers the
        // one scheme of RFC 8998 Section 3.3.1.1.
        let signature_schemes: &[SignatureScheme] = match profile {
            Profile::Standard => served,
            Profile::ShangMi if served.contains(&SignatureScheme::SM2SIG_SM3) => {
                &shangmi::SIGNATURE_SCHEMES
            }
            Profile::ShangMi => {
                return Err(TLSError::InvalidInput("the verifier does not serve sm2sig_sm3"));
            }
        };
        Ok(ClientConfig {
            server_name,
            verifier,
            cipher_suites: profile.suites(),
            supported_groups: profile.groups(),
            key_shares: profile.key_shares(),
            signature_schemes,
            alpn_protocols: &[],
            record_size_limit: Some(MAX_RECORD_SIZE_LIMIT),
            compatibility_mode: true,
            credential: None,
            resumption: None,
            device: None,
            post_handshake_auth: false,
            server_certificates_kept: false,
            profile,
        })
    }

    /// Authenticates with `credential` to a server that asks for a certificate in the
    /// handshake and lists a signature scheme its key signs under, whatever certificate
    /// authorities the request names. To any other server that asks, and without a
    /// credential, an empty Certificate is sent, which the server may take or refuse.
    ///
    /// The certificates are sent as they are. "All certificates provided by the sender
    /// MUST be signed by a signature algorithm advertised by the peer, if it is able to
    /// provide such a chain" (Section 4.5.1.2), which is the caller's to see to for the
    /// servers it connects to: the request's `signature_algorithms` are matched against
    /// the key's CertificateVerify alone, its `signature_algorithms_cert` is not read,
    /// and none of the OIDs of its `oid_filters` is recognized.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] if the credential has no certificate, a first
    /// certificate that does not decode or is not for its key's algorithm, a key that
    /// signs under no scheme of a CertificateVerify, or one whose signatures are over
    /// [`MAX_SIGNATURE_LEN`](crate::verify::MAX_SIGNATURE_LEN). For a configuration of
    /// RFC 8998's profile, also if the certificate is not one of the profile
    /// ([`shangmi::check_certificate`]). An SM2 key, in any configuration, is to be
    /// given through [`shangmi::private_key_handle`], which is not checked here: see the
    /// Security Considerations of [`shangmi`].
    ///
    /// Not an error here: an ECDSA key signs with the RNG the connection's `process` is
    /// given, which must offer at least the security strength of the key's curve (192 bits
    /// for P-384, 256 for P-521), or the handshake fails with [`TLSError::Signing`] where the
    /// CertificateVerify would be made.
    /// [`check_credential_key`](crate::verify::check_credential_key) under the same RNG tells.
    pub fn with_credential(mut self, credential: Credential<'a>) -> Result<Self, TLSError> {
        check_credential(&credential)?;
        let schemes: &[SignatureScheme] = match self.profile {
            Profile::Standard => &DEFAULT_SIGNATURE_SCHEMES,
            Profile::ShangMi => &shangmi::SIGNATURE_SCHEMES,
        };
        if self.profile == Profile::ShangMi {
            shangmi::check_own_certificate(&credential)?;
        }
        if !schemes.iter().any(|scheme| signs_under(&credential, *scheme)) {
            return Err(TLSError::InvalidInput("the credential's key signs under no scheme"));
        }
        self.credential = Some(credential);
        Ok(self)
    }

    /// The least lengths of the buffers of a connection of this configuration to a server
    /// whose Certificate and CertificateVerify take `peer_authentication_len` of the
    /// handshake buffer: [`peer_authentication_len`](crate::connection::peer_authentication_len),
    /// [`RECOMMENDED_HANDSHAKE_LEN`](crate::connection::RECOMMENDED_HANDSHAKE_LEN) for any
    /// server. A connection is made with less: with buffers that hold its ClientHello and
    /// its flight, and a handshake they are too short for ends when it comes to that.
    ///
    /// They hold the [ClientHello](Self::client_hello_len) of a connection that offers no
    /// session, a HelloRetryRequest without a cookie and the ClientHello that answers it
    /// with a key share of any group of the configuration, the server's two messages,
    /// the client's [flight](Self::flight_len), and before it the server's certificates
    /// if they are [kept](Self::with_server_certificates_kept). What comes after the
    /// handshake has no room in them: the tickets that wait to be taken, and a
    /// [request for the client's certificate](Self::with_post_handshake_auth) with its
    /// answer. Nor has a session's ticket in a ClientHello, or a cookie, which is held
    /// twice. [`BufferLens`] has what else is left to the caller.
    pub fn min_buffer_lens(&self, peer_authentication_len: usize) -> BufferLens {
        let least = self.least_buffer_lens();
        let hello = self.client_hello_len();
        // The second ClientHello has one key share, of the group the server names, and
        // is written after the HelloRetryRequest it answers.
        let longest = self.supported_groups.iter().map(|g| g.client_share_len()).max();
        let retried =
            MAX_SERVER_HELLO_LEN + self.hello_len(2 + 2 + longest.unwrap_or(0)).max(hello);
        let held = if self.server_certificates_kept {
            self.flight_len() + peer_authentication_len
        } else {
            self.flight_len().max(peer_authentication_len)
        };
        BufferLens { handshake: held.max(retried), ..least }
    }

    /// The lengths a connection is not made with buffers shorter than: for a record of
    /// the configuration's limit, for the ClientHello of a connection that offers no
    /// session, and for the client's flight.
    fn least_buffer_lens(&self) -> BufferLens {
        let protected =
            self.record_size_limit.map_or(0, |limit| HEADER_LEN + usize::from(limit) + TAG_LEN);
        let hello = self.client_hello_len();
        BufferLens {
            incoming: MIN_INCOMING_LEN.max(protected),
            outgoing: MIN_OUTGOING_LEN.max(HEADER_LEN + hello),
            handshake: self.flight_len().max(hello),
        }
    }

    /// The length of the ClientHello of a connection that offers no session: the message,
    /// which is written in [`ConnectionBuffers::handshake`] and goes from
    /// [`ConnectionBuffers::outgoing`] in one record, five octets longer. One that
    /// [offers a session](ClientConnection::new_resuming) is longer by its ticket and
    /// some 60 octets. It is the length under an RNG as strong as every group of the
    /// configuration needs: under a weaker one the groups it is too weak for go
    /// unoffered, as those a [device](Self::with_handshake_device) does not serve do, and
    /// the key share may be another group's.
    pub fn client_hello_len(&self) -> usize {
        // A configuration with no key shares sends one for its first group.
        let first = self.supported_groups.first().copied();
        let sent = if self.key_shares.is_empty() { first.as_slice() } else { self.key_shares };
        // `KeyShareEntry` is a `NamedGroup group` and an `opaque key_exchange<1..2^16-1>`
        // (Section 4.3.8).
        self.hello_len(sent.iter().map(|group| 2 + 2 + group.client_share_len()).sum())
    }

    /// The length of a ClientHello without a session or a cookie whose `client_shares`
    /// are `shares` octets.
    fn hello_len(&self, shares: usize) -> usize {
        // `ProtocolVersion legacy_version`, `Random random`, `opaque
        // legacy_session_id<0..32>`, `CipherSuite cipher_suites<2..2^16-2>`, `opaque
        // legacy_compression_methods<1..2^8-1>` of one method and `Extension
        // extensions<8..2^16-1>` (Section 4.2.2), each extension its type, its length and
        // its data.
        let session_id = if self.compatibility_mode { SESSION_ID_LEN } else { 0 };
        let fixed = 2 + RANDOM_LEN + (1 + session_id) + (2 + 2 * self.cipher_suites.len()) + 2 + 2;
        // `ServerName server_name_list<1..2^16-1>` of a `NameType` and a `HostName
        // host_name<1..2^16-1>` (RFC 6066 Section 3).
        let server_name = self.host_name().map_or(0, |name| 4 + 2 + 1 + 2 + name.len());
        let supported_versions = 4 + 1 + 2;
        let supported_groups = 4 + 2 + 2 * self.supported_groups.len();
        // `KeyShareEntry client_shares<0..2^16-1>`.
        let key_share = 4 + 2 + shares;
        let signature_algorithms = 4 + 2 + 2 * self.signature_schemes.len();
        // `ProtocolName protocol_name_list<2..2^16-1>` of `opaque ProtocolName<1..2^8-1>`
        // (RFC 7301 Section 3.1).
        let names: usize = self.alpn_protocols.iter().map(|name| 1 + name.len()).sum();
        let alpn = if names == 0 { 0 } else { 4 + 2 + names };
        let record_size_limit = if self.record_size_limit.is_some() { 4 + 2 } else { 0 };
        let psk_modes = if self.resumption.is_some() { 4 + 1 + 1 } else { 0 };
        let post_handshake_auth = if self.post_handshake_auth { 4 } else { 0 };
        handshake::HEADER_LEN
            + fixed
            + server_name
            + supported_versions
            + supported_groups
            + key_share
            + signature_algorithms
            + alpn
            + record_size_limit
            + psk_modes
            + post_handshake_auth
    }

    /// A length of [`ConnectionBuffers::handshake`] that holds the client's Certificate,
    /// CertificateVerify and Finished, which are written there before they are
    /// protected. The buffer has to be this long, and long enough for what of the server's
    /// is held at once: its Certificate and CertificateVerify
    /// ([`peer_authentication_len`](crate::connection::peer_authentication_len)), and
    /// nothing else of the records they come in.
    /// [`min_buffer_lens`](Self::min_buffer_lens) puts the two together.
    pub fn flight_len(&self) -> usize {
        let entries: usize = self
            .credential
            .iter()
            .flat_map(|credential| credential.iter_der())
            .map(|der| 3 + der.len() + 2)
            .sum();
        let certificate = handshake::HEADER_LEN + 1 + 3 + entries;
        let certificate_verify = match self.credential {
            Some(credential) => {
                handshake::HEADER_LEN + 2 + 2 + credential.key().max_signature_len()
            }
            None => 0,
        };
        certificate + certificate_verify + handshake::HEADER_LEN + MAX_HASH_LEN
    }

    /// Offers `suites`, in the caller's order of preference.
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
            return Err(TLSError::InvalidInput("the cipher suites are not ones to offer"));
        }
        self.cipher_suites = suites;
        Ok(self)
    }

    /// Offers `supported` in `supported_groups`, in the caller's order of preference, and
    /// sends a key share for each of `key_shares`. A group whose RNG strength
    /// ([`SupportedGroup::rng_strength`]) a connection's RNG does not have is left out of
    /// both for that connection; if that leaves no key share, one is sent for the first
    /// group that is left.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for an empty list of groups, a group twice in either
    /// list, a key share for a group not among `supported`, more key shares than
    /// [`MAX_KEY_SHARES`], or `curveSM2` in any configuration but one made by
    /// [`shangmi`](Self::shangmi), which has no other group and always its key share.
    pub fn with_groups(
        mut self,
        supported: &'a [SupportedGroup],
        key_shares: &'a [SupportedGroup],
    ) -> Result<Self, TLSError> {
        if supported.is_empty()
            || !distinct(supported)
            || !distinct(key_shares)
            || key_shares.len() > MAX_KEY_SHARES
            || !key_shares.iter().all(|group| supported.contains(group))
            || !supported.iter().all(|group| self.profile.has_group(*group))
            // RFC 8998 Section 3.3.1.1 has a ClientHello carry a key share for curveSM2.
            || (self.profile == Profile::ShangMi && key_shares.is_empty())
        {
            return Err(TLSError::InvalidInput("the groups are not ones to offer"));
        }
        self.supported_groups = supported;
        self.key_shares = key_shares;
        Ok(self)
    }

    /// Offers `schemes` in `signature_algorithms`, in the caller's order of preference:
    /// what the server may sign its CertificateVerify and its certificates under. The
    /// RSASSA-PKCS1-v1_5 and SHA-1 schemes are for certificates alone, and are refused in
    /// a CertificateVerify whether or not they are offered.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for an empty list, a scheme twice, a code point that is
    /// none of [`SignatureScheme`]'s constants, a list with no scheme for a
    /// CertificateVerify, a SHA-1 scheme before another scheme, a scheme the verifier does
    /// not serve, or any but `sm2sig_sm3` in a configuration made by
    /// [`shangmi`](Self::shangmi).
    pub fn with_signature_schemes(
        mut self,
        schemes: &'a [SignatureScheme],
    ) -> Result<Self, TLSError> {
        let served = self.verifier.supported_schemes();
        if !schemes_to_offer(schemes)
            || !schemes.iter().all(|scheme| self.profile.has_scheme(*scheme))
            || !schemes.iter().all(|scheme| served.contains(scheme))
        {
            return Err(TLSError::InvalidInput("the signature schemes are not ones to offer"));
        }
        self.signature_schemes = schemes;
        Ok(self)
    }

    /// Offers `protocols` in `application_layer_protocol_negotiation` (RFC 7301), in the
    /// caller's order of preference; none for no extension.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for a name that is empty or over 255 octets, or twice.
    pub fn with_alpn_protocols(mut self, protocols: &'a [&'a [u8]]) -> Result<Self, TLSError> {
        if !distinct(protocols) || !protocols.iter().all(|name| (1..=255).contains(&name.len())) {
            return Err(TLSError::InvalidInput("the protocol names are not ones to offer"));
        }
        self.alpn_protocols = protocols;
        Ok(self)
    }

    /// Tells the server the longest record plaintext to send, content type and padding
    /// included (RFC 8449), or with `None` nothing: a server may then send records of
    /// 2^14 + 1, and one longer than a connection's [`ConnectionBuffers::incoming`] ends
    /// it. With a limit, the buffer has to hold a record of it.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for a limit under 64 or over
    /// [`MAX_RECORD_SIZE_LIMIT`].
    pub fn with_record_size_limit(mut self, limit: Option<u16>) -> Result<Self, TLSError> {
        if limit.is_some_and(|limit| !(64..=MAX_RECORD_SIZE_LIMIT).contains(&limit)) {
            return Err(TLSError::InvalidInput("the record size limit is not one to offer"));
        }
        self.record_size_limit = limit;
        Ok(self)
    }

    /// Turns the middlebox compatibility mode of RFC 9846 Appendix E.4 on or off: it is on
    /// unless turned off. With it the handshake looks more like a TLS 1.2 resumption to
    /// what is on the path, which "improves the chance of successfully connecting through
    /// middleboxes": "The client always provides a non-empty session ID in the
    /// ClientHello", 32 octets drawn from the connection's RNG, and "sends a dummy
    /// change_cipher_spec record ... immediately before its second flight". Without it
    /// the session id is empty, as Section 4.2.2 has it. Either way a server's
    /// `change_cipher_spec` is dropped.
    pub const fn with_compatibility_mode(mut self, on: bool) -> Self {
        self.compatibility_mode = on;
        self
    }

    /// Keeps and resumes sessions, which a configuration does not do without this. With
    /// it the tickets a server sends are kept for
    /// [`session_out`](ClientConnection::session_out), every ClientHello says that a
    /// pre-shared key goes with a key exchange (`psk_key_exchange_modes` of `psk_dhe_ke`
    /// alone, Section 4.3.9), and [`new_resuming`](ClientConnection::new_resuming) offers
    /// a session. `clock` is read when the server's certificate has been verified, when a
    /// ticket comes and when a session is offered: a session's age is by those times.
    pub const fn with_resumption(mut self, clock: &'a dyn Clock) -> Self {
        self.resumption = Some(clock);
        self
    }

    /// Whether the ClientHello says that the client "is willing to perform post-handshake
    /// authentication" (`post_handshake_auth`, Section 4.3.6), which a configuration does
    /// not say without this. With it a CertificateRequest that comes after the handshake
    /// is answered as one in the handshake is, with the
    /// [credential](Self::with_credential) or with no certificate, and as often as the
    /// server asks, until the client has [closed](Endpoint::close) its side;
    /// without it such a request ends the connection.
    ///
    /// The answer is written in [`ConnectionBuffers::handshake`] after the request and
    /// the tickets that are waiting to be taken, and a buffer that does not hold them
    /// together ends the connection.
    ///
    /// # 🚨 Security Considerations 🚨
    /// The credential's key signs whenever the server asks, without the application
    /// being told, and the server learns the certificate at a time of its choosing. A
    /// client "cannot be sure whether the server afterwards considers the client to be
    /// authenticated or not" (Appendix F.1.2): nothing reports that the answer was taken.
    pub const fn with_post_handshake_auth(mut self, on: bool) -> Self {
        self.post_handshake_auth = on;
        self
    }

    /// Whether a connection keeps the Certificate message its server authenticated with,
    /// for [`peer_certificates`](ClientConnection::peer_certificates) and
    /// [`peer_end_entity`](ClientConnection::peer_end_entity), which a configuration does
    /// not do without this. The message stays in [`ConnectionBuffers::handshake`] for as
    /// long as the connection lasts, before the client's own flight and the tickets that
    /// are waiting to be taken, so the buffer has to hold them together:
    /// [`min_buffer_lens`](Self::min_buffer_lens) allows for the flight, and a ticket
    /// there is not the room for is passed over.
    pub const fn with_server_certificates_kept(mut self, on: bool) -> Self {
        self.server_certificates_kept = on;
        self
    }

    /// Has `device` do the key exchange and the key schedule of every connection of the
    /// configuration, down to the traffic secrets: see [`device`](crate::device). A group
    /// the device does not serve is left out of a connection's offer.
    ///
    /// # Errors
    /// [`TLSError::InvalidInput`] for a configuration [with
    /// resumption](Self::with_resumption), which a connection of one made in the other
    /// order is refused with, or if the device serves none of the configuration's groups.
    pub fn with_handshake_device(
        mut self,
        device: &'a dyn HandshakeDevice,
    ) -> Result<Self, TLSError> {
        if self.resumption.is_some() {
            return Err(DEVICE_WITH_RESUMPTION);
        }
        if !self.supported_groups.iter().any(|group| device.serves(*group)) {
            return Err(TLSError::InvalidInput("the device serves no group of the configuration"));
        }
        self.device = Some(device);
        Ok(self)
    }

    /// The name sent in `server_name`: a DNS name, without a final dot.
    fn host_name(&self) -> Option<&'a str> {
        match self.server_name {
            ServerName::DNS(name) => Some(name.as_str()),
            ServerName::IP(_) => None,
        }
    }
}

/// Where the handshake is (Appendix A.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// WAIT_SH.
    WaitServerHello,
    /// WAIT_EE.
    WaitEncryptedExtensions,
    /// WAIT_CERT_CR, and WAIT_CERT once a CertificateRequest has come.
    WaitCertificate { requested: bool },
    /// WAIT_CV.
    WaitCertificateVerify { requested: bool },
    /// WAIT_FINISHED.
    WaitFinished { requested: bool },
    /// The server's Finished has been checked, and the client's flight is going.
    SendFlight { requested: bool },
    /// CONNECTED.
    Connected,
}

/// The handshake's own state.
struct Handshake<'c> {
    config: &'c ClientConfig<'c>,
    state: State,
    transcript: Transcript,
    shares: [Option<AnyClientKeyShare>; MAX_KEY_SHARES],
    /// The key shares and the secrets a device holds, in place of `shares`.
    device: Option<Held<'c>>,
    /// The groups offered, the RNG's strength allowing.
    groups: [Option<SupportedGroup>; MAX_GROUPS],
    group: Option<SupportedGroup>,
    alpn: Option<usize>,
    /// The `legacy_session_id` sent, in the compatibility mode.
    session_id: [u8; SESSION_ID_LEN],
    /// The ClientHello's `random`, which a second one repeats.
    random: [u8; RANDOM_LEN],
    /// What a HelloRetryRequest settled, once one has come.
    retry: Option<Retry>,
    /// The scheme to authenticate under, for a CertificateRequest the credential answers,
    /// as its code point, and 0 for none: an `Option` of it is written `None` with whatever
    /// a register held for its payload, which a record's MAC may have left there.
    own_scheme: u16,
    /// The length of a CertificateRequest that came after the handshake and is being
    /// answered.
    request: Option<usize>,
    /// The session the ClientHello last written offers, until the ServerHello.
    offer: Option<Offer<'c>>,
    /// The ServerHello selected the session's pre-shared key, and the keys are under it.
    resumed: bool,
    /// When the server was authenticated by its certificate, in milliseconds, with
    /// resumption: on this connection, when its Finished was verified, or on the one
    /// the session resumed came from.
    authenticated_at: Option<u64>,
    /// The server's Certificate message is the first of those kept.
    server_certificate: bool,
}

const DEVICE_WITH_RESUMPTION: TLSError =
    TLSError::InvalidInput("a configuration with a handshake device has no resumption");

/// A session being offered.
struct Offer<'c> {
    session: ClientSession<'c>,
    psk: AnyPSK,
    /// The `obfuscated_ticket_age` of the ClientHello it goes in.
    age: u32,
}

/// What a HelloRetryRequest fixes for the ServerHello that follows it.
#[derive(Clone, Copy, Debug)]
struct Retry {
    suite: CipherSuite,
    /// The `selected_group`, if it named one.
    group: Option<SupportedGroup>,
}

/// "a client not offering a pre-TLS 1.3 session MUST generate a new 32-byte value"
/// (Section 4.2.2).
const SESSION_ID_LEN: usize = 32;

impl<'c> Handshake<'c> {
    /// Draws what the first ClientHello is made of: the groups the RNG's strength allows,
    /// the random, the session id of the compatibility mode and the key shares.
    fn offer(&mut self, rng: &mut dyn RNG) -> Result<(), TLSError> {
        let config = self.config;
        let strength = rng.security_strength();
        let mut count = 0;
        for group in config.supported_groups {
            // A group whose key generation the RNG is too weak for cannot be completed,
            // nor one the device that is to generate the key does not serve.
            let served = match &self.device {
                Some(device) => device.serves(*group),
                None => group.rng_strength() <= strength,
            };
            if served {
                self.groups[count] = Some(*group);
                count += 1;
            }
        }
        let first = self.groups[0].ok_or(TLSError::KeyExchange(
            "the RNG is weaker than every group configured, or the device serves none",
        ))?;

        rng.next_bytes_out(&mut self.random)
            .ok()
            .filter(|n| *n == RANDOM_LEN)
            .ok_or(TLSError::KeyExchange("the RNG failed"))?;

        // "This value need not be random but SHOULD be unpredictable" (Section 4.2.2).
        if config.compatibility_mode {
            rng.next_bytes_out(&mut self.session_id)
                .ok()
                .filter(|n| *n == SESSION_ID_LEN)
                .ok_or(TLSError::KeyExchange("the RNG failed"))?;
        }

        let groups = self.groups;
        let offered = |group: &SupportedGroup| groups.contains(&Some(*group));
        let mut wanted = config.key_shares.iter().copied().filter(offered);
        // Each share is generated in its slot: a key is kilobytes for some groups.
        for (i, share) in self.shares.iter_mut().enumerate() {
            let group = match wanted.next() {
                Some(group) => group,
                None if i == 0 => first,
                None => break,
            };
            match &mut self.device {
                Some(device) => device.generate_key(i, group)?,
                None => AnyClientKeyShare::generate_out(group, rng, share)?,
            }
        }
        Ok(())
    }

    /// Decides whether the session is offered in the ClientHello about to be written, the
    /// second if `retry` is the hash of a HelloRetryRequest's suite, and its age there. A
    /// session is offered to the server it was made with, while it lives, if a suite of
    /// its hash can be selected: "Any ticket MUST only be resumed with a cipher suite
    /// that has the same KDF hash algorithm as that used to establish the original
    /// connection" (Section 4.7.1), and a second ClientHello updates "the
    /// "pre_shared_key" extension if present by recomputing the "obfuscated_ticket_age"
    /// and binder values" (Section 4.2.2), in which "the client SHOULD NOT offer any
    /// pre-shared keys associated with a hash other than that of the selected cipher
    /// suite" (Section 4.2.4).
    fn settle_offer(&mut self, retry: Option<SuiteHash>) {
        let config = self.config;
        let age = self.offer.as_ref().and_then(|offer| {
            let hash = offer.session.hash();
            let selectable = match retry {
                Some(retry) => retry == hash,
                None => config.cipher_suites.iter().any(|suite| suite_hash(*suite) == Some(hash)),
            };
            if !selectable || !offer.session.is_with(&config.server_name) {
                return None;
            }
            offer.session.obfuscated_age(config.resumption?.unix_millis())
        });
        match (&mut self.offer, age) {
            (Some(offer), Some(age)) => offer.age = age,
            _ => forget(&mut self.offer),
        }
    }

    /// The scheme to authenticate under, if there is one.
    fn own_scheme(&self) -> Option<SignatureScheme> {
        (self.own_scheme != 0).then_some(SignatureScheme(self.own_scheme))
    }

    /// Drops every key share, each where it is.
    fn drop_shares(&mut self) {
        for share in &mut self.shares {
            AnyClientKeyShare::forget(share);
        }
        if let Some(device) = &mut self.device {
            device.drop_keys();
        }
    }

    /// Whether a key share was made for `group`.
    fn has_share_for(&self, group: SupportedGroup) -> bool {
        match &self.device {
            Some(device) => device.has_key_for(group),
            None => self.shares.iter().flatten().any(|share| share.group() == group),
        }
    }

    /// The `legacy_session_id` sent.
    fn session_id(&self) -> &[u8] {
        if self.config.compatibility_mode { &self.session_id } else { &[] }
    }

    /// Writes a ClientHello of what was drawn into `out` and returns its length: the
    /// first, or with the `cookie` of a HelloRetryRequest the second, which is "the same
    /// ClientHello without modification" but for its key shares and the cookie (Section
    /// 4.2.2), and for the session's binder, which is over the ClientHello it is in and
    /// what the transcript holds before it.
    fn client_hello_out(&self, cookie: Option<&[u8]>, out: &mut [u8]) -> Result<usize, TLSError> {
        let config = self.config;
        // Each share is encoded where it is sent from.
        let (shares, device) = (&self.shares, self.device.as_ref());
        let entries = shares.iter().enumerate().filter_map(|(i, share)| {
            let group = match device {
                Some(device) => device.key_group(i)?,
                None => share.as_ref()?.group(),
            };
            let write = move |out: &mut [u8]| match (device, share) {
                (Some(device), _) => device.share_out(i, out),
                (None, Some(share)) => share.share_out(out),
                (None, None) => Err(NO_KEYS),
            };
            Some((group.named_group(), group.client_share_len(), write))
        });
        let mut writer = Writer::new(&mut *out);
        let suites = config.cipher_suites.iter().copied();
        ClientHello::write(&mut writer, &self.random, self.session_id(), suites, |e| {
            if let Some(name) = config.host_name() {
                e.server_name(name.as_bytes())?;
            }
            e.supported_versions([ProtocolVersion::TLS_1_3])?;
            e.supported_groups(self.groups.iter().flatten().map(|group| group.named_group()))?;
            e.key_shares_with(entries)?;
            // "When sending the new ClientHello, the client MUST copy the contents of the
            // extension received in the HelloRetryRequest into a "cookie" extension in
            // the new ClientHello" (Section 4.3.2).
            if let Some(cookie) = cookie {
                e.cookie(cookie)?;
            }
            e.signature_algorithms(config.signature_schemes.iter().copied())?;
            if !config.alpn_protocols.is_empty() {
                e.alpn_protocols(config.alpn_protocols.iter().copied())?;
            }
            if let Some(limit) = config.record_size_limit {
                e.record_size_limit(limit)?;
            }
            // "A client MUST provide a "psk_key_exchange_modes" extension if it offers a
            // "pre_shared_key" extension" (Section 4.3.9), and without one a server sends
            // no tickets: "servers MUST NOT select a key exchange mode that is not listed
            // by the client".
            if config.resumption.is_some() {
                e.psk_key_exchange_modes([PskKeyExchangeMode::PSK_DHE_KE])?;
            }
            if config.post_handshake_auth {
                e.post_handshake_auth()?;
            }
            // The last extension, with a binder of the length the session's will have.
            if let Some(offer) = &self.offer {
                let identity = PskIdentity {
                    identity: offer.session.ticket(),
                    obfuscated_ticket_age: offer.age,
                };
                e.pre_shared_key([identity], [&[0u8; MAX_HASH_LEN][..offer.session.hash().len()]])?;
            }
            Ok(())
        })?;
        let len = writer.len();
        if let Some(offer) = &self.offer {
            // "Each entry in the binders list is computed as an HMAC over a transcript
            // hash containing a partial ClientHello up to and including the
            // PreSharedKeyExtension.identities field" (Section 4.3.11.2), which is all of
            // it but the binders: their length, and the one binder with its own. After a
            // HelloRetryRequest the transcript before it is the first ClientHello's
            // `message_hash` and the HelloRetryRequest.
            let hash = offer.session.hash();
            let (truncated, binders) =
                out.get_mut(..len).ok_or(NO_KEYS)?.split_at_mut(len - (2 + 1 + hash.len()));
            let mut digest = [0u8; MAX_HASH_LEN];
            let n = self
                .transcript
                .hash_with_out(hash, truncated, &mut digest)
                .ok_or(TLSError::KeySchedule("the pre-shared key's hash is not kept"))?;
            let mut binder = [0u8; MAX_HASH_LEN];
            let n = offer.psk.binder_out(&digest[..n], &mut binder)?;
            binders[3..].copy_from_slice(&binder[..n]);
        }
        Ok(len)
    }

    /// The checks Sections 4.2.3 and 4.2.4 ask of a ServerHello and of a
    /// HelloRetryRequest alike: the version, the session id and the cipher suite.
    fn check_hello(&self, hello: &ServerHello<'_>) -> Result<(), TLSError> {
        match hello.selected_version() {
            Some(ProtocolVersion::TLS_1_3) => {}
            // "If the "supported_versions" extension in the ServerHello contains a version
            // not offered by the client or contains a version prior to TLS 1.3, the client
            // MUST abort the handshake with an "illegal_parameter" alert" (Section 4.3.1).
            // It is also the one answer to a version that changed after a
            // HelloRetryRequest: "The value of selected_version in the HelloRetryRequest
            // "supported_versions" extension MUST be retained in the ServerHello, and a
            // client MUST abort the handshake with an "illegal_parameter" alert if the
            // value changes" (Section 4.2.4).
            Some(_) => return Err(TLSError::IllegalParameter("a version that was not offered")),
            // "The server's extensions MUST contain "supported_versions"" (Section 4.2.4).
            None if hello.is_hello_retry_request() => {
                return Err(TLSError::MissingExtension("supported_versions"));
            }
            // "TLS 1.3 clients receiving a ServerHello indicating TLS 1.2 or below MUST
            // check that the last 8 bytes are not equal to either of these values ... If a
            // match is found, the client MUST abort the handshake with an
            // "illegal_parameter" alert" (Section 4.2.3). Without one it is a server of an
            // earlier version, which this client does not speak.
            None if hello.downgrade().is_some() => {
                return Err(TLSError::IllegalParameter("a downgrade from TLS 1.3"));
            }
            None => return Err(TLSError::ProtocolVersion("the server did not select TLS 1.3")),
        }
        // The legacy_version selects nothing, "clients MUST ignore the
        // ServerHello.legacy_version value and MUST use only the "supported_versions"
        // extension to determine the selected version" (Section 4.3.1), and it is held to
        // its one value: "A client which receives a TLS 1.3 Server Hello with a
        // legacy_version value not equal to 0x0303 MUST abort the handshake with a
        // "protocol_version" alert" (Section 4.2.3).
        if hello.legacy_version != ProtocolVersion::TLS_1_2 {
            return Err(TLSError::ProtocolVersion("a ServerHello's legacy_version is not 0x0303"));
        }
        // "A client which receives a legacy_session_id_echo field that does not match what
        // it sent in the ClientHello MUST abort the handshake with an "illegal_parameter"
        // alert".
        if hello.legacy_session_id_echo != self.session_id() {
            return Err(TLSError::IllegalParameter("a session id that was not sent"));
        }
        // "A client which receives a cipher suite that was not offered MUST abort the
        // handshake with an "illegal_parameter" alert."
        if !self.config.cipher_suites.contains(&hello.cipher_suite) {
            return Err(TLSError::IllegalParameter("a cipher suite that was not offered"));
        }
        Ok(())
    }

    /// The checks of a HelloRetryRequest (Section 4.2.4), and what it leaves for the
    /// second ClientHello and the ServerHello after it.
    fn hello_retry_request(
        &mut self,
        layer: &mut RecordLayer<'_>,
        hello: &ServerHello<'_>,
    ) -> Result<(), TLSError> {
        // "If a client receives a second HelloRetryRequest in the same connection (i.e.,
        // where the ClientHello was itself in response to a HelloRetryRequest), it MUST
        // abort the handshake with an "unexpected_message" alert."
        if self.retry.is_some() {
            return Err(TLSError::UnexpectedMessage("a second HelloRetryRequest"));
        }
        self.check_hello(hello)?;
        // "A HelloRetryRequest MUST NOT contain any extensions that were not first
        // offered by the client in its ClientHello, with the exception of optionally the
        // "cookie"" (Section 4.2.4), and an extension that was not asked for is answered
        // with `unsupported_extension` (Section 4.3).
        let asked =
            [ExtensionType::SUPPORTED_VERSIONS, ExtensionType::KEY_SHARE, ExtensionType::COOKIE];
        if hello.extensions.types().any(|extension| !asked.contains(&extension)) {
            return Err(TLSError::UnsupportedExtension(
                "a HelloRetryRequest extension not asked for",
            ));
        }
        let mut group = None;
        if hello.extensions.contains(ExtensionType::KEY_SHARE) {
            let selected = hello
                .extensions
                .selected_group()
                .ok_or(TLSError::Decode("a HelloRetryRequest's key_share"))?;
            // "the client MUST verify that (1) the selected_group field corresponds to a
            // group which was provided in the "supported_groups" extension in the
            // original ClientHello and (2) the selected_group field does not correspond
            // to a group which was provided in the "key_share" extension in the original
            // ClientHello. If either of these checks fails, then the client MUST abort
            // the handshake with an "illegal_parameter" alert" (Section 4.3.8).
            let offered = self
                .groups
                .iter()
                .flatten()
                .copied()
                .find(|group| group.named_group() == selected)
                .ok_or(TLSError::IllegalParameter("a group that was not offered"))?;
            if self.has_share_for(offered) {
                return Err(TLSError::IllegalParameter("a group a key share was sent for"));
            }
            group = Some(offered);
        }
        // "Clients MUST abort the handshake with an "illegal_parameter" alert if the
        // HelloRetryRequest would not result in any change in the ClientHello": what
        // changes one is a group to send a share for or a cookie to send back.
        if group.is_none() && !hello.extensions.contains(ExtensionType::COOKIE) {
            return Err(TLSError::IllegalParameter("a HelloRetryRequest that changes nothing"));
        }
        // "If not offering early data, the client sends a dummy change_cipher_spec record
        // ... immediately before its second flight. This may either be before its second
        // ClientHello or before its encrypted handshake flight" (Appendix E.4).
        if self.config.compatibility_mode {
            layer.queue_change_cipher_spec()?;
        }
        self.retry = Some(Retry { suite: hello.cipher_suite, group });
        Ok(())
    }

    /// The checks of a ServerHello (Section 4.2.3), and the key exchange's secret, into
    /// `shared_secret`: whether it is there, which it is not where a device holds it. The
    /// session offered stays if the server selected it, and goes if not.
    fn server_hello(
        &mut self,
        hello: &ServerHello<'_>,
        shared_secret: &mut SharedSecret,
    ) -> Result<bool, TLSError> {
        self.check_hello(hello)?;
        // "Upon receiving the ServerHello, clients MUST check that the cipher suite
        // supplied in the ServerHello is the same as that in the HelloRetryRequest and
        // otherwise abort the handshake with an "illegal_parameter" alert" (Section
        // 4.2.4).
        if self.retry.is_some_and(|retry| retry.suite != hello.cipher_suite) {
            return Err(TLSError::IllegalParameter(
                "a cipher suite that is not the HelloRetryRequest's",
            ));
        }
        // "Implementations MUST NOT send extension responses ... if the remote endpoint
        // did not send the corresponding extension requests ... Upon receiving such an
        // extension, an endpoint MUST abort the handshake with an "unsupported_extension"
        // alert" (Section 4.3). A pre_shared_key answers the one this ClientHello offered,
        // the second's if there were two.
        let offered = self.offer.is_some();
        let asked = |extension: ExtensionType| match extension {
            ExtensionType::SUPPORTED_VERSIONS | ExtensionType::KEY_SHARE => true,
            ExtensionType::PRE_SHARED_KEY => offered,
            _ => false,
        };
        if !hello.extensions.types().all(asked) {
            return Err(TLSError::UnsupportedExtension("a ServerHello extension not asked for"));
        }
        let share = hello.extensions.key_share();
        match hello.extensions.selected_identity() {
            // The server declined, or nothing was offered: the handshake is a full one,
            // whose server authenticates with a certificate.
            None => forget(&mut self.offer),
            // "Clients MUST verify that the server's selected_identity is within the
            // range supplied by the client, that the server selected a cipher suite
            // indicating a Hash associated with the PSK, and that a server "key_share"
            // extension is present if required by the ClientHello "psk_key_exchange_modes"
            // extension. If these values are not consistent, the client MUST abort the
            // handshake with an "illegal_parameter" alert" (Section 4.3.11). One identity
            // was offered, and the one mode is `psk_dhe_ke`.
            Some(selected) => {
                if selected != 0 {
                    return Err(TLSError::IllegalParameter(
                        "a pre-shared key that was not offered",
                    ));
                }
                let hash = self.offer.as_ref().map(|offer| offer.session.hash());
                if hash.is_none() || hash != suite_hash(hello.cipher_suite) {
                    return Err(TLSError::IllegalParameter(
                        "a cipher suite that is not of the pre-shared key's hash",
                    ));
                }
                if share.is_none() {
                    return Err(TLSError::IllegalParameter(
                        "a pre-shared key selected without a key share",
                    ));
                }
            }
        }
        // The key exchange is (EC)DHE, with a pre-shared key or without, and its
        // ServerHello "contains a "key_share" extension" (Section 2).
        let share = share.ok_or(TLSError::MissingExtension("key_share"))?;
        // "the server's share MUST be in the same group as one of the client's shares"
        // (Section 2). After a HelloRetryRequest that named a group the one share is for
        // it, which is the check that "the selected NamedGroup in the ServerHello is the
        // same as that in the HelloRetryRequest. If this check fails, the client MUST
        // abort the handshake with an "illegal_parameter" alert" (Section 4.3.8).
        if let Some(device) = &mut self.device {
            let group = SupportedGroup::from_named_group(share.group)
                .filter(|group| device.has_key_for(*group))
                .ok_or(TLSError::IllegalParameter("a key share for a group none was sent for"))?;
            self.group = Some(group);
            device.client_agree(group, share.key_exchange)?;
            return Ok(false);
        }
        let mine = self
            .shares
            .iter_mut()
            .find(|mine| {
                mine.as_ref().is_some_and(|mine| mine.group().named_group() == share.group)
            })
            .ok_or(TLSError::IllegalParameter("a key share for a group none was sent for"))?;
        self.group = mine.as_ref().map(AnyClientKeyShare::group);
        // The share agrees where it is held and is dropped there: taken out, it would
        // leave its private half in the slot and in this frame.
        AnyClientKeyShare::take_shared_secret_out(
            mine, share.group, share.key_exchange, shared_secret,
        )?;
        // The other shares' private keys have no further use.
        self.drop_shares();
        Ok(true)
    }

    /// The checks of an EncryptedExtensions (Section 4.4.1), and what it settles.
    fn encrypted_extensions(
        &mut self,
        layer: &mut RecordLayer<'_>,
        extensions: &Extensions<'_>,
    ) -> Result<(), TLSError> {
        let config = self.config;
        // As for the ServerHello: only a response to what was asked.
        let asked = |extension: ExtensionType| match extension {
            ExtensionType::SERVER_NAME => config.host_name().is_some(),
            ExtensionType::SUPPORTED_GROUPS => true,
            ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION => {
                !config.alpn_protocols.is_empty()
            }
            ExtensionType::RECORD_SIZE_LIMIT => config.record_size_limit.is_some(),
            _ => false,
        };
        if !extensions.types().all(asked) {
            return Err(TLSError::UnsupportedExtension(
                "an EncryptedExtensions extension not asked for",
            ));
        }
        if let Some(protocol) = extensions.alpn_protocol() {
            // The server's choice is of what was offered, or the field is "inconsistent
            // with other fields" (Section 6.2, illegal_parameter).
            let index = config.alpn_protocols.iter().position(|name| *name == protocol);
            self.alpn =
                Some(index.ok_or(TLSError::IllegalParameter("a protocol that was not offered"))?);
        }
        if let Some(limit) = extensions.record_size_limit() {
            // RFC 8449 Section 4: "A client MAY abort the handshake with an
            // "illegal_parameter" alert if the record_size_limit extension includes a
            // value greater than the maximum record size permitted by the negotiated
            // protocol version and extensions."
            if limit > MAX_RECORD_SIZE_LIMIT {
                return Err(TLSError::IllegalParameter("a record size limit over 2^14 + 1"));
            }
            // "an endpoint MUST NOT generate a protected record with plaintext that is
            // larger than the RecordSizeLimit value it receives from its peer", the
            // content type included.
            layer.send_limit = usize::from(limit) - 1;
            // The limit this side sent is negotiated by the server's sending its own.
            layer.receive_limit = config.record_size_limit.map(usize::from);
        }
        Ok(())
    }

    /// The checks of a CertificateVerify (Section 4.5.2) over the transcript so far.
    fn certificate_verify(
        &self,
        verify: &CertificateVerify<'_>,
        held: &[u8],
    ) -> Result<(), TLSError> {
        // "If the CertificateVerify message is sent by a server, the signature algorithm
        // MUST be one offered in the client's "signature_algorithms" extension".
        if !self.config.signature_schemes.contains(&verify.algorithm) {
            return Err(TLSError::IllegalParameter("a signature scheme that was not offered"));
        }
        let mut hash = [0u8; MAX_HASH_LEN];
        let n = self.transcript.current_out(&mut hash);
        let mut content = [0u8; SIGNED_CONTENT_LEN];
        let content_len = signed_content_out(SERVER_CONTEXT, &hash[..n], &mut content);

        let held = handshake::next_message(held, handshake::MAX_BODY_LEN)?;
        let handshake::Next::Message { message, .. } = held else {
            return Err(NO_CERTIFICATE);
        };
        let certificate = Certificate::decode(message.body)?;
        let end_entity = certificate.entries().next().ok_or(NO_CERTIFICATE)?;
        // "The SHA-1 algorithm MUST NOT be used in any signatures of CertificateVerify
        // messages" and "the signature algorithm MUST be compatible with the key in the
        // sender's end-entity certificate" (Section 4.5.2), and the RSASSA-PKCS1-v1_5
        // schemes "are not defined for use in signed TLS handshake messages" (Section
        // 4.3.3): the verifier is asked about a scheme and a key that go together.
        check_certificate_verify_scheme(verify.algorithm, end_entity.cert_data)?;
        self.config.verifier.verify_signature(
            end_entity.cert_data,
            verify.algorithm,
            &content[..content_len],
            verify.signature,
        )
    }

    /// The client's Authentication messages (Section 4.5) over `transcript`, which
    /// takes them: a Certificate if one was asked for, under the request's `context`,
    /// with a CertificateVerify if it has certificates, and Finished, whose key is of
    /// the secret the client writes under.
    fn authentication_out(
        &self,
        transcript: &mut Transcript,
        layer: &mut RecordLayer<'_>,
        requested: bool,
        context: &[u8],
        scratch: &mut [u8],
        rng: &mut dyn RNG,
    ) -> Result<usize, TLSError> {
        let mut writer = Writer::new(scratch);
        let mut hash = [0u8; MAX_HASH_LEN];
        let own = self.config.credential.as_ref().zip(self.own_scheme());
        match own {
            _ if !requested => {}
            // "If the server requests certificate-based client authentication but no
            // suitable certificate is available, the client MUST send a Certificate
            // message containing no certificates" (Section 4.5.1).
            None => {
                Certificate::write(&mut writer, context, |_| Ok(()))?;
                transcript.update(writer.written());
            }
            Some((credential, scheme)) => {
                // "the value of certificate_request_context in that message", and its
                // extensions ask for none of an entry's (Section 4.5.1).
                Certificate::write(&mut writer, context, |list| {
                    credential.iter_der().try_for_each(|der| list.entry(der, |_| Ok(())))
                })?;
                transcript.update(writer.written());
                let n = transcript.current_out(&mut hash);
                let mut content = [0u8; SIGNED_CONTENT_LEN];
                let content_len = signed_content_out(CLIENT_CONTEXT, &hash[..n], &mut content);
                let start = writer.len();
                certificate_verify_out(
                    &mut writer,
                    credential,
                    scheme,
                    &content[..content_len],
                    rng,
                )?;
                transcript.update(&writer.written()[start..]);
            }
        }
        let n = transcript.current_out(&mut hash);
        let mut verify_data = [0u8; MAX_HASH_LEN];
        let keys = layer.keys.as_mut().ok_or(NO_KEYS)?.protection();
        let len = keys.own_finished_out(&hash[..n], &mut verify_data)?;
        let start = writer.len();
        Finished::write(&mut writer, &verify_data[..len])?;
        transcript.update(&writer.written()[start..]);
        Ok(writer.len())
    }

    /// The client's last flight, which is its Authentication messages over the
    /// handshake.
    fn last_flight_out(
        &mut self,
        layer: &mut RecordLayer<'_>,
        requested: bool,
        scratch: &mut [u8],
        rng: &mut dyn RNG,
    ) -> Result<usize, TLSError> {
        // Apart from the rest while it is written to, and put back.
        let mut transcript = core::mem::replace(&mut self.transcript, Transcript::none());
        let written = self.authentication_out(&mut transcript, layer, requested, &[], scratch, rng);
        self.transcript = transcript;
        written
    }

    /// The answer to a CertificateRequest that came after the handshake, the last
    /// `request_len` octets of `kept`: "The client MUST respond with the appropriate
    /// Authentication messages", which are over "ClientHello ... client Finished +
    /// CertificateRequest" with "[sender]_application_traffic_secret_N" as the Finished's
    /// base key (Sections 4.7.2 and 4.5). The handshake's own transcript is not added to:
    /// "subsequent post-handshake authentications do not include each other, just the
    /// messages through the end of the main handshake" (Section 4.1).
    fn post_handshake_authentication_out(
        &mut self,
        layer: &mut RecordLayer<'_>,
        kept: &[u8],
        request_len: usize,
        scratch: &mut [u8],
        rng: &mut dyn RNG,
    ) -> Result<usize, TLSError> {
        let encoded = kept.len().checked_sub(request_len).and_then(|at| kept.get(at..));
        let encoded = encoded.ok_or(NO_REQUEST)?;
        let handshake::Next::Message { message, .. } =
            handshake::next_message(encoded, handshake::MAX_BODY_LEN)?
        else {
            return Err(NO_REQUEST);
        };
        let request = CertificateRequest::decode(message.body)?;
        let mut transcript = self.transcript.fork();
        transcript.update(message.encoded);
        let context = request.certificate_request_context;
        self.authentication_out(&mut transcript, layer, true, context, scratch, rng)
    }
}

/// The scheme to sign a CertificateVerify under for the server that sent `request`, if
/// the credential is one to answer it with.
fn own_scheme(
    credential: &Credential<'_>,
    request: &CertificateRequest<'_>,
) -> Option<SignatureScheme> {
    // The request's `certificate_authorities` do not decide it: "at least one of the
    // certificates in the certificate chain SHOULD be issued by one of the listed CAs"
    // (Section 4.5.1.2), and the one credential there is goes to a server that lists
    // others, which is the server's to refuse. Nor do its `oid_filters`, none of whose
    // OIDs is recognized here: "the client MUST ignore and skip any unrecognized
    // certificate extension OIDs" (Section 4.3.5).
    // "If sent by a client, the signature algorithm used in the signature MUST be one of
    // those present in the supported_signature_algorithms field of the
    // "signature_algorithms" extension in the CertificateRequest message" (Section
    // 4.5.2), which are in the server's order of preference; `signs_under` leaves the
    // RSASSA-PKCS1-v1_5 and SHA-1 ones out.
    let schemes = request.extensions.signature_algorithms()?;
    schemes.iter().find(|scheme| signs_under(credential, *scheme))
}

impl Driver for Handshake<'_> {
    /// Takes one handshake message. `held` is the server's Certificate when a
    /// CertificateVerify is due, and `last` whether the message ends the record it came
    /// in, which one before a change of keys must.
    fn handle(
        &mut self,
        layer: &mut RecordLayer<'_>,
        message: RawMessage<'_>,
        held: &[u8],
        last: bool,
        _rng: &mut dyn RNG,
    ) -> Result<Outcome, TLSError> {
        let expected = |msg_type: HandshakeType| {
            if message.msg_type == msg_type {
                Ok(())
            } else {
                Err(TLSError::UnexpectedMessage("a handshake message out of order"))
            }
        };
        match self.state {
            State::WaitServerHello => {
                expected(HandshakeType::SERVER_HELLO)?;
                let hello = ServerHello::decode(message.body)?;
                let suite_hash = suite_hash(hello.cipher_suite)
                    .ok_or(TLSError::IllegalParameter("a cipher suite that was not offered"));
                if hello.is_hello_retry_request() {
                    self.hello_retry_request(layer, &hello)?;
                    self.transcript.hello_retry(suite_hash?);
                    self.transcript.update(message.encoded);
                    return Ok(Outcome::FlightKept);
                }
                let mut shared_secret = SharedSecret::default();
                let agreed = self.server_hello(&hello, &mut shared_secret)?;
                aligned(last)?;
                self.transcript.update(message.encoded);
                self.transcript.select(suite_hash?);
                let mut hash = [0u8; MAX_HASH_LEN];
                let n = self.transcript.current_out(&mut hash);
                // The keys are made and derived where they are kept, so that no copy of
                // them is left where they were made.
                let keys = Keys::new_in(&mut layer.keys, hello.cipher_suite, Role::Client)
                    .ok_or(NO_KEYS)?;
                // The offer is still there only if the ServerHello selected it. The
                // handshake is a resumed one from here, and only from here: what the
                // server sends next opens under keys that came of the pre-shared key.
                let offer = self.offer.as_ref();
                let psk = offer.map(|offer| &offer.psk);
                match (&mut self.device, agreed, self.group) {
                    (Some(device), _, Some(group)) => {
                        device.start_handshake(group, keys, &hash[..n])?;
                    }
                    (None, true, _) => {
                        keys.protection().start_handshake(psk, &shared_secret, &hash[..n])?;
                    }
                    _ => return Err(NO_KEYS),
                }
                self.resumed = psk.is_some();
                self.authenticated_at = offer.map(|o| o.session.authenticated_at());
                // Dropped where it is held: an offer moved out would leave its key there.
                forget(&mut self.offer);
                self.state = State::WaitEncryptedExtensions;
                Ok(Outcome::Done)
            }
            State::WaitEncryptedExtensions => {
                expected(HandshakeType::ENCRYPTED_EXTENSIONS)?;
                let extensions = EncryptedExtensions::decode(message.body)?.extensions;
                self.encrypted_extensions(layer, &extensions)?;
                self.transcript.update(message.encoded);
                // "As the server is authenticating via a PSK, it does not send a
                // Certificate or a CertificateVerify message" (Section 2.2), nor a
                // CertificateRequest, which is for "A server which is authenticating
                // with a certificate" (Section 4.4.2): its Finished is next (Appendix
                // A.1), and anything else is out of order.
                self.state = if self.resumed {
                    State::WaitFinished { requested: false }
                } else {
                    State::WaitCertificate { requested: false }
                };
                Ok(Outcome::Done)
            }
            State::WaitCertificate { requested: false }
                if message.msg_type == HandshakeType::CERTIFICATE_REQUEST =>
            {
                let request = CertificateRequest::decode(message.body)?;
                // "This field SHALL be zero length unless used for the post-handshake
                // authentication exchanges" (Section 4.4.2).
                if !request.certificate_request_context.is_empty() {
                    return Err(TLSError::IllegalParameter(
                        "a certificate request context in the handshake",
                    ));
                }
                self.own_scheme = self
                    .config
                    .credential
                    .as_ref()
                    .and_then(|credential| own_scheme(credential, &request))
                    .map_or(0, |scheme| scheme.0);
                self.transcript.update(message.encoded);
                self.state = State::WaitCertificate { requested: true };
                Ok(Outcome::Done)
            }
            State::WaitCertificate { requested } => {
                expected(HandshakeType::CERTIFICATE)?;
                let certificate = Certificate::decode(message.body)?;
                // "in the case of server authentication), this field SHALL be zero length"
                // (Section 4.5.1).
                if !certificate.certificate_request_context.is_empty() {
                    return Err(TLSError::IllegalParameter(
                        "a certificate request context from the server",
                    ));
                }
                // "If the server supplies an empty Certificate message, the client MUST
                // abort the handshake with a "decode_error" alert" (Section 4.5.1.3).
                if certificate.is_empty() {
                    return Err(TLSError::Decode("the server sent no certificates"));
                }
                // "Extensions in the Certificate message from the server MUST correspond
                // to ones from the ClientHello message" (Section 4.5.1), which asks for
                // none of them.
                if certificate.entries().any(|entry| !entry.extensions.is_empty()) {
                    return Err(TLSError::UnsupportedExtension(
                        "a certificate extension that was not asked for",
                    ));
                }
                // RFC 8998 Section 3.3.3, of the certificate a server of the profile sends.
                if self.config.profile == Profile::ShangMi {
                    let first = certificate.entries().next().ok_or(NO_CERTIFICATE)?;
                    shangmi::check_certificate(first.cert_data)?;
                }
                self.config.verifier.verify_certificates(&certificate, &self.config.server_name)?;
                self.transcript.update(message.encoded);
                self.state = State::WaitCertificateVerify { requested };
                Ok(Outcome::Hold)
            }
            State::WaitCertificateVerify { requested } => {
                expected(HandshakeType::CERTIFICATE_VERIFY)?;
                let verify = CertificateVerify::decode(message.body)?;
                self.certificate_verify(&verify, held)?;
                self.server_certificate = self.config.server_certificates_kept;
                self.transcript.update(message.encoded);
                self.state = State::WaitFinished { requested };
                Ok(Outcome::Done)
            }
            State::WaitFinished { requested } => {
                expected(HandshakeType::FINISHED)?;
                let finished = Finished::decode(message.body);
                let keys = layer.keys.as_mut().ok_or(NO_KEYS)?.protection();
                let mut hash = [0u8; MAX_HASH_LEN];
                let n = self.transcript.current_out(&mut hash);
                keys.verify_peer_finished(&hash[..n], finished.verify_data)?;
                // The server is authenticated here: by its certificate, or by the key of
                // a session that carries the time its own server was.
                if !self.resumed {
                    self.authenticated_at = self.config.resumption.map(Clock::unix_millis);
                }
                aligned(last)?;
                self.transcript.update(message.encoded);
                let n = self.transcript.current_out(&mut hash);
                match &mut self.device {
                    Some(device) => {
                        let keys = layer.keys.as_mut().ok_or(NO_KEYS)?;
                        device.start_application(keys, &hash[..n])?;
                    }
                    None => keys.start_application(&hash[..n])?,
                }
                // "If not offering early data, the client sends a dummy
                // change_cipher_spec record ... immediately before its second flight"
                // (Appendix E.4). One that answered a HelloRetryRequest has sent it
                // already.
                if self.config.compatibility_mode && self.retry.is_none() {
                    layer.queue_change_cipher_spec()?;
                }
                self.state = State::SendFlight { requested };
                Ok(Outcome::Flight)
            }
            // The flight is sent before anything more is read.
            State::SendFlight { .. } => Err(NO_FLIGHT),
            State::Connected => Err(NO_KEYS),
        }
    }

    /// The second ClientHello, written after the HelloRetryRequest it answers, or the
    /// flight that ends the handshake.
    fn flight_out(
        &mut self,
        layer: &mut RecordLayer<'_>,
        kept: &[u8],
        scratch: &mut [u8],
        rng: &mut dyn RNG,
    ) -> Result<usize, TLSError> {
        if let State::SendFlight { requested } = self.state {
            return self.last_flight_out(layer, requested, scratch, rng).map_err(too_long);
        }
        if let Some(request_len) = self.request.take() {
            return self
                .post_handshake_authentication_out(layer, kept, request_len, scratch, rng)
                .map_err(too_long);
        }
        let retry = self.retry.ok_or(NO_RETRY)?;
        let handshake::Next::Message { message, .. } =
            handshake::next_message(kept, handshake::MAX_BODY_LEN)?
        else {
            return Err(NO_RETRY);
        };
        let cookie = ServerHello::decode(message.body)?.extensions.cookie();
        if let Some(group) = retry.group {
            // "the client MUST replace the original "key_share" extension with one
            // containing only a new KeyShareEntry for the group indicated in the
            // selected_group field of the triggering HelloRetryRequest" (Section 4.3.8).
            self.drop_shares();
            // The RNG is this call's, and may not be the one the groups were offered
            // under: the key generation refuses one too weak for the group.
            match &mut self.device {
                Some(device) => device.generate_key(0, group)?,
                None => AnyClientKeyShare::generate_out(group, rng, &mut self.shares[0])?,
            }
        }
        self.settle_offer(suite_hash(retry.suite));
        let mut written = self.client_hello_out(cookie, scratch);
        // The HelloRetryRequest is kept where the first ClientHello was written, and may
        // have left a cookie to send: a hello there is no longer the room for with its
        // ticket goes without, and the handshake is a full one.
        if matches!(written, Err(TLSError::OutputTooShort { .. })) && self.offer.is_some() {
            forget(&mut self.offer);
            written = self.client_hello_out(cookie, scratch);
        }
        let len = written.map_err(too_long)?;
        self.transcript.update(&scratch[..len]);
        Ok(len)
    }

    /// The second ClientHello has gone, and a ServerHello is waited for as before; or the
    /// client's Finished has gone under the handshake keys, and what it sends from here
    /// is under the application's.
    fn flight_sent(&mut self, layer: &mut RecordLayer<'_>) -> Result<bool, TLSError> {
        if !matches!(self.state, State::SendFlight { .. }) {
            return Ok(false);
        }
        // The resumption secret is over the transcript through the client's Finished
        // (Section 7.1), and is kept where the tickets' keys will be wanted.
        let mut hash = [0u8; MAX_HASH_LEN];
        let n = self.transcript.current_out(&mut hash);
        let hash = self.config.resumption.is_some().then_some(&hash[..n]);
        layer.keys.as_mut().ok_or(NO_KEYS)?.protection().finish_handshake(hash)?;
        self.state = State::Connected;
        Ok(true)
    }

    /// A handshake message after the handshake (Section 4.7): a NewSessionTicket, which
    /// is kept for [`ClientConnection::session_out`], or a CertificateRequest, which is
    /// answered.
    fn post_handshake(
        &mut self,
        _layer: &mut RecordLayer<'_>,
        message: RawMessage<'_>,
        _held: &[u8],
        closed: bool,
    ) -> Result<Outcome, TLSError> {
        // "When the client has sent the "post_handshake_auth" extension ... a server MAY
        // request certificate-based client authentication at any time after the handshake
        // has completed by sending a CertificateRequest message" (Section 4.7.2), also
        // one that authenticated with a pre-shared key (Section 4.4.2). The context is
        // the server's to keep "unique within the scope of this connection": it is
        // echoed, and not compared with those of earlier requests.
        if message.msg_type == HandshakeType::CERTIFICATE_REQUEST && self.config.post_handshake_auth
        {
            let request = CertificateRequest::decode(message.body)?;
            // "close_notify: This alert notifies the recipient that the sender will not
            // send any more messages on this connection" (Section 6.1): a request that
            // comes after it is read and not answered, and the key signs nothing.
            if closed {
                return Ok(Outcome::Done);
            }
            self.own_scheme = self
                .config
                .credential
                .as_ref()
                .and_then(|credential| own_scheme(credential, &request))
                .map_or(0, |scheme| scheme.0);
            self.request = Some(message.encoded.len());
            return Ok(Outcome::FlightKept);
        }
        // "A client that receives a post-handshake CertificateRequest message without
        // having sent the "post_handshake_auth" extension MUST send an
        // "unexpected_message" fatal alert" (Section 4.7.2).
        if message.msg_type != HandshakeType::NEW_SESSION_TICKET {
            return Err(TLSError::UnexpectedMessage("a handshake message after the handshake"));
        }
        // "Clients MUST ignore unrecognized extensions", and the one there is,
        // `early_data`, is for data this client does not send.
        let ticket = NewSessionTicket::decode(message.body)?;
        // "The value of zero indicates that the ticket should be discarded immediately"
        // (Section 4.7.1).
        if ticket.ticket_lifetime == 0 {
            return Ok(Outcome::Done);
        }
        // "The client's view of the age of a ticket is the time since the receipt of the
        // NewSessionTicket message" (Section 4.3.11.1).
        let clock = self.config.resumption.ok_or(NO_CLOCK)?;
        Ok(Outcome::Keep(clock.unix_millis()))
    }

    /// The tickets that are waiting to be taken stay while later messages are read, and
    /// so does the server's Certificate message, from when its CertificateVerify has been
    /// verified, if the configuration keeps it.
    fn keeps_held(&self) -> bool {
        self.state == State::Connected || self.server_certificate
    }

    /// "Clients which receive a NewSessionTicket message but do not support resumption
    /// MUST silently ignore this message" (Section 4.7.1): what is in it is not read, nor
    /// held, so its length is not limited by the handshake buffer. With resumption it is
    /// read if the handshake buffer has the room to keep it, and passed over if not.
    fn passes_over(&self) -> Option<PassedOver> {
        (self.state == State::Connected).then_some(PassedOver {
            msg_type: HandshakeType::NEW_SESSION_TICKET,
            kept_if_it_fits: self.config.resumption.is_some(),
        })
    }

    fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    fn drops_change_cipher_spec(&self) -> bool {
        self.state != State::Connected
    }

    fn wipe(&mut self) {
        self.drop_shares();
        if let Some(device) = &mut self.device {
            device.release_all();
        }
        forget(&mut self.offer);
    }
}

const NO_CLOCK: TLSError = TLSError::KeySchedule("a ticket was kept without resumption");
const NO_RETRY: TLSError = TLSError::KeySchedule("the HelloRetryRequest was not kept");
const NO_REQUEST: TLSError = TLSError::KeySchedule("the CertificateRequest was not kept");
const NO_FLIGHT: TLSError = TLSError::KeySchedule("the client's flight has not gone");

/// The handshake buffer does not hold what is to be written after what it keeps: a limit
/// of the caller's, which the server broke no rule in reaching.
fn too_long(error: TLSError) -> TLSError {
    match error {
        TLSError::OutputTooShort { .. } => {
            TLSError::LimitExceeded("the handshake buffer does not hold the client's flight")
        }
        error => error,
    }
}
const NO_CERTIFICATE: TLSError = TLSError::KeySchedule("the server's certificate was not kept");

/// One TLS 1.3 connection, the client's end of it. It is not `Clone`, and it holds its
/// keys until it is dropped, fails, or is closed before the handshake is done; what it
/// read into the caller's buffers and has not given out is cleared then too.
pub struct ClientConnection<'c, 'b> {
    inner: Connection<'b, Handshake<'c>>,
}

/// The state of the handshake, and nothing of the keys.
impl core::fmt::Debug for ClientConnection<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConnection")
            .field("state", &self.inner.driver.state)
            .field("failed", &self.inner.failed())
            .finish_non_exhaustive()
    }
}

/// What the stack wipe overwrites after a connection is made, in 64-bit words: 24576 bytes,
/// which is the connection as it is built and the frames that fill it, the key exchange
/// wiping its own. The least that `dev_scripts/tls_stack_harness` passes with, the wipe's
/// margin taken out, is 19520 bytes, for a connection that offers a session, and 19328 for
/// one that offers none (x86-64 release builds by rustc 1.88, 1.100 and 1.97 nightly).
const NEW_STACK_WORDS: usize = 3072;

/// The same after a session's pre-shared key is made as a key, before the connection is
/// built: 512 bytes, the least the harness finds no word of the key in the connection with
/// being 320 (x86-64, rustc 1.88; 192 under 1.100 and 1.97 nightly; on arm64 it fails
/// with none and passes with 192, under 1.88 and 1.100).
const PSK_STACK_WORDS: usize = 64;

/// What the stack wipe overwrites after a session's record is written, in 64-bit words:
/// 1280 bytes, the least, measured likewise, being 896.
const SESSION_OUT_STACK_WORDS: usize = 160;

impl<'c, 'b> ClientConnection<'c, 'b> {
    /// A connection whose ClientHello is waiting to be written. The RNG gives the
    /// ClientHello's random and the key shares, and is not kept.
    ///
    /// # Errors
    /// - [`TLSError::KeyExchange`] if the RNG fails, or is weaker than every group of the
    ///   configuration needs.
    /// - [`TLSError::BufferTooShort`], naming the buffer and its least length, for one
    ///   that does not hold a record of the configuration's limit, its
    ///   [ClientHello](ClientConfig::client_hello_len) or its
    ///   [flight](ClientConfig::flight_len).
    /// - [`TLSError::InvalidInput`] for a configuration with resumption and a
    ///   [device](ClientConfig::with_handshake_device), and what the device fails with.
    /// - [`TLSError::OutputTooShort`], with a length that serves, if `buffers.outgoing`
    ///   does not hold the record of a ClientHello that offers a session, or
    ///   `buffers.handshake` that ClientHello.
    pub fn new(
        config: &'c ClientConfig<'c>,
        buffers: ConnectionBuffers<'b>,
        rng: &mut dyn RNG,
    ) -> Result<Self, TLSError> {
        // Built in a frame whose stack is overwritten afterwards: the move out of it
        // leaves a copy of the connection there, its key shares with it.
        in_wiped_frame::<NEW_STACK_WORDS, _>(|| Self::offering(config, buffers, rng, None))
    }

    /// A connection as [`new`](Self::new) makes it, whose ClientHello offers to resume
    /// `session`, aged by the configuration's clock. The record `session` was read from is borrowed until
    /// the connection is dropped, a second ClientHello needing its ticket, so a record
    /// that is cleared after its one use is cleared then. The handshake is a full one, as if no session had been
    /// given, with a session that is not one to offer: one made with another server
    /// name, one whose hash no configured suite has, or one whose ticket has outlived
    /// its lifetime or the seven days a session may last, or is from after the clock's
    /// time. It is a full one too if the server does not take the session.
    ///
    /// The ClientHello is longer by the ticket and some 60 octets, and
    /// `buffers.handshake` and `buffers.outgoing` have to hold it.
    ///
    /// # Errors
    /// As [`new`](Self::new), and [`TLSError::InvalidInput`] if the configuration is
    /// [without resumption](ClientConfig::with_resumption).
    pub fn new_resuming(
        config: &'c ClientConfig<'c>,
        buffers: ConnectionBuffers<'b>,
        rng: &mut dyn RNG,
        session: &ClientSession<'c>,
    ) -> Result<Self, TLSError> {
        if config.resumption.is_none() {
            return Err(TLSError::InvalidInput("the configuration is without resumption"));
        }
        // The frame of `new`, which reaches this one's copy of the pre-shared key; its
        // size is measured for `new`, not for the binder's derivation below it.
        in_wiped_frame::<NEW_STACK_WORDS, _>(|| {
            // The key is made in a wiped frame of its own: the connection is put together
            // over the stack that used, and what of a connection is never written, the
            // payload of a `None`, keeps what lay there for as long as the connection lasts.
            let psk = in_wiped_frame::<PSK_STACK_WORDS, _>(|| session.psk())?;
            let offer = Offer { session: *session, psk, age: 0 };
            Self::offering(config, buffers, rng, Some(offer))
        })
    }

    fn offering(
        config: &'c ClientConfig<'c>,
        buffers: ConnectionBuffers<'b>,
        rng: &mut dyn RNG,
        offer: Option<Offer<'c>>,
    ) -> Result<Self, TLSError> {
        config.least_buffer_lens().check(&buffers)?;
        if config.device.is_some() && config.resumption.is_some() {
            return Err(DEVICE_WITH_RESUMPTION);
        }
        let mut client = ClientConnection {
            inner: Connection::new(
                Handshake {
                    config,
                    state: State::WaitServerHello,
                    transcript: Transcript::new(config.profile),
                    // Written out: a repeat expression builds the array apart and copies it.
                    shares: [None, None, None, None],
                    device: config.device.map(Held::new),
                    groups: [None; MAX_GROUPS],
                    group: None,
                    alpn: None,
                    session_id: [0; SESSION_ID_LEN],
                    random: [0; RANDOM_LEN],
                    retry: None,
                    own_scheme: 0,
                    request: None,
                    offer,
                    resumed: false,
                    authenticated_at: None,
                    server_certificate: false,
                },
                buffers,
            ),
        };
        client.begin(rng)?;
        Ok(client)
    }

    /// Draws the ClientHello's random and key shares and queues it. Out of line, and on
    /// the connection where it is, so that the key shares are made where they are kept.
    #[inline(never)]
    fn begin(&mut self, rng: &mut dyn RNG) -> Result<(), TLSError> {
        let connection = &mut self.inner;
        // The message is written where the server's will be put together, which is free
        // until the first of them comes.
        let scratch = connection.messages.scratch();
        connection.driver.offer(rng)?;
        connection.driver.settle_offer(None);
        let len = connection.driver.client_hello_out(None, scratch)?;
        let hello = &scratch[..len];
        connection.driver.transcript.update(hello);
        connection.layer.queue_client_hello(hello)?;
        scratch[..len].fill(0);
        Ok(())
    }

    /// What ended the connection, if anything has.
    #[cfg(feature = "std")]
    pub(crate) const fn failed(&self) -> Option<TLSError> {
        self.inner.failed()
    }

    /// Writes the record of the session of the oldest ticket that is waiting into the
    /// front of `out`, which is cleared first, and returns its length: zero if none is
    /// waiting. [`process`](Endpoint::process) says [`Status::SessionReceived`] once for a
    /// record of the server's, which may hold several tickets: call this until it returns
    /// zero. The record is what
    /// [`ClientSession::from_bytes`](crate::resumption::ClientSession::from_bytes) reads,
    /// for a later connection to the same server to
    /// [resume](Self::new_resuming), once: see the Security Considerations of
    /// [`resumption`](crate::resumption). It holds the session's pre-shared key, and is
    /// the caller's to keep secret and to clear.
    ///
    /// The record has the time the ticket came at and the time the server's certificate
    /// was verified at, by the configuration's clock, whenever the session is taken. A
    /// server sends as many tickets as it likes: each is kept in
    /// [`ConnectionBuffers::handshake`] until it is taken, and one there is not the room
    /// for is passed over, as is every ticket [without
    /// resumption](ClientConfig::with_resumption). A ticket's `early_data` is left out
    /// of its record: this client sends none.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`], with the length the record has, if `out` does not
    /// hold it: the session stays to be taken. What ended the connection, if it has
    /// failed: its sessions went with its keys.
    pub fn session_out(&mut self, out: &mut [u8]) -> Result<usize, TLSError> {
        // In a frame whose stack is overwritten afterwards: the ticket's key is derived
        // in it and returned by value.
        in_wiped_frame::<SESSION_OUT_STACK_WORDS, _>(|| self.session_record_out(out))
    }

    /// What [`session_out`](Self::session_out) does, in the frame it wipes.
    fn session_record_out(&mut self, out: &mut [u8]) -> Result<usize, TLSError> {
        out.fill(0);
        if let Some(error) = self.inner.failed() {
            return Err(error);
        }
        let connection = &mut self.inner;
        // What is kept during the handshake is not a ticket.
        if !connection.driver.is_connected() {
            return Ok(0);
        }
        // The tickets are kept after the server's Certificate message, if that is.
        let held = connection.messages.held();
        let tickets =
            held_after(held, connection.driver.server_certificate).ok_or(NO_CERTIFICATE)?;
        let before = held.len() - tickets.len();
        let handshake::Next::Message { message, rest } =
            handshake::next_message(tickets, handshake::MAX_BODY_LEN)?
        else {
            return Ok(0);
        };
        // A ticket is kept with the time it came at after it.
        let received_at =
            u64::from_be_bytes(*rest.first_chunk::<KEPT_STAMP_LEN>().ok_or(NO_CLOCK)?);
        let ticket = NewSessionTicket::decode(message.body)?;
        let keys = connection.layer.keys.as_ref().ok_or(NO_KEYS)?;
        // "The PSK associated with the ticket" (Section 4.7.1), from the resumption
        // secret and the ticket's nonce.
        let psk = keys.protection_ref().ticket_psk(ticket.ticket_nonce)?;
        let session = NewSession {
            suite: keys.suite(),
            psk: &psk,
            received_at,
            // The server's certificate was verified on this connection, or on the one
            // whose session it resumed.
            authenticated_at: connection.driver.authenticated_at.ok_or(NO_CLOCK)?,
            lifetime: ticket.ticket_lifetime,
            age_add: ticket.ticket_age_add,
            server: &connection.driver.config.server_name,
            ticket: ticket.ticket,
        };
        let len = session.record_out(out)?;
        let taken = message.encoded.len() + KEPT_STAMP_LEN;
        connection.messages.release_held_at(before, taken);
        Ok(len)
    }

    /// The certificate the server authenticated with on this connection, DER, once the
    /// handshake is complete, if the configuration
    /// [keeps it](ClientConfig::with_server_certificates_kept): `None` otherwise, and on
    /// a [resumed](Endpoint::is_resumed) connection, whose server sent none.
    pub fn peer_end_entity(&self) -> Option<&[u8]> {
        Some(self.peer_certificates()?.entries().next()?.cert_data)
    }

    /// The whole Certificate message the server sent, its own certificate first, when
    /// [`peer_end_entity`](Self::peer_end_entity) is not `None`. The certificates are
    /// read where they lie in [`ConnectionBuffers::handshake`], so they are borrowed from
    /// the connection and are copied by a caller that wants them longer.
    ///
    /// # 🚨 Security Considerations 🚨
    /// Only the first entry is authenticated by the handshake: the server proved it
    /// holds that certificate's key. The entries after it are whatever the server chose
    /// to send, in any order, and the verifier may have used none of them.
    pub fn peer_certificates(&self) -> Option<Certificate<'_>> {
        let driver = &self.inner.driver;
        if driver.state != State::Connected || !driver.server_certificate {
            return None;
        }
        held_certificate(self.inner.messages.held())
    }

    /// The scheme the configuration's credential was sent under, once the handshake is
    /// complete: `None` before [`Status::Established`], and when the server asked for no
    /// certificate, there is no credential, or an empty Certificate answered a request
    /// that listed no scheme of the key's. After a request that came after the
    /// handshake it is that of the answer to the last one. `Some` says what was sent,
    /// not that the server took it: see the Security Considerations of
    /// [this module](self).
    pub fn own_signature_scheme(&self) -> Option<SignatureScheme> {
        let driver = &self.inner.driver;
        driver.own_scheme().filter(|_| driver.state == State::Connected)
    }
}

impl crate::connection::sealed::Sealed for ClientConnection<'_, '_> {
    #[cfg(feature = "std")]
    fn failed(&self) -> Option<TLSError> {
        ClientConnection::failed(self)
    }
}

impl Endpoint for ClientConnection<'_, '_> {
    /// Takes octets the server sent, as many as there is room for, and returns how many
    /// that is: fewer than given when the buffer is full, which
    /// [`process`](Endpoint::process) makes room in.
    fn read_tls(&mut self, input: &[u8]) -> usize {
        self.inner.layer.read_tls(input)
    }

    /// Whether there are octets to send the server.
    fn wants_write(&self) -> bool {
        self.inner.layer.wants_write()
    }

    /// Moves octets for the server into `out`, as many as fit, and returns how many. The
    /// whole of `out` is cleared first.
    fn write_tls_out(&mut self, out: &mut [u8]) -> usize {
        self.inner.layer.write_tls_out(out)
    }

    /// Whether the handshake has not been completed: it stays so on a connection that
    /// failed or was closed before it was.
    fn is_handshaking(&self) -> bool {
        !self.inner.driver.is_connected()
    }

    /// Does what the octets read allow: at most one record is taken. `rng` is where
    /// anything a message calls for is drawn from; it is the caller's on every call, and
    /// the connection keeps none.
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
    /// the server. To be called when [`process`](Endpoint::process) has returned
    /// [`Status::WantsRead`] and there is nothing more to read.
    ///
    /// # Errors
    /// [`TLSError::Truncated`] unless the server's `close_notify` has been processed: "If
    /// a transport-level close is received prior to a "close_notify", the receiver cannot
    /// know that all the data that was sent has been received" (Section 6.1). The
    /// connection has then failed, as after any error, with no alert. What ended the
    /// connection, if it had failed already.
    fn end_of_input(&mut self) -> Result<(), TLSError> {
        self.inner.end_of_input()
    }

    /// Closes this side: a `close_notify` goes after what is waiting to be written, and
    /// nothing can be sent after it. "This does not have any effect on its read side of
    /// the connection" (Section 6.1), which goes on until the server closes its own.
    ///
    /// Before the handshake is complete this cancels it: a `user_canceled`, "canceling
    /// the handshake for some reason unrelated to a protocol failure" and "followed by a
    /// "close_notify"" (Section 6.1), is sent first, the keys are cleared, and the
    /// connection is over in both directions: [`process`](Endpoint::process) and
    /// [`send`](Endpoint::send) return [`TLSError::Closed`] from then on.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] if there is not the room for the alerts yet, with the
    /// connection as it was, or while the answer to a server's request for a certificate
    /// is still going out, more of which may have been queued: `required` is then no
    /// length that serves, and the call is made again when what is waiting has been
    /// written. What ended the connection if it has failed. Closing twice does nothing.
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

    /// The cipher suite the server selected, once it has.
    fn cipher_suite(&self) -> Option<CipherSuite> {
        self.inner.layer.keys.as_ref().map(Keys::suite)
    }

    /// The group of the key exchange, once the server has selected it.
    fn group(&self) -> Option<SupportedGroup> {
        self.inner.driver.group
    }

    /// Whether the server took the session the connection offered, once the handshake is
    /// complete: `false` before [`Status::Established`]. The server's Finished was then
    /// under the session's pre-shared key, and it sent no certificate.
    fn is_resumed(&self) -> bool {
        self.inner.driver.resumed && self.inner.driver.state == State::Connected
    }

    /// The strength of the connection's keys, whatever the cipher's key length: the key
    /// exchange's, capped by the suite's hash (128 bits under SHA-256 or SM3, 192 under
    /// SHA-384), or on a [resumed](Endpoint::is_resumed) connection the weaker of that and
    /// the strength of the session's own keys. The strength of the server's certificate,
    /// of its path and of its signature is not in it, and is the verifier's to judge.
    fn security_strength(&self) -> SecurityStrength {
        self.inner.layer.keys.as_ref().map_or(SecurityStrength::None, Keys::security_strength)
    }

    /// The application protocol the server selected, if it selected one.
    fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.driver.config.alpn_protocols.get(self.inner.driver.alpn?).copied()
    }
}

#[cfg(test)]
pub(crate) mod tests;
