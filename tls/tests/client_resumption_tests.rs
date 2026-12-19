//! The client's side of session resumption (RFC 9846 Sections 2.2, 4.2.2, 4.3.9, 4.3.11 and
//! 4.7.1), against a scripted server: what a ClientHello offers of a session and when,
//! what a server that takes the session has to hold, and that one that does not is
//! authenticated by its certificate as on any connection. The sessions' records are put
//! together here, and the binders and the servers' keys are computed apart from the
//! client, from the key schedule.

mod client_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::x509::Certificate as X509Certificate;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::{Alert, AlertDescription};
use bouncycastle_tls::client::{ClientConfig, ClientConnection, MIN_INCOMING_LEN};
use bouncycastle_tls::clock::Clock as TicketClock;
use bouncycastle_tls::codepoint::{
    CipherSuite, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use bouncycastle_tls::connection::Status;
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::handshake;
use bouncycastle_tls::handshake::extensions::PskKeyExchangeMode;
use bouncycastle_tls::handshake::messages::{ClientHello, KeyUpdate};
use bouncycastle_tls::hazmat::key_schedule::{EarlySecret, PSKKind, PreSharedKey};
use bouncycastle_tls::record::{self, ContentType};
use bouncycastle_tls::resumption::{ClientSession, MAX_SESSION_LEN};
use bouncycastle_tls::verify::PKIXServerVerifier;
use client_common::*;
use std::sync::atomic::{AtomicU64, Ordering};

const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;
const P256_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
const X25519: SupportedGroup = SupportedGroup::X25519;

/// When the tests' tickets were received, in milliseconds.
const RECEIVED: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;

struct Clock(AtomicU64);

impl TicketClock for Clock {
    fn unix_millis(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Clock {
    fn advance(&self, millis: u64) {
        self.0.fetch_add(millis, Ordering::Relaxed);
    }

    fn set(&self, millis: u64) {
        self.0.store(millis, Ordering::Relaxed);
    }
}

/// The clock of the test's configurations: one a thread, which outlives them.
fn clock() -> &'static Clock {
    thread_local! {
        static CLOCK: &'static Clock = Box::leak(Box::new(Clock(AtomicU64::new(RECEIVED))));
    }
    CLOCK.with(|clock| *clock)
}

/// What a session's record is made of.
#[derive(Clone, Debug)]
struct Session {
    version: u8,
    suite: CipherSuite,
    strength: u8,
    received_at: u64,
    authenticated_at: u64,
    lifetime: u32,
    age_add: u32,
    /// 0 for a DNS name and 1 for an address.
    kind: u8,
    name: Vec<u8>,
    psk: Vec<u8>,
    ticket: Vec<u8>,
}

impl Session {
    /// A session with the tests' server under `suite`, of 128 bits, an hour long.
    fn new(suite: CipherSuite) -> Self {
        let hash_len = if suite == AES256 { 48 } else { 32 };
        Session {
            version: 1,
            suite,
            strength: SecurityStrength::_128bit as u8,
            received_at: RECEIVED,
            authenticated_at: RECEIVED,
            lifetime: 3600,
            age_add: 0xFAD6_AAC5,
            kind: 0,
            name: HOST.as_bytes().to_vec(),
            psk: (0..hash_len).map(|i| 0x40 + i as u8).collect(),
            ticket: (0..200u8).collect(),
        }
    }

    fn strength(&self) -> SecurityStrength {
        SecurityStrength::try_from(self.strength).unwrap()
    }

    /// The record: the version, the suite, the strength, when the ticket was received
    /// and when the server was authenticated, the lifetime, `ticket_age_add`, the name
    /// with its kind, the pre-shared key and the ticket.
    fn record(&self) -> Vec<u8> {
        let mut record = vec![self.version];
        record.extend(self.suite.0.to_be_bytes());
        record.push(self.strength);
        record.extend(self.received_at.to_be_bytes());
        record.extend(self.authenticated_at.to_be_bytes());
        record.extend(self.lifetime.to_be_bytes());
        record.extend(self.age_add.to_be_bytes());
        record.push(self.kind);
        record.push(self.name.len() as u8);
        record.extend(&self.name);
        record.push(self.psk.len() as u8);
        record.extend(&self.psk);
        record.extend((self.ticket.len() as u16).to_be_bytes());
        record.extend(&self.ticket);
        record
    }

    /// The binder of the session's key over `transcript`, which ends where a
    /// ClientHello's binders begin.
    fn binder(&self, transcript: &[u8]) -> Vec<u8> {
        let hash = suite_hash(self.suite, transcript);
        if self.suite == AES256 {
            let psk = PreSharedKey::<SHA384>::from_bytes(&self.psk, self.strength()).unwrap();
            let key = EarlySecret::with_psk(&psk).unwrap().binder_key(PSKKind::Resumption).unwrap();
            key.binder::<48>(&hash).unwrap().to_vec()
        } else {
            let psk = PreSharedKey::<SHA256>::from_bytes(&self.psk, self.strength()).unwrap();
            let key = EarlySecret::with_psk(&psk).unwrap().binder_key(PSKKind::Resumption).unwrap();
            key.binder::<32>(&hash).unwrap().to_vec()
        }
    }

    /// The scripted server takes the session: it selects the identity, its keys come of
    /// the session's key, and its flight is a resumed one.
    fn taken_by(&self, server: &mut Server) {
        server.selected = Some(0);
        server.psk = Some((self.psk.clone(), self.strength()));
        server.resumed = true;
    }
}

fn trusting<T>(test: impl FnOnce(&PKIXServerVerifier<'_>) -> T) -> T {
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    test(&PKIXServerVerifier::new(&anchors, &now))
}

fn same<'a>(config: ClientConfig<'a>) -> ClientConfig<'a> {
    config
}

/// A change to a configuration, as a closure of the type one is.
fn tune<F: for<'a> Fn(ClientConfig<'a>) -> ClientConfig<'a>>(change: F) -> F {
    change
}

/// Runs `test` with a client that was given `session` to resume at `now`, under a
/// configuration with resumption that `tune` has changed.
fn resuming<T>(
    tune: impl for<'a> Fn(ClientConfig<'a>) -> ClientConfig<'a>,
    session: &Session,
    now: u64,
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &Clock) -> T,
) -> T {
    trusting(|verifier| {
        let config = tune(ClientConfig::new(HOST, verifier).unwrap().with_resumption(clock()));
        let record = session.record();
        let parsed = ClientSession::from_bytes(&record).unwrap();
        let clock = clock();
        clock.set(now);
        let mut buffers = Buffers::new();
        let mut client =
            ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &parsed).unwrap();
        test(&mut client, clock)
    })
}

/// The ClientHello of a record, as the message and as it decodes.
fn hello_of(record: &[u8]) -> (&[u8], ClientHello<'_>) {
    let (content_type, hello) = record::read_plaintext(record).unwrap();
    assert_eq!(content_type, ContentType::Handshake);
    (hello, ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap())
}

/// Whether the ClientHello of `record` offers a pre-shared key. With resumption it lists
/// the one mode either way, and it never offers early data.
fn offers(record: &[u8]) -> bool {
    let (_, hello) = hello_of(record);
    let modes = hello.extensions.psk_key_exchange_modes().unwrap();
    assert_eq!(modes.iter().collect::<Vec<_>>(), [PskKeyExchangeMode::PSK_DHE_KE]);
    assert!(!hello.extensions.contains(ExtensionType::EARLY_DATA));
    assert!(hello.extensions.key_shares().unwrap().iter().next().is_some());
    hello.check_mandatory_extensions().unwrap();
    hello.extensions.contains(ExtensionType::PRE_SHARED_KEY)
}

/// The ClientHello of `record` offers `session` as its one identity, aged `age`
/// milliseconds, in the last extension, with the binder of the session's key over what of
/// the transcript is `before` the hello and the hello up to its binders.
fn assert_offers(record: &[u8], before: &[u8], session: &Session, age: u32) {
    assert!(offers(record));
    let (encoded, hello) = hello_of(record);
    let last = hello.extensions.iter().last().unwrap();
    assert_eq!(last.extension_type, ExtensionType::PRE_SHARED_KEY);
    let offered = hello.extensions.offered_psks().unwrap();
    let identities: Vec<_> = offered.identities().collect();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].identity, session.ticket);
    assert_eq!(identities[0].obfuscated_ticket_age, session.age_add.wrapping_add(age));
    let truncated = &encoded[..encoded.len() - offered.binders_len()];
    let binder = session.binder(&[before, truncated].concat());
    assert_eq!(offered.binders().collect::<Vec<_>>(), [&binder[..]]);
}

/// The client has failed with `error`, and its alert is what it wrote: in the clear, or
/// under the handshake keys the server has.
fn assert_refused(
    client: &mut ClientConnection<'_, '_>,
    server: Option<&mut Server>,
    error: TLSError,
    alert: AlertDescription,
) {
    assert_eq!(error.alert(), Some(alert), "{error:?}");
    let out = written(client);
    let (record, rest) = split_record(&out);
    assert!(rest.is_empty(), "one alert");
    let (content_type, content) = match server {
        Some(server) => server.open(record).unwrap(),
        None => {
            let (content_type, content) = record::read_plaintext(record).unwrap();
            (content_type, content.to_vec())
        }
    };
    assert_eq!(content_type, ContentType::Alert);
    assert_eq!(content, Alert::new(alert).encode());
    assert_eq!(client.process(&mut rng()), Err(error));
    assert!(!client.is_resumed() || error.alert() != Some(AlertDescription::IllegalParameter));
}

/// Sections 4.3.9, 4.3.11 and 4.3.11.1: the session goes in the last extension, under
/// its ticket and its age with `ticket_age_add`, with a binder under its key and its
/// hash over the hello it is in; `psk_dhe_ke` is the one mode, and there is a key share.
#[test]
fn a_session_is_offered_last_with_its_age_and_a_binder_over_the_hello() {
    for (suite, age) in [(AES128, 6), (AES256, 0), (CHACHA, 3_599_999)] {
        let mut session = Session::new(suite);
        // An age that wraps with what is added to it.
        if suite == CHACHA {
            session.age_add = 0xFFFF_FFFF;
        }
        resuming(same, &session, RECEIVED + u64::from(age), |client, _| {
            assert_offers(&written(client), &[], &session, age);
            assert!(!client.is_resumed());
        });
    }
    // A long ticket, and each strength a session may have.
    for strength in [SecurityStrength::_112bit, SecurityStrength::_192bit] {
        let mut session = Session::new(AES256);
        session.strength = strength as u8;
        session.ticket = vec![0xA5; 3000];
        resuming(same, &session, RECEIVED + 1, |client, _| {
            assert_offers(&written(client), &[], &session, 1);
        });
    }
}

/// A connection that is given no session lists the mode, so that the server sends
/// tickets, and offers no key; one without resumption has neither extension.
#[test]
fn the_mode_is_listed_with_resumption_and_nothing_without() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng()).unwrap();
        let record = written(&mut client);
        let (_, hello) = hello_of(&record);
        assert!(!hello.extensions.contains(ExtensionType::PSK_KEY_EXCHANGE_MODES));
        assert!(!hello.extensions.contains(ExtensionType::PRE_SHARED_KEY));

        let with = config.with_resumption(clock());
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(&with, buffers.lend(), &mut rng()).unwrap();
        assert!(!offers(&written(&mut client)));

        // A session is not given to a configuration without resumption.
        let record = Session::new(AES128).record();
        let session = ClientSession::from_bytes(&record).unwrap();
        let clock = clock();
        clock.set(RECEIVED);
        let mut buffers = Buffers::new();
        let refused = ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &session);
        assert_eq!(
            refused.err(),
            Some(TLSError::InvalidInput("the configuration is without resumption"))
        );
    });
}

/// A whole resumed handshake: the server's flight is EncryptedExtensions and Finished,
/// under keys that come of the session's key and the key exchange.
fn resume(
    client: &mut ClientConnection<'_, '_>,
    session: &Session,
    suite: CipherSuite,
    group: SupportedGroup,
) -> Server {
    let mut server = Server::accept(&written(client), suite, group);
    session.taken_by(&mut server);
    let mut input = server.server_hello(Tweak::None);
    input.extend(server.flight(&pki().p256, Flight::new(P256_SHA256), Tweak::None, Layout::One));
    let seen = give(client, &input).unwrap();
    assert_eq!(seen.statuses, [Status::Progressed, Status::Established]);
    assert!(client.is_resumed());
    server.read_client_finished(&seen.written);
    server
}

fn exchange(client: &mut ClientConnection<'_, '_>, server: &mut Server) {
    assert_eq!(client.send(b"from the client"), Ok(15));
    let (content_type, content) = server.open(&written(client)).unwrap();
    assert_eq!(
        (content_type, &content[..]),
        (ContentType::ApplicationData, &b"from the client"[..])
    );
    let record = server.seal(ContentType::ApplicationData, b"from the server");
    assert_eq!(give(client, &record).unwrap().data, b"from the server");
    let mut exported = KeyMaterial::<32>::default();
    client
        .export_keying_material_out(b"EXPERIMENTAL resumed", b"context", 32, &mut exported)
        .unwrap();
    assert_eq!(exported.ref_to_bytes(), server.export(b"EXPERIMENTAL resumed", b"context", 32));
}

/// Section 2.2: a server that takes the session sends no certificate and is the one that
/// holds the session's key: its Finished, the client's, the application's keys and the
/// exporter all come of it. The connection is as strong as the weaker of the session
/// and the new key exchange, under any suite of the session's hash.
#[test]
fn a_server_that_takes_the_session_is_authenticated_by_its_key() {
    use SecurityStrength::{_112bit, _128bit, _192bit, _256bit};
    let cases = [
        (AES128, _128bit, AES128, X25519, _128bit),
        (AES128, _128bit, CHACHA, SupportedGroup::X25519MLKEM768, _128bit),
        (CHACHA, _112bit, AES128, SupportedGroup::Secp384r1, _112bit),
        // 256 bits are not carried by a SHA-256 suite's secrets.
        (AES128, _256bit, AES128, SupportedGroup::Secp384r1, _128bit),
        (AES256, _192bit, AES256, SupportedGroup::Secp384r1, _192bit),
        (AES256, _192bit, AES256, X25519, _128bit),
        (AES256, _128bit, AES256, SupportedGroup::Secp384r1, _128bit),
        (AES256, _112bit, AES256, SupportedGroup::MLKEM1024, _112bit),
        // Nor 256 by a SHA-384 suite's.
        (AES256, _256bit, AES256, SupportedGroup::MLKEM1024, _192bit),
    ];
    for (of, strength, suite, group, expected) in cases {
        let mut session = Session::new(of);
        session.strength = strength as u8;
        let groups = tune(move |config| {
            let shares: &'static [SupportedGroup] = match group {
                SupportedGroup::Secp384r1 => &[SupportedGroup::Secp384r1],
                SupportedGroup::MLKEM1024 => &[SupportedGroup::MLKEM1024],
                SupportedGroup::X25519MLKEM768 => &[SupportedGroup::X25519MLKEM768],
                _ => &[X25519],
            };
            config.with_groups(&SupportedGroup::ALL, shares).unwrap()
        });
        resuming(groups, &session, RECEIVED + 1000, |client, _| {
            let mut server = resume(client, &session, suite, group);
            assert_eq!(client.cipher_suite(), Some(suite));
            assert_eq!(client.group(), Some(group));
            assert_eq!(client.security_strength(), expected, "{of:?} {strength:?} {group:?}");
            exchange(client, &mut server);
        });
    }
}

/// A server that does not take the session says nothing of it, and the handshake is the
/// full one: its certificates are verified, and a flight without them is refused.
#[test]
fn a_server_that_declines_is_authenticated_by_its_certificate() {
    let session = Session::new(AES128);
    let declined = |credential: &Credential, tweak: Tweak| {
        resuming(same, &session, RECEIVED, |client, _| {
            let record = written(client);
            assert!(offers(&record));
            let mut server = Server::accept(&record, AES128, X25519);
            let mut input = server.server_hello(Tweak::None);
            input.extend(server.flight(credential, Flight::new(P256_SHA256), tweak, Layout::One));
            let seen = give(client, &input);
            assert!(!client.is_resumed());
            if let Ok(seen) = &seen {
                assert_eq!(seen.statuses, [Status::Progressed, Status::Established]);
                server.read_client_finished(&seen.written);
                assert_eq!(client.security_strength(), SecurityStrength::_128bit);
                exchange(client, &mut server);
            }
            seen.map(drop)
        })
    };
    assert_eq!(declined(&pki().p256, Tweak::None), Ok(()));
    // A chain under a root that is not trusted.
    let error = declined(&pki().stranger, Tweak::None).unwrap_err();
    assert_eq!(error.alert(), Some(AlertDescription::UnknownCA), "{error:?}");
    // The key's signature is checked.
    let error = declined(&pki().p256, Tweak::SignsAnotherTranscript).unwrap_err();
    assert_eq!(error.alert(), Some(AlertDescription::DecryptError), "{error:?}");
    // And neither message can be left out.
    for tweak in [Tweak::NoAuthentication, Tweak::NoCertificateVerify] {
        let error = declined(&pki().p256, tweak).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::UnexpectedMessage), "{tweak:?}");
    }
}

/// Selecting the identity does not authenticate a server: the client's keys come of the
/// session's key from the ServerHello on, so a flight under keys that do not, or that
/// come of another key, does not open.
#[test]
fn a_selected_identity_does_not_stand_in_for_the_key() {
    let session = Session::new(AES128);
    let mut other = session.psk.clone();
    other[31] ^= 1;
    for psk in [None, Some((other, SecurityStrength::_128bit))] {
        for resumed in [true, false] {
            resuming(same, &session, RECEIVED, |client, _| {
                let mut server = Server::accept(&written(client), AES128, X25519);
                server.selected = Some(0);
                server.psk = psk.clone();
                server.resumed = resumed;
                let hello = server.server_hello(Tweak::None);
                assert_eq!(give(client, &hello).unwrap().statuses, [Status::Progressed]);
                let flight =
                    server.flight(&pki().p256, Flight::new(P256_SHA256), Tweak::None, Layout::One);
                let error = give(client, &flight).unwrap_err();
                assert_eq!(error.alert(), Some(AlertDescription::BadRecordMAC));
                assert!(client.is_handshaking());
            });
        }
    }
}

/// Section 4.3.11: "Clients MUST verify that the server's selected_identity is within the
/// range supplied by the client, that the server selected a cipher suite indicating a
/// Hash associated with the PSK, and that a server "key_share" extension is present ...
/// If these values are not consistent, the client MUST abort the handshake with an
/// "illegal_parameter" alert."
#[test]
fn a_server_hello_that_selects_a_key_wrongly_is_an_illegal_parameter() {
    let illegal = AlertDescription::IllegalParameter;
    let cases = [
        ("an identity past the one offered", AES128, AES128, Some(1), Tweak::None, illegal),
        ("the last identity there could be", AES128, AES128, Some(0xFFFF), Tweak::None, illegal),
        ("a suite of another hash", AES128, AES256, Some(0), Tweak::None, illegal),
        ("a suite of another hash", AES256, CHACHA, Some(0), Tweak::None, illegal),
        ("no key share", AES128, AES128, Some(0), Tweak::NoKeyShare, illegal),
        // Without the identity the missing share is what it was.
        (
            "no key share",
            AES128,
            AES128,
            None,
            Tweak::NoKeyShare,
            AlertDescription::MissingExtension,
        ),
    ];
    for (what, of, suite, selected, tweak, alert) in cases {
        let session = Session::new(of);
        resuming(same, &session, RECEIVED, |client, _| {
            let mut server = Server::accept(&written(client), suite, X25519);
            server.selected = selected;
            let error = give(client, &server.server_hello(tweak)).expect_err(what);
            assert_refused(client, None, error, alert);
            assert!(!client.is_resumed(), "{what}");
        });
    }
}

/// Section 4.3: a `pre_shared_key` in a ServerHello answers one in the ClientHello, and
/// where the session was not offered it is an extension that was not asked for.
#[test]
fn a_selected_identity_that_answers_no_offer_is_an_unsupported_extension() {
    let unasked = AlertDescription::UnsupportedExtension;
    let selects = |client: &mut ClientConnection<'_, '_>| {
        let record = written(client);
        assert!(!offers(&record));
        let mut server = Server::accept(&record, AES128, X25519);
        server.selected = Some(0);
        let error = give(client, &server.server_hello(Tweak::None)).unwrap_err();
        assert_refused(client, None, error, unasked);
    };
    // No session was given.
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap().with_resumption(clock());
        let mut buffers = Buffers::new();
        selects(&mut ClientConnection::new(&config, buffers.lend(), &mut rng()).unwrap());
    });
    // The session had expired.
    let session = Session::new(AES128);
    resuming(same, &session, RECEIVED + 3_600_001, |client, _| selects(client));
}

/// Section 2.2: "As the server is authenticating via a PSK, it does not send a
/// Certificate or a CertificateVerify message", and Section 4.4.2 has a
/// CertificateRequest come from "A server which is authenticating with a certificate".
/// The resumed flight is held to that, to what was asked for, early data never having
/// been, and to its Finished.
#[test]
fn a_resumed_flight_is_encrypted_extensions_and_finished() {
    use AlertDescription::{DecodeError, DecryptError, UnexpectedMessage, UnsupportedExtension};
    let requesting = Flight { request_certificate: true, ..Flight::new(P256_SHA256) };
    let plain = Flight::new(P256_SHA256);
    let cases = [
        ("a Certificate", false, plain, Tweak::None, UnexpectedMessage),
        ("a CertificateRequest", true, requesting, Tweak::None, UnexpectedMessage),
        (
            "a CertificateRequest and a Certificate",
            false,
            requesting,
            Tweak::None,
            UnexpectedMessage,
        ),
        ("a NewSessionTicket", true, plain, Tweak::TicketInFlight, UnexpectedMessage),
        ("no EncryptedExtensions", true, plain, Tweak::NoEncryptedExtensions, UnexpectedMessage),
        ("early data", true, plain, Tweak::EarlyData, UnsupportedExtension),
        ("a Finished that is not the key's", true, plain, Tweak::FinishedWrong, DecryptError),
        ("a short Finished", true, plain, Tweak::FinishedShort, DecodeError),
    ];
    for (what, without_certificate, flight, tweak, alert) in cases {
        let session = Session::new(AES128);
        resuming(same, &session, RECEIVED, |client, _| {
            let mut server = Server::accept(&written(client), AES128, X25519);
            session.taken_by(&mut server);
            server.resumed = without_certificate;
            let hello = server.server_hello(Tweak::None);
            assert_eq!(give(client, &hello).unwrap().statuses, [Status::Progressed]);
            // Not before the server's Finished has been checked under the session's key.
            assert!(!client.is_resumed());
            let records = server.flight(&pki().p256, flight, tweak, Layout::Each);
            let error = give(client, &records).expect_err(what);
            assert_refused(client, Some(&mut server), error, alert);
            assert!(client.is_handshaking(), "{what}");
        });
    }
}

fn retry_to(
    client: &mut ClientConnection<'_, '_>,
    suite: CipherSuite,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let first = written(client);
    let (request, transcript) = hello_retry_request(&first, suite, |e| {
        e.selected_group(NamedGroup::SECP256R1)?;
        e.selected_version(ProtocolVersion::TLS_1_3)
    });
    let seen = give(client, &request).unwrap();
    assert_eq!(seen.statuses, [Status::Progressed]);
    let second = seen.written.strip_prefix(&[0x14, 3, 3, 0, 1, 1]).unwrap().to_vec();
    (first, transcript, second)
}

/// Sections 4.2.2 and 4.3.11.2: the second ClientHello offers the session again, with
/// its age as it is then and a binder over the first hello's `message_hash`, the
/// HelloRetryRequest and the second hello, and the handshake over the two is one a
/// server that holds the key agrees with.
#[test]
fn a_second_client_hello_offers_the_session_with_its_age_and_binder_again() {
    for (of, suite) in [(AES128, AES128), (AES128, CHACHA), (AES256, AES256)] {
        let session = Session::new(of);
        resuming(same, &session, RECEIVED + 10, |client, clock| {
            let first = written(client);
            assert_offers(&first, &[], &session, 10);
            let (request, transcript) = hello_retry_request(&first, suite, |e| {
                e.selected_group(NamedGroup::SECP256R1)?;
                e.cookie(&[0xC0; 40])?;
                e.selected_version(ProtocolVersion::TLS_1_3)
            });
            clock.advance(250);
            let seen = give(client, &request).unwrap();
            let second = seen.written.strip_prefix(&[0x14, 3, 3, 0, 1, 1]).unwrap();
            assert_offers(second, &transcript, &session, 260);

            let group = SupportedGroup::Secp256r1;
            let mut server = Server::accept_second(transcript, second, suite, group);
            session.taken_by(&mut server);
            let mut input = server.server_hello(Tweak::None);
            let flight = Flight::new(P256_SHA256);
            input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
            let seen = give(client, &input).unwrap();
            assert_eq!(seen.statuses, [Status::Progressed, Status::Established]);
            assert!(client.is_resumed());
            server.read_client_finished(&seen.written);
            exchange(client, &mut server);
        });
    }
}

/// Section 4.2.4: "in its updated ClientHello, the client SHOULD NOT offer any pre-shared
/// keys associated with a hash other than that of the selected cipher suite"; nor one
/// that has expired since the first. The handshake is then a full one, and a server that
/// selects the identity all the same is answering nothing.
#[test]
fn a_second_client_hello_leaves_out_a_session_it_cannot_resume() {
    // (the session's suite, its lifetime, the HelloRetryRequest's suite, the wait)
    let cases = [(AES128, 3600, AES256, 0), (AES256, 3600, CHACHA, 0), (AES128, 1, AES128, 1001)];
    for (of, lifetime, suite, wait) in cases {
        for selects in [false, true] {
            let mut session = Session::new(of);
            session.lifetime = lifetime;
            resuming(same, &session, RECEIVED, |client, clock| {
                clock.advance(wait);
                let (first, transcript, second) = retry_to(client, suite);
                assert!(offers(&first));
                assert!(!offers(&second));
                let group = SupportedGroup::Secp256r1;
                let mut server = Server::accept_second(transcript, &second, suite, group);
                if selects {
                    server.selected = Some(0);
                    let error = give(client, &server.server_hello(Tweak::None)).unwrap_err();
                    assert_refused(client, None, error, AlertDescription::UnsupportedExtension);
                    return;
                }
                let mut input = server.server_hello(Tweak::None);
                let flight = Flight::new(P256_SHA256);
                input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
                let seen = give(client, &input).unwrap();
                assert_eq!(seen.statuses, [Status::Progressed, Status::Established]);
                assert!(!client.is_resumed());
                server.read_client_finished(&seen.written);
            });
        }
    }
}

/// A second ClientHello is written after the HelloRetryRequest it answers, which is kept
/// in the handshake buffer: one that no longer fits there with its ticket goes without
/// it, and the handshake is a full one.
#[test]
fn a_second_client_hello_that_does_not_fit_with_its_ticket_goes_without() {
    let session = Session { ticket: vec![7; 1200], ..Session::new(AES128) };
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap().with_resumption(clock());
        clock().set(RECEIVED);
        let record = session.record();
        let parsed = ClientSession::from_bytes(&record).unwrap();
        let mut buffers = Buffers::new();
        let mut client =
            ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &parsed).unwrap();
        let hello_len = written(&mut client).len() - 5;
        // Room for the first ClientHello, and not for the second after the request.
        let mut buffers = Buffers::new();
        buffers.handshake = vec![0; hello_len + 40];
        let client =
            &mut ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &parsed)
                .unwrap();
        let first = written(client);
        assert!(offers(&first));
        // The same shares again, with a cookie.
        let (request, transcript) = hello_retry_request(&first, AES128, |e| {
            e.cookie(&[0xC0; 200])?;
            e.selected_version(ProtocolVersion::TLS_1_3)
        });
        let seen = give(client, &request).unwrap();
        let second = seen.written.strip_prefix(&[0x14, 3, 3, 0, 1, 1]).unwrap();
        assert!(!offers(second));
        let mut server = Server::accept_second(transcript, second, AES128, X25519);
        let mut input = server.server_hello(Tweak::None);
        // The server's certificate comes in records of their own, as the buffer wants.
        input.extend(server.flight(
            &pki().p256,
            Flight::new(P256_SHA256),
            Tweak::None,
            Layout::Each,
        ));
        let seen = give(client, &input).unwrap();
        assert_eq!(seen.statuses.last(), Some(&Status::Established));
        assert!(!client.is_resumed());
        server.read_client_finished(&seen.written);
    });
}

/// Sections 4.3.11.1 and 4.7.1, and the rule of this crate that a session is for the name
/// it was made with: a session that is not one to offer is left out, and the ClientHello
/// is the one of a connection that was given none.
#[test]
fn a_session_that_is_not_one_to_offer_is_left_out() {
    type Tune = for<'a> fn(ClientConfig<'a>) -> ClientConfig<'a>;
    let new = || Session::new(AES128);
    let with = |change: &dyn Fn(&mut Session)| {
        let mut session = new();
        change(&mut session);
        session
    };
    let hour = 3_600_000;
    let only_aes256: Tune = |config| config.with_cipher_suites(&[AES256]).unwrap();
    let only_chacha: Tune = |config| config.with_cipher_suites(&[CHACHA]).unwrap();
    let cases: Vec<(&str, Session, Tune, u64, bool)> = vec![
        ("as it is", new(), same, RECEIVED, true),
        ("at the end of its lifetime", new(), same, RECEIVED + hour, true),
        ("past its lifetime", new(), same, RECEIVED + hour + 1, false),
        ("from after the clock's time", new(), same, RECEIVED - 1, false),
        ("a lifetime of zero", with(&|s| s.lifetime = 0), same, RECEIVED, false),
        ("ten days, at seven", with(&|s| s.lifetime = 864_000), same, RECEIVED + 7 * DAY, true),
        (
            "ten days, past seven",
            with(&|s| s.lifetime = 864_000),
            same,
            RECEIVED + 7 * DAY + 1,
            false,
        ),
        (
            "the longest lifetime, past seven days",
            with(&|s| s.lifetime = u32::MAX),
            same,
            RECEIVED + 7 * DAY + 1,
            false,
        ),
        (
            "seven days from the authentication",
            with(&|s| s.authenticated_at = RECEIVED - 7 * DAY + hour),
            same,
            RECEIVED + hour,
            true,
        ),
        (
            "past seven days from the authentication",
            with(&|s| s.authenticated_at = RECEIVED - 7 * DAY + hour - 1),
            same,
            RECEIVED + hour,
            false,
        ),
        (
            "authenticated after the clock's time",
            with(&|s| s.authenticated_at = RECEIVED + 2),
            same,
            RECEIVED + 1,
            false,
        ),
        (
            "received after the clock's time",
            with(&|s| (s.received_at, s.authenticated_at) = (RECEIVED + 5, RECEIVED - 10)),
            same,
            RECEIVED,
            false,
        ),
        (
            "ten days, past seven, whenever it was authenticated",
            with(&|s| (s.lifetime, s.authenticated_at) = (864_000, RECEIVED + DAY)),
            same,
            RECEIVED + 7 * DAY + 1,
            false,
        ),
        ("another name", with(&|s| s.name = b"other.test".to_vec()), same, RECEIVED, false),
        ("a longer name", with(&|s| s.name = b"a.server.test".to_vec()), same, RECEIVED, false),
        (
            "the name in another case",
            with(&|s| s.name = b"SERVER.Test".to_vec()),
            same,
            RECEIVED,
            true,
        ),
        (
            "an address where the name is one",
            with(&|s| (s.kind, s.name) = (1, vec![192, 0, 2, 1])),
            same,
            RECEIVED,
            false,
        ),
        ("no suite of its hash", new(), only_aes256, RECEIVED, false),
        ("another suite of its hash", new(), only_chacha, RECEIVED, true),
        ("no suite of its hash", Session::new(AES256), only_chacha, RECEIVED, false),
    ];
    for (what, session, tune, now, offered) in cases {
        resuming(tune, &session, now, |client, _| {
            let record = written(client);
            assert_eq!(offers(&record), offered, "{what}");
            if offered {
                assert_offers(&record, &[], &session, (now - session.received_at) as u32);
            }
        });
    }
}

/// A session with a server at an address is offered to that address.
#[test]
fn a_session_with_an_address_is_for_that_address() {
    let cases: [(&str, u8, &[u8], bool); 6] = [
        ("192.0.2.1", 1, &[192, 0, 2, 1], true),
        ("192.0.2.1", 1, &[192, 0, 2, 2], false),
        ("192.0.2.1", 0, b"192.0.2.1", false),
        ("2001:db8::1", 1, &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], true),
        ("2001:db8::1", 1, &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], false),
        ("2001:db8::1", 1, &[0x20, 1, 0x0d, 0xb8], false),
    ];
    trusting(|verifier| {
        for (host, kind, name, offered) in cases {
            let config = ClientConfig::new(host, verifier).unwrap().with_resumption(clock());
            let mut session = Session::new(AES128);
            (session.kind, session.name) = (kind, name.to_vec());
            let record = session.record();
            let parsed = ClientSession::from_bytes(&record).unwrap();
            let clock = clock();
            clock.set(RECEIVED);
            let mut buffers = Buffers::new();
            let mut client =
                ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &parsed)
                    .unwrap();
            let record = written(&mut client);
            let (_, hello) = hello_of(&record);
            assert_eq!(
                hello.extensions.contains(ExtensionType::PRE_SHARED_KEY),
                offered,
                "{host} {name:?}"
            );
        }
    });
}

/// A record is a session's whole, of the version there is, with a key of its suite's
/// hash and a strength.
#[test]
fn a_session_record_is_checked_as_it_is_read() {
    let good = Session::new(AES128);
    assert!(ClientSession::from_bytes(&good.record()).is_ok());
    assert!(ClientSession::from_bytes(&Session::new(AES256).record()).is_ok());
    assert!(ClientSession::from_bytes(&Session::new(CHACHA).record()).is_ok());
    let longest =
        Session { name: vec![b'a'; 255], ticket: vec![7; 0xFFFF], ..Session::new(AES256) };
    assert_eq!(longest.record().len(), MAX_SESSION_LEN);
    assert!(ClientSession::from_bytes(&longest.record()).is_ok());

    let with = |change: &dyn Fn(&mut Session)| {
        let mut session = good.clone();
        change(&mut session);
        session.record()
    };
    let wrong = [
        ("another version", with(&|s| s.version = 2)),
        ("version zero", with(&|s| s.version = 0)),
        ("a suite this crate has not", with(&|s| s.suite = CipherSuite(0x1304))),
        ("no strength", with(&|s| s.strength = 0)),
        ("a strength there is not", with(&|s| s.strength = 5)),
        ("a key shorter than the hash", with(&|s| s.psk.truncate(31))),
        ("a key longer than the hash", with(&|s| s.psk.push(1))),
        ("a key of the other hash", with(&|s| s.psk = vec![1; 48])),
        ("a key of the other hash", Session { psk: vec![1; 32], ..Session::new(AES256) }.record()),
        ("a key that is all zero", with(&|s| s.psk = vec![0; 32])),
        ("no key", with(&|s| s.psk.clear())),
        ("no ticket", with(&|s| s.ticket.clear())),
        ("no name", with(&|s| s.name.clear())),
        ("a kind of name there is not", with(&|s| s.kind = 2)),
        ("an address of no length there is", with(&|s| (s.kind, s.name) = (1, vec![1; 5]))),
        ("something after the ticket", [good.record(), vec![0]].concat()),
        ("a record cut short", good.record()[..good.record().len() - 1].to_vec()),
        ("nothing", Vec::new()),
    ];
    for (what, record) in wrong {
        assert_eq!(
            ClientSession::from_bytes(&record).err(),
            Some(TLSError::InvalidInput("not a session's record")),
            "{what}"
        );
    }
    // Nothing of the key or the ticket is in what a session prints: its suite, its
    // strength and its lifetime are.
    let record = good.record();
    let printed = format!("{:?}", ClientSession::from_bytes(&record).unwrap());
    assert!(!printed.contains("64") && !printed.contains("40, 41"), "{printed}");
    assert_eq!(
        printed,
        "ClientSession { suite: TLS_AES_128_GCM_SHA256, strength: _128bit, lifetime: 3600, .. }"
    );
}

/// The ClientHello is as long as its ticket makes it, and the buffers have to hold it.
#[test]
fn a_hello_with_a_ticket_the_buffers_do_not_hold_is_refused() {
    let session = Session { ticket: vec![7; 9000], ..Session::new(AES128) };
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap().with_resumption(clock());
        let record = session.record();
        let parsed = ClientSession::from_bytes(&record).unwrap();
        let clock = clock();
        clock.set(RECEIVED);
        let mut buffers = Buffers::new();
        let refused = ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &parsed);
        assert!(matches!(refused, Err(TLSError::OutputTooShort { .. })), "{:?}", refused.err());
        let mut buffers = Buffers::new();
        buffers.handshake = vec![0; 16384];
        let mut client =
            ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &parsed).unwrap();
        assert_offers(&written(&mut client), &[], &session, 0);
    });
}

/// The longest ServerHello is a resumed one: a session id, the selected identity and
/// ML-KEM-1024's ciphertext, which the least incoming buffer holds.
#[test]
fn the_smallest_incoming_buffer_takes_the_longest_resumed_server_hello() {
    let session = Session::new(AES128);
    trusting(|verifier| {
        let groups = [SupportedGroup::MLKEM1024];
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_resumption(clock())
            .with_groups(&groups, &groups)
            .unwrap()
            .with_record_size_limit(Some(64))
            .unwrap();
        let record = session.record();
        let parsed = ClientSession::from_bytes(&record).unwrap();
        let clock = clock();
        clock.set(RECEIVED);
        let mut buffers = Buffers { incoming: vec![0; MIN_INCOMING_LEN], ..Buffers::new() };
        let mut client =
            ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &parsed).unwrap();
        let mut server = Server::accept(&written(&mut client), AES128, SupportedGroup::MLKEM1024);
        session.taken_by(&mut server);
        let mut input = server.server_hello(Tweak::None);
        assert_eq!(input.len(), MIN_INCOMING_LEN);
        let flight = Flight::new(P256_SHA256);
        input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::Fragments(63)));
        let seen = give(&mut client, &input).unwrap();
        assert_eq!(seen.statuses.last(), Some(&Status::Established));
        assert!(client.is_resumed());
    });
}

/// Runs `test` with a client of a configuration with resumption, as `tune` has changed
/// it, that has done a full handshake with a scripted server under `suite` and `group`,
/// in buffers whose handshake buffer is `handshake` octets.
fn connected<T>(
    tune: impl for<'a> Fn(ClientConfig<'a>) -> ClientConfig<'a>,
    suite: CipherSuite,
    group: SupportedGroup,
    handshake: usize,
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut Server) -> T,
) -> T {
    connected_as(true, tune, suite, group, handshake, test)
}

/// As [`connected`], with resumption or without, at [`RECEIVED`] by the clock.
fn connected_as<T>(
    resumption: bool,
    tune: impl for<'a> Fn(ClientConfig<'a>) -> ClientConfig<'a>,
    suite: CipherSuite,
    group: SupportedGroup,
    handshake: usize,
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut Server) -> T,
) -> T {
    trusting(|verifier| {
        clock().set(RECEIVED);
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let config = tune(if resumption { config.with_resumption(clock()) } else { config });
        let mut buffers = Buffers::new();
        buffers.handshake = vec![0; handshake];
        let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng()).unwrap();
        let mut server = Server::accept(&written(&mut client), suite, group);
        let mut input = server.server_hello(Tweak::None);
        let flight = Flight::new(P256_SHA256);
        input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
        let seen = give(&mut client, &input).unwrap();
        assert_eq!(seen.statuses.last(), Some(&Status::Established));
        server.read_client_finished(&seen.written);
        test(&mut client, &mut server)
    })
}

/// The next session of the client, taken at `now`: its record.
fn session_of(client: &mut ClientConnection<'_, '_>, now: u64) -> Option<Vec<u8>> {
    let mut out = vec![0xEEu8; MAX_SESSION_LEN];
    clock().set(now);
    let len = client.session_out(&mut out).unwrap();
    assert!(out[len..].iter().all(|octet| *octet == 0), "the rest is cleared");
    (len > 0).then(|| out[..len].to_vec())
}

const TICKET: [u8; 5] = *b"tick1";

/// Section 4.7.1: a NewSessionTicket is kept, [`Status::SessionReceived`] says so, and
/// the session's record has the ticket, its lifetime and `ticket_age_add`, the suite and
/// the name, when it was taken, and "The PSK associated with the ticket", of its nonce,
/// as strong as the connection: one a later connection resumes.
#[test]
fn a_ticket_is_kept_as_a_session_with_the_key_of_its_nonce() {
    use SecurityStrength::{_128bit, _192bit};
    let cases: [(_, _, &'static [SupportedGroup], _); 6] = [
        (AES128, X25519, &[X25519], _128bit),
        (CHACHA, SupportedGroup::X25519MLKEM768, &[SupportedGroup::X25519MLKEM768], _128bit),
        (AES256, X25519, &[X25519], _128bit),
        (AES256, SupportedGroup::Secp384r1, &[SupportedGroup::Secp384r1], _192bit),
        (AES256, SupportedGroup::MLKEM1024, &[SupportedGroup::MLKEM1024], _192bit),
        (AES128, SupportedGroup::Secp384r1, &[SupportedGroup::Secp384r1], _128bit),
    ];
    for (suite, group, shares, strength) in cases {
        let groups = tune(move |config| config.with_groups(shares, shares).unwrap());
        let record = connected(groups, suite, group, 8192, |client, server| {
            assert_eq!(session_of(client, RECEIVED), None);
            let nonce = [7u8, 7];
            let ticket = new_session_ticket(3600, 0x0102_0304, &nonce, &TICKET, &[]);
            let record = server.seal(ContentType::Handshake, &ticket);
            assert_eq!(give(client, &record).unwrap().statuses, [Status::SessionReceived]);
            let (psk, psk_strength) = server.ticket_psk(&nonce);
            assert_eq!(psk_strength, strength);
            let expected = Session {
                strength: strength as u8,
                age_add: 0x0102_0304,
                psk,
                ticket: TICKET.to_vec(),
                ..Session::new(suite)
            };
            let record = session_of(client, RECEIVED).unwrap();
            assert_eq!(record, expected.record());
            assert_eq!(session_of(client, RECEIVED), None);
            exchange(client, server);
            record
        });
        // The record is one to resume, which a server that holds its key takes.
        let session = Session {
            strength: strength as u8,
            age_add: 0x0102_0304,
            psk: record[record.len() - 7 - if suite == AES256 { 48 } else { 32 }..record.len() - 7]
                .to_vec(),
            ticket: TICKET.to_vec(),
            ..Session::new(suite)
        };
        assert_eq!(record, session.record());
        resuming(groups, &session, RECEIVED + 5000, |client, _| {
            assert_offers(&written_copy(client), &[], &session, 5000);
        });
    }
}

/// What the client has written, which is put back to be taken again.
fn written_copy(client: &mut ClientConnection<'_, '_>) -> Vec<u8> {
    written(client)
}

/// A session of a resumed connection rests on the authentication of the first: its
/// record has that time, and the time its own ticket was taken; and every session of
/// one connection has the same.
#[test]
fn a_resumed_connections_sessions_rest_on_the_first_authentication() {
    let mut first = Session::new(AES128);
    first.authenticated_at = RECEIVED - 2 * DAY;
    first.lifetime = 604_800;
    resuming(same, &first, RECEIVED + 1000, |client, clock| {
        let mut server = resume(client, &first, AES128, X25519);
        clock.set(RECEIVED + 3000);
        let ticket = new_session_ticket(60, 9, &[1], &TICKET, &[]);
        let record = server.seal(ContentType::Handshake, &ticket);
        assert_eq!(give(client, &record).unwrap().statuses, [Status::SessionReceived]);
        let expected = Session {
            received_at: RECEIVED + 3000,
            authenticated_at: RECEIVED - 2 * DAY,
            lifetime: 60,
            age_add: 9,
            psk: server.ticket_psk(&[1]).0,
            ticket: TICKET.to_vec(),
            ..Session::new(AES128)
        };
        assert_eq!(session_of(client, RECEIVED + DAY).unwrap(), expected.record());
    });
    // On a connection that was not resumed the authentication is the handshake's,
    // however long the connection lasts and whenever its sessions are taken.
    connected(same, AES128, X25519, 8192, |client, server| {
        for (nonce, came) in [(1u8, RECEIVED + 7000), (2, RECEIVED + 3 * DAY)] {
            clock().set(came);
            let ticket = new_session_ticket(60, 9, &[nonce], &TICKET, &[]);
            let record = server.seal(ContentType::Handshake, &ticket);
            assert_eq!(give(client, &record).unwrap().statuses, [Status::SessionReceived]);
            let expected = Session {
                received_at: came,
                authenticated_at: RECEIVED,
                lifetime: 60,
                age_add: 9,
                psk: server.ticket_psk(&[nonce]).0,
                ticket: TICKET.to_vec(),
                ..Session::new(AES128)
            };
            assert_eq!(session_of(client, RECEIVED + 10 * DAY).unwrap(), expected.record());
        }
    });
}

/// "The client's view of the age of a ticket is the time since the receipt of the
/// NewSessionTicket message. Clients MUST NOT attempt to use tickets which have ages
/// greater than the "ticket_lifetime" value" (Section 4.3.11.1): a session taken ten days
/// after its ticket came has the time the ticket came at, and is not offered.
#[test]
fn a_session_taken_late_is_as_old_as_its_ticket() {
    let (record, psk) = connected(same, AES128, X25519, 8192, |client, server| {
        let ticket = new_session_ticket(3600, 9, &[1], &TICKET, &[]);
        let record = server.seal(ContentType::Handshake, &ticket);
        assert_eq!(give(client, &record).unwrap().statuses, [Status::SessionReceived]);
        (session_of(client, RECEIVED + 10 * DAY).unwrap(), server.ticket_psk(&[1]).0)
    });
    let expected = Session {
        lifetime: 3600,
        age_add: 9,
        ticket: TICKET.to_vec(),
        psk,
        ..Session::new(AES128)
    };
    assert_eq!((expected.received_at, expected.authenticated_at), (RECEIVED, RECEIVED));
    assert_eq!(record, expected.record());
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap().with_resumption(clock());
        let session = ClientSession::from_bytes(&record).unwrap();
        for (now, offered) in [(RECEIVED + 10 * DAY + 1_800_000, false), (RECEIVED + 1000, true)] {
            clock().set(now);
            let mut buffers = Buffers::new();
            let mut client =
                ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &session)
                    .unwrap();
            assert_eq!(offers(&written(&mut client)), offered, "at {now}");
        }
    });
}

/// "Servers MAY send multiple tickets on a single connection, either immediately after
/// each other or after specific events": each is kept until it is taken, the oldest
/// first, however the tickets lie in their records, and among the server's KeyUpdates
/// and its data.
#[test]
fn tickets_are_kept_in_the_order_they_came() {
    for layout in [Layout::One, Layout::Each, Layout::Fragments(7)] {
        connected(same, AES128, X25519, 8192, |client, server| {
            let tickets: Vec<Vec<u8>> = (0..4u8)
                .map(|i| new_session_ticket(100 + u32::from(i), 1, &[i], &[b't', i], &[]))
                .collect();
            let one = matches!(layout, Layout::One);
            let records = server.handshake_records(&tickets[..3], layout);
            let seen = give(client, &records).unwrap();
            assert!(seen.statuses.contains(&Status::SessionReceived));
            assert!(
                seen.statuses.iter().all(|status| {
                    matches!(status, Status::SessionReceived | Status::Progressed)
                })
            );
            if one {
                assert_eq!(seen.statuses, [Status::SessionReceived]);
            }
            // The first is taken, and another comes after a KeyUpdate and data.
            let lifetime = |record: &[u8]| u32::from_be_bytes(record[20..24].try_into().unwrap());
            assert_eq!(lifetime(&session_of(client, RECEIVED).unwrap()), 100);
            let mut records = server.key_update(KeyUpdate::NotRequested);
            records.extend(server.seal(ContentType::ApplicationData, b"data"));
            records.extend(server.seal(ContentType::Handshake, &tickets[3]));
            let seen = give(client, &records).unwrap();
            assert_eq!(seen.data, b"data");
            assert_eq!(seen.statuses, [Status::Progressed, Status::SessionReceived]);
            for (i, expected) in [(1u8, 101), (2, 102), (3, 103)] {
                let record = session_of(client, RECEIVED).unwrap();
                assert_eq!(lifetime(&record), expected);
                let session = ClientSession::from_bytes(&record).unwrap();
                let _ = session;
                let psk = server.ticket_psk(&[i]).0;
                assert_eq!(record[record.len() - 4 - 32..record.len() - 4], psk[..]);
            }
            assert_eq!(session_of(client, RECEIVED), None);
            exchange(client, server);
        });
    }
}

/// A record's messages are all read in the call that reads it while the outgoing buffer
/// has the room a connection keeps for what a message may call for, 160 octets; with one
/// octet less nothing is read until what is waiting has been taken.
#[test]
fn a_records_messages_are_read_with_exactly_the_room_that_is_kept() {
    for short in [0, 1] {
        connected(same, AES128, X25519, 8192, |client, server| {
            let tickets: Vec<Vec<u8>> = (0..2u8)
                .map(|i| new_session_ticket(100 + u32::from(i), 1, &[i], &[b't', i], &[]))
                .collect();
            let record = server.handshake_records(&tickets, Layout::One);
            // Two records, of a header, the data, its type and a tag each.
            let data = vec![7u8; 17000 - 2 * (5 + 1 + 16) - 160 + short];
            assert_eq!(client.send(&data), Ok(data.len()));
            assert_eq!(client.read_tls(&record), record.len());
            if short == 1 {
                assert_eq!(client.process(&mut rng()), Ok(Status::WantsWrite));
                assert_eq!(session_of(client, RECEIVED), None);
                return;
            }
            assert_eq!(client.process(&mut rng()), Ok(Status::SessionReceived));
            assert_eq!(client.process(&mut rng()), Ok(Status::WantsRead));
            assert!(session_of(client, RECEIVED).is_some());
            assert!(session_of(client, RECEIVED).is_some());
        });
    }
}

/// A ticket's lifetime: "The value of zero indicates that the ticket should be discarded
/// immediately", and "Clients MUST NOT use tickets for longer than 7 days after
/// issuance, regardless of the ticket_lifetime", so a longer one is kept as seven days.
#[test]
fn a_tickets_lifetime_is_none_to_seven_days() {
    connected(same, AES128, X25519, 8192, |client, server| {
        let record =
            server.seal(ContentType::Handshake, &new_session_ticket(0, 1, &[0], &TICKET, &[]));
        assert_eq!(give(client, &record).unwrap().statuses, [Status::Progressed]);
        assert_eq!(session_of(client, RECEIVED), None);
        for (sent, kept) in
            [(1u32, 1u32), (604_800, 604_800), (604_801, 604_800), (u32::MAX, 604_800)]
        {
            let ticket = new_session_ticket(sent, 1, &[0], &TICKET, &[]);
            let record = server.seal(ContentType::Handshake, &ticket);
            assert_eq!(give(client, &record).unwrap().statuses, [Status::SessionReceived]);
            let record = session_of(client, RECEIVED).unwrap();
            assert_eq!(record[20..24], kept.to_be_bytes());
            assert!(ClientSession::from_bytes(&record).is_ok());
        }
    });
}

/// "Clients MUST ignore unrecognized extensions", and the one there is, `early_data`,
/// leaves nothing in the record: the session is offered without early data.
#[test]
fn a_tickets_extensions_leave_nothing_in_its_session() {
    connected(same, AES128, X25519, 8192, |client, server| {
        let plain = new_session_ticket(60, 1, &[0], &TICKET, &[]);
        let record = server.seal(ContentType::Handshake, &plain);
        give(client, &record).unwrap();
        let expected = session_of(client, RECEIVED).unwrap();
        let extended = new_session_ticket(
            60,
            1,
            &[0],
            &TICKET,
            &[(ExtensionType::EARLY_DATA, &[0, 0, 0x40, 0]), (ExtensionType(0xFF55), b"what")],
        );
        let record = server.seal(ContentType::Handshake, &extended);
        assert_eq!(give(client, &record).unwrap().statuses, [Status::SessionReceived]);
        let record = session_of(client, RECEIVED).unwrap();
        assert_eq!(record, expected);
        trusting(|verifier| {
            let config = ClientConfig::new(HOST, verifier).unwrap().with_resumption(clock());
            let session = ClientSession::from_bytes(&record).unwrap();
            let clock = clock();
            clock.set(RECEIVED + 1);
            let mut buffers = Buffers::new();
            let mut client =
                ClientConnection::new_resuming(&config, buffers.lend(), &mut rng(), &session)
                    .unwrap();
            assert!(offers(&written(&mut client)));
        });
    });
}

/// A NewSessionTicket that does not decode ends the connection with `decode_error`, with
/// resumption; without it "Clients which receive a NewSessionTicket message but do not
/// support resumption MUST silently ignore this message", and nothing is kept.
#[test]
fn a_ticket_is_read_only_with_resumption() {
    let good = new_session_ticket(60, 1, &[0], &TICKET, &[]);
    let mut trailing = good.clone();
    trailing.push(0);
    trailing[3] += 1;
    // `opaque ticket<1..2^16-1>`.
    let empty = [&[4u8, 0, 0, 13][..], &[0, 0, 0, 60, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0]].concat();
    let empty = [&empty[..4], &empty[4..17]].concat();
    for bad in [&trailing, &empty] {
        connected(same, AES128, X25519, 8192, |client, server| {
            let record = server.seal(ContentType::Handshake, bad);
            let error = give(client, &record).unwrap_err();
            assert_eq!(error.alert(), Some(AlertDescription::DecodeError));
            let clock = clock();
            clock.set(RECEIVED);
            assert_eq!(client.session_out(&mut [0u8; 64]), Err(error));
        });
        connected_as(false, same, AES128, X25519, 8192, |client, server| {
            let record = server.handshake_records(&[bad.clone(), good.clone()], Layout::One);
            assert_eq!(give(client, &record).unwrap().statuses, [Status::Progressed]);
            assert_eq!(session_of(client, RECEIVED), None);
            exchange(client, server);
        });
    }
    // Any other handshake message after the handshake is out of place, as ever.
    connected(same, AES128, X25519, 8192, |client, server| {
        let record = server.seal(ContentType::Handshake, &[13, 0, 0, 3, 0, 0, 0]);
        let error = give(client, &record).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::UnexpectedMessage));
    });
}

/// Tickets are kept in the handshake buffer: one there is not the room for is passed
/// over, whatever its length, later ones that fit are kept, and the room a KeyUpdate
/// needs is never given to a ticket. Taking a session makes the room for another.
#[test]
fn a_ticket_the_handshake_buffer_does_not_hold_is_passed_over() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap().with_resumption(clock());
        let handshake = config.flight_len().max(2048);
        connected(same, AES128, X25519, handshake, |client, server| {
            // The message of a ticket of `len` octets, with a nonce of one, and the
            // eight octets of the time it came at.
            let message = |len: usize| 4 + 4 + 4 + 2 + 2 + len + 2 + 8;
            let ticket =
                |nonce: u8, len: usize| new_session_ticket(60, 1, &[nonce], &vec![nonce; len], &[]);
            // Sixteen octets are left for the messages that are still to be read.
            let most = handshake - 16 - message(0);
            let too_long = server.seal(ContentType::Handshake, &ticket(1, most + 1));
            assert_eq!(give(client, &too_long).unwrap().statuses, [Status::Progressed]);
            assert_eq!(session_of(client, RECEIVED), None);
            let far_too_long =
                server.handshake_records(&[ticket(1, 60_000)], Layout::Fragments(9000));
            let seen = give(client, &far_too_long).unwrap();
            assert!(seen.statuses.iter().all(|status| *status == Status::Progressed));

            let half = most / 2 - message(0) / 2;
            let records = server.handshake_records(
                &[ticket(2, half), ticket(3, most + 1), ticket(4, half), ticket(5, 1)],
                Layout::Fragments(500),
            );
            let seen = give(client, &records).unwrap();
            assert!(seen.statuses.contains(&Status::SessionReceived));
            // The buffer is as full of tickets as it gets, and a KeyUpdate is still read.
            let update = server.key_update(KeyUpdate::Requested);
            let seen = give(client, &update).unwrap();
            assert_eq!(seen.statuses, [Status::Progressed]);
            assert_eq!(server.open(&seen.written).unwrap().1, [24, 0, 0, 1, 0]);
            server.update_read();
            exchange(client, server);

            let nonce_of = |record: &[u8]| record[record.len() - 1];
            assert_eq!(nonce_of(&session_of(client, RECEIVED).unwrap()), 2);
            // There is the room for one more now.
            let record = server.seal(ContentType::Handshake, &ticket(6, half));
            assert_eq!(give(client, &record).unwrap().statuses, [Status::SessionReceived]);
            assert_eq!(nonce_of(&session_of(client, RECEIVED).unwrap()), 4);
            let record = session_of(client, RECEIVED).unwrap();
            assert_eq!(nonce_of(&record), 6);
            assert_eq!(
                record[record.len() - half - 2 - 32..record.len() - half - 2],
                server.ticket_psk(&[6]).0[..]
            );
            assert_eq!(session_of(client, RECEIVED), None);
        });
    });
}

/// A record that `out` does not hold is not written, and the session stays to be taken;
/// a connection that has failed has no sessions, and one that was closed still has.
#[test]
fn a_session_is_taken_whole_or_not_at_all() {
    connected(same, AES128, X25519, 8192, |client, server| {
        let ticket = new_session_ticket(60, 1, &[0], &TICKET, &[]);
        let records = server.handshake_records(&[ticket.clone(), ticket], Layout::Each);
        give(client, &records).unwrap();
        let clock = clock();
        clock.set(RECEIVED);
        let len = Session { ticket: TICKET.to_vec(), ..Session::new(AES128) }.record().len();
        let mut out = vec![0xEEu8; len - 1];
        assert_eq!(client.session_out(&mut out), Err(TLSError::OutputTooShort { required: len }));
        assert!(out.iter().all(|octet| *octet == 0));
        let mut out = vec![0u8; len];
        assert_eq!(client.session_out(&mut out), Ok(len));
        // This side's closing leaves the session that is waiting.
        client.close().unwrap();
        assert_eq!(client.session_out(&mut out), Ok(len));
        assert_eq!(client.session_out(&mut out), Ok(0));
    });
    connected(same, AES128, X25519, 8192, |client, server| {
        let ticket = new_session_ticket(60, 1, &[0], &TICKET, &[]);
        let mut records = server.seal(ContentType::Handshake, &ticket);
        records.extend(server.alert(AlertDescription::InternalError));
        let error = give(client, &records).unwrap_err();
        let clock = clock();
        clock.set(RECEIVED);
        let mut out = vec![0xEEu8; 512];
        assert_eq!(client.session_out(&mut out), Err(error));
        assert!(out.iter().all(|octet| *octet == 0));
    });
}

/// During the handshake there is no session, whatever the client is keeping of the
/// server's flight.
#[test]
fn there_is_no_session_before_the_handshake_is_over() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap().with_resumption(clock());
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng()).unwrap();
        assert_eq!(session_of(&mut client, RECEIVED), None);
        let mut server = Server::accept(&written(&mut client), AES128, X25519);
        let mut input = server.server_hello(Tweak::None);
        let flight = Flight::new(P256_SHA256);
        let records = server.flight(&pki().p256, flight, Tweak::None, Layout::Each);
        // EncryptedExtensions and the Certificate, which is kept.
        let (first, rest) = split_record(&records);
        let (second, _) = split_record(rest);
        input.extend(first);
        input.extend(second);
        give(&mut client, &input).unwrap();
        assert_eq!(session_of(&mut client, RECEIVED), None);
    });
}
