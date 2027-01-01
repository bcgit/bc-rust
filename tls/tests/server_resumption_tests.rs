//! The server's side of session resumption (RFC 9846 Sections 2.2, 4.2.2, 4.3.9, 4.3.11 and
//! 4.7.1), against a scripted client: which ticket a server takes, that it takes none
//! before the client's binder has been checked, that a ticket it does not take leaves the
//! handshake a full one, and what a resumed handshake is. The tickets are put together
//! here and sealed by a protector that is for these tests alone, and the binders and the
//! clients' keys are computed apart from the server, from the key schedule.

mod client_common;
mod server_common;

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::{Alert, AlertDescription};
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::codepoint::{CipherSuite, ExtensionType, NamedGroup};
use bouncycastle_tls::connection::Status;
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::record::{self, ContentType};
use bouncycastle_tls::resumption::{ClientSession, MAX_TICKET_STATE_LEN};
use bouncycastle_tls::server::{ServerConfig, ServerConnection};
use client_common::{Buffers, HOST, pki, rng, split_record};
use server_common::*;
use std::sync::atomic::Ordering;

const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;

/// When the tests' tickets were issued, in milliseconds.
const ISSUED: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

fn same<'a>(config: ServerConfig<'a>) -> ServerConfig<'a> {
    config
}

/// A change to a configuration, as a closure of the type one is.
fn tune<F: for<'a> Fn(ServerConfig<'a>) -> ServerConfig<'a>>(change: F) -> F {
    change
}

/// Runs `test` with a server's configuration that takes the tickets of a protector, at
/// `now`, as `change` has left it.
fn ticketed<T>(
    change: impl for<'a> Fn(ServerConfig<'a>) -> ServerConfig<'a>,
    now: u64,
    test: impl FnOnce(&ServerConfig<'_>, &Held, &TestProtector, &Clock) -> T,
) -> T {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let protector = TestProtector::new(0xA1);
    let clock = Clock::at(now);
    let config = change(ServerConfig::new(&credentials).unwrap().with_tickets(&protector, &clock));
    test(&config, &held, &protector, &clock)
}

/// How a handshake ended.
#[derive(Debug, PartialEq, Eq)]
struct Done {
    resumed: bool,
    suite: CipherSuite,
    strength: SecurityStrength,
}

/// The rest of a handshake whose ServerHello and flight are `written`: the flight is a
/// resumed one, without certificates and with no signature made, exactly when the
/// ServerHello selected the session; then the client's Finished, and data both ways.
fn finish(
    server: &mut ServerConnection<'_, '_>,
    client: &mut Client,
    held: &Held,
    signed: usize,
    written: &[u8],
) -> Done {
    let (answer, rest) = client.read_server_hello(written);
    let flight = client.read_flight(rest);
    let resumed = client.resumed;
    assert_eq!(answer.extensions.contains(&ExtensionType::PRE_SHARED_KEY), resumed);
    assert_eq!(flight.chain.is_empty(), resumed);
    assert_eq!(held.key.signed.get() - signed, usize::from(!resumed));
    assert!(flight.extensions.iter().all(|(kind, _)| *kind != ExtensionType::EARLY_DATA));
    assert!(server.is_handshaking());
    let mut input = Vec::new();
    if flight.request.is_some() {
        assert!(!resumed, "a resumed client is asked for no certificate");
        input.extend(client.handshake(&certificate_message(&[], &[], false)));
    }
    input.extend(client.finished());
    let taken = give(server, &input).unwrap();
    assert_eq!(taken.statuses, [Status::Established]);
    // The tickets, if the server sends any: see the tests of those.
    client.read_tickets(&taken.written);
    assert_eq!(server.is_resumed(), resumed);
    assert_eq!(server.peer_end_entity(), None);
    assert!(server.peer_certificates().is_none());

    let taken = give(server, &client.seal(ContentType::ApplicationData, b"from the client"));
    assert_eq!(taken.unwrap().data, b"from the client");
    assert_eq!(server.send(b"from the server"), Ok(15));
    let (content_type, content) = client.open(&written_by(server)).unwrap();
    assert_eq!(
        (content_type, &content[..]),
        (ContentType::ApplicationData, &b"from the server"[..])
    );
    let mut exported = KeyMaterial::<32>::default();
    server.export_keying_material_out(b"EXPERIMENTAL resumed", b"", 32, &mut exported).unwrap();
    assert_eq!(exported.ref_to_bytes(), client.export(b"EXPERIMENTAL resumed", b"", 32));
    Done { resumed, suite: server.cipher_suite().unwrap(), strength: server.security_strength() }
}

fn written_by(server: &mut ServerConnection<'_, '_>) -> Vec<u8> {
    written(server)
}

/// A handshake with a client that sends `hello`.
fn handshake(config: &ServerConfig<'_>, held: &Held, hello: &Hello) -> Result<Done, TLSError> {
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let mut client = Client::new(hello);
    let signed = held.key.signed.get();
    match give(&mut server, &client.hello_record()) {
        Ok(taken) => {
            assert_eq!(taken.statuses, [Status::Progressed]);
            Ok(finish(&mut server, &mut client, held, signed, &taken.written))
        }
        Err(error) => {
            assert_refused(&mut server, error);
            assert_eq!(held.key.signed.get(), signed);
            Err(error)
        }
    }
}

/// A handshake with a client that sends `first`, is asked for a share for secp256r1, and
/// sends `second`: the configuration's one group is that.
fn retried(
    config: &ServerConfig<'_>,
    held: &Held,
    first: &Hello,
    second: &Hello,
) -> Result<Done, TLSError> {
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let mut client = Client::new(first);
    let signed = held.key.signed.get();
    let refused = |server: &mut ServerConnection<'_, '_>, error| {
        assert_refused(server, error);
        assert_eq!(held.key.signed.get(), signed);
        error
    };
    let taken =
        give(&mut server, &client.hello_record()).map_err(|error| refused(&mut server, error))?;
    assert_eq!(taken.statuses, [Status::Progressed]);
    client.read_retry(&taken.written);
    assert!(!server.is_resumed());
    let second = Hello { shares: Some(vec![NamedGroup::SECP256R1]), ..second.clone() };
    let taken = give(&mut server, &client.second_hello(&second))
        .map_err(|error| refused(&mut server, error))?;
    Ok(finish(&mut server, &mut client, held, signed, &taken.written))
}

/// The server has failed with `error` before it had keys: its alert went in the clear,
/// and nothing was resumed.
fn assert_refused(server: &mut ServerConnection<'_, '_>, error: TLSError) {
    let out = written(server);
    let (record, rest) = split_record(&out);
    assert!(rest.is_empty(), "one alert");
    let (content_type, content) = record::read_plaintext(record).unwrap();
    assert_eq!(content_type, ContentType::Alert);
    assert_eq!(content, Alert::new(error.alert().unwrap()).encode());
    assert!(!server.is_resumed());
    assert_eq!(server.cipher_suite(), None);
    assert_eq!(server.process(&mut rng()), Err(error));
}

fn offering(offer: Offer) -> Hello {
    Hello { session: Some(offer), ..Hello::default() }
}

const RESUMED: Result<bool, TLSError> = Ok(true);
const FULL: Result<bool, TLSError> = Ok(false);

/// Section 2.2: a client that offers a ticket of the server's, with the binder of the key
/// in it, resumes: the ServerHello selects the identity, the flight is EncryptedExtensions
/// and Finished with no signature made, and the keys come of the ticket's key and the key
/// exchange, as strong as the weaker of the two.
#[test]
fn a_ticket_of_the_servers_resumes_its_session() {
    use SecurityStrength::{_112bit, _128bit, _192bit, _256bit};
    let x25519 = vec![NamedGroup::X25519];
    let p384 = vec![NamedGroup::SECP384R1];
    let mlkem = vec![NamedGroup::MLKEM1024];
    let cases = [
        (AES128, vec![AES128, AES256, CHACHA], _128bit, &x25519, AES128, _128bit),
        // Another suite of the ticket's hash.
        (AES128, vec![CHACHA], _128bit, &x25519, CHACHA, _128bit),
        (CHACHA, vec![AES128], _112bit, &p384, AES128, _112bit),
        // 256 bits are not carried by a SHA-256 suite's secrets.
        (AES128, vec![AES128], _256bit, &p384, AES128, _128bit),
        (AES256, vec![AES256], _192bit, &p384, AES256, _192bit),
        (AES256, vec![AES256], _192bit, &x25519, AES256, _128bit),
        (AES256, vec![AES256], _112bit, &mlkem, AES256, _112bit),
        // Nor 256 by a SHA-384 suite's.
        (AES256, vec![AES256], _256bit, &mlkem, AES256, _192bit),
    ];
    let groups = tune(|config| config.with_groups(&SupportedGroup::ALL).unwrap());
    for (of, suites, strength, group, suite, expected) in cases {
        ticketed(groups, ISSUED + 1000, |config, held, protector, _| {
            let mut ticket = TicketContents::new(of, ISSUED);
            ticket.strength = strength as u8;
            let hello = Hello {
                suites,
                groups: Some(group.clone()),
                shares: Some(group.clone()),
                ..offering(ticket.offer(protector))
            };
            let done = handshake(config, held, &hello).unwrap();
            assert_eq!(done, Done { resumed: true, suite, strength: expected });
            assert_eq!(protector.opened(), 1);
        });
    }
}

/// Section 4.3.3 asks for `signature_algorithms` of a client whose server "is
/// authenticating via a certificate": a resumed handshake needs none, and a full one
/// that a ticket did not prevent still does.
#[test]
fn a_resumed_handshake_needs_no_signature_algorithms() {
    ticketed(same, ISSUED, |config, held, protector, _| {
        let ticket = TicketContents::new(AES128, ISSUED);
        let hello = Hello { schemes: None, ..offering(ticket.offer(protector)) };
        assert_eq!(handshake(config, held, &hello).map(|done| done.resumed), RESUMED);
        let other = TestProtector::new(0xB2);
        let hello = Hello { schemes: None, ..offering(ticket.offer(&other)) };
        let error = handshake(config, held, &hello).unwrap_err();
        assert_eq!(error, TLSError::MissingExtension("signature_algorithms"));
        // The key share is needed with a pre-shared key as without.
        let hello = Hello { shares: None, ..offering(ticket.offer(protector)) };
        let error = handshake(config, held, &hello).unwrap_err();
        assert_eq!(error, TLSError::MissingExtension("key_share"));
    });
}

/// Section 4.3.11: "If no acceptable PSKs are found, the server SHOULD perform a non-PSK
/// handshake if possible", and identities "which are unknown SHOULD simply be ignored".
/// A ticket that is not one to take leaves the handshake the full one, with the server's
/// certificate and its signature, and no alert.
#[test]
fn a_ticket_that_is_not_one_to_take_leaves_a_full_handshake() {
    type Change = fn(&mut TicketContents);
    type Tune = for<'a> fn(ServerConfig<'a>) -> ServerConfig<'a>;
    let minute: Tune = |config| config.with_ticket_lifetime(60).unwrap();
    let week: Tune = |config| config.with_ticket_lifetime(604_800).unwrap();
    let only_aes256: Tune = |config| config.with_cipher_suites(&[AES256]).unwrap();
    let none: Change = |_| {};
    let cases: Vec<(&str, Change, Tune, u64, bool)> = vec![
        ("as it is", none, same, ISSUED, true),
        ("at the end of its lifetime", none, same, ISSUED + HOUR, true),
        ("past its lifetime", none, same, ISSUED + HOUR + 1, false),
        ("issued after the clock's time", none, same, ISSUED - 1, false),
        ("a lifetime of zero, at once", |t| t.lifetime = 0, same, ISSUED, true),
        ("a lifetime of zero, later", |t| t.lifetime = 0, same, ISSUED + 1, false),
        ("at the end of the server's lifetime", none, minute, ISSUED + 60_000, true),
        ("past the server's lifetime", none, minute, ISSUED + 60_001, false),
        (
            "ten days, at the server's two hours",
            |t| t.lifetime = 864_000,
            same,
            ISSUED + 2 * HOUR,
            true,
        ),
        (
            "ten days, past the server's",
            |t| t.lifetime = 864_000,
            same,
            ISSUED + 2 * HOUR + 1,
            false,
        ),
        ("ten days, at seven", |t| t.lifetime = 864_000, week, ISSUED + 7 * DAY, true),
        ("ten days, past seven", |t| t.lifetime = 864_000, week, ISSUED + 7 * DAY + 1, false),
        (
            "ten days, past seven, whenever it was authenticated",
            |t| (t.lifetime, t.authenticated_at) = (864_000, ISSUED + DAY),
            week,
            ISSUED + 7 * DAY + 1,
            false,
        ),
        (
            "seven days from the authentication",
            |t| t.authenticated_at = ISSUED - 7 * DAY + HOUR,
            same,
            ISSUED + HOUR,
            true,
        ),
        (
            "past seven days from the authentication",
            |t| t.authenticated_at = ISSUED - 7 * DAY + HOUR - 1,
            same,
            ISSUED + HOUR,
            false,
        ),
        (
            "authenticated after the clock's time",
            |t| t.authenticated_at = ISSUED + 2,
            same,
            ISSUED + 1,
            false,
        ),
        (
            "issued after the clock's time, authenticated before",
            |t| (t.issued_at, t.authenticated_at) = (ISSUED + 5, ISSUED - 10),
            same,
            ISSUED,
            false,
        ),
        ("another name", |t| t.name = Some(b"other.test".to_vec()), same, ISSUED, false),
        ("no name", |t| t.name = None, same, ISSUED, false),
        (
            "the name in another case",
            |t| t.name = Some(b"SERVER.Test".to_vec()),
            same,
            ISSUED,
            true,
        ),
        (
            "a hash the suite selected has not",
            |t| *t = TicketContents::new(AES256, ISSUED),
            same,
            ISSUED,
            false,
        ),
        ("a hash the suite selected has not", none, only_aes256, ISSUED, false),
        ("another version", |t| t.version = 2, same, ISSUED, false),
        ("version zero", |t| t.version = 0, same, ISSUED, false),
        ("a suite this crate has not", |t| t.suite = CipherSuite(0x1304), same, ISSUED, false),
        ("no strength", |t| t.strength = 0, same, ISSUED, false),
        ("a strength there is not", |t| t.strength = 5, same, ISSUED, false),
        ("a key shorter than the hash", |t| t.psk.truncate(31), same, ISSUED, false),
        ("a key of the other hash", |t| t.psk = vec![1; 48], same, ISSUED, false),
        ("a key that is all zero", |t| t.psk = vec![0; 32], same, ISSUED, false),
    ];
    for (what, change, tune, now, taken) in cases {
        ticketed(tune, now, |config, held, protector, _| {
            let mut ticket = TicketContents::new(AES128, ISSUED);
            change(&mut ticket);
            let offer = ticket.offer(protector);
            let done = handshake(config, held, &offering(offer)).map(|done| done.resumed);
            assert_eq!(done, Ok(taken), "{what}");
            assert_eq!(protector.opened(), 1, "{what}");
        });
    }
}

/// What a client asks for with its ticket, and what of the ticket is not this server's.
#[test]
fn an_offer_that_is_not_one_to_take_leaves_a_full_handshake() {
    ticketed(same, ISSUED, |config, held, protector, _| {
        let ticket = TicketContents::new(AES128, ISSUED);
        let good = ticket.offer(protector);
        let with = |change: &dyn Fn(&mut Offer)| {
            let mut offer = good.clone();
            change(&mut offer);
            offering(offer)
        };
        let resumed = |hello: &Hello| handshake(config, held, hello).map(|done| done.resumed);
        assert_eq!(resumed(&offering(good.clone())), RESUMED);

        // Section 4.3.9: "servers MUST NOT select a key exchange mode that is not listed
        // by the client", and the one mode here is `psk_dhe_ke`.
        assert_eq!(resumed(&with(&|offer| offer.modes = vec![0])), FULL);
        assert_eq!(resumed(&with(&|offer| offer.modes = vec![2, 0, 0x7F])), FULL);
        assert_eq!(resumed(&with(&|offer| offer.modes = vec![0, 1])), RESUMED);
        // The name asked for is the ticket's, in any case, and one is asked for.
        assert_eq!(
            resumed(&Hello { host: Some(b"other.test".to_vec()), ..offering(good.clone()) }),
            FULL
        );
        assert_eq!(resumed(&Hello { host: None, ..offering(good.clone()) }), FULL);
        assert_eq!(
            resumed(&Hello { host: Some(b"Server.TEST".to_vec()), ..offering(good.clone()) }),
            RESUMED
        );
        // A ticket of a session without a name is for a client that asks for none.
        let nameless = TicketContents { name: None, ..ticket.clone() }.offer(protector);
        assert_eq!(resumed(&Hello { host: None, ..offering(nameless.clone()) }), RESUMED);
        assert_eq!(resumed(&offering(nameless)), FULL);

        // A ticket the protector did not seal, whatever its binder is.
        let other = TestProtector::new(0xB2);
        for binder in [Binder::Right, Binder::Flipped, Binder::Zeros(32), Binder::Zeros(255)] {
            let offer = Offer { binder, ..ticket.offer(&other) };
            assert_eq!(resumed(&offering(offer)), FULL, "{binder:?}");
        }
        // Tickets of other lengths: the shortest, and one too long to be a state.
        for ticket in
            [vec![1], protector.seal(&[1]), protector.seal(&[7; MAX_TICKET_STATE_LEN + 1])]
        {
            let offer = Offer { ticket, binder: Binder::Zeros(32), ..good.clone() };
            assert_eq!(resumed(&offering(offer)), FULL);
        }
        // What follows a state that is whole.
        let long = Offer { ticket: [&good.ticket[..], &[0]].concat(), ..good.clone() };
        assert_eq!(resumed(&offering(long)), FULL);
        let short = Offer { ticket: good.ticket[..good.ticket.len() - 1].to_vec(), ..good.clone() };
        assert_eq!(resumed(&offering(short)), FULL);
    });
    // A server that was given no protector opens nothing.
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    let protector = TestProtector::new(0xA1);
    let offer = TicketContents::new(AES128, ISSUED).offer(&protector);
    assert_eq!(handshake(&config, &held, &offering(offer)).map(|done| done.resumed), FULL);
    assert_eq!(protector.opened(), 0);
}

/// Section 4.3.11: "Prior to accepting PSK key establishment, the server MUST validate
/// the corresponding binder value ... If this value is not present or does not validate,
/// the server MUST abort the handshake", and Section 6.2 has `decrypt_error` for "a PSK
/// binder" that does not. It is checked before the ticket's time and name are acted on.
#[test]
fn a_binder_that_is_not_the_keys_ends_the_handshake() {
    let binders = [
        Binder::Flipped,
        Binder::OverTheBinders,
        Binder::External,
        Binder::Zeros(32),
        Binder::Zeros(33),
        Binder::Zeros(48),
        Binder::Zeros(255),
    ];
    for of in [AES128, AES256] {
        let suites = tune(move |config| {
            config.with_cipher_suites(if of == AES256 { &[AES256] } else { &[AES128] }).unwrap()
        });
        for binder in binders {
            ticketed(suites, ISSUED, |config, held, protector, _| {
                let ticket = TicketContents::new(of, ISSUED);
                let offer = Offer { binder, ..ticket.offer(protector) };
                let error = handshake(config, held, &offering(offer)).unwrap_err();
                assert_eq!(error, TLSError::BinderMismatch, "{binder:?}");
                assert_eq!(error.alert(), Some(AlertDescription::DecryptError));
                assert_eq!(protector.opened(), 1);
            });
        }
    }
    ticketed(same, ISSUED + 2 * HOUR, |config, held, protector, _| {
        let ticket = TicketContents::new(AES128, ISSUED);
        // The binder of another key than the ticket's.
        let mut offer = ticket.offer(protector);
        offer.psk[0] ^= 1;
        assert_eq!(handshake(config, held, &offering(offer)), Err(TLSError::BinderMismatch));
        // Of a ticket that has expired, or is for another name: the client does not hold
        // its key, and that is found first.
        let expired = Offer { binder: Binder::Flipped, ..ticket.offer(protector) };
        assert_eq!(handshake(config, held, &offering(expired)), Err(TLSError::BinderMismatch));
        let elsewhere = TicketContents { name: None, issued_at: ISSUED + HOUR, ..ticket.clone() };
        let offer = Offer { binder: Binder::Flipped, ..elsewhere.offer(protector) };
        assert_eq!(handshake(config, held, &offering(offer)), Err(TLSError::BinderMismatch));
        // With the key's binder each is passed over.
        let resumed = |offer| handshake(config, held, &offering(offer)).map(|done| done.resumed);
        assert_eq!(resumed(ticket.offer(protector)), FULL);
        assert_eq!(resumed(elsewhere.offer(protector)), FULL);
    });
}

/// Section 4.3.11: "Any unknown PSKs ... SHOULD simply be ignored", and "the server SHOULD
/// select a single PSK and validate solely the binder that corresponds to that PSK". The
/// one selected is the first, among the first four offered, that opens and is for the
/// suite's hash: the tickets before it are opened, none after it, and its binder is the
/// only one checked.
#[test]
fn the_first_ticket_to_take_among_the_first_four_is_selected() {
    ticketed(same, ISSUED, |config, held, protector, _| {
        let ticket = TicketContents::new(AES128, ISSUED);
        let good = ticket.offer(protector);
        let resumed = |offer| handshake(config, held, &offering(offer)).map(|done| done.resumed);
        let opened = || protector.opened.swap(0, Ordering::Relaxed);
        // What is no ticket, with what is no binder.
        let unknown = || (vec![9; 40], vec![0; 32]);
        // A ticket of the server's for the other hash, which the suite selected has not.
        let other = TicketContents::new(AES256, ISSUED).offer(protector);
        let other_hash = || (other.ticket.clone(), vec![0xEE; 48]);

        // The server's ticket first: nothing after it is read.
        let after = vec![unknown(), (good.ticket.clone(), vec![0xEE; 48])];
        assert_eq!(resumed(Offer { after, ..good.clone() }), RESUMED);
        assert_eq!(opened(), 1);
        // After one that is unknown, one for another hash, and both: those are passed
        // over, whatever their binders are, and the server names the place of the one
        // it takes, which the scripted client checks.
        for before in
            [vec![unknown()], vec![other_hash()], vec![unknown(), other_hash(), unknown()]]
        {
            let count = before.len();
            let offer = Offer { before, after: vec![unknown()], ..good.clone() };
            assert_eq!(resumed(offer), RESUMED);
            assert_eq!(opened(), count + 1);
        }
        // Fifth: it is not looked at, and four are opened.
        let before = vec![unknown(); 4];
        assert_eq!(resumed(Offer { before, ..good.clone() }), FULL);
        assert_eq!(opened(), 4);
        // The server's ticket twice, the first with a binder that is not its key's: the
        // first is the one selected, and the second's binder does not stand in for it.
        let before = vec![(good.ticket.clone(), vec![0; 32])];
        let error = handshake(config, held, &offering(Offer { before, ..good.clone() }));
        assert_eq!(error, Err(TLSError::BinderMismatch));
        assert_eq!(opened(), 1);
        // The other way about, the wrong binder is on a ticket that is not reached.
        let after = vec![(good.ticket.clone(), vec![0; 32])];
        assert_eq!(resumed(Offer { after, ..good.clone() }), RESUMED);
        assert_eq!(opened(), 1);
    });
}

/// Sections 4.2.2 and 4.3.11.2: after a HelloRetryRequest the binder is checked again,
/// over the first ClientHello's hash, the HelloRetryRequest and the second ClientHello;
/// the first's was checked before the HelloRetryRequest went. A client may offer in one
/// what it does not in the other.
#[test]
fn the_binder_is_checked_on_both_client_hellos() {
    let one_group = tune(|config| config.with_groups(&[SupportedGroup::Secp256r1]).unwrap());
    for of in [AES128, AES256] {
        ticketed(one_group, ISSUED, |config, held, protector, clock| {
            let ticket = TicketContents::new(of, ISSUED);
            // The server's choice of suite comes first, in its own order, and the ticket
            // is one to take if it is of that suite's hash.
            let suites = if of == AES256 { vec![AES256] } else { vec![AES128, AES256] };
            let offer = |binder| {
                let offer = Offer { binder, ..ticket.offer(protector) };
                Hello { suites: suites.clone(), session: Some(offer), ..Hello::default() }
            };
            let plain = Hello {
                suites: suites.clone(),
                extra: vec![(ExtensionType::PSK_KEY_EXCHANGE_MODES, vec![1, 1])],
                ..Hello::default()
            };
            let good = offer(Binder::Right);
            let resumed = |first: &Hello, second: &Hello| {
                let opened = protector.opened.swap(0, Ordering::Relaxed);
                let done = retried(config, held, first, second).map(|done| done.resumed);
                (done, protector.opened.swap(opened, Ordering::Relaxed))
            };
            assert_eq!(resumed(&good, &good), (RESUMED, 2));
            // The second differs from the first in its age and so in its binder.
            let mut aged = good.clone();
            aged.session.as_mut().unwrap().obfuscated_age += 250;
            assert_eq!(resumed(&good, &aged), (RESUMED, 2));
            // Offered in the one and not in the other.
            assert_eq!(resumed(&good, &plain), (FULL, 1));
            assert_eq!(resumed(&plain, &good), (RESUMED, 1));

            let mismatch = Err(TLSError::BinderMismatch);
            for wrong in [Binder::Flipped, Binder::OverTheHelloAlone, Binder::Zeros(32)] {
                // In the first, no HelloRetryRequest goes: one ticket was opened.
                if wrong != Binder::OverTheHelloAlone {
                    assert_eq!(resumed(&offer(wrong), &good), (mismatch, 1), "{wrong:?}");
                }
                assert_eq!(resumed(&good, &offer(wrong)), (mismatch, 2), "{wrong:?}");
                assert_eq!(resumed(&plain, &offer(wrong)), (mismatch, 1), "{wrong:?}");
            }
            // A ticket that expires between the two is passed over in the second.
            clock.advance(HOUR - 1);
            assert_eq!(resumed(&good, &good), (RESUMED, 2));
            clock.advance(2);
            assert_eq!(resumed(&good, &good), (FULL, 2));
        });
    }
}

/// A resumed client is asked for no certificate: where one is only requested the session
/// is resumed without the request, and where one is required nothing is resumed.
#[test]
fn a_resumed_client_is_asked_for_no_certificate() {
    trusting_clients(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let protector = TestProtector::new(0xA1);
        let clock = Clock::at(ISSUED);
        let base = ServerConfig::new(&credentials).unwrap().with_tickets(&protector, &clock);
        let offer = TicketContents::new(AES128, ISSUED).offer(&protector);

        let requested = base.with_client_certificate_requested(verifier).unwrap();
        let done = handshake(&requested, &held, &offering(offer.clone())).unwrap();
        assert!(done.resumed);
        // And a client that sends its Certificate all the same is out of order.
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(&requested, buffers.lend()).unwrap();
        let mut client = Client::new(&offering(offer.clone()));
        let taken = give(&mut server, &client.hello_record()).unwrap();
        let (_, rest) = client.read_server_hello(&taken.written);
        assert!(client.read_flight(rest).request.is_none());
        let certificate = client.handshake(&certificate_message(&[], &[], false));
        let error = give(&mut server, &certificate).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::UnexpectedMessage));

        let required = base.with_client_certificate_required(verifier).unwrap();
        let opened = protector.opened();
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(&required, buffers.lend()).unwrap();
        let mut client = Client::new(&offering(offer));
        let taken = give(&mut server, &client.hello_record()).unwrap();
        let (answer, rest) = client.read_server_hello(&taken.written);
        assert!(!answer.extensions.contains(&ExtensionType::PRE_SHARED_KEY));
        assert!(client.read_flight(rest).request.is_some());
        assert!(!client.resumed && !server.is_resumed());
        // The ticket was not opened.
        assert_eq!(protector.opened(), opened);
        // A client that sends no certificate is refused, as on any connection.
        let mut input = client.handshake(&certificate_message(&[], &[], false));
        input.extend(client.finished());
        assert_eq!(give(&mut server, &input), Err(TLSError::CertificateRequired));
    });
}

/// The client's Finished is checked on a resumed handshake as on any, and the server is
/// not resumed for a client that does not get that far.
#[test]
fn a_resumed_handshake_ends_with_the_clients_finished() {
    ticketed(same, ISSUED, |config, _, protector, _| {
        let offer = TicketContents::new(AES128, ISSUED).offer(protector);
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
        let mut client = Client::new(&offering(offer));
        let taken = give(&mut server, &client.hello_record()).unwrap();
        let (_, rest) = client.read_server_hello(&taken.written);
        client.read_flight(rest);
        // The binder was the key's, which says nothing of who sent the hello this time:
        // the connection is not a resumed one until the client's Finished is.
        assert!(client.resumed && !server.is_resumed() && server.is_handshaking());
        assert!(server.send(b"early").is_err());
        let finished = client.finished_message(false);
        let error = give(&mut server, &client.seal(ContentType::Handshake, &finished)).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::DecryptError));
        assert!(server.is_handshaking());
    });
}

/// What a protector fails with ends the connection; a ticket it only does not know does
/// not.
#[test]
fn a_protector_that_fails_ends_the_handshake() {
    ticketed(same, ISSUED, |config, held, protector, _| {
        let offer = TicketContents::new(AES128, ISSUED).offer(protector);
        protector.broken.store(true, Ordering::Relaxed);
        let error = handshake(config, held, &offering(offer.clone())).unwrap_err();
        assert_eq!(error, PROTECTOR_FAILED);
        assert_eq!(error.alert(), Some(AlertDescription::InternalError));
        protector.broken.store(false, Ordering::Relaxed);
        assert!(handshake(config, held, &offering(offer)).unwrap().resumed);
    });
}

/// A client that offers early data with its ticket is resumed and its early data is not
/// taken: no `early_data` answers it, and what it sent under the early key is passed over.
#[test]
fn early_data_with_a_ticket_is_passed_over() {
    ticketed(same, ISSUED, |config, _, protector, _| {
        let offer = TicketContents::new(AES128, ISSUED).offer(protector);
        let hello = Hello { early_data: true, ..offering(offer) };
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
        let mut client = Client::new(&hello);
        let taken = give(&mut server, &client.hello_record()).unwrap();
        let (_, rest) = client.read_server_hello(&taken.written);
        let flight = client.read_flight(rest);
        assert!(client.resumed);
        assert!(flight.extensions.iter().all(|(kind, _)| *kind != ExtensionType::EARLY_DATA));
        // A record that does not open under the handshake key, then the Finished.
        let mut input = vec![0x17, 3, 3, 0, 40];
        input.extend([0x5A; 40]);
        input.extend(client.finished());
        assert_eq!(give(&mut server, &input).unwrap().statuses, [Status::Established]);
        assert!(server.is_resumed());
    });
}

#[test]
fn a_ticket_lifetime_is_a_second_to_seven_days() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    for seconds in [1, 7200, 604_800] {
        assert!(config.with_ticket_lifetime(seconds).is_ok(), "{seconds}");
    }
    for seconds in [0, 604_801, u32::MAX] {
        assert_eq!(
            config.with_ticket_lifetime(seconds).err(),
            Some(TLSError::InvalidInput("a ticket lifetime that is not 1 to 604800")),
            "{seconds}"
        );
    }
}

/// A session's record for this crate's client: see the client's tests for its fields.
fn session_record(ticket: &[u8], contents: &TicketContents, received_at: u64) -> Vec<u8> {
    let mut record = vec![1];
    record.extend(contents.suite.0.to_be_bytes());
    record.push(contents.strength);
    record.extend(received_at.to_be_bytes());
    record.extend(contents.authenticated_at.to_be_bytes());
    record.extend(contents.lifetime.to_be_bytes());
    record.extend(0x0BAD_CAFEu32.to_be_bytes());
    record.push(0);
    record.push(HOST.len() as u8);
    record.extend(HOST.as_bytes());
    record.push(contents.psk.len() as u8);
    record.extend(&contents.psk);
    record.extend((ticket.len() as u16).to_be_bytes());
    record.extend(ticket);
    record
}

/// This crate's client and server, one resuming a session the other takes: with the
/// ticket's key at both ends, with and without a HelloRetryRequest between, and with a
/// server that does not take the ticket, whose certificate the client then verifies.
#[test]
fn a_client_and_a_server_of_this_crate_resume_a_session() {
    use SupportedGroup::{Secp256r1, X25519};
    let cases = [
        (AES128, 0xA1, &[X25519, Secp256r1][..], true),
        (AES256, 0xA1, &[X25519, Secp256r1][..], true),
        // The server has the one group the client sent no share for.
        (AES128, 0xA1, &[Secp256r1][..], true),
        (AES256, 0xA1, &[Secp256r1][..], true),
        // The ticket is another server's.
        (AES128, 0xB2, &[X25519][..], false),
        (AES128, 0xB2, &[Secp256r1][..], false),
    ];
    for (suite, tag, groups, resumed) in cases {
        trusting(|verifier| {
            let held = Held::new(&pki().p256);
            let credentials = [held.credential()];
            let protector = TestProtector::new(0xA1);
            let clock = Clock::at(ISSUED + 5000);
            let suites = [suite];
            let server_config = ServerConfig::new(&credentials)
                .unwrap()
                .with_cipher_suites(&suites)
                .unwrap()
                .with_groups(groups)
                .unwrap()
                .with_tickets(&protector, &clock);
            let contents = TicketContents::new(suite, ISSUED);
            let ticket = TestProtector::new(tag).seal(&contents.state());
            let record = session_record(&ticket, &contents, ISSUED + 20);
            let session = ClientSession::from_bytes(&record).unwrap();
            let client_config = ClientConfig::new(HOST, verifier)
                .unwrap()
                .with_groups(&[X25519, Secp256r1], &[X25519])
                .unwrap()
                .with_resumption(&clock);
            let (mut one, mut two) = (Buffers::new(), Buffers::new());
            let mut client =
                ClientConnection::new_resuming(&client_config, one.lend(), &mut rng(), &session)
                    .unwrap();
            let mut server = ServerConnection::new(&server_config, two.lend()).unwrap();
            let mut seen = <[Seen; 2]>::default();
            shuttle(&mut client, &mut server, 4096, &mut seen);
            assert_eq!((seen[0].error, seen[1].error), (None, None));
            assert!(seen[0].established() && seen[1].established());
            assert_eq!((client.is_resumed(), server.is_resumed()), (resumed, resumed));
            assert_eq!(held.key.signed.get(), usize::from(!resumed));
            assert_eq!(client.cipher_suite(), Some(suite));
            assert_eq!(client.security_strength(), server.security_strength());
            assert_eq!(client.security_strength(), SecurityStrength::_128bit);

            assert_eq!(client.send(b"ping"), Ok(4));
            assert_eq!(server.send(b"pong"), Ok(4));
            shuttle(&mut client, &mut server, 4096, &mut seen);
            assert_eq!((&seen[0].data[..], &seen[1].data[..]), (&b"pong"[..], &b"ping"[..]));
        });
    }
}

/// One connection between this crate's client and server: with `session` to resume, if
/// there is one, and the sessions of the tickets the server sent as the result. Whether it
/// was resumed, how strong it is, and its channel binding, which both ends have alike.
fn connect(
    client_config: &ClientConfig<'_>,
    server_config: &ServerConfig<'_>,
    session: Option<&[u8]>,
) -> (bool, SecurityStrength, Vec<Vec<u8>>, [u8; 32]) {
    let (mut one, mut two) = (Buffers::new(), Buffers::new());
    let parsed = session.map(|record| ClientSession::from_bytes(record).unwrap());
    let mut client = match &parsed {
        Some(session) => {
            ClientConnection::new_resuming(client_config, one.lend(), &mut rng(), session)
        }
        None => ClientConnection::new(client_config, one.lend(), &mut rng()),
    }
    .unwrap();
    let mut server = ServerConnection::new(server_config, two.lend()).unwrap();
    let mut seen = <[Seen; 2]>::default();
    shuttle(&mut client, &mut server, 4096, &mut seen);
    assert_eq!((seen[0].error, seen[1].error), (None, None));
    assert!(seen[0].established() && seen[1].established());
    assert_eq!(client.is_resumed(), server.is_resumed());
    assert_eq!(client.security_strength(), server.security_strength());
    let mut sessions = Vec::new();
    loop {
        let mut out = vec![0u8; 1024];
        let len = client.session_out(&mut out).unwrap();
        if len == 0 {
            break;
        }
        sessions.push(out[..len].to_vec());
    }
    assert_eq!(seen[0].statuses.contains(&Status::SessionReceived), !sessions.is_empty());
    assert_eq!(client.send(b"ping"), Ok(4));
    assert_eq!(server.send(b"pong"), Ok(4));
    shuttle(&mut client, &mut server, 4096, &mut seen);
    assert_eq!((&seen[0].data[..], &seen[1].data[..]), (&b"pong"[..], &b"ping"[..]));
    let (mut binding, mut theirs) = ([0u8; 32], [0u8; 32]);
    client.tls_exporter_channel_binding_out(&mut binding).unwrap();
    server.tls_exporter_channel_binding_out(&mut theirs).unwrap();
    assert_eq!(binding, theirs);
    (client.is_resumed(), client.security_strength(), sessions, binding)
}

/// This crate's client and server from a full handshake on: the tickets the server sends
/// are sessions the client resumes, whose connections' tickets are resumed in turn,
/// with a HelloRetryRequest between or not, under each hash and each kind of group, as
/// strong as the first connection; the certificate is verified once. A ticket is good
/// for its lifetime by the server's clock and the session by the client's, and none
/// outlives the seventh day from the certificate. No two of the connections have one channel
/// binding.
#[test]
fn the_tickets_of_one_connection_resume_the_next_and_theirs_the_one_after() {
    use SecurityStrength::{_128bit, _192bit};
    use SupportedGroup::{MLKEM1024, Secp256r1, Secp384r1, X25519, X25519MLKEM768};
    let cases = [
        (AES128, &[X25519][..], &[X25519][..], _128bit),
        (CHACHA, &[X25519MLKEM768][..], &[X25519MLKEM768][..], _128bit),
        (AES256, &[Secp384r1][..], &[Secp384r1][..], _192bit),
        (AES256, &[MLKEM1024][..], &[MLKEM1024][..], _192bit),
        // The server has a group the client sent no share for.
        (AES128, &[Secp256r1][..], &[X25519][..], _128bit),
        (AES256, &[Secp384r1][..], &[X25519][..], _192bit),
    ];
    let field =
        |record: &[u8], at: usize| u64::from_be_bytes(record[at..at + 8].try_into().unwrap());
    let lifetime = |record: &[u8]| u32::from_be_bytes(record[20..24].try_into().unwrap());
    for (suite, groups, shares, strength) in cases {
        trusting(|verifier| {
            let held = Held::new(&pki().p256);
            let credentials = [held.credential()];
            let protector = ticket_protector();
            let (server_clock, client_clock) = (Clock::at(ISSUED), Clock::at(ISSUED + 300));
            let advance = |millis| {
                server_clock.advance(millis);
                client_clock.advance(millis);
            };
            let suites = [suite];
            let server_config = ServerConfig::new(&credentials)
                .unwrap()
                .with_cipher_suites(&suites)
                .unwrap()
                .with_groups(groups)
                .unwrap()
                .with_tickets(&protector, &server_clock)
                .with_ticket_lifetime(604_800)
                .unwrap();
            let supported = [X25519, Secp256r1, Secp384r1, X25519MLKEM768, MLKEM1024];
            let client_config = ClientConfig::new(HOST, verifier)
                .unwrap()
                .with_groups(&supported, shares)
                .unwrap()
                .with_resumption(&client_clock);

            let (resumed, first_strength, first, binding) =
                connect(&client_config, &server_config, None);
            assert_eq!((resumed, first_strength, first.len()), (false, strength, 2));
            assert_eq!(held.key.signed.get(), 1);
            assert_ne!(first[0], first[1]);
            let mut bindings = vec![binding];
            for record in &first {
                assert_eq!(field(record, 4), ISSUED + 300);
                assert_eq!(field(record, 12), ISSUED + 300);
                assert_eq!(lifetime(record), 604_800);
            }

            advance(2 * DAY);
            let (resumed, second_strength, second, binding) =
                connect(&client_config, &server_config, Some(&first[0]));
            assert_eq!((resumed, second_strength, second.len()), (true, strength, 2));
            bindings.push(binding);
            for record in &second {
                assert_eq!(field(record, 4), ISSUED + 300 + 2 * DAY);
                // The certificate was verified on the first connection.
                assert_eq!(field(record, 12), ISSUED + 300);
                assert_eq!(lifetime(record), 5 * 86_400);
            }

            // The other ticket of the first connection, and one of the second's.
            advance(4 * DAY);
            for session in [&first[1], &second[1]] {
                let (resumed, third_strength, third, binding) =
                    connect(&client_config, &server_config, Some(session));
                assert_eq!((resumed, third_strength, third.len()), (true, strength, 2));
                bindings.push(binding);
                assert_eq!(field(&third[0], 12), ISSUED + 300);
                assert_eq!(lifetime(&third[0]), 86_400);
            }
            assert_eq!(held.key.signed.get(), 1);
            // A resumed connection has a channel binding of its own, not its original's nor
            // that of another resumed from it.
            bindings.sort_unstable();
            bindings.dedup();
            assert_eq!(bindings.len(), 4);

            // The seventh day from the certificate has gone, by the server's clock: it
            // takes no ticket, signs again, and its tickets are for seven days more.
            server_clock.advance(DAY + 1000);
            let (resumed, _, fresh, _) = connect(&client_config, &server_config, Some(&second[0]));
            assert!(!resumed);
            assert_eq!(held.key.signed.get(), 2);
            assert_eq!(lifetime(&fresh[0]), 604_800);
            // By the client's, it offers none.
            client_clock.advance(DAY + 1000);
            server_clock.advance(0u64.wrapping_sub(DAY + 1000));
            let (resumed, ..) = connect(&client_config, &server_config, Some(&second[0]));
            assert!(!resumed);
            assert_eq!(held.key.signed.get(), 3);
        });
    }
}
