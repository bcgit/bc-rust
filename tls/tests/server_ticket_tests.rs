//! The tickets a server sends (RFC 9846 Section 4.7.1), against a scripted client: when
//! it sends them and how many, what is in them, that a session resumed from one issues
//! tickets that rest on the first authentication, and what becomes of tickets that do not
//! fit. The client's keys for the tickets are computed apart from the server, from the
//! key schedule, and the tickets are opened here by the tests' protector.

mod client_common;
mod server_common;

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Hash, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme};
use bouncycastle_tls::connection::{ConnectionBuffers, Status};
use bouncycastle_tls::record::ContentType;
use bouncycastle_tls::resumption::TicketProtector;
use bouncycastle_tls::server::{self, ServerConfig, ServerConnection};
use client_common::{Buffers, HOST, pki, rng, split_record};
use server_common::*;
use std::sync::atomic::Ordering;

const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;

const CLIENT_CONTEXT: &str = "TLS 1.3, client CertificateVerify";

const NOW: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// `psk_key_exchange_modes` with `psk_dhe_ke`, which a client that would take a ticket
/// sends.
fn modes(modes: &[u8]) -> (ExtensionType, Vec<u8>) {
    (ExtensionType::PSK_KEY_EXCHANGE_MODES, [&[modes.len() as u8][..], modes].concat())
}

/// A ClientHello of a client that takes tickets.
fn taking() -> Hello {
    Hello { extra: vec![modes(&[1])], ..Hello::default() }
}

/// Runs `test` with a server's configuration that has the tickets of a protector, at
/// `NOW`, as `change` has left it.
fn ticketed<T>(
    change: impl for<'a> Fn(ServerConfig<'a>) -> ServerConfig<'a>,
    test: impl FnOnce(&ServerConfig<'_>, &Held, &TestProtector, &Clock) -> T,
) -> T {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let protector = TestProtector::new(0xA1);
    let clock = Clock::at(NOW);
    let config = change(ServerConfig::new(&credentials).unwrap().with_tickets(&protector, &clock));
    test(&config, &held, &protector, &clock)
}

fn same<'a>(config: ServerConfig<'a>) -> ServerConfig<'a> {
    config
}

fn tune<F: for<'a> Fn(ServerConfig<'a>) -> ServerConfig<'a>>(change: F) -> F {
    change
}

/// A handshake up to the client's Finished, which is not yet given: nothing follows the
/// server's Finished, so no ticket goes before the client's (no 0.5-RTT).
fn before_finished(server: &mut ServerConnection<'_, '_>, hello: &Hello) -> (Client, Flight) {
    let mut client = Client::new(hello);
    let taken = give(server, &client.hello_record()).unwrap();
    let (_, rest) = client.read_server_hello(&taken.written);
    let flight = client.read_flight(rest);
    assert!(server.is_handshaking());
    (client, flight)
}

/// A whole handshake with a client that sends `hello`, and the tickets it was sent.
fn tickets_of(config: &ServerConfig<'_>, hello: &Hello) -> (Client, Vec<Ticket>, bool) {
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let (mut client, flight) = before_finished(&mut server, hello);
    let mut input = Vec::new();
    if flight.request.is_some() {
        input.extend(client.handshake(&certificate_message(&[], &[], false)));
    }
    input.extend(client.finished());
    let taken = give(&mut server, &input).unwrap();
    assert_eq!(taken.statuses.last(), Some(&Status::Established));
    assert!(!server.is_handshaking());
    let tickets = client.read_tickets(&taken.written);
    // Data both ways after the tickets, under the keys as they are.
    let taken = give(&mut server, &client.seal(ContentType::ApplicationData, b"ping")).unwrap();
    assert_eq!(taken.data, b"ping");
    assert_eq!(server.send(b"pong"), Ok(4));
    let (_, content) = client.open(&written(&mut server)).unwrap();
    assert_eq!(content, b"pong");
    (client, tickets, server.is_resumed())
}

/// What `protector` opens `ticket` to.
fn opened(protector: &TestProtector, ticket: &[u8]) -> Vec<u8> {
    let mut state = [0u8; 256];
    let len = protector.open_out(ticket, &mut state).unwrap().expect("not the protector's");
    state[..len].to_vec()
}

/// Section 4.7.1: a client whose hello lists `psk_dhe_ke` is sent the configuration's
/// tickets after its Finished, two unless it says another number, each with the
/// configuration's lifetime, a `ticket_age_add` and a nonce of its own, no extension,
/// and a ticket that opens to the key the nonce gives, the suite, the connection's
/// strength, the time by the clock, its `ticket_age_add` and the name the client asked
/// for.
#[test]
fn a_client_that_takes_tickets_is_sent_them_after_its_finished() {
    use SecurityStrength::{_128bit, _192bit};
    let x25519 = vec![NamedGroup::X25519];
    let p384 = vec![NamedGroup::SECP384R1];
    let cases = [
        (AES128, &x25519, _128bit),
        (CHACHA, &x25519, _128bit),
        (AES256, &x25519, _128bit),
        (AES256, &p384, _192bit),
        (AES128, &p384, _128bit),
    ];
    let groups =
        tune(|config| config.with_groups(&bouncycastle_tls::group::SupportedGroup::ALL).unwrap());
    for (suite, group, strength) in cases {
        ticketed(groups, |config, _, protector, _| {
            let hello = Hello {
                suites: vec![suite],
                groups: Some(group.clone()),
                shares: Some(group.clone()),
                ..taking()
            };
            let (_, tickets, resumed) = tickets_of(config, &hello);
            assert!(!resumed);
            assert_eq!(tickets.len(), 2);
            assert_eq!(protector.sealed.load(Ordering::Relaxed), 2);
            assert_eq!([&tickets[0].nonce[..], &tickets[1].nonce[..]], [&[0u8][..], &[1][..]]);
            assert_ne!(tickets[0].age_add, tickets[1].age_add);
            assert_ne!(tickets[0].psk, tickets[1].psk);
            for ticket in &tickets {
                assert_eq!(ticket.lifetime, 7200);
                assert_eq!(ticket.strength, strength);
                let contents = TicketContents {
                    strength: strength as u8,
                    issued_at: NOW,
                    authenticated_at: NOW,
                    lifetime: 7200,
                    age_add: ticket.age_add,
                    psk: ticket.psk.clone(),
                    ..TicketContents::new(suite, NOW)
                };
                assert_eq!(opened(protector, &ticket.ticket), contents.state());
            }
        });
    }
}

/// The name in a ticket is the one the client asked for, in lower case, and nothing for
/// a client that asked for none.
#[test]
fn a_ticket_names_the_server_the_client_asked_for() {
    for (host, name) in
        [(Some(HOST.to_ascii_uppercase().into_bytes()), HOST.as_bytes()), (None, &b""[..])]
    {
        ticketed(same, |config, _, protector, _| {
            let (_, tickets, _) = tickets_of(config, &Hello { host: host.clone(), ..taking() });
            let state = opened(protector, &tickets[0].ticket);
            let mut digest = SHA256::default();
            digest.do_update(name);
            assert_eq!(state[28..60], digest.do_final()[..]);
        });
    }
}

/// A `server_name` that is not a DNS host name is passed over, so the ticket of its
/// connection is one for no name: it resumes for a client that sends that text, other
/// such text or no name, and not for one that asks for a DNS name.
#[test]
fn a_ticket_under_a_name_that_is_not_a_dns_name_is_for_no_name() {
    ticketed(same, |config, _, protector, _| {
        let odd = |name: &[u8]| Some(name.to_vec());
        for host in [odd(b"192.0.2.1"), odd(b"my_server.test")] {
            let (_, tickets, _) = tickets_of(config, &Hello { host: host.clone(), ..taking() });
            let state = opened(protector, &tickets[0].ticket);
            assert_eq!(state[28..60], SHA256::default().do_final()[..]);

            let resumed = |host: Option<Vec<u8>>| {
                let mut offer = Offer::new(&tickets[0].ticket, &tickets[0].psk);
                offer.strength = tickets[0].strength;
                tickets_of(config, &Hello { host, session: Some(offer), ..Hello::default() }).2
            };
            assert!(resumed(host));
            assert!(resumed(odd(b"[2001:db8::1]")));
            assert!(resumed(None));
            assert!(!resumed(odd(HOST.as_bytes())));
        }
    });
}

/// The number of tickets is the configuration's, each with the next nonce; none with
/// zero, which still takes the tickets of before.
#[test]
fn the_tickets_sent_are_as_many_as_the_configuration_says() {
    for count in [0u8, 1, 2, 5, 40] {
        let counted = tune(move |config| config.with_ticket_count(count));
        ticketed(counted, |config, held, protector, _| {
            let (_, tickets, _) = tickets_of(config, &taking());
            let nonces: Vec<Vec<u8>> = tickets.iter().map(|ticket| ticket.nonce.clone()).collect();
            assert_eq!(nonces, (0..count).map(|nonce| vec![nonce]).collect::<Vec<_>>());
            let mut age_adds: Vec<u32> = tickets.iter().map(|ticket| ticket.age_add).collect();
            age_adds.sort_unstable();
            age_adds.dedup();
            assert_eq!(age_adds.len(), usize::from(count));

            // One of before is taken, by a configuration that sends none.
            let offer = TicketContents::new(AES128, NOW).offer(protector);
            let hello = Hello { session: Some(offer), ..Hello::default() };
            let signed = held.key.signed.get();
            let (_, tickets, resumed) = tickets_of(config, &hello);
            assert!(resumed);
            assert_eq!(tickets.len(), usize::from(count));
            assert_eq!(held.key.signed.get(), signed);
        });
    }
}

/// "If the client's hello contained a suitable "psk_key_exchange_modes" extension, the
/// server MAY send a NewSessionTicket": a client that lists no mode, or only the one
/// without a key exchange, is sent none, and nor is any client of a configuration
/// without tickets.
#[test]
fn a_client_that_does_not_take_tickets_is_sent_none() {
    ticketed(same, |config, _, protector, _| {
        for hello in [
            Hello::default(),
            Hello { extra: vec![modes(&[0])], ..Hello::default() },
            Hello { extra: vec![modes(&[0, 2])], ..Hello::default() },
        ] {
            assert_eq!(tickets_of(config, &hello).1, []);
        }
        assert_eq!(
            tickets_of(config, &Hello { extra: vec![modes(&[0, 1])], ..taking() }).1.len(),
            2
        );
        assert_eq!(protector.sealed.load(Ordering::Relaxed), 2);
    });
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap().with_ticket_count(3);
    assert_eq!(tickets_of(&config, &taking()).1, []);
}

/// A client that authenticated with a certificate is sent no ticket, since a resumed
/// connection would not have its certificate; nor is any client where a certificate is
/// required, since nothing is resumed there. One that was asked and sent none is.
#[test]
fn a_client_whose_certificate_was_verified_is_sent_no_ticket() {
    trusting_clients(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let protector = TestProtector::new(0xA1);
        let clock = Clock::at(NOW);
        let base = ServerConfig::new(&credentials).unwrap().with_tickets(&protector, &clock);
        let requested = base.with_client_certificate_requested(verifier).unwrap();
        let required = base.with_client_certificate_required(verifier).unwrap();

        assert_eq!(tickets_of(&requested, &taking()).1.len(), 2);
        for config in [&requested, &required] {
            let sealed = protector.sealed.load(Ordering::Relaxed);
            let mut buffers = Buffers::new();
            let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
            let (mut client, flight) = before_finished(&mut server, &taking());
            assert!(flight.request.is_some());
            let credential = &pki().p256;
            let mut input = client.handshake(&certificate_message(&credential.chain, &[], false));
            let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
            let verify = client.certificate_verify(&credential.key, scheme, CLIENT_CONTEXT);
            input.extend(client.handshake(&verify));
            input.extend(client.finished());
            let taken = give(&mut server, &input).unwrap();
            assert!(taken.statuses.contains(&Status::Established));
            assert!(server.peer_end_entity().is_some());
            assert_eq!(taken.written, []);
            assert_eq!(protector.sealed.load(Ordering::Relaxed), sealed);
        }
    });
}

/// A ticket of the server's own resumes its session with the key the client's schedule
/// gave it, and the tickets of the resumed connection rest on the first authentication:
/// they carry its time, and live no longer than seven days from it (Section 4.7.1's
/// RECOMMENDED limit on the total lifetime), down to none.
#[test]
fn a_resumed_connections_tickets_rest_on_the_first_authentication() {
    let week = tune(|config| config.with_ticket_lifetime(604_800).unwrap());
    ticketed(week, |config, held, protector, clock| {
        let (_, tickets, _) = tickets_of(config, &taking());
        let first = &tickets[1];
        assert_eq!(first.lifetime, 604_800);

        // Three days on, the second ticket is offered.
        clock.advance(3 * DAY);
        let mut offer = Offer::new(&first.ticket, &first.psk);
        offer.strength = first.strength;
        let signed = held.key.signed.get();
        let hello = Hello { session: Some(offer), ..Hello::default() };
        let (_, tickets, resumed) = tickets_of(config, &hello);
        assert!(resumed);
        assert_eq!(held.key.signed.get(), signed);
        assert_eq!(tickets.len(), 2);
        let second = &tickets[0];
        // Four days are left of the seven.
        assert_eq!(second.lifetime, 4 * 86_400);
        let contents = TicketContents {
            strength: second.strength as u8,
            issued_at: NOW + 3 * DAY,
            authenticated_at: NOW,
            lifetime: 4 * 86_400,
            age_add: second.age_add,
            psk: second.psk.clone(),
            ..TicketContents::new(AES128, NOW)
        };
        assert_eq!(opened(protector, &second.ticket), contents.state());

        // Four days less a second and a half on, its ticket has a second left to give.
        clock.advance(4 * DAY - 1500);
        let mut offer = Offer::new(&second.ticket, &second.psk);
        offer.strength = second.strength;
        let hello = Hello { session: Some(offer.clone()), ..Hello::default() };
        let (_, tickets, resumed) = tickets_of(config, &hello);
        assert!(resumed);
        assert_eq!(tickets.iter().map(|ticket| ticket.lifetime).collect::<Vec<_>>(), [1, 1]);

        // At seven days the session is still taken, and no ticket follows it.
        clock.advance(1500);
        let hello = Hello { session: Some(offer.clone()), ..Hello::default() };
        let sealed = protector.sealed.load(Ordering::Relaxed);
        let (_, tickets, resumed) = tickets_of(config, &hello);
        assert!(resumed);
        assert_eq!(tickets, []);
        assert_eq!(protector.sealed.load(Ordering::Relaxed), sealed);

        // And past them it is a full handshake, whose tickets start again.
        clock.advance(1);
        let hello = Hello { session: Some(offer), ..Hello::default() };
        let (_, tickets, resumed) = tickets_of(config, &hello);
        assert!(!resumed);
        assert_eq!(held.key.signed.get(), signed + 1);
        assert_eq!(tickets[0].lifetime, 604_800);
    });
    // The configuration's lifetime where it is the shorter.
    ticketed(same, |config, _, protector, clock| {
        let mut contents = TicketContents::new(AES128, NOW - HOUR);
        contents.authenticated_at = NOW - 6 * DAY;
        let hello = Hello { session: Some(contents.offer(protector)), ..Hello::default() };
        let (_, tickets, resumed) = tickets_of(config, &hello);
        assert!(resumed);
        assert_eq!(tickets[0].lifetime, 7200);
        // A clock that has gone back to before the authentication gives nothing.
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
        let (mut client, _) = before_finished(&mut server, &hello);
        assert!(client.resumed);
        clock.0.store(NOW - 6 * DAY - 1, Ordering::Relaxed);
        let taken = give(&mut server, &client.finished()).unwrap();
        assert_eq!((taken.statuses, taken.written), (vec![Status::Established], vec![]));
    });
}

/// The tickets are written in the handshake buffer: those it does not hold are not sent,
/// and the handshake is complete without them.
#[test]
fn tickets_the_handshake_buffer_does_not_hold_are_not_sent() {
    let five = tune(|config| config.with_ticket_count(5));
    ticketed(five, |config, _, protector, _| {
        let flight = config.flight_len();
        // A ticket of the tests' protector is its tag and a state of 93 octets, in a
        // message of 15 more.
        let message = 4 + 4 + 4 + 2 + 2 + 8 + 93 + 2;
        assert!(flight >= 5 * message);
        for (padding, handshake, sent) in [
            (0, flight, 5),
            (flight / 5 - message, flight, 5),
            (flight / 5 - message + 1, flight, 4),
            (flight / 2 - message, flight, 2),
            (flight - message, flight, 1),
            (flight - message + 1, flight, 0),
            // A ticket is of 2^16-1 octets at most.
            (0xFFFF - 8 - 93, 0x1_1000, 1),
            (0xFFFF - 8 - 93 + 1, 0x1_1000, 0),
        ] {
            protector.padding.store(padding, Ordering::Relaxed);
            let mut buffers = Buffers::new();
            buffers.handshake = vec![0; handshake];
            let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
            let (mut client, _) = before_finished(&mut server, &taking());
            let taken = give(&mut server, &client.finished()).unwrap();
            assert_eq!(taken.statuses.last(), Some(&Status::Established));
            let tickets = client.read_tickets(&taken.written);
            assert_eq!(tickets.len(), sent, "{padding} in {handshake}");
            assert!(tickets.iter().all(|ticket| ticket.ticket.len() == 8 + 93 + padding));
            let record = client.seal(ContentType::ApplicationData, b"ping");
            assert_eq!(give(&mut server, &record).unwrap().data, b"ping");
        }
    });
}

/// The tickets go as there is room in the outgoing buffer, in records of what room there
/// is, and the handshake is complete when the last has gone: until then nothing is sent
/// with them.
#[test]
fn tickets_go_as_the_outgoing_buffer_has_room() {
    let forty = tune(|config| config.with_ticket_count(40));
    ticketed(forty, |config, _, _, _| {
        let mut incoming = vec![0u8; 17000];
        let mut outgoing = vec![0u8; server::MIN_OUTGOING_LEN];
        let mut handshake = vec![0u8; 8192];
        let buffers = ConnectionBuffers {
            incoming: &mut incoming,
            outgoing: &mut outgoing,
            handshake: &mut handshake,
        };
        let mut server = ServerConnection::new(config, buffers).unwrap();
        let (mut client, _) = before_finished(&mut server, &taking());
        let finished = client.finished();
        assert_eq!(server.read_tls(&finished), finished.len());
        let mut out = Vec::new();
        let mut waits = 0;
        loop {
            match server.process(&mut rng()).unwrap() {
                Status::WantsWrite => {
                    assert!(server.is_handshaking());
                    assert!(matches!(server.send(b"early"), Err(TLSError::InvalidInput(_))));
                    out.extend(written(&mut server));
                    waits += 1;
                }
                Status::Established => break,
                Status::Progressed => {}
                status => panic!("{status:?}"),
            }
        }
        assert!(waits >= 2);
        out.extend(written(&mut server));
        let mut rest = &out[..];
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            assert!(record.len() <= server::MIN_OUTGOING_LEN);
            rest = after;
        }
        assert_eq!(client.read_tickets(&out).len(), 40);
        assert_eq!(server.send(b"pong"), Ok(4));
        assert_eq!(client.open(&written(&mut server)).unwrap().1, b"pong");
    });
}

/// A protector with no ticket to give, as one whose key has sealed all it may, is no
/// failure: the tickets it gave before are sent, and the connection goes on.
#[test]
fn a_protector_with_no_ticket_to_give_sends_none() {
    for left in [0usize, 1, 3] {
        let counted = tune(|config| config.with_ticket_count(5));
        ticketed(counted, |config, _, protector, _| {
            protector.seals_left.store(left, Ordering::Relaxed);
            let (_, tickets, _) = tickets_of(config, &taking());
            assert_eq!(tickets.len(), left);
            // It was asked once more than it gave, and not again.
            assert_eq!(protector.sealed.load(Ordering::Relaxed), left + 1);
        });
    }
}

/// A protector that fails to seal, other than for want of room, ends the connection:
/// the client's Finished was good, and the alert goes under the application key.
#[test]
fn a_protector_that_fails_to_seal_ends_the_connection() {
    ticketed(same, |config, _, protector, _| {
        protector.seals_broken.store(true, Ordering::Relaxed);
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
        let (mut client, _) = before_finished(&mut server, &taking());
        assert_eq!(give(&mut server, &client.finished()), Err(PROTECTOR_FAILED));
        let (content_type, alert) = client.open(&written(&mut server)).unwrap();
        assert_eq!(content_type, ContentType::Alert);
        assert_eq!(alert, [2, AlertDescription::InternalError.to_u8()]);
        assert_eq!(protector.sealed.load(Ordering::Relaxed), 1);
    });
}

/// An RNG that gives no `ticket_age_add` ends the connection too.
#[test]
fn an_rng_that_fails_for_a_ticket_ends_the_connection() {
    struct Spent;
    const SPENT: RNGError = RNGError::GenericError("spent");
    impl RNG for Spent {
        fn next_int(&mut self) -> Result<u32, RNGError> {
            Err(SPENT)
        }
        fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
            Err(SPENT)
        }
        fn fill_keymaterial_out(
            &mut self,
            _: &mut dyn KeyMaterialTrait,
        ) -> Result<usize, RNGError> {
            Err(SPENT)
        }
        fn security_strength(&self) -> SecurityStrength {
            SecurityStrength::_256bit
        }
    }
    ticketed(same, |config, _, protector, _| {
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
        let (mut client, _) = before_finished(&mut server, &taking());
        let finished = client.finished();
        assert_eq!(server.read_tls(&finished), finished.len());
        let error = server.process(&mut Spent).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::InternalError));
        assert_eq!(protector.sealed.load(Ordering::Relaxed), 0);
        assert!(server.is_handshaking());
    });
}
