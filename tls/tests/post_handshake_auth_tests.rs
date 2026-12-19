//! Post-handshake client authentication (RFC 9846 Sections 4.3.6 and 4.7.2), each end
//! against a scripted peer that puts the transcript and the keys together itself.

mod client_common;
mod server_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::DefaultRNG;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::codepoint::{
    CipherSuite, ExtensionType, HandshakeType, ProtocolVersion, SignatureScheme,
};
use bouncycastle_tls::connection::Status;
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::handshake;
use bouncycastle_tls::handshake::messages::{
    Certificate as CertificateMessage, CertificateRequest, ClientHello, KeyUpdate,
};
use bouncycastle_tls::record::{self, ContentType};
use bouncycastle_tls::server::ClientCertificate;
use bouncycastle_tls::server::{self, ClientAuthentication, ServerConfig, ServerConnection};
use bouncycastle_tls::verify::{
    ClientCertificateVerifier, DEFAULT_SIGNATURE_SCHEMES, PKIXClientVerifier, PKIXServerVerifier,
};
use client_common::{
    Buffers, Credential as TestCredential, Flight, HOST, Layout, Server, Tweak,
    certificate_request, give, give_by, hello_retry_request, new_session_ticket, pki, rng,
    split_record, written,
};
use server_common::{
    Client, Clock, Held, Hello, Seen, Taken, TestProtector, TicketContents, certificate_message,
    give as give_server, give_by as give_by_server, shuttle, trusting_clients,
    written as written_by,
};
use std::sync::atomic::Ordering;

const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;
const P256_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
const X25519: SupportedGroup = SupportedGroup::X25519;

/*** The client ***/

/// Whether the ClientHello of `record` has `post_handshake_auth`, which is empty.
fn offers(record: &[u8]) -> bool {
    let (_, content) = record::read_plaintext(record).unwrap();
    let hello = ClientHello::decode(&content[handshake::HEADER_LEN..]).unwrap();
    let found =
        hello.extensions.iter().find(|e| e.extension_type == ExtensionType::POST_HANDSHAKE_AUTH);
    found.inspect(|extension| assert!(extension.data.is_empty())).is_some()
}

/// A client of `config` with `handshake` octets of handshake buffer, established with a
/// scripted server under `suite`.
fn established<T>(
    config: &ClientConfig<'_>,
    suite: CipherSuite,
    handshake: usize,
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut Server) -> T,
) -> T {
    let mut buffers = Buffers { handshake: vec![0; handshake], ..Buffers::new() };
    let mut client = ClientConnection::new(config, buffers.lend(), &mut rng()).unwrap();
    let hello = written(&mut client);
    assert!(offers(&hello));
    let mut server = Server::accept(&hello, suite, X25519);
    let mut input = server.server_hello(Tweak::None);
    input.extend(server.flight(&pki().p256, Flight::new(P256_SHA256), Tweak::None, Layout::One));
    let seen = give(&mut client, &input).unwrap();
    assert_eq!(seen.statuses.last(), Some(&Status::Established));
    server.read_client_finished(&seen.written);
    test(&mut client, &mut server)
}

/// A configuration that offers post-handshake authentication, with `held` as its
/// credential if there is one.
fn offering<T>(held: Option<&Held>, test: impl FnOnce(&ClientConfig<'_>) -> T) -> T {
    client_common_trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_groups(&[X25519], &[X25519])
            .unwrap()
            .with_post_handshake_auth(true);
        match held {
            Some(held) => test(&config.with_credential(held.credential()).unwrap()),
            None => test(&config),
        }
    })
}

fn client_common_trusting<T>(test: impl FnOnce(&PKIXServerVerifier<'_>) -> T) -> T {
    server_common::trusting(test)
}

/// Section 4.3.6: the extension "is used to indicate that a client is willing to perform
/// post-handshake authentication", so it is in the ClientHello, the second one too, when
/// the configuration says so and not otherwise.
#[test]
fn the_extension_is_offered_only_when_the_configuration_asks() {
    client_common_trusting(|verifier| {
        let groups = [SupportedGroup::Secp256r1, X25519];
        let plain =
            ClientConfig::new(HOST, verifier).unwrap().with_groups(&groups, &[X25519]).unwrap();
        for (config, offered) in [
            (plain, false),
            (plain.with_post_handshake_auth(true), true),
            (plain.with_post_handshake_auth(true).with_post_handshake_auth(false), false),
        ] {
            let mut buffers = Buffers::new();
            let mut client =
                ClientConnection::new(&config, buffers.lend(), &mut DefaultRNG::default()).unwrap();
            let first = written(&mut client);
            assert_eq!(offers(&first), offered);
            let (retry, _) = hello_retry_request(&first, AES128, |e| {
                e.selected_group(SupportedGroup::Secp256r1.named_group())?;
                e.selected_version(ProtocolVersion::TLS_1_3)
            });
            let seen = give(&mut client, &retry).unwrap();
            let second = seen.written.strip_prefix(&[0x14, 3, 3, 0, 1, 1]).unwrap_or(&seen.written);
            assert_eq!(offers(second), offered);
        }
    });
}

/// Section 4.7.2: "If the client chooses to authenticate, it MUST send Certificate,
/// CertificateVerify, and Finished", consecutively, the Certificate under the request's
/// context; Section 4.5: over "ClientHello ... client Finished + CertificateRequest" with
/// "[sender]_application_traffic_secret_N" as the Finished's key, whichever generation
/// that is; Section 4.1: "subsequent post-handshake authentications do not include each
/// other". The scripted server checks each of them.
#[test]
fn a_request_is_answered_with_the_credential_under_the_secret_of_the_time() {
    for (suite, credential, scheme) in [
        (AES128, &pki().p256, P256_SHA256),
        (AES256, &pki().ed25519, SignatureScheme::ED25519),
        (CHACHA, &pki().rsa, SignatureScheme::RSA_PSS_RSAE_SHA256),
    ] {
        let held = Held::new(credential);
        offering(Some(&held), |config| {
            established(config, suite, 8192, |client, server| {
                let schemes = [SignatureScheme::RSA_PKCS1_SHA256, scheme];
                let answer = |client: &mut ClientConnection<'_, '_>,
                              server: &mut Server,
                              context: &[u8],
                              before: &[u8]| {
                    let request = certificate_request(context, &schemes);
                    let record = server.seal(ContentType::Handshake, &request);
                    let seen = give(client, &[before, &record].concat()).unwrap();
                    assert!(seen.statuses.iter().all(|status| *status == Status::Progressed));
                    (request, seen.written)
                };
                let (request, out) = answer(client, server, b"one", &[]);
                let expected = Some((credential.chain.clone(), scheme));
                assert_eq!(server.read_authentication(&request, &out), expected);
                assert_eq!(held.key.signed.get(), 1);
                assert_eq!(client.own_signature_scheme(), Some(scheme));

                // The client's own key update, then the request: the Finished is under
                // the secret it then writes under.
                client.update_keys(KeyUpdate::NotRequested).unwrap();
                let update = written(client);
                assert_eq!(server.open(&update).unwrap().1, [24, 0, 0, 1, 0]);
                server.update_read();
                let (request, out) = answer(client, server, &[0xA5; 255], &[]);
                assert_eq!(server.read_authentication(&request, &out), expected);

                // A key update the server asks for in the records before the request:
                // the client's KeyUpdate goes first, and the answer is under the next
                // secret.
                let update = server.key_update(KeyUpdate::Requested);
                let (request, out) = answer(client, server, &[], &update);
                let (first, rest) = split_record(&out);
                assert_eq!(server.open(first).unwrap().1, [24, 0, 0, 1, 0]);
                server.update_read();
                assert_eq!(server.read_authentication(&request, rest), expected);
                assert_eq!(held.key.signed.get(), 3);

                assert_eq!(client.send(b"after"), Ok(5));
                assert_eq!(server.open(&written(client)).unwrap().1, b"after");
                let data = server.seal(ContentType::ApplicationData, b"back");
                assert_eq!(give(client, &data).unwrap().data, b"back");
            });
        });
    }
}

/// Section 4.4.2 has the context of a request "unique within the scope of this
/// connection", which is the server's to see to, and Section 4.5.1 has the client's
/// Certificate carry "the value of certificate_request_context in that message": a
/// request after the handshake whose context is of zero length, as the handshake's own
/// request's was, is answered under a context of zero length, with a signature over the
/// handshake and that request.
#[test]
fn a_request_with_a_context_of_zero_length_is_answered_under_it() {
    let held = Held::new(&pki().p256);
    offering(Some(&held), |config| {
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(config, buffers.lend(), &mut rng()).unwrap();
        let mut server = Server::accept(&written(&mut client), AES128, X25519);
        let mut input = server.server_hello(Tweak::None);
        let flight = Flight { request_certificate: true, ..Flight::new(P256_SHA256) };
        input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
        server.read_client_finished(&give(&mut client, &input).unwrap().written);
        assert_eq!(held.key.signed.get(), 1);

        let request = certificate_request(&[], &[P256_SHA256]);
        assert_eq!(request[4], 0);
        let record = server.seal(ContentType::Handshake, &request);
        let seen = give(&mut client, &record).unwrap();
        let expected = Some((pki().p256.chain.clone(), P256_SHA256));
        assert_eq!(server.read_authentication(&request, &seen.written), expected);
        assert_eq!(held.key.signed.get(), 2);
    });
}

/// Section 4.7.2: "If it declines, it MUST send a Certificate message containing no
/// certificates followed by Finished": a client without a credential, or with one whose
/// key signs under none of the request's schemes.
#[test]
fn a_request_the_client_has_nothing_for_is_declined() {
    let held = Held::new(&pki().p256);
    for (held, schemes) in [
        (None, &[P256_SHA256][..]),
        (Some(&held), &[SignatureScheme::ED25519, SignatureScheme::RSA_PSS_RSAE_SHA256][..]),
    ] {
        offering(held, |config| {
            established(config, AES128, 8192, |client, server| {
                let request = certificate_request(b"ctx", schemes);
                let record = server.seal(ContentType::Handshake, &request);
                let seen = give(client, &record).unwrap();
                assert_eq!(server.read_authentication(&request, &seen.written), None);
                assert_eq!(client.own_signature_scheme(), None);
            });
        });
    }
    assert_eq!(held.key.signed.get(), 0);
}

/// The request is answered however it comes: cut over records and reads, with the
/// messages that follow it in its record taken after the answer has gone, and from a
/// connection that is keeping tickets, which are still there afterwards.
#[test]
fn a_request_is_answered_however_it_comes_and_what_is_kept_stays() {
    let held = Held::new(&pki().p256);
    let clock = Clock::at(1_800_000_000_000);
    offering(Some(&held), |config| {
        let config = config.with_resumption(&clock);
        let expected = Some((pki().p256.chain.clone(), P256_SHA256));
        for step in [1, 7, usize::MAX] {
            established(&config, AES128, 8192, |client, server| {
                let ticket = new_session_ticket(3600, 1, &[1], b"first ticket", &[]);
                let later = new_session_ticket(3600, 2, &[2], b"second ticket", &[]);
                let one = certificate_request(b"one", &[P256_SHA256]);
                let two = certificate_request(b"two", &[P256_SHA256]);
                // A ticket, a request, a ticket, a request and a key update, in records
                // of eleven octets.
                let update = [24u8, 0, 0, 1, 0];
                let messages = [&ticket[..], &one, &later, &two, &update].concat();
                let mut input = Vec::new();
                for fragment in messages.chunks(11) {
                    input.extend(server.seal(ContentType::Handshake, fragment));
                }
                server.update_write();
                input.extend(server.seal(ContentType::ApplicationData, b"then"));
                let seen = give_by(client, &input, step).unwrap();
                assert_eq!(seen.data, b"then");
                let received =
                    seen.statuses.iter().filter(|s| **s == Status::SessionReceived).count();
                assert_eq!(received, 2);
                // Each answer is whole before the next.
                let answers = server.read_authentications(&[&one, &two], &seen.written);
                assert_eq!(answers, [expected.clone(), expected.clone()]);
                let mut out = [0u8; 1024];
                let first = client.session_out(&mut out).unwrap();
                assert!(out[..first].windows(12).any(|at| at == b"first ticket"));
                let second = client.session_out(&mut out).unwrap();
                assert!(out[..second].windows(13).any(|at| at == b"second ticket"));
                assert_eq!(client.session_out(&mut out), Ok(0));
            });
        }
    });
}

/// A client whose outgoing buffer was full of `filler` octets of the application's data
/// when two requests came in one record, the second the longer, so that it would be put
/// together where the answer to the first is: part of that answer is in the buffer, the
/// rest waits for room, and `out` is what the client has written so far.
fn with_an_answer_waiting(
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut Server, Vec<u8>, usize, [&[u8]; 2]),
) {
    let held = Held::new(&pki().p256);
    offering(Some(&held), |config| {
        let mut buffers = Buffers { outgoing: vec![0; 1024], ..Buffers::new() };
        let mut client = ClientConnection::new(config, buffers.lend(), &mut rng()).unwrap();
        let mut server = Server::accept(&written(&mut client), AES128, X25519);
        let mut input = server.server_hello(Tweak::None);
        let flight = Flight::new(P256_SHA256);
        input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
        let seen = give(&mut client, &input).unwrap();
        server.read_client_finished(&seen.written);

        let one = certificate_request(b"ctx", &[P256_SHA256]);
        let two = certificate_request(&[9; 250], &[P256_SHA256]);
        let record = server.seal(ContentType::Handshake, &[&one[..], &two].concat());
        let filler = client.send(&[7u8; 2000]).unwrap();
        assert!(filler > 900);
        assert_eq!(client.read_tls(&record), record.len());
        assert_eq!(client.process(&mut rng()), Ok(Status::WantsWrite));
        // Room for the first request to be read, and for part of its answer.
        let mut out = vec![0u8; 300];
        assert_eq!(client.write_tls_out(&mut out), 300);
        assert_eq!(client.process(&mut rng()), Ok(Status::Progressed));
        assert_eq!(client.process(&mut rng()), Ok(Status::WantsWrite));
        test(&mut client, &mut server, out, filler, [&one, &two]);
    });
}

/// The answer waits for room in the outgoing buffer, whole and in order: application
/// data sent meanwhile goes after it (Section 5.1 has no other record within a handshake
/// message), so does a key update, and what follows the request in its record is not
/// read until the answer has gone.
#[test]
fn the_answer_is_not_interleaved_with_anything() {
    with_an_answer_waiting(|client, server, mut out, filler, [one, two]| {
        client.update_keys(KeyUpdate::NotRequested).unwrap();
        // The room grows an octet at a time, and the application tries to send at each.
        let mut sent = 0;
        let mut octet = [0u8];
        while client.write_tls_out(&mut octet) == 1 {
            out.push(octet[0]);
            if sent < 3 {
                sent += client.send(b"d").unwrap();
            }
            let status = client.process(&mut rng()).unwrap();
            assert!(matches!(status, Status::WantsWrite | Status::WantsRead | Status::Progressed));
        }
        assert_eq!(sent, 3);
        // What was there, then the answers, each whole before anything else: the
        // KeyUpdate and the data come between the two or after them, and each answer's
        // Finished is under the secret its records are under.
        let (mut requests, mut pending, mut order) = ([one, two].into_iter(), Vec::new(), "");
        let expected = Some((pki().p256.chain.clone(), P256_SHA256));
        let mut rest = &out[..];
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            rest = after;
            match server.open(record).unwrap() {
                (ContentType::ApplicationData, data) if order.is_empty() => {
                    assert_eq!(data, vec![7u8; filler]);
                    order = "f";
                }
                (ContentType::ApplicationData, data) => {
                    assert!(pending.is_empty(), "data within an answer");
                    assert_eq!(data, b"d");
                    order = [order, "d"].concat().leak();
                }
                (ContentType::Handshake, update) if pending.is_empty() && update[0] == 24 => {
                    assert_eq!(update, [24, 0, 0, 1, 0]);
                    server.update_read();
                    order = [order, "u"].concat().leak();
                }
                (ContentType::Handshake, part) => {
                    pending.extend(part);
                    if ends_with_finished(&pending) {
                        let request = requests.next().unwrap();
                        assert_eq!(server.take_authentication(request, &mut pending), expected);
                        assert!(pending.is_empty());
                        order = [order, "a"].concat().leak();
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(pending.is_empty());
        let count = |kind: char| order.chars().filter(|c| *c == kind).count();
        assert!(order.starts_with("fa"), "{order}");
        assert_eq!((count('a'), count('u'), count('d')), (2, 1, 3), "{order}");
    });
}

/// A connection that is closed while an answer is going is closed after it: the closure
/// alert follows the answer's Finished.
#[test]
fn closing_waits_for_the_answer() {
    with_an_answer_waiting(|client, server, mut out, filler, [one, _]| {
        let mut octet = [0u8];
        let mut closed = false;
        while client.write_tls_out(&mut octet) == 1 {
            out.push(octet[0]);
            if !closed {
                match client.close() {
                    Ok(()) => closed = true,
                    Err(error) => assert!(matches!(error, TLSError::OutputTooShort { .. })),
                }
            }
        }
        assert!(closed);
        let (first, rest) = split_record(&out);
        assert_eq!(server.open(first).unwrap().1, vec![7u8; filler]);
        let alert = &rest[rest.len() - (5 + 2 + 17)..];
        let expected = Some((pki().p256.chain.clone(), P256_SHA256));
        let answer = &rest[..rest.len() - alert.len()];
        assert_eq!(server.read_authentication(one, answer), expected);
        assert_eq!(server.open(alert).unwrap(), (ContentType::Alert, vec![1, 0]));
    });
}

/// What follows a request in its record waits for the room the connection keeps for
/// what a message may call for, though the answer has gone: two requests in a record, and
/// room for the answers to both but not that room after the first.
#[test]
fn the_next_message_of_a_record_waits_for_the_room_that_is_kept() {
    offering(None, |config| {
        let mut buffers = Buffers { outgoing: vec![0; 1024], ..Buffers::new() };
        let mut client = ClientConnection::new(config, buffers.lend(), &mut rng()).unwrap();
        let mut server = Server::accept(&written(&mut client), AES128, X25519);
        let mut input = server.server_hello(Tweak::None);
        let flight = Flight::new(P256_SHA256);
        input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
        server.read_client_finished(&give(&mut client, &input).unwrap().written);

        let one = certificate_request(b"one", &[P256_SHA256]);
        let two = certificate_request(b"two", &[P256_SHA256]);
        let record = server.seal(ContentType::Handshake, &[&one[..], &two].concat());
        // An answer is a record of 69 octets: 200 are free, and 131 after the first.
        assert_eq!(client.send(&[7u8; 802]), Ok(802));
        assert_eq!(client.read_tls(&record), record.len());
        assert_eq!(client.process(&mut rng()), Ok(Status::Progressed));
        let out = written(&mut client);
        let (filler, answer) = split_record(&out);
        assert_eq!(server.open(filler).unwrap().1, [7u8; 802]);
        assert_eq!(answer.len(), 69);
        assert_eq!(server.read_authentication(&one, answer), None);
        assert_eq!(client.process(&mut rng()), Ok(Status::Progressed));
        assert_eq!(server.read_authentication(&two, &written(&mut client)), None);
    });
}

/// `send` moves on an answer that is waiting for room: the application sends and empties
/// the buffer, a little at a time and without `process`, and the answer goes whole before
/// its data.
#[test]
fn sending_moves_on_an_answer_that_is_waiting() {
    with_an_answer_waiting(|client, server, mut out, filler, [one, two]| {
        let (mut sent, mut rounds, mut piece) = (0, 0, [0u8; 150]);
        while sent < 5 {
            let n = client.write_tls_out(&mut piece);
            out.extend_from_slice(&piece[..n]);
            sent += client.send(&b"after"[sent..]).unwrap();
            rounds += 1;
            assert!(rounds < 100, "the answer does not move");
        }
        assert!(rounds > 3, "{rounds}");
        out.extend(written(client));
        let (first, rest) = split_record(&out);
        assert_eq!(server.open(first).unwrap().1, vec![7u8; filler]);
        // The answer's records, then the data's.
        let (mut rest, mut answer, mut data) = (rest, Vec::new(), Vec::new());
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            rest = after;
            match server.open(record).unwrap() {
                (ContentType::Handshake, part) if data.is_empty() => answer.extend(part),
                (ContentType::ApplicationData, part) => data.extend(part),
                other => panic!("{other:?}"),
            }
        }
        let expected = Some((pki().p256.chain.clone(), P256_SHA256));
        assert_eq!(server.take_authentication(one, &mut answer), expected);
        assert!(answer.is_empty());
        assert_eq!(data, b"after");
        // The request that followed in the record is read when the connection is run.
        assert_eq!(client.process(&mut rng()), Ok(Status::Progressed));
        let mut answer = written(client);
        while client.process(&mut rng()) != Ok(Status::WantsRead) {
            answer.extend(written(client));
        }
        answer.extend(written(client));
        assert_eq!(server.read_authentication(two, &answer), expected);
    });
}

/// Section 6.1: "close_notify: This alert notifies the recipient that the sender will not
/// send any more messages on this connection". A request that comes after the client's
/// own is read and not answered: nothing is sent, the key signs nothing, and what the
/// server sends is still taken.
#[test]
fn a_request_after_the_clients_close_is_not_answered() {
    let held = Held::new(&pki().p256);
    offering(Some(&held), |config| {
        established(config, AES128, 8192, |client, server| {
            client.close().unwrap();
            let closure = written(client);
            assert_eq!(server.open(&closure).unwrap(), (ContentType::Alert, vec![1, 0]));
            let request = certificate_request(b"ctx", &[P256_SHA256]);
            let mut input = server.seal(ContentType::Handshake, &request);
            input.extend(server.seal(ContentType::ApplicationData, b"still"));
            let seen = give(client, &input).unwrap();
            assert_eq!(seen.statuses, [Status::Progressed]);
            assert_eq!(seen.data, b"still");
            assert!(seen.written.is_empty() && !client.wants_write());
            assert_eq!(held.key.signed.get(), 0);
            assert_eq!(client.own_signature_scheme(), None);
            // A request that is not one is still the connection's end.
            let bare = server.seal(ContentType::Handshake, &[13, 0, 0, 3, 0, 0, 0]);
            let error = give(client, &bare).unwrap_err();
            assert_eq!(error.alert(), Some(AlertDescription::MissingExtension));
            assert!(!client.wants_write());
        });
    });
}

/// Whether `content` is whole handshake messages of which the last is a Finished.
fn ends_with_finished(mut content: &[u8]) -> bool {
    loop {
        match handshake::next_message(content, handshake::MAX_BODY_LEN).unwrap() {
            handshake::Next::Message { message, rest: [] } => {
                return message.msg_type == HandshakeType::FINISHED;
            }
            handshake::Next::Message { rest, .. } => content = rest,
            handshake::Next::Incomplete { .. } => return false,
        }
    }
}

/// A request that is not one ends the connection with its alert, and so does an answer
/// the handshake buffer does not hold; a client that did not offer the extension sends
/// `unexpected_message` (Section 4.7.2), which `client_tests` has too.
#[test]
fn a_request_that_cannot_be_answered_ends_the_connection() {
    let held = Held::new(&pki().p256);
    offering(Some(&held), |config| {
        // "The "signature_algorithms" extension MUST be specified" (Section 4.4.2).
        let bare: &[u8] = &[13, 0, 0, 3, 0, 0, 0];
        // An extension that is not a CertificateRequest's.
        let misplaced: &[u8] = &[13, 0, 0, 15, 0, 0, 12, 0, 13, 0, 4, 0, 2, 4, 3, 0, 49, 0, 0];
        let truncated: &[u8] = &[13, 0, 0, 2, 1, 0];
        for (message, alert) in [
            (bare, AlertDescription::MissingExtension),
            (misplaced, AlertDescription::IllegalParameter),
            (truncated, AlertDescription::DecodeError),
        ] {
            established(config, AES128, 8192, |client, server| {
                let record = server.seal(ContentType::Handshake, message);
                let error = give(client, &record).unwrap_err();
                assert_eq!(error.alert(), Some(alert), "{error:?}");
                let (content_type, content) = server.open(&written(client)).unwrap();
                assert_eq!((content_type, content), (ContentType::Alert, vec![2, alert.to_u8()]));
                assert_eq!(client.send(b"x"), Err(error));
            });
        }
        assert_eq!(held.key.signed.get(), 0);
        // The request fits the buffer and the answer does not.
        established(config, AES128, 1024, |client, server| {
            let request = certificate_request(&[7; 200], &[P256_SHA256]);
            let record = server.seal(ContentType::Handshake, &request);
            let error = give(client, &record).unwrap_err();
            assert!(matches!(error, TLSError::LimitExceeded(_)), "{error:?}");
            assert_eq!(error.alert(), Some(AlertDescription::InternalError));
        });
    });
    // Not offered: the request is not looked at.
    server_common::trusting(|verifier| {
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_groups(&[X25519], &[X25519]).unwrap();
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng()).unwrap();
        let hello = written(&mut client);
        assert!(!offers(&hello));
        let mut server = Server::accept(&hello, AES128, X25519);
        let mut input = server.server_hello(Tweak::None);
        let flight = Flight::new(P256_SHA256);
        input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
        server.read_client_finished(&give(&mut client, &input).unwrap().written);
        let request = certificate_request(b"ctx", &[P256_SHA256]);
        let error = give(&mut client, &server.seal(ContentType::Handshake, &request)).unwrap_err();
        assert!(matches!(error, TLSError::UnexpectedMessage(_)), "{error:?}");
        assert_eq!(error.alert(), Some(AlertDescription::UnexpectedMessage));
    });
}

/*** The server ***/

const P384_SHA384: SignatureScheme = SignatureScheme::ECDSA_SECP384R1_SHA384;

/// A ClientHello with `post_handshake_auth`.
fn willing() -> Hello {
    Hello { extra: vec![(ExtensionType::POST_HANDSHAKE_AUTH, Vec::new())], ..Hello::default() }
}

/// A server that has `verifier` for a certificate it asks for after the handshake.
fn asking<T>(
    verifier: &dyn ClientCertificateVerifier,
    test: impl FnOnce(&ServerConfig<'_>) -> T,
) -> T {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let plain = ServerConfig::new(&credentials).unwrap();
    let config = plain.with_client_certificate_on_request(verifier).unwrap();
    // No request is in the handshake's flight.
    assert_eq!(config.flight_len(), plain.flight_len());
    test(&config)
}

/// The handshake of a scripted client that sends `hello`, which no certificate is asked
/// for in.
fn serve(server: &mut ServerConnection<'_, '_>, hello: &Hello) -> Client {
    let mut client = Client::new(hello);
    let taken = give_server(server, &client.hello_record()).unwrap();
    let (_, rest) = client.read_server_hello(&taken.written);
    let flight = client.read_flight(rest);
    assert!(flight.request.is_none());
    let taken = give_server(server, &client.finished()).unwrap();
    assert_eq!(taken.statuses, [Status::Established]);
    client.read_tickets(&taken.written);
    assert_eq!(server.client_authentication(), None);
    client
}

/// A server of `config` with a client of `hello`, the handshake done.
fn served<T>(
    config: &ServerConfig<'_>,
    hello: &Hello,
    test: impl FnOnce(&mut ServerConnection<'_, '_>, &mut Client) -> T,
) -> T {
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let mut client = serve(&mut server, hello);
    test(&mut server, &mut client)
}

/// Has the server ask, and reads the request: the message, and its context.
fn ask(server: &mut ServerConnection<'_, '_>, client: &mut Client, required: bool) -> Vec<u8> {
    server.request_client_authentication(demand(required), &mut rng()).unwrap();
    assert_eq!(server.client_authentication(), Some(ClientAuthentication::Pending));
    let request = client.read_handshake(&written_by(server));
    assert_eq!(request[0], HandshakeType::CERTIFICATE_REQUEST.0);
    assert_eq!(
        handshake::HEADER_LEN + usize::from(request[3]) + (usize::from(request[2]) << 8),
        request.len()
    );
    request
}

fn context_of(request: &[u8]) -> Vec<u8> {
    CertificateRequest::decode(&request[4..]).unwrap().certificate_request_context.to_vec()
}

/// Gives the server the client's `messages`, one record each.
fn answer(
    server: &mut ServerConnection<'_, '_>,
    client: &mut Client,
    messages: &[Vec<u8>],
) -> Result<Taken, TLSError> {
    let records: Vec<u8> =
        messages.iter().flat_map(|message| client.seal(ContentType::Handshake, message)).collect();
    give_server(server, &records)
}

/// An RNG that gives nothing.
struct Spent;

impl RNG for Spent {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("spent"))
    }
    fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("spent"))
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("spent"))
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// Sixty names of 243 octets each for `certificate_authorities`: a request of some
/// 14.7 kB.
fn long_names() -> Vec<Vec<u8>> {
    (0..60u8).map(|i| [&[0x30, 0x81, 0xF0][..], &[i; 240]].concat()).collect()
}

/// `send` moves on a request that is waiting for room: one longer than the outgoing
/// buffer goes out over as many calls as it takes, the buffer emptied between them and
/// `process` not called, whole and before the data.
#[test]
fn sending_moves_on_a_request_that_is_waiting() {
    let names = long_names();
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    trusting_clients(|verifier| {
        let verifier = verifier.with_certificate_authorities(&names);
        asking(&verifier, |config| {
            for (outgoing, least) in [(server::MIN_OUTGOING_LEN, 7), (3000, 4), (6000, 2)] {
                let outgoing = vec![0; outgoing.max(server::MIN_OUTGOING_LEN)];
                let mut buffers =
                    Buffers { outgoing, handshake: vec![0; 1 << 15], ..Buffers::new() };
                let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
                let mut client = serve(&mut server, &willing());
                server
                    .request_client_authentication(ClientCertificate::Requested, &mut rng())
                    .unwrap();
                let (mut out, mut sent, mut rounds) = (Vec::new(), 0, 0);
                while sent < 5 {
                    out.extend(written_by(&mut server));
                    sent += server.send(&b"hello"[sent..]).unwrap();
                    rounds += 1;
                    assert!(rounds < 100, "the request does not move");
                }
                assert!(rounds >= least, "{rounds}");
                out.extend(written_by(&mut server));
                // The request's records, then the data's.
                let (mut rest, mut request, mut data) = (&out[..], Vec::new(), Vec::new());
                while !rest.is_empty() {
                    let (record, after) = split_record(rest);
                    rest = after;
                    match client.open(record).unwrap() {
                        (ContentType::Handshake, part) if data.is_empty() => request.extend(part),
                        (ContentType::ApplicationData, part) => data.extend(part),
                        other => panic!("{other:?}"),
                    }
                }
                let decoded = CertificateRequest::decode(&request[4..]).unwrap();
                let authorities = ExtensionType::CERTIFICATE_AUTHORITIES;
                let listed = decoded.extensions.iter().find(|e| e.extension_type == authorities);
                assert_eq!(listed.unwrap().data.len(), 2 + 60 * (2 + 243));
                assert_eq!(data, b"hello");
                let whole = handshake::HEADER_LEN
                    + (usize::from(request[2]) << 8 | usize::from(request[3]));
                assert_eq!(
                    (request[0], request.len()),
                    (HandshakeType::CERTIFICATE_REQUEST.0, whole)
                );
                let messages = client.authentication(&request, Some((&pki().p256, P256_SHA256)));
                answer(&mut server, &mut client, &messages).unwrap();
                let done = Some(ClientAuthentication::Authenticated);
                assert_eq!(server.client_authentication(), done);
            }
        });
    });
}

/// A request is made while a KeyUpdate is waiting for room, and goes before it: the
/// request is a handshake message and not the application data a KeyUpdate that is owed
/// has to precede.
#[test]
fn a_request_goes_before_a_key_update_that_is_waiting_for_room() {
    trusting_clients(|verifier| {
        asking(verifier, |config| {
            served(config, &willing(), |server, client| {
                let filler = server.send(&vec![3u8; 20000]).unwrap();
                server.update_keys(KeyUpdate::NotRequested).unwrap();
                server
                    .request_client_authentication(ClientCertificate::Requested, &mut rng())
                    .unwrap();
                let mut out = written_by(server);
                for _ in 0..2 {
                    assert_eq!(server.process(&mut rng()), Ok(Status::WantsRead));
                    out.extend(written_by(server));
                }
                let (mut rest, mut data) = (&out[..], 0);
                while data < filler {
                    let (record, after) = split_record(rest);
                    data += client.open(record).unwrap().1.len();
                    rest = after;
                }
                let (request, update) = split_record(rest);
                let request = client.read_handshake(request);
                assert_eq!(request[0], HandshakeType::CERTIFICATE_REQUEST.0);
                assert_eq!(client.open(update).unwrap().1, [24, 0, 0, 1, 0]);
                client.update_read();
                let messages = client.authentication(&request, None);
                answer(server, client, &messages).unwrap();
                let declined = Some(ClientAuthentication::Declined);
                assert_eq!(server.client_authentication(), declined);
                assert_eq!(server.send(b"after"), Ok(5));
                assert_eq!(client.open(&written_by(server)).unwrap().1, b"after");
            });
        });
    });
}

/// Sections 4.3.6 and 4.7.2: a request is made of a client that offered the extension,
/// once the handshake is done, one at a time, and of no other; what is refused sends
/// nothing and leaves the connection as it was.
#[test]
fn a_request_is_made_only_where_one_may_be() {
    let refused = |server: &mut ServerConnection<'_, '_>, required| {
        let error = server.request_client_authentication(demand(required), &mut rng()).unwrap_err();
        assert!(matches!(error, TLSError::InvalidInput(_)), "{error:?}");
        assert!(!server.wants_write());
        error
    };
    trusting_clients(|verifier| {
        asking(verifier, |config| {
            // Before the handshake is complete: at the start, and with the server's
            // flight out.
            let mut buffers = Buffers::new();
            let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
            refused(&mut server, false);
            let mut client = Client::new(&willing());
            let taken = give_server(&mut server, &client.hello_record()).unwrap();
            refused(&mut server, true);
            let (_, rest) = client.read_server_hello(&taken.written);
            client.read_flight(rest);
            give_server(&mut server, &client.finished()).unwrap();
            // One at a time.
            let request = ask(&mut server, &mut client, false);
            refused(&mut server, false);
            assert_eq!(server.client_authentication(), Some(ClientAuthentication::Pending));
            let messages = client.authentication(&request, None);
            answer(&mut server, &mut client, &messages).unwrap();
            assert_eq!(server.client_authentication(), Some(ClientAuthentication::Declined));
            ask(&mut server, &mut client, false);
            // Not once closed.
            server.close().unwrap();
            let closed =
                server.request_client_authentication(ClientCertificate::Requested, &mut rng());
            assert_eq!(closed, Err(TLSError::Closed));

            // Not of a client that has closed its side, which "will not send any more
            // messages on this connection" (Section 6.1): the server's own stays open.
            served(config, &willing(), |server, client| {
                let closure = client.alert(AlertDescription::CloseNotify);
                let taken = give_server(server, &closure).unwrap();
                assert_eq!(taken.statuses, [Status::PeerClosed]);
                refused(server, true);
                assert_eq!(server.client_authentication(), None);
                assert_eq!(server.send(b"still"), Ok(5));
                assert_eq!(client.open(&written_by(server)).unwrap().1, b"still");
            });

            // "Servers MUST NOT send a post-handshake CertificateRequest to clients which
            // do not offer this extension" (Section 4.3.6).
            served(config, &Hello::default(), |server, client| {
                refused(server, false);
                assert_eq!(server.client_authentication(), None);
                // An answer nobody asked for is no client's to send.
                let unasked = certificate_message(&[], &[], false);
                let error = answer(server, client, &[unasked]).unwrap_err();
                assert!(matches!(error, TLSError::UnexpectedMessage(_)), "{error:?}");
            });
        });
    });
    // Without a verifier there is nothing to decide on a certificate with.
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    served(&ServerConfig::new(&credentials).unwrap(), &willing(), |server, _| {
        refused(server, false);
    });
    // An RNG that fails: nothing is sent, and the next request is made.
    trusting_clients(|verifier| {
        asking(verifier, |config| {
            served(config, &willing(), |server, client| {
                let error =
                    server.request_client_authentication(ClientCertificate::Requested, &mut Spent);
                assert!(matches!(error, Err(TLSError::KeyExchange(_))), "{error:?}");
                assert!(!server.wants_write());
                assert_eq!(server.client_authentication(), None);
                ask(server, client, false);
            });
        });
    });
}

/// Section 4.4.2: the request has a context that "MUST be unique within the scope of this
/// connection" and is unpredictable, and "The "signature_algorithms" extension MUST be
/// specified"; Sections 4.5 and 4.7.2: the answer is Certificate, CertificateVerify and
/// Finished over the handshake and the request, and the client is then the one of the
/// certificate, in the place of the one it was before.
#[test]
fn a_client_that_answers_is_authenticated_by_its_last_answer() {
    let names: [&[u8]; 1] = [&[0x30, 0]];
    trusting_clients(|verifier| {
        let verifier = verifier.with_certificate_authorities(&names);
        asking(&verifier, |config| {
            for suite in [AES128, AES256, CHACHA] {
                let hello = Hello { suites: vec![suite], ..willing() };
                served(config, &hello, |server, client| {
                    assert_eq!(server.peer_end_entity(), None);
                    let mut contexts = Vec::new();
                    for (credential, scheme) in [
                        (&pki().p256, P256_SHA256),
                        (&pki().p384, P384_SHA384),
                        (&pki().ed25519, SignatureScheme::ED25519),
                    ] {
                        let before = server.peer_end_entity().map(<[u8]>::to_vec);
                        let request = ask(server, client, true);
                        let decoded = CertificateRequest::decode(&request[4..]).unwrap();
                        let schemes = decoded.extensions.signature_algorithms().unwrap();
                        assert!(schemes.iter().eq(DEFAULT_SIGNATURE_SCHEMES));
                        let kinds: Vec<_> =
                            decoded.extensions.iter().map(|e| e.extension_type).collect();
                        let expected = [
                            ExtensionType::SIGNATURE_ALGORITHMS,
                            ExtensionType::CERTIFICATE_AUTHORITIES,
                        ];
                        assert_eq!(kinds, expected);
                        contexts.push(context_of(&request));
                        // Until the answer is whole the client is who it was.
                        let messages = client.authentication(&request, Some((credential, scheme)));
                        let (last, first) = messages.split_last().unwrap();
                        let taken = answer(server, client, first).unwrap();
                        assert!(taken.written.is_empty());
                        assert_eq!(server.peer_end_entity().map(<[u8]>::to_vec), before);
                        let pending = Some(ClientAuthentication::Pending);
                        assert_eq!(server.client_authentication(), pending);
                        let taken = answer(server, client, std::slice::from_ref(last)).unwrap();
                        // Nothing answers it, a ticket least of all.
                        assert!(taken.written.is_empty());
                        assert_eq!(taken.statuses, [Status::Progressed]);
                        let done = Some(ClientAuthentication::Authenticated);
                        assert_eq!(server.client_authentication(), done);
                        assert_eq!(server.peer_end_entity(), Some(&credential.chain[0][..]));
                        let sent: Vec<&[u8]> = server
                            .peer_certificates()
                            .unwrap()
                            .entries()
                            .map(|e| e.cert_data)
                            .collect();
                        assert_eq!(sent, credential.chain);
                    }
                    // A client that declines stays the one it was.
                    let request = ask(server, client, false);
                    contexts.push(context_of(&request));
                    let messages = client.authentication(&request, None);
                    answer(server, client, &messages).unwrap();
                    let declined = Some(ClientAuthentication::Declined);
                    assert_eq!(server.client_authentication(), declined);
                    assert_eq!(server.peer_end_entity(), Some(&pki().ed25519.chain[0][..]));
                    // Each context is its request's alone, and nothing of one tells the
                    // next: the count, then what the RNG gave.
                    for (i, context) in contexts.iter().enumerate() {
                        assert_eq!(context.len(), 32);
                        assert_eq!(context[..4], (i as u32 + 1).to_be_bytes());
                        assert!(contexts.iter().all(|other| {
                            other == context
                                || other[4..]
                                    .iter()
                                    .zip(&context[4..])
                                    .filter(|(a, b)| a == b)
                                    .count()
                                    < 8
                        }));
                    }
                    let record = client.seal(ContentType::ApplicationData, b"after");
                    assert_eq!(give_server(server, &record).unwrap().data, b"after");
                });
            }
        });
    });
}

/// Section 4.7.2: "servers MUST be prepared for some delay, including receiving an
/// arbitrary number of other messages between sending the CertificateRequest and
/// receiving a response"; Section 4.5: the Finished is under
/// "[sender]_application_traffic_secret_N", the secret the client writes under when it
/// answers. The answer comes cut into records and reads at any point.
#[test]
fn the_answer_may_follow_data_and_key_updates_however_it_is_cut() {
    trusting_clients(|verifier| {
        asking(verifier, |config| {
            for step in [1, 13, usize::MAX] {
                served(config, &willing(), |server, client| {
                    // The request waits for room like any flight, and goes whole.
                    let filler = server.send(&vec![3u8; 20000]).unwrap();
                    server
                        .request_client_authentication(ClientCertificate::Requested, &mut rng())
                        .unwrap();
                    let out = written_by(server);
                    assert_eq!(server.process(&mut rng()), Ok(Status::WantsRead));
                    let out = [out, written_by(server)].concat();
                    let (mut rest, mut data) = (&out[..], 0);
                    while data < filler {
                        let (record, after) = split_record(rest);
                        data += client.open(record).unwrap().1.len();
                        rest = after;
                    }
                    let request = client.read_handshake(rest);

                    let mut input = client.seal(ContentType::ApplicationData, b"one");
                    input.extend(client.key_update(KeyUpdate::Requested));
                    input.extend(client.seal(ContentType::ApplicationData, b"two"));
                    input.extend(client.key_update(KeyUpdate::NotRequested));
                    // The answer under the secret of now, in records of 50 octets.
                    let messages =
                        client.authentication(&request, Some((&pki().p256, P256_SHA256)));
                    for fragment in messages.concat().chunks(50) {
                        input.extend(client.seal(ContentType::Handshake, fragment));
                    }
                    input.extend(client.seal(ContentType::ApplicationData, b"three"));
                    server.update_keys(KeyUpdate::NotRequested).unwrap();
                    let taken = give_by_server(server, &input, step).unwrap();
                    assert_eq!(taken.data, b"onetwothree");
                    let done = Some(ClientAuthentication::Authenticated);
                    assert_eq!(server.client_authentication(), done);
                    assert_eq!(server.peer_end_entity(), Some(&pki().p256.chain[0][..]));
                });
            }
            // The secret of before the client's key update is not the one.
            served(config, &willing(), |server, client| {
                let request = ask(server, client, false);
                let stale = client.authentication(&request, None);
                let update = client.key_update(KeyUpdate::NotRequested);
                give_server(server, &update).unwrap();
                let error = answer(server, client, &stale).unwrap_err();
                assert_eq!(error.alert(), Some(AlertDescription::DecryptError), "{error:?}");
            });
        });
    });
}

/// A verifier that lists `schemes` and is otherwise the one it wraps.
struct Listing<'a>(&'a PKIXClientVerifier<'a>, &'a [SignatureScheme]);

impl ClientCertificateVerifier for Listing<'_> {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        self.1
    }

    fn verify_certificates(&self, certificates: &CertificateMessage<'_>) -> Result<(), TLSError> {
        self.0.verify_certificates(certificates)
    }

    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        self.0.verify_signature(end_entity, scheme, content, signature)
    }
}

/// Each way an answer may break Sections 4.5 and 4.7.2, and the alert it ends the
/// connection with; the client is not authenticated by any of them.
#[test]
fn an_answer_that_breaks_a_rule_ends_the_connection() {
    use AlertDescription as A;
    const CLIENT: &str = "TLS 1.3, client CertificateVerify";
    type Build = fn(&mut Client, &[u8], &[u8]) -> Vec<Vec<u8>>;
    let cases: [(&str, bool, Build, A); 17] = [
        (
            "an empty context",
            false,
            |client, request, _| {
                let certificate = certificate_message(&pki().p256.chain, &[], false);
                let transcript = [&client.transcript_with(request)[..], &certificate].concat();
                let verify = client.certificate_verify_over(
                    &pki().p256.key,
                    P256_SHA256,
                    CLIENT,
                    &transcript,
                );
                let finished = client.finished_over(&[transcript, verify.clone()].concat());
                vec![certificate, verify, finished]
            },
            A::IllegalParameter,
        ),
        (
            "the context of an earlier request",
            false,
            |client, request, earlier| {
                // The whole answer to the earlier request, which was never sent.
                let _ = request;
                client.authentication(earlier, Some((&pki().p256, P256_SHA256)))
            },
            A::IllegalParameter,
        ),
        (
            "a context cut short",
            false,
            |client, request, _| {
                let context = context_of(request);
                let certificate = certificate_message(&[], &context[..31], false);
                let transcript = [&client.transcript_with(request)[..], &certificate].concat();
                vec![certificate, client.finished_over(&transcript)]
            },
            A::IllegalParameter,
        ),
        (
            "no certificate where one is required",
            true,
            |client, request, _| client.authentication(request, None),
            A::CertificateRequired,
        ),
        (
            "an extension on an entry",
            false,
            |client, request, _| {
                let certificate =
                    certificate_message(&pki().p256.chain, &context_of(request), true);
                vec![certificate, client.finished_over(&[])]
            },
            A::UnsupportedExtension,
        ),
        (
            "a certificate the verifier does not accept",
            false,
            |client, request, _| {
                client.authentication(request, Some((&pki().stranger, P256_SHA256)))
            },
            A::UnknownCA,
        ),
        (
            "a certificate without its CertificateVerify",
            false,
            |client, request, _| {
                let certificate =
                    certificate_message(&pki().p256.chain, &context_of(request), false);
                let transcript = [&client.transcript_with(request)[..], &certificate].concat();
                vec![certificate, client.finished_over(&transcript)]
            },
            A::UnexpectedMessage,
        ),
        (
            "a CertificateVerify after no certificate",
            false,
            |client, request, _| {
                let certificate = certificate_message(&[], &context_of(request), false);
                let transcript = [&client.transcript_with(request)[..], &certificate].concat();
                let verify = client.certificate_verify_over(
                    &pki().p256.key,
                    P256_SHA256,
                    CLIENT,
                    &transcript,
                );
                vec![certificate, verify]
            },
            A::UnexpectedMessage,
        ),
        (
            "a signature over the handshake alone",
            false,
            |client, request, _| {
                let mut messages = client.authentication(request, Some((&pki().p256, P256_SHA256)));
                let transcript = [&client.transcript_with(&[])[..], &messages[0]].concat();
                messages[1] = client.certificate_verify_over(
                    &pki().p256.key,
                    P256_SHA256,
                    CLIENT,
                    &transcript,
                );
                messages
            },
            A::DecryptError,
        ),
        (
            "a signature under the server's context string",
            false,
            |client, request, _| {
                let mut messages = client.authentication(request, Some((&pki().p256, P256_SHA256)));
                let transcript = [&client.transcript_with(request)[..], &messages[0]].concat();
                let context = "TLS 1.3, server CertificateVerify";
                messages[1] = client.certificate_verify_over(
                    &pki().p256.key,
                    P256_SHA256,
                    context,
                    &transcript,
                );
                messages
            },
            A::DecryptError,
        ),
        (
            "a signature by another key",
            false,
            |client, request, _| {
                let mut messages = client.authentication(request, Some((&pki().p256, P256_SHA256)));
                let transcript = [&client.transcript_with(request)[..], &messages[0]].concat();
                let key = &pki().stranger.key;
                messages[1] = client.certificate_verify_over(key, P256_SHA256, CLIENT, &transcript);
                messages
            },
            A::DecryptError,
        ),
        (
            "a scheme that is not the key's",
            false,
            |client, request, _| {
                let mut messages = client.authentication(request, Some((&pki().p256, P256_SHA256)));
                messages[1][4..6].copy_from_slice(&SignatureScheme::ED25519.0.to_be_bytes());
                messages
            },
            A::IllegalParameter,
        ),
        (
            "a Finished that is not the secret's",
            false,
            |client, request, _| {
                let mut messages = client.authentication(request, Some((&pki().p256, P256_SHA256)));
                *messages[2].last_mut().unwrap() ^= 1;
                messages
            },
            A::DecryptError,
        ),
        (
            "a Finished over the handshake alone",
            false,
            |client, request, _| {
                let certificate = certificate_message(&[], &context_of(request), false);
                let transcript = [&client.transcript_with(&[])[..], &certificate].concat();
                vec![certificate, client.finished_over(&transcript)]
            },
            A::DecryptError,
        ),
        (
            "a Finished without the Certificate",
            false,
            |client, request, _| vec![client.finished_over(&client.transcript_with(request))],
            A::UnexpectedMessage,
        ),
        (
            "a second Certificate",
            false,
            |_, request, _| {
                let certificate = certificate_message(&[], &context_of(request), false);
                vec![certificate.clone(), certificate]
            },
            A::UnexpectedMessage,
        ),
        (
            "a second answer to the request",
            false,
            |client, request, _| {
                let messages = client.authentication(request, None);
                [messages.clone(), messages].concat()
            },
            A::UnexpectedMessage,
        ),
    ];
    trusting_clients(|verifier| {
        asking(verifier, |config| {
            for (name, required, build, alert) in cases {
                served(config, &willing(), |server, client| {
                    // A request that is answered, with no certificate, then the one the
                    // case is of.
                    let earlier = ask(server, client, false);
                    let declined = client.authentication(&earlier, None);
                    answer(server, client, &declined).unwrap();
                    let request = ask(server, client, required);
                    let messages = build(client, &request, &earlier);
                    let error = answer(server, client, &messages).unwrap_err();
                    assert_eq!(error.alert(), Some(alert), "{name}: {error:?}");
                    let (content_type, content) = client.open(&written_by(server)).unwrap();
                    assert_eq!(
                        (content_type, content),
                        (ContentType::Alert, vec![2, alert.to_u8()])
                    );
                    assert_eq!(server.peer_end_entity(), None, "{name}");
                    assert_eq!(server.client_authentication(), None, "{name}");
                    assert_eq!(server.send(b"x"), Err(error));
                });
            }
            // Nor is a client that had been authenticated what a connection that has
            // failed reports.
            served(config, &willing(), |server, client| {
                let request = ask(server, client, false);
                let messages = client.authentication(&request, Some((&pki().p256, P256_SHA256)));
                answer(server, client, &messages).unwrap();
                let done = Some(ClientAuthentication::Authenticated);
                assert_eq!(server.client_authentication(), done);
                assert_eq!(server.end_of_input(), Err(TLSError::Truncated));
                assert_eq!(server.client_authentication(), None);
                assert_eq!(server.peer_end_entity(), None);
            });
        });
        // "the signature algorithm used in the signature MUST be one of those present in
        // the supported_signature_algorithms field of the "signature_algorithms"
        // extension in the CertificateRequest message" (Section 4.5.2).
        let listing = Listing(verifier, &[SignatureScheme::ED25519, P384_SHA384]);
        asking(&listing, |config| {
            served(config, &willing(), |server, client| {
                let request = ask(server, client, false);
                let decoded = CertificateRequest::decode(&request[4..]).unwrap();
                let schemes = decoded.extensions.signature_algorithms().unwrap();
                assert!(schemes.iter().eq([SignatureScheme::ED25519, P384_SHA384]));
                let messages = client.authentication(&request, Some((&pki().p256, P256_SHA256)));
                let error = answer(server, client, &messages).unwrap_err();
                assert_eq!(error, TLSError::IllegalParameter("a scheme that was not listed"));
            });
        });
    });
}

/// Section 4.7.2: "All of the client's messages for a given response MUST appear
/// consecutively on the wire with no intervening messages of other type", so application
/// data or a KeyUpdate after the Certificate, or after the CertificateVerify, is not
/// taken; before the Certificate either is.
#[test]
fn nothing_comes_between_the_messages_of_an_answer() {
    trusting_clients(|verifier| {
        asking(verifier, |config| {
            for (credential, after) in [(true, 1), (true, 2), (false, 1)] {
                for update in [false, true] {
                    served(config, &willing(), |server, client| {
                        let request = ask(server, client, false);
                        let credential = credential.then_some((&pki().p256, P256_SHA256));
                        let messages = client.authentication(&request, credential);
                        let taken = answer(server, client, &messages[..after]).unwrap();
                        assert!(taken.data.is_empty());
                        let between = if update {
                            client.key_update(KeyUpdate::NotRequested)
                        } else {
                            client.seal(ContentType::ApplicationData, b"between")
                        };
                        let error = give_server(server, &between).unwrap_err();
                        assert!(matches!(error, TLSError::UnexpectedMessage(_)), "{error:?}");
                        assert_eq!(server.recv_out(&mut [0; 16]), 0);
                        assert_eq!(server.peer_end_entity(), None);
                    });
                }
            }
        });
    });
}

/// A server that requires a certificate in the handshake, with a scripted client that has
/// authenticated in it with `credential`.
fn served_authenticated<T>(
    verifier: &dyn ClientCertificateVerifier,
    handshake: usize,
    credential: &TestCredential,
    scheme: SignatureScheme,
    test: impl FnOnce(&mut ServerConnection<'_, '_>, &mut Client) -> T,
) -> T {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    let config = config.with_client_certificate_required(verifier).unwrap();
    let handshake = vec![0; handshake.max(config.flight_len())];
    let mut buffers = Buffers { handshake, ..Buffers::new() };
    let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
    let mut client = Client::new(&willing());
    let taken = give_server(&mut server, &client.hello_record()).unwrap();
    let (_, rest) = client.read_server_hello(&taken.written);
    assert!(client.read_flight(rest).request.is_some());
    let mut input = client.handshake(&certificate_message(&credential.chain, &[], false));
    let verify =
        client.certificate_verify(&credential.key, scheme, "TLS 1.3, client CertificateVerify");
    input.extend(client.handshake(&verify));
    input.extend(client.finished());
    let taken = give_server(&mut server, &input).unwrap();
    assert_eq!(taken.statuses.last(), Some(&Status::Established));
    assert!(taken.written.is_empty(), "no ticket for a client with a certificate");
    assert_eq!(server.peer_end_entity(), Some(&credential.chain[0][..]));
    assert_eq!(server.client_authentication(), None);
    test(&mut server, &mut client)
}

/// A client that authenticated in the handshake is asked again: one that declines stays
/// the client of the handshake, and one that answers with a certificate is the client of
/// that certificate from its Finished on, the certificate before it being let go, so
/// that any number of answers are held in a buffer that holds two.
#[test]
fn a_client_of_the_handshake_is_asked_again() {
    trusting_clients(|verifier| {
        let (first, scheme) = (&pki().rsa, SignatureScheme::RSA_PSS_RSAE_SHA256);
        served_authenticated(verifier, 4096, first, scheme, |server, client| {
            let chain = |server: &ServerConnection<'_, '_>| -> Vec<Vec<u8>> {
                let sent = server.peer_certificates().unwrap();
                sent.entries().map(|e| e.cert_data.to_vec()).collect()
            };
            let request = ask(server, client, false);
            let messages = client.authentication(&request, None);
            answer(server, client, &messages).unwrap();
            assert_eq!(server.client_authentication(), Some(ClientAuthentication::Declined));
            assert_eq!(chain(server), first.chain);

            let mut before = first;
            for round in 0..12 {
                let (credential, scheme) = [
                    (&pki().ed25519, SignatureScheme::ED25519),
                    (&pki().p384, P384_SHA384),
                    (&pki().rsa, SignatureScheme::RSA_PSS_RSAE_SHA256),
                ][round % 3];
                let request = ask(server, client, true);
                let messages = client.authentication(&request, Some((credential, scheme)));
                let (last, earlier) = messages.split_last().unwrap();
                answer(server, client, earlier).unwrap();
                assert_eq!(chain(server), before.chain);
                answer(server, client, std::slice::from_ref(last)).unwrap();
                let done = Some(ClientAuthentication::Authenticated);
                assert_eq!(server.client_authentication(), done);
                assert_eq!(chain(server), credential.chain);
                before = credential;
            }
            let record = client.seal(ContentType::ApplicationData, b"after");
            assert_eq!(give_server(server, &record).unwrap().data, b"after");
        });
    });
}

/// The Certificate of an answer is held beside the one the client authenticated with
/// before, until the answer's Finished: a handshake buffer without the room for the two
/// ends the connection, as for any message it does not hold, where an answer without a
/// certificate is taken.
#[test]
fn a_second_certificate_the_handshake_buffer_does_not_hold_ends_the_connection() {
    trusting_clients(|verifier| {
        let (first, scheme) = (&pki().rsa, SignatureScheme::RSA_PSS_RSAE_SHA256);
        let certificate = certificate_message(&first.chain, &[0; 32], false).len();
        served_authenticated(verifier, certificate + 600, first, scheme, |server, client| {
            let request = ask(server, client, false);
            let messages = client.authentication(&request, None);
            answer(server, client, &messages).unwrap();
            assert_eq!(server.client_authentication(), Some(ClientAuthentication::Declined));

            let request = ask(server, client, false);
            let messages = client.authentication(&request, Some((first, scheme)));
            let error = answer(server, client, &messages).unwrap_err();
            assert!(matches!(error, TLSError::LimitExceeded(_)), "{error:?}");
            let alert = AlertDescription::InternalError;
            let (content_type, content) = client.open(&written_by(server)).unwrap();
            assert_eq!((content_type, content), (ContentType::Alert, vec![2, alert.to_u8()]));
            assert_eq!(server.peer_end_entity(), None);
            assert_eq!(server.client_authentication(), None);
        });
    });
}

/// A request is written in the handshake buffer after what the buffer holds: one there
/// is not the room for is refused when it is made, with nothing sent and the connection
/// as it was, whether it never fits or does not fit after the Certificate of an earlier
/// answer.
#[test]
fn a_request_the_handshake_buffer_does_not_hold_is_refused() {
    let names = long_names();
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let unchanged = |server: &mut ServerConnection<'_, '_>, client: &mut Client| {
        let error = server
            .request_client_authentication(ClientCertificate::Requested, &mut rng())
            .unwrap_err();
        assert!(matches!(error, TLSError::OutputTooShort { .. }), "{error:?}");
        assert!(!server.wants_write());
        let record = client.seal(ContentType::ApplicationData, b"up");
        assert_eq!(give_server(server, &record).unwrap().data, b"up");
        assert_eq!(server.send(b"down"), Ok(4));
        assert_eq!(client.open(&written_by(server)).unwrap().1, b"down");
    };
    trusting_clients(|verifier| {
        // Sixty names in a buffer of 8192 octets.
        let naming = verifier.with_certificate_authorities(&names);
        asking(&naming, |config| {
            served(config, &willing(), |server, client| {
                unchanged(server, client);
                assert_eq!(server.client_authentication(), None);
            });
        });
        // Twelve names, in a buffer that is as long as the request: there is the room
        // for it until the client has answered with a certificate.
        let naming = verifier.with_certificate_authorities(&names[..12]);
        asking(&naming, |config| {
            let request = 4 + 1 + 32 + 2 + (4 + 2 + 2 * DEFAULT_SIGNATURE_SCHEMES.len());
            let request = request + 4 + 2 + 12 * (2 + 243);
            let mut buffers = Buffers { handshake: vec![0; request], ..Buffers::new() };
            let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
            let mut client = serve(&mut server, &willing());
            let asked = ask(&mut server, &mut client, false);
            assert_eq!(asked.len(), request);
            let messages = client.authentication(&asked, Some((&pki().p256, P256_SHA256)));
            answer(&mut server, &mut client, &messages).unwrap();
            let done = Some(ClientAuthentication::Authenticated);
            assert_eq!(server.client_authentication(), done);
            unchanged(&mut server, &mut client);
            assert_eq!(server.client_authentication(), done);
            assert_eq!(server.peer_end_entity(), Some(&pki().p256.chain[0][..]));
        });
    });
}

/// A server that is closed while its request is waiting for room is closed after it: the
/// request goes whole, the closure follows it, and the answer is still read.
#[test]
fn a_servers_closing_waits_for_its_request() {
    let names = long_names();
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    trusting_clients(|verifier| {
        let verifier = verifier.with_certificate_authorities(&names);
        asking(&verifier, |config| {
            let outgoing = vec![0; server::MIN_OUTGOING_LEN];
            let mut buffers = Buffers { outgoing, handshake: vec![0; 1 << 15], ..Buffers::new() };
            let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
            let mut client = serve(&mut server, &willing());
            server.request_client_authentication(ClientCertificate::Requested, &mut rng()).unwrap();
            let (mut out, mut refused) = (Vec::new(), 0);
            loop {
                out.extend(written_by(&mut server));
                match server.close() {
                    Ok(()) => break,
                    Err(error) => assert!(matches!(error, TLSError::OutputTooShort { .. })),
                }
                refused += 1;
                assert!(refused < 100, "the request does not move");
            }
            assert!(refused >= 6, "{refused}");
            assert_eq!(server.send(b"x"), Err(TLSError::Closed));
            out.extend(written_by(&mut server));
            let alert = &out[out.len() - (5 + 2 + 17)..];
            let request = client.read_handshake(&out[..out.len() - alert.len()]);
            assert_eq!(request.len(), 4 + (usize::from(request[2]) << 8 | usize::from(request[3])));
            assert_eq!(client.open(alert).unwrap(), (ContentType::Alert, vec![1, 0]));
            let messages = client.authentication(&request, Some((&pki().p256, P256_SHA256)));
            answer(&mut server, &mut client, &messages).unwrap();
            let done = Some(ClientAuthentication::Authenticated);
            assert_eq!(server.client_authentication(), done);
        });
    });
}

/// Section 4.4.2: servers "authenticating with a resumption PSK ... MAY send it in
/// post-handshake authentication". A resumed client is asked like any other, and the
/// session it resumed says nothing of a certificate: none is known until it answers.
#[test]
fn a_resumed_client_may_be_asked() {
    trusting_clients(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let protector = TestProtector::new(0xA1);
        let clock = Clock::at(1_800_000_001_000);
        let config = ServerConfig::new(&credentials)
            .unwrap()
            .with_tickets(&protector, &clock)
            .with_client_certificate_on_request(verifier)
            .unwrap();
        let ticket = TicketContents::new(AES128, 1_800_000_000_000);
        let hello = Hello { session: Some(ticket.offer(&protector)), ..willing() };
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
        let mut client = Client::new(&hello);
        let taken = give_server(&mut server, &client.hello_record()).unwrap();
        let (_, rest) = client.read_server_hello(&taken.written);
        assert!(client.read_flight(rest).chain.is_empty());
        let taken = give_server(&mut server, &client.finished()).unwrap();
        assert_eq!(taken.statuses, [Status::Established]);
        let tickets = client.read_tickets(&taken.written).len();
        assert!(server.is_resumed() && tickets > 0);
        assert_eq!(server.peer_end_entity(), None);

        let request = ask(&mut server, &mut client, true);
        let messages =
            client.authentication(&request, Some((&pki().ed25519, SignatureScheme::ED25519)));
        let taken = answer(&mut server, &mut client, &messages).unwrap();
        // No ticket follows that would carry the certificate into another session.
        assert!(taken.written.is_empty());
        assert_eq!(server.client_authentication(), Some(ClientAuthentication::Authenticated));
        assert_eq!(server.peer_end_entity(), Some(&pki().ed25519.chain[0][..]));
        assert_eq!(protector.sealed.load(Ordering::Relaxed), tickets);
    });
}

/// After a HelloRetryRequest the handshake's transcript begins with `message_hash` over
/// the first ClientHello (Section 4.1), and an authentication after the handshake is
/// over that transcript and its request: each end against a scripted peer that puts the
/// transcript together itself, and the two ends of this crate against each other.
#[test]
fn a_client_is_authenticated_after_a_handshake_with_a_hello_retry_request() {
    let p256 = SupportedGroup::Secp256r1;
    let expected = Some((pki().p384.chain.clone(), P384_SHA384));
    let done = Some(ClientAuthentication::Authenticated);
    // The client.
    let held = Held::new(&pki().p384);
    let (groups, shares, only) = ([p256, X25519], [X25519], [p256]);
    client_common_trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_groups(&groups, &shares)
            .unwrap()
            .with_post_handshake_auth(true)
            .with_credential(held.credential())
            .unwrap();
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng()).unwrap();
        let first = written(&mut client);
        let (retry, transcript) = hello_retry_request(&first, AES128, |e| {
            e.selected_group(p256.named_group())?;
            e.selected_version(ProtocolVersion::TLS_1_3)
        });
        let seen = give(&mut client, &retry).unwrap();
        let second = seen.written.strip_prefix(&[0x14, 3, 3, 0, 1, 1]).unwrap_or(&seen.written);
        assert!(offers(second));
        let mut server = Server::accept_second(transcript, second, AES128, p256);
        let mut input = server.server_hello(Tweak::None);
        input.extend(server.flight(
            &pki().p256,
            Flight::new(P256_SHA256),
            Tweak::None,
            Layout::One,
        ));
        let seen = give(&mut client, &input).unwrap();
        assert_eq!(seen.statuses.last(), Some(&Status::Established));
        server.read_client_finished(&seen.written);
        let request = certificate_request(b"after a retry", &[P384_SHA384]);
        let seen = give(&mut client, &server.seal(ContentType::Handshake, &request)).unwrap();
        assert_eq!(server.read_authentication(&request, &seen.written), expected);

        // The server.
        trusting_clients(|client_verifier| {
            let own = Held::new(&pki().p256);
            let credentials = [own.credential()];
            let server_config = ServerConfig::new(&credentials)
                .unwrap()
                .with_groups(&only)
                .unwrap()
                .with_client_certificate_on_request(client_verifier)
                .unwrap();
            let mut buffers = Buffers::new();
            let mut server = ServerConnection::new(&server_config, buffers.lend()).unwrap();
            let hello = willing();
            let mut client = Client::new(&hello);
            let taken = give_server(&mut server, &client.hello_record()).unwrap();
            client.read_retry(&taken.written);
            let again = Hello { shares: Some(vec![p256.named_group()]), ..hello };
            let taken = give_server(&mut server, &client.second_hello(&again)).unwrap();
            let (_, rest) = client.read_server_hello(&taken.written);
            client.read_flight(rest);
            let taken = give_server(&mut server, &client.finished()).unwrap();
            assert_eq!(taken.statuses, [Status::Established]);
            client.read_tickets(&taken.written);
            let request = ask(&mut server, &mut client, true);
            let messages = client.authentication(&request, Some((&pki().p384, P384_SHA384)));
            answer(&mut server, &mut client, &messages).unwrap();
            assert_eq!(server.client_authentication(), done);
            assert_eq!(server.peer_end_entity(), Some(&pki().p384.chain[0][..]));

            // The two of them.
            let (mut client_buffers, mut server_buffers) = (Buffers::new(), Buffers::new());
            let mut client =
                ClientConnection::new(&config, client_buffers.lend(), &mut rng()).unwrap();
            let mut server = ServerConnection::new(&server_config, server_buffers.lend()).unwrap();
            let mut seen = <[Seen; 2]>::default();
            shuttle(&mut client, &mut server, usize::MAX, &mut seen);
            assert!(!server.is_handshaking() && !client.is_handshaking());
            // The first of the server's records was the HelloRetryRequest's, in the clear.
            assert_eq!(
                seen[1].wire[5 + 6..5 + 38],
                handshake::messages::HELLO_RETRY_REQUEST_RANDOM
            );
            let signed = held.key.signed.get();
            server.request_client_authentication(ClientCertificate::Required, &mut rng()).unwrap();
            shuttle(&mut client, &mut server, usize::MAX, &mut seen);
            assert_eq!(server.client_authentication(), done);
            assert_eq!(server.peer_end_entity(), Some(&pki().p384.chain[0][..]));
            assert_eq!(held.key.signed.get(), signed + 1);
        });
    });
}

/// The two ends of this crate: the server asks, twice and across key updates, and the
/// client answers from its configuration without its application doing anything.
#[test]
fn the_crates_own_client_answers_the_crates_own_server() {
    server_common::trusting(|server_verifier| {
        trusting_clients(|client_verifier| {
            let own = Held::new(&pki().p256);
            let credentials = [own.credential()];
            let config = ServerConfig::new(&credentials)
                .unwrap()
                .with_client_certificate_on_request(client_verifier)
                .unwrap();
            for credential in [true, false] {
                let held = Held::new(&pki().p384);
                let client_config = ClientConfig::new(HOST, server_verifier)
                    .unwrap()
                    .with_post_handshake_auth(true);
                let client_config = if credential {
                    client_config.with_credential(held.credential()).unwrap()
                } else {
                    client_config
                };
                let (mut client_buffers, mut server_buffers) = (Buffers::new(), Buffers::new());
                let mut client =
                    ClientConnection::new(&client_config, client_buffers.lend(), &mut rng())
                        .unwrap();
                let mut server = ServerConnection::new(&config, server_buffers.lend()).unwrap();
                let mut seen = <[Seen; 2]>::default();
                shuttle(&mut client, &mut server, usize::MAX, &mut seen);
                assert!(!server.is_handshaking() && !client.is_handshaking());
                for round in 0..3 {
                    if round == 1 {
                        client.update_keys(KeyUpdate::Requested).unwrap();
                    }
                    server
                        .request_client_authentication(ClientCertificate::Requested, &mut rng())
                        .unwrap();
                    shuttle(&mut client, &mut server, usize::MAX, &mut seen);
                    let (expected, end_entity) = if credential {
                        (ClientAuthentication::Authenticated, Some(&pki().p384.chain[0][..]))
                    } else {
                        (ClientAuthentication::Declined, None)
                    };
                    assert_eq!(server.client_authentication(), Some(expected));
                    assert_eq!(server.peer_end_entity(), end_entity);
                }
                assert_eq!(held.key.signed.get(), if credential { 3 } else { 0 });
                assert_eq!(client.send(b"ping"), Ok(4));
                shuttle(&mut client, &mut server, usize::MAX, &mut seen);
                assert_eq!(seen[1].data, b"ping");
            }
        });
    });
}

/// The request that goes with `required`.
fn demand(required: bool) -> ClientCertificate {
    if required { ClientCertificate::Required } else { ClientCertificate::Requested }
}
