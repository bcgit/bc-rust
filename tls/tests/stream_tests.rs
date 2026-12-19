//! `stream::Stream`: a client and a server each run by one, over a pipe between two
//! threads, over a transport that would block, and over TCP on the loopback interface.

mod client_common;
mod server_common;
mod stream_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::x509::Certificate as X509Certificate;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::client::{self, ClientConfig, ClientConnection};
use bouncycastle_tls::codepoint::CipherSuite;
use bouncycastle_tls::connection::KeyUpdate;
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::resumption::ClientSession;
use bouncycastle_tls::server::ClientCertificate;
use bouncycastle_tls::server::{self, ClientAuthentication, ServerConfig, ServerConnection};
use bouncycastle_tls::stream::{Stream, tls_error};
use bouncycastle_tls::verify::PKIXServerVerifier;
use client_common::{Buffers, Credential as TestCredential, HOST, now, pki, rng};
use server_common::{Clock, Held, ticket_protector, trusting_clients};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;
use stream_common::{Faulty, pipe, would_block, would_block_holding};

const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;

/// What the two ends of a test are configured with.
#[derive(Clone, Copy)]
struct Setup {
    suite: CipherSuite,
    group: SupportedGroup,
    server: &'static TestCredential,
    /// The client's credential, which the server then requires.
    client: Option<&'static TestCredential>,
    /// Whether the client trusts the root the server's credential is under.
    trusted: bool,
    /// The lengths of the client's and of the server's outgoing buffer.
    outgoing: [usize; 2],
    /// The client's certificate is asked for when the server's application asks, after
    /// the handshake, and not in it: the client offers `post_handshake_auth`, and the
    /// request names authorities enough to be some 4.9 kB.
    on_request: bool,
}

fn setup() -> Setup {
    Setup {
        suite: AES128,
        group: SupportedGroup::X25519,
        server: &pki().p256,
        client: None,
        trusted: true,
        outgoing: [17000; 2],
        on_request: false,
    }
}

/// Runs `body` with a client of `setup` over `transport`. The configuration is made here,
/// on the thread that uses it.
fn client<T: Read + Write, R>(
    setup: Setup,
    transport: T,
    body: impl FnOnce(&mut Stream<'_, ClientConnection<'_, '_>, T>) -> R,
) -> R {
    let root = if setup.trusted { &pki().root } else { &pki().other_root };
    let root = X509Certificate::from_der(root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let verifier = PKIXServerVerifier::new(&anchors, &now);
    let held = setup.client.map(Held::new);
    let (suites, groups) = ([setup.suite], [setup.group]);
    let mut config = ClientConfig::new(HOST, &verifier)
        .unwrap()
        .with_cipher_suites(&suites)
        .unwrap()
        .with_groups(&groups, &groups)
        .unwrap();
    if let Some(held) = &held {
        config = config.with_credential(held.credential()).unwrap();
    }
    config = config.with_post_handshake_auth(setup.on_request);
    let (mut buffers, mut rng, mut hello_rng) = (Buffers::new(), rng(), rng());
    buffers.outgoing.truncate(setup.outgoing[0]);
    let mut connection = ClientConnection::new(&config, buffers.lend(), &mut hello_rng).unwrap();
    body(&mut Stream::new(&mut connection, transport, &mut rng))
}

/// Runs `body` with a server of `setup` over `transport`.
fn server<T: Read + Write, R>(
    setup: Setup,
    transport: T,
    body: impl FnOnce(&mut Stream<'_, ServerConnection<'_, '_>, T>) -> R,
) -> R {
    server_drawing_from(setup, transport, &mut rng(), body)
}

/// An RNG with nothing to give.
struct Dry;

impl RNG for Dry {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("dry"))
    }
    fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("dry"))
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("dry"))
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// Runs `body` with a server of `setup` over `transport`, which draws from `rng`.
fn server_drawing_from<T: Read + Write, R>(
    setup: Setup,
    transport: T,
    rng: &mut dyn RNG,
    body: impl FnOnce(&mut Stream<'_, ServerConnection<'_, '_>, T>) -> R,
) -> R {
    let held = Held::new(setup.server);
    let credentials = [held.credential()];
    let (suites, groups) = ([setup.suite], [setup.group]);
    // Twenty names of 243 octets.
    let names: Vec<Vec<u8>> =
        (0..20u8).map(|i| [&[0x30, 0x81, 0xF0][..], &[i; 240]].concat()).collect();
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    trusting_clients(|verifier| {
        let mut config = ServerConfig::new(&credentials)
            .unwrap()
            .with_cipher_suites(&suites)
            .unwrap()
            .with_groups(&groups)
            .unwrap();
        let naming = verifier.with_certificate_authorities(&names);
        if setup.on_request {
            config = config.with_client_certificate_on_request(&naming).unwrap();
        } else if setup.client.is_some() {
            config = config.with_client_certificate_required(verifier).unwrap();
        }
        let mut buffers = Buffers::new();
        buffers.outgoing.truncate(setup.outgoing[1]);
        let mut connection = ServerConnection::new(&config, buffers.lend()).unwrap();
        body(&mut Stream::new(&mut connection, transport, rng))
    })
}

/// A message longer than several records, which no two records of it share the octets of.
fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8).collect()
}

/// A client sends `len` octets and closes; a server answers with what it read, reversed,
/// and closes. `chunks` is what the transport moves a call at each end.
fn echo(setup: Setup, len: usize, chunks: [usize; 2]) {
    let (one, two) = pipe(chunks);
    let serving = thread::spawn(move || {
        server(setup, two, |stream| {
            let mut read = Vec::new();
            stream.read_to_end(&mut read).unwrap();
            let connection = stream.connection();
            assert_eq!(
                (connection.cipher_suite(), connection.group()),
                (Some(setup.suite), Some(setup.group))
            );
            assert_eq!(
                connection.peer_end_entity(),
                setup.client.map(|credential| &credential.chain[0][..])
            );
            read.reverse();
            stream.write_all(&read).unwrap();
            stream.close().unwrap();
            read.len()
        })
    });
    let sent = message(len);
    let answer = client(setup, one, |stream| {
        stream.write_all(&sent).unwrap();
        assert_eq!(stream.connection().own_signature_scheme().is_some(), setup.client.is_some());
        stream.close().unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        answer
    });
    assert_eq!(serving.join().unwrap(), len);
    assert!(answer.iter().rev().eq(sent.iter()));
}

#[test]
fn data_longer_than_several_records_goes_each_way_under_every_suite_and_group() {
    let groups = [
        SupportedGroup::X25519MLKEM768,
        SupportedGroup::X25519,
        SupportedGroup::Secp256r1,
        SupportedGroup::Secp384r1,
        SupportedGroup::MLKEM768,
    ];
    for (i, suite) in [AES128, AES256, CHACHA].into_iter().enumerate() {
        for (j, group) in groups.into_iter().enumerate() {
            let server = [&pki().p256, &pki().p384, &pki().ed25519, &pki().rsa][(i + j) % 4];
            echo(Setup { suite, group, server, ..setup() }, 70_000, [usize::MAX; 2]);
        }
    }
}

/// A flight longer than the outgoing buffer goes out whole over a transport that waits:
/// what a connection still has to write is written before its peer is waited on. The
/// server's flight is longer than its least buffer, and with a credential the client's is
/// longer than its own.
#[test]
fn a_flight_longer_than_the_outgoing_buffer_goes_out_before_a_read_waits() {
    let least = [client::MIN_OUTGOING_LEN + 1500, server::MIN_OUTGOING_LEN];
    for (group, credential) in [
        (SupportedGroup::X25519MLKEM768, &pki().p256),
        (SupportedGroup::X25519, &pki().rsa),
        (SupportedGroup::MLKEM1024, &pki().ed25519),
    ] {
        for more in [0, 1, 59, 111, 500, 1024] {
            let outgoing = [least[0] + more, least[1] + more];
            let client = Some(credential);
            echo(
                Setup { group, server: credential, client, outgoing, ..setup() },
                5_000,
                [usize::MAX; 2],
            );
        }
    }
}

#[test]
fn a_client_authenticates_over_a_stream() {
    echo(Setup { client: Some(&pki().ed25519), ..setup() }, 20_000, [usize::MAX; 2]);
}

/// One octet a call at either end, and at both: nothing waits on the other end for what a
/// call left unwritten or unread.
#[test]
fn a_transport_that_moves_an_octet_a_call_serves() {
    for chunks in [[1, usize::MAX], [usize::MAX, 1], [1, 1], [3, 1000]] {
        echo(Setup { client: Some(&pki().p256), ..setup() }, 3_000, chunks);
    }
}

/// `handshake` leaves nothing of the handshake unsent, and `close` nothing at all: the
/// server is established by the client's call alone, and a close finds the room for its
/// alert behind data the connection was given directly.
#[test]
fn a_handshake_and_a_close_leave_nothing_unsent() {
    let (one, two) = pipe([usize::MAX; 2]);
    let (established, wait) = std::sync::mpsc::channel();
    let serving = thread::spawn(move || {
        server(setup(), two, |stream| {
            stream.handshake().unwrap();
            established.send(()).unwrap();
            let mut read = Vec::new();
            stream.read_to_end(&mut read).unwrap();
            read
        })
    });
    let sent = message(30_000);
    client(setup(), one, |stream| {
        stream.handshake().unwrap();
        wait.recv_timeout(Duration::from_secs(10)).unwrap();
        let taken = stream.connection_mut().send(&sent).unwrap();
        assert!(taken < sent.len(), "the connection is full");
        stream.close().unwrap();
        assert_eq!(serving.join().unwrap(), sent[..taken]);
    });
}

/// A KeyUpdate from each end in the middle of the data, asked for through the connection:
/// what follows is read under the next keys.
#[test]
fn keys_are_updated_in_the_middle_of_a_stream() {
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(setup(), two, |stream| {
            let mut read = [0u8; 9000];
            stream.read_exact(&mut read[..4000]).unwrap();
            stream.connection_mut().update_keys(KeyUpdate::NotRequested).unwrap();
            stream.write_all(&read[..4000]).unwrap();
            stream.read_exact(&mut read[4000..]).unwrap();
            stream.write_all(&read[4000..]).unwrap();
            stream.close().unwrap();
            assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
        })
    });
    let sent = message(9000);
    client(setup(), one, |stream| {
        let mut read = [0u8; 9000];
        stream.write_all(&sent[..4000]).unwrap();
        stream.read_exact(&mut read[..4000]).unwrap();
        stream.connection_mut().update_keys(KeyUpdate::Requested).unwrap();
        stream.write_all(&sent[4000..]).unwrap();
        stream.read_exact(&mut read[4000..]).unwrap();
        assert_eq!(read[..], sent[..]);
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0, "the server's close_notify");
        stream.close().unwrap();
    });
    serving.join().unwrap();
}

/// Either end closes first: the other reads to the close_notify, goes on writing, and
/// closes in its turn; nothing can be written after closing.
#[test]
fn either_end_closes_first() {
    for client_first in [true, false] {
        let (one, two) = pipe([usize::MAX; 2]);
        // What closes first, and what closes second.
        fn first<S: Read + Write>(stream: &mut S, close: impl FnOnce(&mut S)) {
            stream.write_all(b"first").unwrap();
            close(stream);
            let error = stream.write(b"more").unwrap_err();
            assert_eq!(tls_error(&error), Some(TLSError::Closed));
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            let mut read = Vec::new();
            stream.read_to_end(&mut read).unwrap();
            assert_eq!(read, b"second");
        }
        fn second<S: Read + Write>(stream: &mut S, close: impl FnOnce(&mut S)) {
            let mut read = Vec::new();
            stream.read_to_end(&mut read).unwrap();
            assert_eq!(read, b"first");
            assert_eq!(stream.read(&mut [0; 8]).unwrap(), 0, "and from then on");
            stream.write_all(b"second").unwrap();
            close(stream);
        }
        let serving = thread::spawn(move || {
            server(setup(), two, |stream| {
                // A server sends nothing before the client's Finished.
                stream.handshake().unwrap();
                if client_first {
                    second(stream, |stream| stream.close().unwrap());
                } else {
                    first(stream, |stream| stream.close().unwrap());
                }
            })
        });
        client(setup(), one, |stream| {
            if client_first {
                first(stream, |stream| stream.close().unwrap());
            } else {
                second(stream, |stream| stream.close().unwrap());
            }
        });
        serving.join().unwrap();
    }
}

/// A transport that ends without the peer's close_notify is not the end of the data: in
/// the handshake and after it, at either end.
#[test]
fn a_transport_that_ends_without_a_close_notify_is_an_error() {
    fn truncated(error: std::io::Error) {
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert_eq!(tls_error(&error), Some(TLSError::Truncated));
    }
    // After the handshake, the client's transport goes without a close.
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(setup(), two, |stream| {
            let mut read = Vec::new();
            let error = stream.read_to_end(&mut read).unwrap_err();
            assert_eq!(read, b"cut short");
            truncated(error);
            // And it is what every later call says.
            truncated(stream.read(&mut [0; 1]).unwrap_err());
            assert_eq!(tls_error(&stream.write(b"x").unwrap_err()), Some(TLSError::Truncated));
        })
    });
    client(setup(), one, |stream| {
        stream.write_all(b"cut short").unwrap();
        stream.flush().unwrap();
    });
    serving.join().unwrap();
    // The server's goes, and the client is reading.
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(setup(), two, |stream| {
            stream.write_all(b"cut").unwrap();
            stream.flush().unwrap();
        })
    });
    client(setup(), one, |stream| {
        let mut read = Vec::new();
        truncated(stream.read_to_end(&mut read).unwrap_err());
        assert_eq!(read, b"cut");
    });
    serving.join().unwrap();
    // In the handshake: a server that hears nothing, and a client whose server is gone
    // after the ClientHello.
    let (one, two) = pipe([usize::MAX; 2]);
    drop(one);
    server(setup(), two, |stream| truncated(stream.handshake().unwrap_err()));
    let (one, mut two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        // The whole ClientHello, which is one record, and no answer.
        let mut header = [0u8; 5];
        two.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22);
        let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        two.read_exact(&mut hello).unwrap();
    });
    client(setup(), one, |stream| truncated(stream.handshake().unwrap_err()));
    serving.join().unwrap();
}

/// A handshake that fails: the end that refuses returns its error, having written its
/// alert, and the other returns the alert.
#[test]
fn a_failed_handshake_is_each_ends_error() {
    // A server the client does not trust.
    let untrusted = Setup { trusted: false, ..setup() };
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(untrusted, two, |stream| {
            // The client's alert comes where its Finished would.
            let error = stream.read(&mut [0; 16]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(
                tls_error(&error),
                Some(TLSError::AlertReceived(AlertDescription::UnknownCA))
            );
            assert!(stream.connection().is_handshaking());
        })
    });
    client(untrusted, one, |stream| {
        let error = stream.write(b"never sent").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(
            tls_error(&error).and_then(|error| error.alert()),
            Some(AlertDescription::UnknownCA)
        );
        // The same from then on, from every call.
        let again = stream.handshake().unwrap_err();
        assert_eq!(tls_error(&again), tls_error(&error));
        assert_eq!(tls_error(&stream.read(&mut [0; 1]).unwrap_err()), tls_error(&error));
    });
    serving.join().unwrap();
    // A client with no certificate for a server that requires one: the client is
    // established, and hears of it when it reads.
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        let requiring = Setup { client: Some(&pki().p256), ..setup() };
        server(requiring, two, |stream| {
            let error = stream.handshake().unwrap_err();
            assert_eq!(tls_error(&error), Some(TLSError::CertificateRequired));
        })
    });
    client(setup(), one, |stream| {
        stream.handshake().unwrap();
        let error = stream.read(&mut [0; 1]).unwrap_err();
        assert_eq!(
            tls_error(&error),
            Some(TLSError::AlertReceived(AlertDescription::CertificateRequired))
        );
    });
    serving.join().unwrap();
}

/// A connection that has failed says so from every call, before the transport is asked
/// for anything: here the transport took nothing of the alert, and is broken for good.
#[test]
fn a_failed_connection_is_every_calls_error_whatever_the_transport_says() {
    let untrusted = Setup { trusted: false, ..setup() };
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(untrusted, two, |stream| {
            truncated_or_alert(stream.handshake().unwrap_err());
        })
    });
    fn truncated_or_alert(error: std::io::Error) {
        // The client's alert never left it.
        assert_eq!(tls_error(&error), Some(TLSError::Truncated));
    }
    let mut one = Faulty::new(one);
    one.breaks_after_reading = true;
    client(untrusted, one, |stream| {
        let first = tls_error(&stream.handshake().unwrap_err()).unwrap();
        assert_eq!(first.alert(), Some(AlertDescription::UnknownCA));
        let calls = stream.transport().calls;
        for error in [
            stream.handshake().unwrap_err(),
            stream.read(&mut []).unwrap_err(),
            stream.read(&mut [0; 1]).unwrap_err(),
            stream.write(b"x").unwrap_err(),
            stream.write(b"").unwrap_err(),
            stream.flush().unwrap_err(),
            stream.close().unwrap_err(),
        ] {
            assert_eq!(tls_error(&error), Some(first));
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
        assert_eq!(stream.transport().calls, calls, "the transport is not asked");
    });
    serving.join().unwrap();
}

/// The same of a connection that failed after its handshake, with its alert still to be
/// written: a write is not the transport's error.
#[test]
fn a_connection_that_failed_with_its_alert_unsent_is_not_the_transports_error() {
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(setup(), two, |stream| {
            stream.handshake().unwrap();
            // A record no key of the connection's opens.
            let mut record = vec![23, 3, 3, 0, 40];
            record.extend([0x5a; 40]);
            stream.transport_mut().write_all(&record).unwrap();
            stream.transport_mut().flush().unwrap();
            let error = stream.read(&mut [0; 1]).unwrap_err();
            assert_eq!(tls_error(&error), Some(TLSError::Truncated));
        })
    });
    client(setup(), Faulty::new(one), |stream| {
        stream.handshake().unwrap();
        stream.transport_mut().breaks_after_reading = true;
        let first = stream.read(&mut [0; 1]).unwrap_err();
        assert_eq!(tls_error(&first), Some(TLSError::BadRecordMAC));
        // The alert the transport did not take is nothing a flush would write.
        assert!(!stream.wants_write());
        let calls = stream.transport().calls;
        for error in [
            stream.write(b"x").unwrap_err(),
            stream.flush().unwrap_err(),
            stream.read(&mut [0; 1]).unwrap_err(),
            stream.close().unwrap_err(),
        ] {
            assert_eq!(tls_error(&error), Some(TLSError::BadRecordMAC));
        }
        assert_eq!(stream.transport().calls, calls, "the transport is not asked");
    });
    serving.join().unwrap();
}

/// A failure of this end's own, an RNG with nothing to give, is not invalid data.
#[test]
fn a_failure_of_this_ends_own_is_not_invalid_data() {
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server_drawing_from(setup(), two, &mut Dry, |stream| {
            let error = stream.handshake().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Other, "{error}");
            assert!(matches!(tls_error(&error), Some(TLSError::KeyExchange(_))), "{error}");
        })
    });
    client(setup(), one, |stream| assert!(stream.handshake().is_err()));
    serving.join().unwrap();
}

/// A read into no octets returns none and does nothing: no handshake is run for it.
#[test]
fn a_read_into_nothing_leaves_the_transport_alone() {
    let (one, _two) = pipe([usize::MAX; 2]);
    client(setup(), Faulty::new(one), |stream| {
        assert_eq!(stream.read(&mut []).unwrap(), 0);
        assert_eq!(stream.transport().calls, 0);
        assert!(stream.connection().is_handshaking());
    });
}

/// A call the transport says was interrupted is made again, of each of its three kinds,
/// and a transport that takes nothing of a write is an error and not a loop.
#[test]
fn an_interrupted_call_is_made_again_and_a_write_of_nothing_is_an_error() {
    let interrupted = || std::iter::repeat_n(ErrorKind::Interrupted, 3);
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        let mut two = Faulty::new(two);
        two.read_errors.extend(interrupted());
        two.write_errors.extend(interrupted());
        two.flush_errors.extend(interrupted());
        server(setup(), two, |stream| {
            let mut read = Vec::new();
            stream.read_to_end(&mut read).unwrap();
            stream.transport_mut().flush_errors.extend(interrupted());
            stream.close().unwrap();
            assert!(stream.transport().flush_errors.is_empty());
            read
        })
    });
    let mut one = Faulty::new(one);
    one.read_errors.extend(interrupted());
    one.write_errors.extend(interrupted());
    one.flush_errors.extend(interrupted());
    client(setup(), one, |stream| {
        stream.handshake().unwrap();
        let transport = stream.transport_mut();
        assert!(transport.read_errors.is_empty() && transport.write_errors.is_empty());
        assert!(transport.flush_errors.is_empty());
        transport.write_errors.extend(interrupted());
        transport.flush_errors.extend(interrupted());
        stream.write_all(b"again").unwrap();
        stream.flush().unwrap();
        assert!(stream.transport().flush_errors.is_empty());
        stream.close().unwrap();
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
    });
    assert_eq!(serving.join().unwrap(), b"again");

    let (one, _two) = pipe([usize::MAX; 2]);
    let mut one = Faulty::new(one);
    one.writes_nothing = true;
    client(setup(), one, |stream| {
        let error = stream.handshake().unwrap_err();
        assert_eq!((error.kind(), tls_error(&error)), (ErrorKind::WriteZero, None));
    });
}

/// A write that has taken its octets returns their count whatever the transport then
/// says, which the next call hears: a caller that writes again after an error repeats
/// nothing.
#[test]
fn a_write_that_took_its_data_does_not_fail_for_the_transport() {
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(setup(), two, |stream| {
            let mut read = Vec::new();
            stream.read_to_end(&mut read).unwrap();
            read
        })
    });
    client(setup(), Faulty::new(one), |stream| {
        stream.handshake().unwrap();
        stream.transport_mut().write_errors.extend([ErrorKind::TimedOut; 2]);
        // As a caller does that is told of a time-out: it writes what was not taken.
        let mut sent = 0;
        let mut errors = 0;
        while sent < 5 {
            match stream.write(&b"hello"[sent..]) {
                Ok(n) => sent += n,
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::TimedOut);
                    errors += 1;
                }
            }
        }
        assert_eq!(errors, 0, "the octets were taken");
        // The second time-out is the next call's, and what is waiting goes after it.
        assert_eq!(stream.flush().unwrap_err().kind(), ErrorKind::TimedOut);
        stream.flush().unwrap();
        // One that fails before anything is taken is the write's own.
        stream.transport_mut().write_errors.push_back(ErrorKind::TimedOut);
        stream.connection_mut().update_keys(KeyUpdate::NotRequested).unwrap();
        assert_eq!(stream.write(b" again").unwrap_err().kind(), ErrorKind::TimedOut);
        stream.write_all(b" again").unwrap();
        stream.close().unwrap();
    });
    assert_eq!(serving.join().unwrap(), b"hello again");
}

/// The answer to a KeyUpdate that asks for one goes when it is read, by an end that
/// reads and writes nothing: with the data the request came before, and ahead of a read
/// that waits for what follows it.
#[test]
fn a_key_update_is_answered_by_an_end_that_only_reads() {
    for request_first in [true, false] {
        let (one, two) = pipe([usize::MAX; 2]);
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let serving = thread::spawn(move || {
            server(setup(), two, |stream| {
                let mut read = [0u8; 5];
                stream.read_exact(&mut read).unwrap();
                assert_eq!(&read, b"hello");
                if request_first {
                    // Nothing more is asked of the stream.
                    let _ = wait.recv_timeout(Duration::from_secs(20));
                } else {
                    // The transport ends under this read, which waits for it.
                    let error = stream.read(&mut read).unwrap_err();
                    assert_eq!(tls_error(&error), Some(TLSError::Truncated));
                }
            })
        });
        client(setup(), one, |stream| {
            stream.handshake().unwrap();
            if request_first {
                stream.connection_mut().update_keys(KeyUpdate::Requested).unwrap();
                stream.write_all(b"hello").unwrap();
            } else {
                stream.write_all(b"hello").unwrap();
                stream.connection_mut().update_keys(KeyUpdate::Requested).unwrap();
            }
            stream.flush().unwrap();
            // The server's KeyUpdate, as a record on the transport.
            let mut header = [0u8; 5];
            stream.transport_mut().read_exact(&mut header).unwrap();
            assert_eq!(header[0], 23);
        });
        drop(done);
        serving.join().unwrap();
    }
}

/// A cancelled handshake: the client's user_canceled and close_notify go with its
/// ClientHello, and its stream is closed for everything. They are in the clear, the
/// client having no keys yet, and this server has sent its ServerHello by the time it
/// reads them, after which it takes no record that is not protected.
#[test]
fn closing_in_the_handshake_cancels_it() {
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(setup(), two, |stream| {
            let error = stream.handshake().unwrap_err();
            assert!(matches!(tls_error(&error), Some(TLSError::UnexpectedMessage(_))), "{error}");
        })
    });
    client(setup(), one, |stream| {
        stream.close().unwrap();
        stream.close().unwrap();
        for error in [stream.read(&mut [0; 1]).unwrap_err(), stream.write(b"x").unwrap_err()] {
            assert_eq!(tls_error(&error), Some(TLSError::Closed));
        }
        // The transport is kept until the server has read the alerts.
        serving.join().unwrap();
    });
}

/// A close in the handshake that the transport would block leaves the alerts waiting,
/// which the stream says until a `flush` has written them.
#[test]
fn a_stream_closed_in_its_handshake_says_that_its_alerts_are_waiting() {
    let (one, _two) = would_block();
    client(setup(), one, |stream| {
        let error = stream.close().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        let mut calls = 0;
        while stream.wants_write() {
            let _ = stream.flush();
            calls += 1;
            assert!(calls < 10_000, "the alerts do not go");
        }
        assert!(calls > 1 && stream.flush().is_ok());
    });
}

/// What the transport's flush fails with, an interruption apart, is the call's error and
/// is not tried again.
#[test]
fn a_flush_the_transport_fails_is_the_calls_error() {
    let (one, _two) = pipe([usize::MAX; 2]);
    let mut one = Faulty::new(one);
    one.flush_errors.extend([ErrorKind::Interrupted, ErrorKind::ConnectionReset]);
    client(setup(), one, |stream| {
        assert_eq!(stream.flush().unwrap_err().kind(), ErrorKind::ConnectionReset);
        assert!(stream.transport().flush_errors.is_empty());
        let calls = stream.transport().calls;
        stream.flush().unwrap();
        assert_eq!(stream.transport().calls, calls + 1);
    });
}

/// What a stream has read and its connection has not had the room for is given to it
/// when the room is made, and is not read over: a record of early data that fills the
/// server's incoming buffer is passed over after a HelloRetryRequest (Section 4.3.10), and
/// the second ClientHello behind it, part of which was read with the end of that
/// record, is read whole.
#[test]
fn what_a_full_connection_did_not_take_is_given_when_it_has_the_room() {
    use bouncycastle_tls::codepoint::NamedGroup;
    use server_common::{Client, Hello, Psk, give};
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials)
        .unwrap()
        .with_groups(&[SupportedGroup::Secp256r1])
        .unwrap()
        .with_record_size_limit(Some(64))
        .unwrap();
    let first = Hello { early_data: true, psk: Psk::Offered, ..Hello::default() };
    let second =
        Hello { early_data: false, shares: Some(vec![NamedGroup::SECP256R1]), ..first.clone() };
    let mut client = Client::new(&first);
    let mut input = client.hello_record();
    // A HelloRetryRequest has nothing of the server's own making in it: the one a
    // server sends here is the one the stream's will.
    let mut buffers = Buffers::new();
    let mut plain = ServerConnection::new(&config, buffers.lend()).unwrap();
    client.read_retry(&give(&mut plain, &input).unwrap().written);
    // A record as long as the buffer, which does not end where a read of the stream's
    // does, the second ClientHello, and a record that ends the handshake when it is
    // read, so that nothing is waited for.
    let incoming = server::MIN_INCOMING_LEN;
    let early = |len: usize| {
        let mut record = vec![0x17, 3, 3, (len >> 8) as u8, len as u8];
        record.resize(5 + len, 0xab);
        record
    };
    input.extend(early(incoming - 5));
    assert_ne!(input.len() % 1024, 0);
    input.extend(client.second_hello(&second));
    input.extend(early(20));
    let (one, mut two) = pipe([usize::MAX; 2]);
    two.write_all(&input).unwrap();
    two.flush().unwrap();
    let mut buffers = Buffers { incoming: vec![0; incoming], ..Buffers::new() };
    let mut connection = ServerConnection::new(&config, buffers.lend()).unwrap();
    let mut rng = rng();
    let mut stream = Stream::new(&mut connection, one, &mut rng);
    let error = stream.handshake().unwrap_err();
    assert_eq!(tls_error(&error), Some(TLSError::BadRecordMAC));
    assert_eq!(stream.connection().group(), Some(SupportedGroup::Secp256r1));
}

/// What a stream is shown as: how much of what it read the connection has still to
/// take, and how much of what it took from the connection the transport has still to,
/// and nothing of either.
#[test]
fn a_stream_is_shown_by_what_it_has_still_to_move() {
    let hello_len = client(setup(), would_block().0, |stream| {
        stream.connection_mut().write_tls_out(&mut [0u8; 2048])
    });
    assert!(7 < hello_len && hello_len < 1024, "the ClientHello is one piece of the stream's");
    // A transport that takes seven octets and then would block: the rest of the
    // ClientHello is unsent.
    let (one, _two) = would_block();
    client(setup(), one, |stream| {
        assert_eq!(format!("{stream:?}"), "Stream { unprocessed: 0, unsent: 0, .. }");
        for _ in 0..2 {
            assert_eq!(stream.handshake().unwrap_err().kind(), ErrorKind::WouldBlock);
        }
        let unsent = hello_len - 7;
        assert_eq!(
            format!("{stream:?}"),
            format!("Stream {{ unprocessed: 0, unsent: {unsent}, .. }}")
        );
    });

    // A record that fills the least incoming buffer there is, in the 1024 octets a read
    // of the stream's takes: the second read has 379 more than the connection has the
    // room for, and they are unprocessed when the record ends the handshake.
    let incoming = client::MIN_INCOMING_LEN;
    assert_eq!(incoming, 2 * 1024 - 379);
    let (one, mut two) = pipe([usize::MAX; 2]);
    let content = incoming - 5;
    let mut record = vec![22, 3, 3, (content >> 8) as u8, content as u8];
    record.resize(2 * 1024, 0);
    two.write_all(&record).unwrap();
    two.flush().unwrap();
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let verifier = PKIXServerVerifier::new(&anchors, &now);
    let config = ClientConfig::new(HOST, &verifier).unwrap().with_record_size_limit(Some(64));
    let config = config.unwrap();
    let mut buffers = Buffers { incoming: vec![0; incoming], ..Buffers::new() };
    let (mut rng, mut hello_rng) = (rng(), rng());
    let mut connection = ClientConnection::new(&config, buffers.lend(), &mut hello_rng).unwrap();
    let mut stream = Stream::new(&mut connection, one, &mut rng);
    assert!(tls_error(&stream.handshake().unwrap_err()).is_some());
    assert_eq!(format!("{stream:?}"), "Stream { unprocessed: 379, unsent: 0, .. }");
}

/// A request for the client's certificate that is longer than the server's outgoing
/// buffer goes out with the server's next `write`, before the data, or with its `flush`:
/// neither is a `WriteZero` while the request waits for room, and nothing but the stream
/// is called to move it on.
#[test]
fn a_request_longer_than_the_outgoing_buffer_goes_out_with_a_write_or_a_flush() {
    let outgoing = [17000, server::MIN_OUTGOING_LEN.max(2000)];
    let asking = Setup { client: Some(&pki().p256), outgoing, on_request: true, ..setup() };
    let authenticated = Some(ClientAuthentication::Authenticated);
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(asking, two, |stream| {
            stream.handshake().unwrap();
            let mut rng = rng();
            stream
                .connection_mut()
                .request_client_authentication(ClientCertificate::Requested, &mut rng)
                .unwrap();
            assert_eq!(stream.write(b"hello").unwrap(), 5);
            let mut read = [0u8; 3];
            stream.read_exact(&mut read).unwrap();
            assert_eq!(stream.connection().client_authentication(), authenticated);
            // Again, and nothing written after it: the whole of it has left the
            // connection when `flush` returns, so a KeyUpdate has nothing to wait for.
            stream
                .connection_mut()
                .request_client_authentication(ClientCertificate::Required, &mut rng)
                .unwrap();
            stream.flush().unwrap();
            assert!(!stream.connection().wants_write());
            stream.connection_mut().update_keys(KeyUpdate::NotRequested).unwrap();
            assert!(stream.connection().wants_write());
            assert_eq!(
                stream.connection().client_authentication(),
                Some(ClientAuthentication::Pending)
            );
            stream.write_all(b"again").unwrap();
            stream.read_exact(&mut read).unwrap();
            assert_eq!(stream.connection().client_authentication(), authenticated);
            assert_eq!(stream.connection().peer_end_entity(), Some(&pki().p256.chain[0][..]));
            stream.close().unwrap();
            read
        })
    });
    client(asking, one, |stream| {
        let mut read = [0u8; 5];
        stream.read_exact(&mut read).unwrap();
        assert_eq!(&read, b"hello");
        stream.write_all(b"one").unwrap();
        stream.flush().unwrap();
        // The second request is answered as the client reads what follows it.
        stream.read_exact(&mut read).unwrap();
        assert_eq!(&read, b"again");
        stream.write_all(b"two").unwrap();
        stream.flush().unwrap();
        assert_eq!(stream.read(&mut read).unwrap(), 0, "the server's close_notify");
    });
    assert_eq!(&serving.join().unwrap(), b"two");
}

/// Over a transport that would block, a call returns with a flight still waiting for
/// room, and a `write` that comes next moves it on and is not a `WriteZero`: the client's
/// with its answer waiting, which is longer than its outgoing buffer, and then the
/// server's with its request waiting. A `flush` where the connection may send nothing of
/// the application's, before the handshake is done and after a close, sends what is
/// waiting and is no error.
#[test]
fn a_write_moves_on_a_flight_that_a_transport_that_would_block_left_waiting() {
    fn again<T>(result: std::io::Result<T>) -> Option<T> {
        match result {
            Err(error) if error.kind() == ErrorKind::WouldBlock => None,
            other => Some(other.unwrap()),
        }
    }
    let outgoing = [400, server::MIN_OUTGOING_LEN.max(2000)];
    let asking = Setup { client: Some(&pki().rsa), outgoing, on_request: true, ..setup() };
    let authenticated = Some(ClientAuthentication::Authenticated);
    let (one, two) = would_block();
    client(asking, one, |client| {
        server(asking, two, |server| {
            while again(client.flush()).is_none() || again(server.flush()).is_none() {}
            assert!(!client.connection().wants_write(), "the ClientHello has gone");
            let (mut done, mut calls) = ([false; 2], 0);
            while done != [true; 2] {
                done[0] = done[0] || again(client.handshake()).is_some();
                done[1] = done[1] || again(server.handshake()).is_some();
                calls += 1;
                assert!(calls < 100_000);
            }
            let (mut rng, mut buf) = (rng(), [0u8; 64]);
            for writer in 0..2 {
                server
                    .connection_mut()
                    .request_client_authentication(ClientCertificate::Requested, &mut rng)
                    .unwrap();
                let (mut sent, mut read, mut answering) = (0, Vec::new(), false);
                while read.len() < 5 || server.connection().client_authentication() != authenticated
                {
                    let reader =
                        if writer == 0 { server.read(&mut buf) } else { client.read(&mut buf) };
                    read.extend_from_slice(&buf[..again(reader).unwrap_or(0)]);
                    // The end that writes reads only to take the request or its answer,
                    // and not while it has data to write: its writes are then all that
                    // moves its flight. The client writes once its answer has begun to go.
                    if writer == 0 && !answering {
                        assert_eq!(again(client.read(&mut [0u8; 1])), None);
                        answering = client.connection().wants_write();
                    } else if sent == 5 {
                        let other = if writer == 0 {
                            client.read(&mut [0u8; 1])
                        } else {
                            server.read(&mut [0u8; 1])
                        };
                        assert_eq!(again(other), None);
                    }
                    if sent < 5 && writer == 0 && answering {
                        sent += again(client.write(&b"hello"[sent..])).unwrap_or(0);
                    } else if sent < 5 && writer == 1 {
                        sent += again(server.write(&b"hello"[sent..])).unwrap_or(0);
                    } else {
                        again(client.flush());
                        again(server.flush());
                    }
                    calls += 1;
                    assert!(calls < 200_000);
                }
                assert_eq!(read, b"hello");
            }
            while again(client.close()).is_none() {}
            while again(client.flush()).is_none() {}
            while again(server.read(&mut buf)) != Some(0) {}
        })
    });
}

/// Over a transport that would block at every other call, and whenever there is nothing
/// to read: each call is made again and loses nothing, and no call turns without the
/// transport having moved.
#[test]
fn a_transport_that_would_block_is_called_again() {
    fn again<T>(result: std::io::Result<T>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert_eq!(tls_error(&error), None);
                None
            }
            Err(error) => panic!("{error}"),
        }
    }
    let (one, two) = would_block();
    let requiring = Setup { client: Some(&pki().p256), ..setup() };
    client(requiring, one, |client| {
        server(requiring, two, |server| {
            let (mut done, mut calls) = ([false; 2], 0);
            while done != [true; 2] {
                done[0] = done[0] || again(client.handshake()).is_some();
                done[1] = done[1] || again(server.handshake()).is_some();
                calls += 1;
                assert!(calls < 100_000);
            }
            assert!(!client.connection().is_handshaking() && !server.connection().is_handshaking());
            // Data each way at once.
            let (to_server, to_client) = (message(5000), message(3000));
            let (mut sent, mut read) = ([0; 2], [Vec::new(), Vec::new()]);
            let mut buf = [0u8; 300];
            while read[0].len() < to_server.len() || read[1].len() < to_client.len() {
                if sent[0] < to_server.len() {
                    sent[0] += again(client.write(&to_server[sent[0]..])).unwrap_or(0);
                } else {
                    again(client.flush());
                }
                if sent[1] < to_client.len() {
                    sent[1] += again(server.write(&to_client[sent[1]..])).unwrap_or(0);
                } else {
                    again(server.flush());
                }
                if let Some(n) = again(server.read(&mut buf)) {
                    assert_ne!(n, 0);
                    read[0].extend_from_slice(&buf[..n]);
                }
                if let Some(n) = again(client.read(&mut buf)) {
                    assert_ne!(n, 0);
                    read[1].extend_from_slice(&buf[..n]);
                }
                calls += 1;
                assert!(calls < 200_000);
            }
            assert_eq!(read, [to_server, to_client]);
            // More than the connection has the room for, which a write takes when the
            // transport has taken what came before, and a close after it with no room for
            // its alert until then.
            let last = message(40_000);
            let mut sent = 0;
            while sent < last.len() {
                sent += again(client.write(&last[sent..])).unwrap_or(0);
            }
            while again(client.close()).is_none() || again(server.close()).is_none() {}
            let (mut closed, mut tail) = ([false; 2], Vec::new());
            while closed != [true; 2] {
                closed[0] = closed[0] || again(client.read(&mut buf)) == Some(0);
                match again(server.read(&mut buf)) {
                    Some(0) => closed[1] = true,
                    Some(n) => tail.extend_from_slice(&buf[..n]),
                    None => {}
                }
            }
            assert_eq!(tail, last);
        })
    });
}

/// Both ends write more than the transport holds, at once, and each reads between its
/// writes: a read takes what the peer sent while this end's own is still waiting for the
/// transport, so neither waits for the other to read first.
#[test]
fn both_ends_write_at_once_over_a_transport_that_is_full() {
    fn again<T>(result: std::io::Result<T>) -> Option<T> {
        match result {
            Err(error) if error.kind() == ErrorKind::WouldBlock => None,
            other => Some(other.unwrap()),
        }
    }
    // Each end's flight is longer than its outgoing buffer, and that than the transport.
    let outgoing = [client::MIN_OUTGOING_LEN + 1500, server::MIN_OUTGOING_LEN];
    let setup = Setup { server: &pki().rsa, client: Some(&pki().rsa), outgoing, ..setup() };
    let (one, two) = would_block_holding(700);
    client(setup, one, |client| {
        server(setup, two, |server| {
            let mut done = [false; 2];
            while done != [true; 2] {
                done[0] = done[0] || again(client.handshake()).is_some();
                done[1] = done[1] || again(server.handshake()).is_some();
            }
            let data = [message(60_000), message(50_000)];
            let (mut sent, mut read) = ([0; 2], [Vec::new(), Vec::new()]);
            let (mut buf, mut calls) = ([0u8; 1024], 0);
            while read[0].len() < data[0].len() || read[1].len() < data[1].len() {
                // Each end fills the transport before either reads.
                for _ in 0..4 {
                    sent[0] += again(client.write(&data[0][sent[0]..])).unwrap_or(0);
                    sent[1] += again(server.write(&data[1][sent[1]..])).unwrap_or(0);
                }
                if let Some(n) = again(server.read(&mut buf)) {
                    read[0].extend_from_slice(&buf[..n]);
                }
                if let Some(n) = again(client.read(&mut buf)) {
                    read[1].extend_from_slice(&buf[..n]);
                }
                calls += 1;
                assert!(calls < 400_000, "neither end moves: {:?}", read.each_ref().map(Vec::len));
            }
            assert!(read == data);
        })
    });
}

/// Over TCP on the loopback interface, with a server and a client each on a thread.
#[test]
fn a_client_and_a_server_talk_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let timeout = Some(Duration::from_secs(30));
    let setup = Setup { group: SupportedGroup::X25519MLKEM768, suite: AES256, ..setup() };
    let serving = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(timeout).unwrap();
        server(setup, &socket, |stream| {
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            stream.write_all(&request).unwrap();
            stream.close().unwrap();
        });
    });
    let socket = TcpStream::connect(address).unwrap();
    socket.set_read_timeout(timeout).unwrap();
    let sent = message(200_000);
    client(setup, &socket, |stream| {
        stream.write_all(&sent).unwrap();
        stream.close().unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        assert_eq!(answer, sent);
        assert_eq!(stream.connection().group(), Some(SupportedGroup::X25519MLKEM768));
    });
    serving.join().unwrap();
}

/// A server's tickets come to a client's stream with what it reads, the sessions are
/// the connection's to give, and a stream of a connection that resumes one is served
/// without the certificate, with tickets of its own.
#[test]
fn a_session_taken_from_a_stream_is_resumed_over_another() {
    const NOW: u64 = 1_800_000_000_000;
    let round = |session: Option<&[u8]>| {
        let (one, two) = pipe([usize::MAX; 2]);
        let serving = thread::spawn(move || {
            let held = Held::new(&pki().p256);
            let credentials = [held.credential()];
            let (protector, clock) = (ticket_protector(), Clock::at(NOW));
            let config = ServerConfig::new(&credentials).unwrap().with_tickets(&protector, &clock);
            let mut buffers = Buffers::new();
            let mut connection = ServerConnection::new(&config, buffers.lend()).unwrap();
            let mut rng = rng();
            let mut stream = Stream::new(&mut connection, two, &mut rng);
            stream.write_all(b"pong").unwrap();
            let mut read = Vec::new();
            stream.read_to_end(&mut read).unwrap();
            stream.close().unwrap();
            assert_eq!(read, b"ping");
            (stream.connection().is_resumed(), held.key.signed.get())
        });
        let root = X509Certificate::from_der(&pki().root).unwrap();
        let anchors = [TrustAnchor::from_certificate(&root)];
        let verifier = PKIXServerVerifier::new(&anchors, &now);
        let clock = Clock::at(NOW);
        let config = ClientConfig::new(HOST, &verifier).unwrap().with_resumption(&clock);
        let (mut buffers, mut rng, mut hello_rng) = (Buffers::new(), rng(), rng());
        let parsed = session.map(|record| ClientSession::from_bytes(record).unwrap());
        let mut connection = match &parsed {
            Some(session) => {
                ClientConnection::new_resuming(&config, buffers.lend(), &mut hello_rng, session)
            }
            None => ClientConnection::new(&config, buffers.lend(), &mut hello_rng),
        }
        .unwrap();
        let mut stream = Stream::new(&mut connection, one, &mut rng);
        stream.write_all(b"ping").unwrap();
        let mut answer = [0u8; 4];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"pong");
        // The tickets came before the data.
        let mut records = Vec::new();
        loop {
            let mut record = vec![0u8; 1024];
            let len = stream.connection_mut().session_out(&mut record).unwrap();
            if len == 0 {
                break;
            }
            records.push(record[..len].to_vec());
        }
        assert_eq!(records.len(), 2);
        stream.close().unwrap();
        let resumed = session.is_some();
        assert_eq!(stream.connection().is_resumed(), resumed);
        assert_eq!(serving.join().unwrap(), (resumed, usize::from(!resumed)));
        records.pop().unwrap()
    };
    let first = round(None);
    let second = round(Some(&first));
    round(Some(&second));
}

/// The system's clock is this century's, and a calendar time is a clock to the second.
#[test]
fn the_system_clock_and_a_calendar_time_are_clocks() {
    use bouncycastle_pkix::x509::Time;
    use bouncycastle_tls::clock::{Clock, SystemClock};
    let now = Time::from_unix_seconds(SystemClock.unix_millis() / 1000).unwrap();
    assert!((2026..2100).contains(&now.year()));
    let noon = || Time::new(2030, 6, 1, 12, 0, 0).unwrap();
    assert_eq!(Clock::unix_millis(&noon), 1_906_545_600_000);
    // Before 1970 is 1970.
    assert_eq!(Clock::unix_millis(&|| Time::new(1960, 1, 1, 0, 0, 0).unwrap()), 0);
}

/// A stream's own request for the client's certificate draws from the stream's RNG and
/// has left the connection when it returns, although it is longer than the outgoing
/// buffer; so has its own KeyUpdate, made straight after it. Each waits for nothing but
/// the stream.
#[test]
fn a_stream_asks_for_a_certificate_and_updates_keys_itself() {
    let outgoing = [17000, server::MIN_OUTGOING_LEN.max(2000)];
    let asking = Setup { client: Some(&pki().p256), outgoing, on_request: true, ..setup() };
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(asking, two, |stream| {
            // The handshake is run by the call, as a `write` runs it.
            stream.request_client_authentication(ClientCertificate::Required).unwrap();
            assert!(!stream.connection().is_handshaking());
            assert!(!stream.connection().wants_write());
            assert_eq!(
                stream.connection().client_authentication(),
                Some(ClientAuthentication::Pending)
            );
            stream.update_keys(KeyUpdate::Requested).unwrap();
            assert!(!stream.connection().wants_write());
            // One request waits at a time: the refusal is the connection's, which lives.
            let error =
                stream.request_client_authentication(ClientCertificate::Requested).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert!(matches!(tls_error(&error), Some(TLSError::InvalidInput(_))));
            let mut read = [0u8; 5];
            stream.read_exact(&mut read).unwrap();
            stream.write_all(&read).unwrap();
            // The client answered the request as it read that, before it wrote this.
            stream.read_exact(&mut read).unwrap();
            assert_eq!(
                stream.connection().client_authentication(),
                Some(ClientAuthentication::Authenticated)
            );
            stream.close().unwrap();
            read
        })
    });
    client(asking, one, |stream| {
        stream.update_keys(KeyUpdate::NotRequested).unwrap();
        assert!(!stream.connection().is_handshaking());
        assert!(!stream.connection().wants_write());
        stream.write_all(b"hello").unwrap();
        stream.flush().unwrap();
        let mut read = [0u8; 5];
        stream.read_exact(&mut read).unwrap();
        assert_eq!(&read, b"hello");
        stream.write_all(b"again").unwrap();
        stream.flush().unwrap();
        assert_eq!(stream.read(&mut read).unwrap(), 0, "the server's close_notify");
    });
    assert_eq!(&serving.join().unwrap(), b"again");
}

/// A KeyUpdate a stream has made is made once, whatever the transport then says of it:
/// the call returns `Ok`, and the next call hears the transport and writes the KeyUpdate
/// first. One that the transport refuses before it is made is the call's own error, and
/// nothing is made. After a close it is the connection's refusal.
#[test]
fn a_key_update_a_stream_made_does_not_fail_for_the_transport() {
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(setup(), two, |stream| {
            let mut read = Vec::new();
            stream.read_to_end(&mut read).unwrap();
            read
        })
    });
    client(setup(), Faulty::new(one), |stream| {
        stream.handshake().unwrap();
        stream.transport_mut().write_errors.push_back(ErrorKind::TimedOut);
        stream.update_keys(KeyUpdate::NotRequested).unwrap();
        // With that KeyUpdate waiting in the stream, the transport is asked before
        // another is made.
        stream.transport_mut().write_errors.push_back(ErrorKind::TimedOut);
        let calls = stream.transport().calls;
        let error = stream.update_keys(KeyUpdate::NotRequested).unwrap_err();
        assert_eq!((error.kind(), tls_error(&error)), (ErrorKind::TimedOut, None));
        assert_eq!(stream.transport().calls, calls + 1);
        stream.update_keys(KeyUpdate::NotRequested).unwrap();
        assert!(!stream.connection().wants_write());
        stream.write_all(b"hello").unwrap();
        stream.close().unwrap();
        let error = stream.update_keys(KeyUpdate::NotRequested).unwrap_err();
        assert_eq!(tls_error(&error), Some(TLSError::Closed));
    });
    assert_eq!(serving.join().unwrap(), b"hello");
}

/// A KeyUpdate and a request made over a transport that would block return `Ok` with the
/// flight not all gone, which `wants_write` says where the connection's own does not,
/// the stream having taken the flight from it, and until a `flush` has written it.
#[test]
fn a_stream_says_that_a_flight_it_made_has_not_all_gone() {
    fn again<T>(result: std::io::Result<T>) -> Option<T> {
        match result {
            Err(error) if error.kind() == ErrorKind::WouldBlock => None,
            other => Some(other.unwrap()),
        }
    }
    let asking = Setup { client: Some(&pki().rsa), on_request: true, ..setup() };
    let (one, two) = would_block();
    client(asking, one, |client| {
        server(asking, two, |server| {
            let mut done = [false; 2];
            while done != [true; 2] {
                done[0] = done[0] || again(client.handshake()).is_some();
                done[1] = done[1] || again(server.handshake()).is_some();
            }
            while again(client.flush()).is_none() || again(server.flush()).is_none() {}
            assert!(!client.wants_write() && !server.wants_write());

            // The stream takes the KeyUpdate whole.
            server.update_keys(KeyUpdate::NotRequested).unwrap();
            assert!(server.wants_write() && !server.connection().wants_write());
            while again(server.flush()).is_none() {
                assert!(server.wants_write());
            }
            assert!(!server.wants_write());

            server.request_client_authentication(ClientCertificate::Requested).unwrap();
            assert!(server.wants_write());
            while again(server.flush()).is_none() {}
            assert!(!server.wants_write());

            // What the connection has that the stream has not taken is waiting too.
            server.connection_mut().update_keys(KeyUpdate::NotRequested).unwrap();
            assert!(server.wants_write() && server.connection().wants_write());
            while again(server.flush()).is_none() {}
            assert!(!server.wants_write());
        })
    });
}

/// A server's stream reads to the answer to its request: `None` before any request, the
/// answer of a client that sent nothing else, and `Pending` while application data the
/// client sent first waits to be read, after which the call is made again. A client
/// without a certificate declines, and one that closed without answering leaves the
/// request pending with the closure for the next `read`.
#[test]
fn a_stream_reads_to_the_answer_to_its_request() {
    let asking = Setup { client: Some(&pki().p256), on_request: true, ..setup() };
    let authenticated = Some(ClientAuthentication::Authenticated);
    let pending = Some(ClientAuthentication::Pending);
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(asking, two, |stream| {
            stream.handshake().unwrap();
            assert_eq!(stream.await_client_authentication().unwrap(), None);
            stream.request_client_authentication(ClientCertificate::Required).unwrap();
            assert_eq!(stream.await_client_authentication().unwrap(), authenticated);
            assert_eq!(stream.connection().peer_end_entity(), Some(&pki().p256.chain[0][..]));
            stream.write_all(b"first").unwrap();
            stream.flush().unwrap();
            // The client's "early" was sent before it read this request.
            let mut read = [0u8; 5];
            stream.read_exact(&mut read[..1]).unwrap();
            stream.request_client_authentication(ClientCertificate::Requested).unwrap();
            stream.write_all(b"again").unwrap();
            stream.flush().unwrap();
            assert_eq!(stream.await_client_authentication().unwrap(), pending);
            assert_eq!(stream.await_client_authentication().unwrap(), pending);
            stream.read_exact(&mut read[1..]).unwrap();
            assert_eq!(&read, b"early");
            assert_eq!(stream.await_client_authentication().unwrap(), authenticated);
            // And one the client closes on without reading it.
            stream.request_client_authentication(ClientCertificate::Requested).unwrap();
            assert_eq!(stream.await_client_authentication().unwrap(), pending);
            assert_eq!(stream.read(&mut read).unwrap(), 0, "the client's close_notify");
        })
    });
    client(asking, one, |stream| {
        let mut read = [0u8; 5];
        stream.read_exact(&mut read).unwrap();
        assert_eq!(&read, b"first");
        stream.write_all(b"early").unwrap();
        stream.flush().unwrap();
        stream.read_exact(&mut read).unwrap();
        assert_eq!(&read, b"again");
        stream.close().unwrap();
    });
    serving.join().unwrap();

    let declining = Setup { on_request: true, ..setup() };
    let (one, two) = pipe([usize::MAX; 2]);
    let serving = thread::spawn(move || {
        server(declining, two, |stream| {
            stream.request_client_authentication(ClientCertificate::Requested).unwrap();
            let declined = Some(ClientAuthentication::Declined);
            assert_eq!(stream.await_client_authentication().unwrap(), declined);
            // One that is required and not sent ends the connection, which the call says.
            stream.request_client_authentication(ClientCertificate::Required).unwrap();
            let error = stream.await_client_authentication().unwrap_err();
            assert!(matches!(tls_error(&error), Some(TLSError::CertificateRequired)), "{error}");
            let error = stream.await_client_authentication().unwrap_err();
            assert!(matches!(tls_error(&error), Some(TLSError::CertificateRequired)), "{error}");
        })
    });
    client(declining, one, |stream| {
        let error = stream.read(&mut [0u8; 1]).unwrap_err();
        assert!(matches!(tls_error(&error), Some(TLSError::AlertReceived(_))), "{error}");
    });
    serving.join().unwrap();
}
