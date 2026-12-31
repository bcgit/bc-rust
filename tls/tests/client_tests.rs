//! The TLS 1.3 client against a scripted server: every suite, group and signature scheme,
//! each thing a server may not do and the alert it is answered with, and the record layer
//! of an established connection. The known-answer handshake of RFC 8448 is a unit test
//! beside the client.

mod client_common;
mod server_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha2::SHA512;
use bouncycastle_ec::P256;
use bouncycastle_ec::P521;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::operator::Credential as KeyCredential;
use bouncycastle_pkix::x509::{
    Certificate as X509Certificate, CertificateList, KeyUsage, ServerName,
};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::{Alert, AlertDescription};
use bouncycastle_tls::client::{
    ClientConfig, ClientConnection, MAX_KEY_SHARES, MIN_INCOMING_LEN, MIN_OUTGOING_LEN,
};
use bouncycastle_tls::codepoint::{
    CipherSuite, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use bouncycastle_tls::connection::{ConnectionBuffers, Status};
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::handshake;
use bouncycastle_tls::handshake::extensions::ExtensionsWriter;
use bouncycastle_tls::handshake::messages::{
    Certificate, ClientHello, KeyUpdate, NewSessionTicket,
};
use bouncycastle_tls::record::{self, ContentType};
use bouncycastle_tls::verify::{MAX_CERTIFICATES, MAX_SIGNATURE_LEN};
use bouncycastle_tls::verify::{PKIXServerVerifier, ServerCertificateVerifier};
use client_common::*;
use server_common::Held;
use std::mem::discriminant;
use std::time::Duration;

const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;
const P256_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;

/// Runs `test` with a verifier that trusts the tests' root at the tests' time.
fn trusting<T>(test: impl FnOnce(&PKIXServerVerifier<'_>) -> T) -> T {
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    test(&PKIXServerVerifier::new(&anchors, &now))
}

fn connect<'c, 'b>(
    config: &'c ClientConfig<'c>,
    buffers: &'b mut Buffers,
) -> ClientConnection<'c, 'b> {
    ClientConnection::new(config, buffers.lend(), &mut DefaultRNG::default()).unwrap()
}

/// A whole handshake with a server that does as it should.
fn establish(
    client: &mut ClientConnection<'_, '_>,
    suite: CipherSuite,
    group: SupportedGroup,
    credential: &Credential,
    flight: Flight<'_>,
) -> Server {
    establish_with(client, suite, group, credential, flight, Tweak::None)
}

/// A whole handshake with a server whose `tweak` is no departure the client may refuse.
fn establish_with(
    client: &mut ClientConnection<'_, '_>,
    suite: CipherSuite,
    group: SupportedGroup,
    credential: &Credential,
    flight: Flight<'_>,
    tweak: Tweak,
) -> Server {
    let hello = written(client);
    let mut server = Server::accept(&hello, suite, group);
    let mut input = server.server_hello(tweak);
    input.extend(server.flight(credential, flight, tweak, Layout::One));
    let seen = give(client, &input).unwrap();
    assert_eq!(seen.statuses, [Status::Progressed, Status::Established]);
    assert!(!client.is_handshaking());
    server.read_client_finished(&seen.written);
    server
}

fn same(error: TLSError, kind: TLSError) -> bool {
    discriminant(&error) == discriminant(&kind)
}

/// The client has failed with `error`: its alert was written once, under the handshake
/// keys if `server` has them, and everything now returns the error.
fn assert_dead(
    client: &mut ClientConnection<'_, '_>,
    server: &mut Server,
    protected: bool,
    error: TLSError,
) {
    let out = written(client);
    match error.alert() {
        Some(description) => {
            let (record, rest) = split_record(&out);
            assert!(rest.is_empty(), "one alert");
            let (content_type, content) = if protected {
                server.open(record).unwrap()
            } else {
                let (content_type, content) = record::read_plaintext(record).unwrap();
                (content_type, content.to_vec())
            };
            assert_eq!(content_type, ContentType::Alert);
            assert_eq!(content, Alert::new(description).encode());
            assert_eq!(content[0], 2, "fatal");
        }
        None => assert!(out.is_empty()),
    }
    assert_eq!(client.process(&mut rng()), Err(error));
    assert_eq!(client.send(b"x"), Err(error));
    assert_eq!(client.close(), Err(error));
    assert_eq!(client.read_tls(&[0x17, 3, 3, 0, 1, 0]), 6);
    assert_eq!(client.process(&mut rng()), Err(error));
    assert!(!client.wants_write());
}

/// A handshake in which the server departs from the protocol by `tweak`: the error the
/// client ends with, after the checks of [`assert_dead`].
fn refused_with(
    config: &ClientConfig<'_>,
    suite: CipherSuite,
    credential: &Credential,
    flight: Flight<'_>,
    tweak: Tweak,
) -> TLSError {
    let mut buffers = Buffers::new();
    let mut client = connect(config, &mut buffers);
    let hello = written(&mut client);
    let mut server = Server::accept(&hello, suite, SupportedGroup::X25519);
    let server_hello = server.server_hello(tweak);
    let (protected, error) = match give(&mut client, &server_hello) {
        Err(error) => (false, error),
        Ok(_) => {
            let records = server.flight(credential, flight, tweak, Layout::One);
            (true, give(&mut client, &records).expect_err("the server was not refused"))
        }
    };
    assert_dead(&mut client, &mut server, protected, error);
    error
}

fn refused(tweak: Tweak) -> TLSError {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        refused_with(&config, AES128, &pki().p256, Flight::new(P256_SHA256), tweak)
    })
}

/*** The handshake, over what can be negotiated ***/

#[test]
fn every_suite_with_every_group() {
    trusting(|verifier| {
        for suite in [AES128, AES256, CHACHA] {
            for group in SupportedGroup::ALL {
                // A share for the group and one for x25519 beside it.
                let shares: Vec<_> = SupportedGroup::ALL
                    .into_iter()
                    .filter(|share| *share == group || *share == SupportedGroup::X25519)
                    .collect();
                let config = ClientConfig::new(HOST, verifier)
                    .unwrap()
                    .with_groups(&SupportedGroup::ALL, &shares)
                    .unwrap();
                let mut buffers = Buffers::new();
                let mut client = connect(&config, &mut buffers);
                let mut server =
                    establish(&mut client, suite, group, &pki().p256, Flight::new(P256_SHA256));
                assert_eq!(client.cipher_suite(), Some(suite));
                assert_eq!(client.group(), Some(group));
                // A 256-bit cipher key under a 128-bit exchange is a 128-bit key, as
                // under ML-KEM-512; a 192-bit exchange under SHA-256 gives 128 bits; and
                // ML-KEM-1024's 256 bits are the 192 that SHA-384 carries.
                let strength = match (suite, group.security_strength()) {
                    (AES256, SecurityStrength::_256bit) => SecurityStrength::_192bit,
                    (AES256, strength) => strength,
                    _ => SecurityStrength::_128bit,
                };
                assert_eq!(client.security_strength(), strength);

                assert_eq!(client.send(b"from the client"), Ok(15));
                let (content_type, content) = server.open(&written(&mut client)).unwrap();
                assert_eq!(
                    (content_type, &content[..]),
                    (ContentType::ApplicationData, &b"from the client"[..])
                );
                let record = server.seal(ContentType::ApplicationData, b"from the server");
                let seen = give(&mut client, &record).unwrap();
                assert_eq!(seen.data, b"from the server");
            }
        }
    });
}

#[test]
fn every_signature_scheme_of_a_certificate_verify() {
    let pki = pki();
    let cases = [
        (&pki.p256, P256_SHA256),
        (&pki.p384, SignatureScheme::ECDSA_SECP384R1_SHA384),
        (&pki.ed25519, SignatureScheme::ED25519),
        (&pki.rsa, SignatureScheme::RSA_PSS_RSAE_SHA256),
        (&pki.rsa, SignatureScheme::RSA_PSS_RSAE_SHA384),
        (&pki.rsa, SignatureScheme::RSA_PSS_RSAE_SHA512),
    ];
    trusting(|verifier| {
        for (credential, scheme) in cases {
            let config = ClientConfig::new(HOST, verifier).unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            establish(&mut client, AES128, SupportedGroup::X25519, credential, Flight::new(scheme));
        }
    });
}

#[test]
fn the_client_hello_says_what_the_configuration_does() {
    trusting(|verifier| {
        let protocols: [&[u8]; 2] = [b"h2", b"http/1.1"];
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_compatibility_mode(false)
            .with_cipher_suites(&[CHACHA, AES128])
            .unwrap()
            .with_groups(
                &[SupportedGroup::Secp384r1, SupportedGroup::X25519],
                &[SupportedGroup::X25519],
            )
            .unwrap()
            .with_signature_schemes(&[SignatureScheme::ED25519])
            .unwrap()
            .with_alpn_protocols(&protocols)
            .unwrap()
            .with_record_size_limit(Some(1000))
            .unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        // "legacy_record_version ... MAY also be 0x0301 for compatibility purposes".
        assert_eq!(first[..3], [22, 3, 1]);
        let (_, hello) = record::read_plaintext(&first).unwrap();
        let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
        hello.check_mandatory_extensions().unwrap();
        assert!(hello.offers_tls13());
        assert!(hello.legacy_session_id.is_empty());
        assert_eq!(hello.cipher_suites.iter().collect::<Vec<_>>(), [CHACHA, AES128]);
        let extensions = hello.extensions;
        assert_eq!(extensions.host_name(), Some(HOST.as_bytes()));
        assert_eq!(
            extensions.supported_groups().unwrap().iter().collect::<Vec<_>>(),
            [NamedGroup::SECP384R1, NamedGroup::X25519]
        );
        let shares: Vec<_> = extensions.key_shares().unwrap().iter().map(|s| s.group).collect();
        assert_eq!(shares, [NamedGroup::X25519]);
        assert_eq!(
            extensions.signature_algorithms().unwrap().iter().collect::<Vec<_>>(),
            [SignatureScheme::ED25519]
        );
        assert_eq!(extensions.alpn_protocols().unwrap().iter().collect::<Vec<_>>(), protocols);
        assert_eq!(extensions.record_size_limit(), Some(1000));

        // A name is sent "without a trailing dot" (RFC 6066 Section 3), and is the
        // certificate's without it.
        let config = ClientConfig::new("server.test.", verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let (_, hello) = record::read_plaintext(&first).unwrap();
        let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
        assert_eq!(hello.extensions.host_name(), Some(&b"server.test"[..]));
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &pki().p256,
            Flight::new(P256_SHA256),
        );

        // An address is checked against the certificate and is not sent as a name.
        let config = ClientConfig::new("192.0.2.1", verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let (_, hello) = record::read_plaintext(&first).unwrap();
        let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
        assert_eq!(hello.extensions.host_name(), None);
    });
}

/// Appendix E.4: with the compatibility mode, which a configuration is in unless it says
/// otherwise, the ClientHello carries a session id of 32 octets, which no two connections
/// share, the server's echo of it is what is taken, and a change_cipher_spec goes before
/// the client's Finished (which `establish` looks for).
#[test]
fn the_compatibility_mode_sends_a_session_id_and_a_change_cipher_spec() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let session_id =
            |hello: &[u8]| ClientHello::decode(&hello[9..]).unwrap().legacy_session_id.to_vec();
        let (mut one, mut two) = (Buffers::new(), Buffers::new());
        let mut client = connect(&config, &mut one);
        let first = session_id(&written(&mut connect(&config, &mut two)));
        assert_eq!(first.len(), 32);
        assert_ne!(first, [0; 32]);
        // `establish` reads the ClientHello itself, so the second id is seen by its echo.
        establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &pki().p256,
            Flight::new(P256_SHA256),
        );

        // An echo that is not what was sent, one of nothing included.
        for tweak in [Tweak::SessionIdEcho, Tweak::NoSessionIdEcho] {
            let error = refused_with(&config, AES128, &pki().p256, Flight::new(P256_SHA256), tweak);
            assert!(same(error, TLSError::IllegalParameter("")), "{tweak:?}");
        }
        let mut buffers = Buffers::new();
        let second = session_id(&written(&mut connect(&config, &mut buffers)));
        assert_ne!(first, second);
    });
}

#[test]
fn two_clients_differ_in_their_random_and_their_key_shares() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let hello = || {
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            written(&mut client)
        };
        let (a, b) = (hello(), hello());
        assert_eq!(a.len(), b.len());
        assert_ne!(a[11..43], b[11..43], "the randoms");
        assert_ne!(a[a.len() - 200..], b[b.len() - 200..]);
    });
}

#[test]
fn a_configuration_is_checked_as_it_is_built() {
    trusting(|verifier| {
        let config = || ClientConfig::new(HOST, verifier).unwrap();
        let invalid = |result: Result<ClientConfig<'_>, TLSError>| {
            assert!(same(result.unwrap_err(), TLSError::InvalidInput("")));
        };
        invalid(config().with_cipher_suites(&[]));
        invalid(config().with_cipher_suites(&[AES128, AES128]));
        invalid(config().with_cipher_suites(&[CipherSuite(0x1304)]));
        invalid(config().with_groups(&[], &[]));
        invalid(config().with_groups(&[SupportedGroup::X25519, SupportedGroup::X25519], &[]));
        invalid(config().with_groups(&[SupportedGroup::X25519], &[SupportedGroup::Secp256r1]));
        invalid(config().with_groups(
            &[SupportedGroup::X25519],
            &[SupportedGroup::X25519, SupportedGroup::X25519],
        ));
        // As many key shares as a connection holds the keys of, and no more.
        assert_eq!(MAX_KEY_SHARES, 4);
        assert!(config().with_groups(&SupportedGroup::ALL, &SupportedGroup::ALL[3..]).is_ok());
        invalid(config().with_groups(&SupportedGroup::ALL, &SupportedGroup::ALL[2..]));
        invalid(config().with_signature_schemes(&[]));
        invalid(config().with_signature_schemes(&[P256_SHA256, P256_SHA256]));
        // Schemes the verifier does not serve, and code points that are not schemes.
        invalid(config().with_signature_schemes(&[P256_SHA256, SignatureScheme::ED448]));
        invalid(config().with_signature_schemes(&[P256_SHA256, SignatureScheme::RSA_PKCS1_SHA1]));
        invalid(config().with_signature_schemes(&[P256_SHA256, SignatureScheme(0x0101)]));
        // RSASSA-PKCS1-v1_5 is for certificates: alone, no CertificateVerify could come.
        invalid(config().with_signature_schemes(&[SignatureScheme::RSA_PKCS1_SHA256]));
        config().with_signature_schemes(&[SignatureScheme::RSA_PKCS1_SHA256, P256_SHA256]).unwrap();
        // A name that is neither a DNS name nor an address.
        for name in ["", "server test", "1.2.3", "-a.test", "[::1]"] {
            assert!(same(
                ClientConfig::new(name, verifier).unwrap_err(),
                TLSError::InvalidInput("")
            ));
        }
        ClientConfig::new("::1", verifier).unwrap();
        invalid(config().with_alpn_protocols(&[b""]));
        invalid(config().with_alpn_protocols(&[&[b'a'; 256]]));
        invalid(config().with_alpn_protocols(&[b"h2", b"h2"]));
        invalid(config().with_record_size_limit(Some(63)));
        invalid(config().with_record_size_limit(Some(16386)));
        config().with_record_size_limit(Some(64)).unwrap();
        config().with_record_size_limit(Some(16385)).unwrap();
        config().with_alpn_protocols(&[&[b'a'; 255]]).unwrap();
        // No key share at all is a configuration: one is then sent for the first group.
        let config = config().with_groups(&[SupportedGroup::Secp256r1], &[]).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        establish(
            &mut client,
            AES128,
            SupportedGroup::Secp256r1,
            &pki().p256,
            Flight::new(P256_SHA256),
        );
    });
}

#[test]
fn the_buffers_are_checked_when_a_connection_is_made() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut rng = DefaultRNG::default();
        let (mut incoming, mut handshake) = (vec![0u8; 17000], vec![0u8; 8192]);
        let mut make = |incoming: &mut [u8], outgoing: &mut [u8], handshake: &mut [u8]| {
            let buffers = ConnectionBuffers { incoming, outgoing, handshake };
            ClientConnection::new(&config, buffers, &mut rng).map(drop)
        };
        // The default record size limit is 2^14 + 1: a record of it is 16406 octets.
        assert_eq!(
            make(&mut incoming[..16405], &mut [0; 4096], &mut handshake),
            Err(TLSError::BufferTooShort { buffer: "incoming", required: 16406 })
        );
        make(&mut incoming[..16406], &mut [0; 4096], &mut handshake).unwrap();
        // Whatever the limit, the ServerHello's record has to fit: it is not protected,
        // and is not subject to the limit.
        for limit in [Some(64), None] {
            let config =
                ClientConfig::new(HOST, verifier).unwrap().with_record_size_limit(limit).unwrap();
            let make = |incoming: &mut [u8]| {
                let buffers = ConnectionBuffers {
                    incoming,
                    outgoing: &mut [0; 4096],
                    handshake: &mut [0; 8192],
                };
                ClientConnection::new(&config, buffers, &mut DefaultRNG::default()).map(drop)
            };
            let required =
                MIN_INCOMING_LEN.max(limit.map_or(0, |limit| 5 + usize::from(limit) + 16));
            assert_eq!(config.min_buffer_lens(0).incoming, required);
            let hello = config.client_hello_len();
            assert!(hello > config.flight_len() && 5 + hello > MIN_OUTGOING_LEN);
            assert_eq!(config.min_buffer_lens(0).outgoing, 5 + hello);
            // The room for a HelloRetryRequest and a second ClientHello after it.
            let retried = config.min_buffer_lens(0).handshake;
            assert!(retried > hello);
            assert_eq!(config.min_buffer_lens(retried + 1).handshake, retried + 1);
            assert_eq!(config.min_buffer_lens(retried - 1).handshake, retried);
            assert_eq!(
                make(&mut [0; MIN_INCOMING_LEN - 1]),
                Err(TLSError::BufferTooShort { buffer: "incoming", required })
            );
            make(&mut [0; MIN_INCOMING_LEN]).unwrap();
        }
        // The ClientHello, with its hybrid key share, is over a kilobyte, and the outgoing
        // and handshake buffers hold it.
        let hello = config.client_hello_len();
        assert!(hello > 1000);
        assert_eq!(
            make(&mut incoming, &mut vec![0; 5 + hello - 1], &mut handshake),
            Err(TLSError::BufferTooShort { buffer: "outgoing", required: 5 + hello })
        );
        assert_eq!(
            make(&mut incoming, &mut [0; 4096], &mut handshake[..hello - 1]),
            Err(TLSError::BufferTooShort { buffer: "handshake", required: hello })
        );
        make(&mut incoming, &mut vec![0; 5 + hello], &mut handshake[..hello]).unwrap();
    });
}

/// `client_hello_len` is the length of the ClientHello a connection writes, whatever
/// the configuration puts in it, and a connection is made with exactly the buffers
/// `min_buffer_lens` gives; a ClientHello with a small key share is under the least
/// outgoing length there is.
#[cfg(feature = "std")]
#[test]
fn a_configuration_gives_the_length_of_its_client_hello() {
    use bouncycastle_tls::clock::SystemClock;
    trusting(|verifier| {
        let new = || ClientConfig::new(HOST, verifier).unwrap();
        let address = ClientConfig::new("192.0.2.1", verifier).unwrap();
        let (x25519, all) = (
            [SupportedGroup::X25519],
            [
                SupportedGroup::MLKEM1024,
                SupportedGroup::X25519MLKEM768,
                SupportedGroup::Secp384r1,
                SupportedGroup::X25519,
            ],
        );
        let protocols: [&[u8]; 2] = [b"h2", b"http/1.1"];
        let small = new()
            .with_groups(&x25519, &x25519)
            .unwrap()
            .with_signature_schemes(&[P256_SHA256])
            .unwrap()
            .with_cipher_suites(&[AES128])
            .unwrap()
            .with_record_size_limit(None)
            .unwrap()
            .with_compatibility_mode(false);
        let configs = [
            new(),
            address,
            small,
            new().with_groups(&all, &all).unwrap(),
            new().with_groups(&all, &[]).unwrap(),
            new().with_alpn_protocols(&protocols).unwrap(),
            new().with_resumption(&SystemClock).with_post_handshake_auth(true),
            new().with_compatibility_mode(false).with_record_size_limit(Some(64)).unwrap(),
        ];
        let mut under_the_least = 0;
        for config in &configs {
            let lens = config.min_buffer_lens(0);
            let hello = config.client_hello_len();
            let (mut incoming, mut outgoing, mut handshake) =
                (vec![0u8; lens.incoming], vec![0u8; lens.outgoing], vec![0u8; lens.handshake]);
            let buffers = ConnectionBuffers {
                incoming: &mut incoming,
                outgoing: &mut outgoing,
                handshake: &mut handshake,
            };
            let mut client =
                ClientConnection::new(config, buffers, &mut DefaultRNG::default()).unwrap();
            let record = client_common::written(&mut client);
            assert_eq!(record.len(), 5 + hello, "{config:?}");
            assert_eq!(lens.outgoing, (5 + hello).max(MIN_OUTGOING_LEN));
            under_the_least += usize::from(5 + hello < MIN_OUTGOING_LEN);
        }
        assert_eq!(under_the_least, 1);
        // The handshake buffer holds the longest HelloRetryRequest there is and the
        // ClientHello that answers it, which has one key share, of the group of the
        // configuration whose share is the longest, whether or not the first had it.
        let groups = [SupportedGroup::X25519, SupportedGroup::MLKEM1024];
        let sparse = new().with_groups(&groups, &groups[..1]).unwrap();
        let second = new().with_groups(&groups, &groups[1..]).unwrap().client_hello_len();
        assert!(second > sparse.client_hello_len() && second > sparse.flight_len());
        let longest_server_hello = MIN_INCOMING_LEN - 5;
        assert_eq!(sparse.min_buffer_lens(0).handshake, longest_server_hello + second);
    });
}

#[test]
fn a_group_the_rng_is_too_weak_for_is_not_offered() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let seed: [u8; 251] = core::array::from_fn(|i| i as u8);
        let mut rng = FixedSeedRNG::new(seed);
        rng.set_security_strength(SecurityStrength::_128bit);
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng).unwrap();
        let first = written(&mut client);
        let (_, hello) = record::read_plaintext(&first).unwrap();
        let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
        // The defaults offer the hybrid and secp384r1, which need 192 bits, and send key
        // shares for the hybrid and x25519.
        assert_eq!(
            hello.extensions.supported_groups().unwrap().iter().collect::<Vec<_>>(),
            [NamedGroup::X25519, NamedGroup::SECP256R1]
        );
        let shares: Vec<_> =
            hello.extensions.key_shares().unwrap().iter().map(|share| share.group).collect();
        assert_eq!(shares, [NamedGroup::X25519]);

        // With no key share left, the first group left gets one.
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_groups(
                &[SupportedGroup::Secp384r1, SupportedGroup::Secp256r1],
                &[SupportedGroup::Secp384r1],
            )
            .unwrap();
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng).unwrap();
        let first = written(&mut client);
        let (_, hello) = record::read_plaintext(&first).unwrap();
        let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
        let shares: Vec<_> =
            hello.extensions.key_shares().unwrap().iter().map(|share| share.group).collect();
        assert_eq!(shares, [NamedGroup::SECP256R1]);

        // With no group left there is no connection.
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_groups(&[SupportedGroup::Secp384r1], &[SupportedGroup::Secp384r1])
            .unwrap();
        let mut buffers = Buffers::new();
        let result = ClientConnection::new(&config, buffers.lend(), &mut rng);
        assert!(same(result.unwrap_err(), TLSError::KeyExchange("")));
    });
}

/*** The ML-KEM groups (draft-ietf-tls-mlkem-11) ***/

const MLKEM_GROUPS: [SupportedGroup; 3] =
    [SupportedGroup::MLKEM512, SupportedGroup::MLKEM768, SupportedGroup::MLKEM1024];

/// The registry has the three as not recommended (Section 6), and a client offers none
/// of them unless its configuration names it.
#[test]
fn an_mlkem_group_is_offered_only_when_configured() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let hello = hello_of(&first);
        assert_eq!(
            hello.extensions.supported_groups().unwrap().iter().collect::<Vec<_>>(),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1
            ]
        );
        assert_eq!(share_groups(&hello), [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);

        // Named, they are offered in the configuration's order, each share of its
        // group's length: "directly encoded with fixed lengths" (Section 4.1).
        let groups =
            [SupportedGroup::MLKEM1024, SupportedGroup::MLKEM512, SupportedGroup::MLKEM768];
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_groups(&groups, &groups).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let hello = hello_of(&first);
        let shares: Vec<_> = hello
            .extensions
            .key_shares()
            .unwrap()
            .iter()
            .map(|share| (share.group.0, share.key_exchange.len()))
            .collect();
        assert_eq!(shares, [(0x0202, 1568), (0x0200, 800), (0x0201, 1184)]);
    });
}

/// "the client MUST check if the ciphertext length matches the selected parameter set,
/// and abort with an illegal_parameter alert if it fails" (Section 4.2).
#[test]
fn an_mlkem_ciphertext_of_the_wrong_length_is_an_illegal_parameter() {
    trusting(|verifier| {
        for group in MLKEM_GROUPS {
            let groups = [group];
            let config =
                ClientConfig::new(HOST, verifier).unwrap().with_groups(&groups, &groups).unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let hello = written(&mut client);
            let mut server = Server::accept(&hello, AES128, group);
            let error =
                give(&mut client, &server.server_hello(Tweak::ShareOfWrongLength)).unwrap_err();
            assert_eq!(
                error,
                TLSError::IllegalParameter("a server key share of the wrong length"),
                "{group:?}"
            );
            assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));
            assert_dead(&mut client, &mut server, false, error);
        }
    });
}

/// A ciphertext of the right length that is not the one the server made decapsulates,
/// ML-KEM rejecting it implicitly (FIPS 203 Section 6.3), to a secret that is not the
/// server's: the handshake ends at the first record under the handshake keys.
#[test]
fn a_damaged_mlkem_ciphertext_ends_the_handshake_at_the_first_protected_record() {
    trusting(|verifier| {
        for group in MLKEM_GROUPS {
            let groups = [group];
            let config =
                ClientConfig::new(HOST, verifier).unwrap().with_groups(&groups, &groups).unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let hello = written(&mut client);
            let mut server = Server::accept(&hello, AES128, group);
            let mut input = server.server_hello(Tweak::ShareDamaged);
            input.extend(server.flight(
                &pki().p256,
                Flight::new(P256_SHA256),
                Tweak::None,
                Layout::One,
            ));
            let error = give(&mut client, &input).unwrap_err();
            assert_eq!(error, TLSError::BadRecordMAC, "{group:?}");
            assert_eq!(error.alert(), Some(AlertDescription::BadRecordMAC));
        }
    });
}

/// Key generation refuses an RNG below the parameter set's strength, and a group that
/// cannot be completed is not offered.
#[test]
fn an_mlkem_group_the_rng_is_too_weak_for_is_not_offered() {
    trusting(|verifier| {
        let groups =
            [SupportedGroup::MLKEM1024, SupportedGroup::MLKEM768, SupportedGroup::MLKEM512];
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_groups(&groups, &groups).unwrap();
        let cases = [
            (SecurityStrength::_256bit, vec![0x0202, 0x0201, 0x0200]),
            (SecurityStrength::_192bit, vec![0x0201, 0x0200]),
            (SecurityStrength::_128bit, vec![0x0200]),
        ];
        for (strength, offered) in cases {
            let seed: [u8; 251] = core::array::from_fn(|i| i as u8);
            let mut rng = FixedSeedRNG::new(seed);
            rng.set_security_strength(strength);
            let mut buffers = Buffers::new();
            let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng).unwrap();
            let first = written(&mut client);
            let hello = hello_of(&first);
            let listed: Vec<_> =
                hello.extensions.supported_groups().unwrap().iter().map(|group| group.0).collect();
            assert_eq!(listed, offered, "{strength:?}");
            let shared: Vec<_> = share_groups(&hello).iter().map(|group| group.0).collect();
            assert_eq!(shared, offered, "{strength:?}");
        }
        let seed: [u8; 251] = core::array::from_fn(|i| i as u8);
        let mut rng = FixedSeedRNG::new(seed);
        rng.set_security_strength(SecurityStrength::_112bit);
        let mut buffers = Buffers::new();
        let result = ClientConnection::new(&config, buffers.lend(), &mut rng);
        assert!(same(result.unwrap_err(), TLSError::KeyExchange("")));
    });
}

/*** What EncryptedExtensions settles ***/

#[test]
fn the_servers_protocol_and_name_acknowledgement_are_taken() {
    trusting(|verifier| {
        let protocols: [&[u8]; 2] = [b"h2", b"http/1.1"];
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_alpn_protocols(&protocols).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        assert_eq!(client.alpn_protocol(), None);
        let flight = Flight {
            protocol: Some(b"http/1.1"),
            acknowledge_name: true,
            ..Flight::new(P256_SHA256)
        };
        establish(&mut client, AES128, SupportedGroup::X25519, &pki().p256, flight);
        assert_eq!(client.alpn_protocol(), Some(&b"http/1.1"[..]));

        // A protocol that was not among those offered.
        let flight = Flight { protocol: Some(b"spdy/3"), ..Flight::new(P256_SHA256) };
        let error = refused_with(&config, AES128, &pki().p256, flight, Tweak::None);
        assert!(same(error, TLSError::IllegalParameter("")));
    });
}

#[test]
fn records_are_no_longer_than_the_servers_record_size_limit() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let flight = Flight { record_size_limit: Some(64), ..Flight::new(P256_SHA256) };
        let mut server =
            establish(&mut client, AES256, SupportedGroup::X25519, &pki().p256, flight);
        let data: Vec<u8> = (0..200u8).collect();
        assert_eq!(client.send(&data), Ok(200));
        let out = written(&mut client);
        let (mut rest, mut received, mut lens) = (&out[..], Vec::new(), Vec::new());
        while !rest.is_empty() {
            let (record, after) = split_record(rest);
            let (content_type, content) = server.open(record).unwrap();
            assert_eq!(content_type, ContentType::ApplicationData);
            lens.push(content.len());
            received.extend(content);
            rest = after;
        }
        // The limit counts the content type: 63 octets of content a record.
        assert_eq!(lens, [63, 63, 63, 11]);
        assert_eq!(received, data);
    });
}

#[test]
fn a_record_over_the_limit_the_client_gave_is_a_record_overflow() {
    trusting(|verifier| {
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_record_size_limit(Some(100)).unwrap();
        for (len, padding, ok) in [(99, 0, true), (90, 9, true), (100, 0, false), (90, 10, false)] {
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            // The limit is negotiated by the server's sending its own.
            let flight = Flight { record_size_limit: Some(16385), ..Flight::new(P256_SHA256) };
            let mut server =
                establish(&mut client, AES128, SupportedGroup::X25519, &pki().p256, flight);
            let record = server.seal_padded(ContentType::ApplicationData, &vec![7; len], padding);
            match give(&mut client, &record) {
                Ok(seen) => assert!(ok && seen.data == vec![7; len]),
                Err(error) => {
                    assert!(!ok);
                    assert_eq!(error, TLSError::RecordOverflow);
                    assert_dead(&mut client, &mut server, true, error);
                }
            }
        }
        // A record the incoming buffer cannot hold is refused at its header.
        let mut buffers = Buffers { incoming: vec![0; 2000], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        let mut server = establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &pki().p256,
            Flight::new(P256_SHA256),
        );
        let error = give(&mut client, &[23, 3, 3, 0x07, 0xcc]).unwrap_err();
        assert_eq!(error, TLSError::RecordOverflow);
        assert_dead(&mut client, &mut server, true, error);

        // A server that sent no limit of its own was not told the client's.
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let mut server = establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &pki().p256,
            Flight::new(P256_SHA256),
        );
        let record = server.seal(ContentType::ApplicationData, &[7; 500]);
        assert_eq!(give(&mut client, &record).unwrap().data, [7; 500]);
    });
}

/*** HelloRetryRequest ***/

/// The body of the ClientHello in a record in the clear.
fn hello_of(record: &[u8]) -> ClientHello<'_> {
    let (content_type, hello) = record::read_plaintext(record).unwrap();
    assert_eq!(content_type, ContentType::Handshake);
    ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap()
}

fn share_groups(hello: &ClientHello<'_>) -> Vec<NamedGroup> {
    hello.extensions.key_shares().unwrap().iter().map(|share| share.group).collect()
}

/// The extensions of a HelloRetryRequest that asks for `group` and sends `cookie`.
fn retry_extensions(
    group: Option<NamedGroup>,
    cookie: Option<&[u8]>,
) -> impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError> {
    move |e| {
        if let Some(group) = group {
            e.selected_group(group)?;
        }
        if let Some(cookie) = cookie {
            e.cookie(cookie)?;
        }
        e.selected_version(ProtocolVersion::TLS_1_3)
    }
}

/// Sections 4.2.2, 4.2.4 and 4.3.8, and Appendix E.4: a HelloRetryRequest for each group
/// no share was sent for is answered with the first ClientHello again, its key shares
/// replaced by one for the group and the cookie added, after a change_cipher_spec in the
/// compatibility mode; and the handshake over the two is one the server's keys agree with.
#[test]
fn a_hello_retry_request_is_answered_with_a_second_client_hello() {
    trusting(|verifier| {
        let cookie = [0xC0u8; 300];
        let cases = [
            (AES128, SupportedGroup::Secp256r1, None, false),
            (AES256, SupportedGroup::Secp384r1, Some(&cookie[..]), true),
            (CHACHA, SupportedGroup::X25519MLKEM768, Some(&cookie[..1]), false),
            (AES256, SupportedGroup::X25519, None, true),
        ];
        for (suite, group, cookie, compatibility) in cases {
            let sent = if group == SupportedGroup::Secp256r1 {
                [SupportedGroup::X25519MLKEM768, SupportedGroup::X25519]
            } else {
                [SupportedGroup::Secp256r1, SupportedGroup::Secp256r1]
            };
            let sent = if sent[0] == sent[1] { &sent[..1] } else { &sent[..] };
            let config = ClientConfig::new(HOST, verifier)
                .unwrap()
                .with_groups(&SupportedGroup::ALL, sent)
                .unwrap()
                .with_alpn_protocols(&[b"h2"])
                .unwrap()
                .with_compatibility_mode(compatibility);
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let first = written(&mut client);
            let (request, transcript) = hello_retry_request(
                &first,
                suite,
                retry_extensions(Some(group.named_group()), cookie),
            );
            let seen = give(&mut client, &request).unwrap();
            assert_eq!(seen.statuses, [Status::Progressed]);
            assert!(client.is_handshaking());

            let second = match seen.written.strip_prefix(&[0x14, 3, 3, 0, 1, 1]) {
                Some(rest) => {
                    assert!(compatibility, "a change_cipher_spec out of the mode");
                    rest
                }
                None => {
                    assert!(!compatibility, "no change_cipher_spec in the mode");
                    &seen.written[..]
                }
            };
            // "legacy_record_version: MUST be set to 0x0303 for all records generated by
            // a TLS 1.3 implementation other than an initial ClientHello" (Section 5.1).
            assert_eq!((first[1], first[2]), (3, 1));
            assert_eq!((second[1], second[2]), (3, 3));
            let (one, two) = (hello_of(&first), hello_of(second));
            assert_eq!(one.random, two.random);
            assert_eq!(one.legacy_session_id, two.legacy_session_id);
            assert_eq!(one.legacy_session_id.len(), if compatibility { 32 } else { 0 });
            assert_eq!(one.cipher_suites, two.cipher_suites);
            assert_eq!(share_groups(&two), [group.named_group()]);
            assert_eq!(two.extensions.cookie(), cookie);
            assert_eq!(one.extensions.cookie(), None);
            let rest = |hello: &ClientHello<'_>| {
                hello
                    .extensions
                    .iter()
                    .filter(|e| {
                        ![ExtensionType::KEY_SHARE, ExtensionType::COOKIE]
                            .contains(&e.extension_type)
                    })
                    .map(|e| (e.extension_type, e.data.to_vec()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(rest(&one), rest(&two));

            let mut server = Server::accept_second(transcript, second, suite, group);
            let mut input = server.server_hello(Tweak::None);
            input.extend(server.flight(
                &pki().p256,
                Flight::new(P256_SHA256),
                Tweak::None,
                Layout::One,
            ));
            let seen = give(&mut client, &input).unwrap();
            assert_eq!(seen.statuses, [Status::Progressed, Status::Established]);
            server.read_client_finished(&seen.written);
            assert_eq!((client.cipher_suite(), client.group()), (Some(suite), Some(group)));
            assert_eq!(client.send(b"after a retry"), Ok(13));
            let (_, content) = server.open(&written(&mut client)).unwrap();
            assert_eq!(content, b"after a retry");
            let record = server.seal(ContentType::ApplicationData, b"and back");
            assert_eq!(give(&mut client, &record).unwrap().data, b"and back");
        }
    });
}

/// A HelloRetryRequest with a cookie and no group changes the ClientHello by the cookie
/// alone: the key shares are the ones first sent, octet for octet.
#[test]
fn a_hello_retry_request_with_only_a_cookie_keeps_the_key_shares() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap().with_compatibility_mode(false);
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let (request, transcript) =
            hello_retry_request(&first, AES128, retry_extensions(None, Some(b"only this")));
        let second = give(&mut client, &request).unwrap().written;
        let (one, two) = (hello_of(&first), hello_of(&second));
        assert_eq!(one.extensions.key_shares(), two.extensions.key_shares());
        assert_eq!(two.extensions.cookie(), Some(&b"only this"[..]));
        let mut server = Server::accept_second(transcript, &second, AES128, SupportedGroup::X25519);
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
    });
}

/// The client's end after a HelloRetryRequest of `extensions` under `suite`, in answer to
/// the defaults' ClientHello, with the checks of [`assert_dead`].
fn retry_refused(
    suite: CipherSuite,
    extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
    spoil: impl FnOnce(&mut Vec<u8>),
) -> TLSError {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_compatibility_mode(false)
            .with_cipher_suites(&[AES128, CHACHA])
            .unwrap()
            .with_groups(
                &[SupportedGroup::X25519, SupportedGroup::Secp256r1],
                &[SupportedGroup::X25519],
            )
            .unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let mut server = Server::accept(&first, AES128, SupportedGroup::X25519);
        let (mut request, _) = hello_retry_request(&first, suite, extensions);
        spoil(&mut request);
        let error = give(&mut client, &request).expect_err("the server was not refused");
        assert_dead(&mut client, &mut server, false, error);
        error
    })
}

/// What Sections 4.2.4 and 4.3.8 have a client refuse in a HelloRetryRequest, each with
/// the alert the text gives.
#[test]
fn a_hello_retry_request_that_breaks_a_rule_is_refused_with_the_rules_alert() {
    let p256 = Some(NamedGroup::SECP256R1);
    let illegal = AlertDescription::IllegalParameter;
    let keep = |_: &mut Vec<u8>| {};
    // "(1) the selected_group field corresponds to a group which was provided in the
    // "supported_groups" extension in the original ClientHello": one of this crate's that
    // was not offered, and one that is nobody's.
    for group in [NamedGroup::SECP384R1, NamedGroup(0x0fff)] {
        let error = retry_refused(AES128, retry_extensions(Some(group), None), keep);
        assert_eq!(error.alert(), Some(illegal), "{group:?}");
    }
    // "(2) the selected_group field does not correspond to a group which was provided in
    // the "key_share" extension in the original ClientHello."
    let error = retry_refused(AES128, retry_extensions(Some(NamedGroup::X25519), None), keep);
    assert_eq!(error.alert(), Some(illegal));
    // That holds with a cookie, which alone would have been a change.
    let error = retry_refused(AES128, retry_extensions(Some(NamedGroup::X25519), Some(b"c")), keep);
    assert_eq!(error.alert(), Some(illegal));
    // "Clients MUST abort the handshake with an "illegal_parameter" alert if the
    // HelloRetryRequest would not result in any change in the ClientHello."
    let error = retry_refused(AES128, retry_extensions(None, None), keep);
    assert!(same(error, TLSError::IllegalParameter("")));
    // "A client which receives a cipher suite that was not offered MUST abort the
    // handshake."
    let error = retry_refused(AES256, retry_extensions(p256, None), keep);
    assert_eq!(error.alert(), Some(illegal));
    // "The server's extensions MUST contain "supported_versions"", and the version is
    // TLS 1.3's.
    let error = retry_refused(AES128, |e| e.selected_group(NamedGroup::SECP256R1), keep);
    assert_eq!(error.alert(), Some(AlertDescription::MissingExtension));
    let error = retry_refused(
        AES128,
        |e| {
            e.selected_group(NamedGroup::SECP256R1)?;
            e.selected_version(ProtocolVersion::TLS_1_2)
        },
        keep,
    );
    assert_eq!(error.alert(), Some(illegal));
    // "A HelloRetryRequest MUST NOT contain any extensions that were not first offered by
    // the client in its ClientHello, with the exception of optionally the "cookie""
    // (Section 4.2.4).
    let error = retry_refused(
        AES128,
        |e| {
            e.raw(ExtensionType(0xFFF0), &[])?;
            retry_extensions(p256, None)(e)
        },
        keep,
    );
    assert_eq!(error.alert(), Some(AlertDescription::UnsupportedExtension));
    // One that has a place, and not in a HelloRetryRequest (Section 4.3).
    let error = retry_refused(
        AES128,
        |e| {
            e.raw(ExtensionType::SERVER_NAME, &[])?;
            retry_extensions(p256, None)(e)
        },
        keep,
    );
    assert_eq!(error.alert(), Some(illegal));
    // The legacy_session_id_echo and the legacy_compression_method, "as specified in
    // Section 4.2.3".
    let error = retry_refused(AES128, retry_extensions(p256, None), |request| {
        // Record header, message header, version, random, and an empty session id.
        request[5 + 4 + 2 + 32 + 1 + 2] = 1;
    });
    assert_eq!(error.alert(), Some(illegal));
    let error = retry_refused(AES128, retry_extensions(p256, None), |request| {
        // A session id of one octet where none was sent.
        let at = 5 + 4 + 2 + 32;
        request.splice(at..at + 1, [1, 7]);
        request[4] += 1;
        request[8] += 1;
    });
    assert_eq!(error.alert(), Some(illegal));
    // Nothing follows a HelloRetryRequest in its record: the buffer it is in is where
    // its answer is written.
    let error = retry_refused(AES128, retry_extensions(p256, None), |request| {
        request.extend_from_slice(&[8, 0, 0]);
        request[4] += 3;
    });
    assert_eq!(error.alert(), Some(AlertDescription::UnexpectedMessage));
}

/// "If a client receives a second HelloRetryRequest in the same connection ..., it MUST
/// abort the handshake with an "unexpected_message" alert" (Section 4.2.4); and after one,
/// "clients MUST check that the cipher suite supplied in the ServerHello is the same as
/// that in the HelloRetryRequest and otherwise abort the handshake with an
/// "illegal_parameter" alert" (Section 4.2.4), and likewise for the group (Section 4.3.8).
#[test]
fn what_follows_a_hello_retry_request_is_held_to_it() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_compatibility_mode(false)
            .with_groups(&SupportedGroup::ALL, &[SupportedGroup::X25519])
            .unwrap();
        fn retried<'c, 'b>(
            config: &'c ClientConfig<'c>,
            buffers: &'b mut Buffers,
        ) -> (ClientConnection<'c, 'b>, Vec<u8>, Vec<u8>) {
            let mut client = connect(config, buffers);
            let first = written(&mut client);
            let (request, transcript) = hello_retry_request(
                &first,
                AES128,
                retry_extensions(Some(NamedGroup::SECP256R1), None),
            );
            let second = give(&mut client, &request).unwrap().written;
            (client, transcript, second)
        }

        // A second HelloRetryRequest, for a group that would have been one to ask for.
        let mut buffers = Buffers::new();
        let (mut client, transcript, second) = retried(&config, &mut buffers);
        let (request, _) = hello_retry_request(
            &second,
            AES128,
            retry_extensions(Some(NamedGroup::SECP384R1), Some(b"again")),
        );
        let error = give(&mut client, &request).unwrap_err();
        assert!(same(error, TLSError::UnexpectedMessage("")));
        let mut server =
            Server::accept_second(transcript, &second, AES128, SupportedGroup::Secp256r1);
        assert_dead(&mut client, &mut server, false, error);

        // A ServerHello under another suite, which was offered.
        let mut buffers = Buffers::new();
        let (mut client, transcript, second) = retried(&config, &mut buffers);
        let mut server =
            Server::accept_second(transcript, &second, CHACHA, SupportedGroup::Secp256r1);
        let error = give(&mut client, &server.server_hello(Tweak::None)).unwrap_err();
        assert!(same(error, TLSError::IllegalParameter("")));
        assert_dead(&mut client, &mut server, false, error);

        // A ServerHello with a share for another group that was offered.
        let mut buffers = Buffers::new();
        let (mut client, transcript, second) = retried(&config, &mut buffers);
        let mut server =
            Server::accept_second(transcript, &second, AES128, SupportedGroup::Secp256r1);
        let hello = server.server_hello(Tweak::ShareForAnotherGroup);
        let error = give(&mut client, &hello).unwrap_err();
        assert!(same(error, TLSError::IllegalParameter("")));
        assert_dead(&mut client, &mut server, false, error);
    });
}

/// The key share a HelloRetryRequest asks for is drawn from the RNG `process` is given: a
/// group it is too weak for is not completed, and a handshake buffer that does not hold
/// the HelloRetryRequest and the ClientHello after it ends the handshake.
#[test]
fn a_second_client_hello_needs_the_rng_and_the_room() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_compatibility_mode(false)
            .with_groups(&SupportedGroup::ALL, &[SupportedGroup::X25519])
            .unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let (request, _) = hello_retry_request(
            &first,
            AES256,
            retry_extensions(Some(NamedGroup::SECP384R1), None),
        );
        let seed: [u8; 251] = core::array::from_fn(|i| i as u8);
        let mut weak = FixedSeedRNG::new(seed);
        weak.set_security_strength(SecurityStrength::_128bit);
        assert_eq!(client.read_tls(&request), request.len());
        let error = client.process(&mut weak).unwrap_err();
        assert!(same(error, TLSError::KeyExchange("")));
        assert_eq!(error.alert(), Some(AlertDescription::InternalError));
        let mut server = Server::accept(&first, AES256, SupportedGroup::X25519);
        assert_dead(&mut client, &mut server, false, error);

        let mut buffers = Buffers { handshake: vec![0; 700], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let cookie = [7u8; 400];
        let (request, _) = hello_retry_request(
            &first,
            AES256,
            retry_extensions(Some(NamedGroup::SECP384R1), Some(&cookie)),
        );
        let error = give(&mut client, &request).unwrap_err();
        assert!(same(error, TLSError::LimitExceeded("")));
        assert_dead(&mut client, &mut server, false, error);
    });
}

/// The second ClientHello goes out as there is room for it, in as many records as that
/// takes, and nothing is read until it has gone.
#[test]
fn a_second_client_hello_waits_for_room() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_compatibility_mode(false)
            .with_groups(&SupportedGroup::ALL, &[SupportedGroup::X25519])
            .unwrap();
        let mut buffers = Buffers { outgoing: vec![0; 1400], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        let first = written(&mut client);
        let hybrid = SupportedGroup::X25519MLKEM768;
        let (request, transcript) = hello_retry_request(
            &first,
            AES128,
            retry_extensions(Some(hybrid.named_group()), Some(&[1; 600])),
        );
        let seen = give(&mut client, &request).unwrap();
        // More than one record, which together are one ClientHello.
        let mut message = Vec::new();
        let mut records = &seen.written[..];
        let mut count = 0;
        while !records.is_empty() {
            let (record, rest) = split_record(records);
            message.extend_from_slice(record::read_plaintext(record).unwrap().1);
            records = rest;
            count += 1;
        }
        assert!(count > 1, "{count}");
        let second = plaintext(ContentType::Handshake, &message);
        assert_eq!(share_groups(&hello_of(&second)), [hybrid.named_group()]);
        let mut server = Server::accept_second(transcript, &second, AES128, hybrid);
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
    });
}

/*** What a ServerHello may not be ***/

#[test]
fn a_server_hello_that_breaks_a_rule_is_refused_with_the_rules_alert() {
    let illegal = TLSError::IllegalParameter("");
    let cases = [
        (Tweak::SessionIdEcho, illegal, AlertDescription::IllegalParameter),
        (Tweak::Compression, illegal, AlertDescription::IllegalParameter),
        (Tweak::SelectsTls12, illegal, AlertDescription::IllegalParameter),
        (Tweak::Downgrade, illegal, AlertDescription::IllegalParameter),
        (
            Tweak::NoSupportedVersions,
            TLSError::ProtocolVersion(""),
            AlertDescription::ProtocolVersion,
        ),
        // RFC 9846 Section 4.2.3, with everything else as it should be: 0x0300, 0x0302
        // and 0x0304 in place of 0x0303.
        (
            Tweak::LegacyVersion(0x0300),
            TLSError::ProtocolVersion(""),
            AlertDescription::ProtocolVersion,
        ),
        (
            Tweak::LegacyVersion(0x0302),
            TLSError::ProtocolVersion(""),
            AlertDescription::ProtocolVersion,
        ),
        (
            Tweak::LegacyVersion(0x0304),
            TLSError::ProtocolVersion(""),
            AlertDescription::ProtocolVersion,
        ),
        (Tweak::NoKeyShare, TLSError::MissingExtension(""), AlertDescription::MissingExtension),
        (Tweak::ShareForAnotherGroup, illegal, AlertDescription::IllegalParameter),
        (Tweak::ShareOfWrongLength, illegal, AlertDescription::IllegalParameter),
        (
            Tweak::UnaskedServerHelloExtension,
            TLSError::UnsupportedExtension(""),
            AlertDescription::UnsupportedExtension,
        ),
        (
            Tweak::ServerHelloSharesRecord,
            TLSError::UnexpectedMessage(""),
            AlertDescription::UnexpectedMessage,
        ),
    ];
    for (tweak, kind, alert) in cases {
        let error = refused(tweak);
        assert!(same(error, kind), "{tweak:?}: {error:?}");
        assert_eq!(error.alert(), Some(alert), "{tweak:?}");
    }
}

#[test]
fn a_cipher_suite_that_was_not_offered_is_an_illegal_parameter() {
    trusting(|verifier| {
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_cipher_suites(&[AES128]).unwrap();
        for suite in [CHACHA, AES256] {
            let error =
                refused_with(&config, suite, &pki().p256, Flight::new(P256_SHA256), Tweak::None);
            assert!(same(error, TLSError::IllegalParameter("")));
        }
    });
}

/*** What the rest of the server's flight may not be ***/

#[test]
fn a_flight_that_breaks_a_rule_is_refused_with_the_rules_alert() {
    let illegal = (TLSError::IllegalParameter(""), AlertDescription::IllegalParameter);
    let unexpected = (TLSError::UnexpectedMessage(""), AlertDescription::UnexpectedMessage);
    let unsupported = (TLSError::UnsupportedExtension(""), AlertDescription::UnsupportedExtension);
    let cases = [
        (Tweak::UnaskedProtocol, unsupported),
        (Tweak::RecordSizeLimit(63), illegal),
        (Tweak::RecordSizeLimit(16386), illegal),
        (Tweak::CertificateContext, illegal),
        (Tweak::NoCertificates, (TLSError::Decode(""), AlertDescription::DecodeError)),
        (Tweak::CertificateEntryExtension, unsupported),
        // RSASSA-PKCS1-v1_5 is offered, for certificates.
        (Tweak::SchemeLabel(SignatureScheme::RSA_PKCS1_SHA256), illegal),
        // Ed448 is not offered.
        (Tweak::SchemeLabel(SignatureScheme::ED448), illegal),
        // A P-256 key under the scheme of P-384, and under Ed25519.
        (Tweak::SchemeLabel(SignatureScheme::ECDSA_SECP384R1_SHA384), illegal),
        (Tweak::SchemeLabel(SignatureScheme::ED25519), illegal),
        (Tweak::SchemeLabel(SignatureScheme::RSA_PSS_RSAE_SHA256), illegal),
        (
            Tweak::SignsAnotherTranscript,
            (TLSError::SignatureMismatch, AlertDescription::DecryptError),
        ),
        (Tweak::SignsAsClient, (TLSError::SignatureMismatch, AlertDescription::DecryptError)),
        (Tweak::FinishedWrong, (TLSError::FinishedMismatch, AlertDescription::DecryptError)),
        (Tweak::FinishedShort, (TLSError::Decode(""), AlertDescription::DecodeError)),
        (Tweak::FinishedSharesRecord, unexpected),
        (Tweak::NoEncryptedExtensions, unexpected),
        (Tweak::TwoEncryptedExtensions, unexpected),
        // A NewSessionTicket is passed over once the handshake is done, and not before.
        (Tweak::TicketInFlight, unexpected),
        (Tweak::NoAuthentication, unexpected),
        (Tweak::TwoRequests, unexpected),
        (Tweak::TwoCertificates, unexpected),
        (Tweak::NoCertificateVerify, unexpected),
        (Tweak::RequestAfterCertificate, unexpected),
        (Tweak::RequestWithContext, illegal),
    ];
    for (tweak, (kind, alert)) in cases {
        let error = refused(tweak);
        assert!(same(error, kind), "{tweak:?}: {error:?}");
        assert_eq!(error.alert(), Some(alert), "{tweak:?}");
    }
}

/// `certificate` with the first `critical TRUE` of an extension in the octet 01: BER, which
/// is not read as DER.
fn with_critical_01(certificate: &[u8]) -> Vec<u8> {
    let at = certificate.windows(3).position(|w| w == [0x01, 0x01, 0xFF]).unwrap();
    let mut changed = certificate.to_vec();
    changed[at + 2] = 0x01;
    assert!(X509Certificate::from_der(&changed).is_err());
    X509Certificate::from_ber(&changed, &mut []).unwrap();
    changed
}

/// An entry after the first that is not a DER certificate is passed over as an extraneous
/// one is: before the CA or after it, the server is authenticated, and where it was the
/// CA, there is no path, as if it had not been sent. It is one of the entries looked at.
/// The first, the server's own, is refused.
#[test]
fn an_extra_entry_that_is_not_a_der_certificate_is_passed_over() {
    let pki = pki();
    let (leaf, ca) = (pki.p256.chain[0].clone(), pki.ca.clone());
    let not_der = with_critical_01(&pki.other_root);
    let garbage = vec![0x30, 0x03, 1, 1, 0];
    let not_one = TLSError::BadCertificate("not a DER certificate");
    let mut cases = Vec::new();
    for bad in [&not_der, &garbage] {
        cases.push((vec![leaf.clone(), bad.clone(), ca.clone()], Ok(())));
        cases.push((vec![leaf.clone(), ca.clone(), bad.clone()], Ok(())));
        cases.push((vec![leaf.clone(), bad.clone()], Err(TLSError::UnknownCA)));
        // As many as leave the CA among those looked at, and one more.
        let mut most = vec![leaf.clone()];
        most.resize(MAX_CERTIFICATES - 1, bad.clone());
        let mut past = most.clone();
        most.push(ca.clone());
        cases.push((most, Ok(())));
        past.extend([bad.clone(), ca.clone()]);
        cases.push((past, Err(TLSError::UnknownCA)));
        cases.push((vec![bad.clone(), ca.clone()], Err(not_one)));
    }
    // The CA itself, in an encoding that is not DER, is no candidate.
    cases.push((vec![leaf.clone(), with_critical_01(&ca)], Err(TLSError::UnknownCA)));
    cases.push((vec![with_critical_01(&leaf), ca.clone()], Err(not_one)));
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        for (chain, expected) in cases {
            let entries = chain.len();
            let credential = Credential { chain, key: LeafKey::P256(p256_key(&pki.p256)) };
            match expected {
                Ok(()) => {
                    let mut buffers = Buffers::new();
                    let mut client = connect(&config, &mut buffers);
                    let flight = Flight::new(P256_SHA256);
                    establish(&mut client, AES128, SupportedGroup::X25519, &credential, flight);
                }
                Err(expected) => {
                    let flight = Flight::new(P256_SHA256);
                    let error = refused_with(&config, AES128, &credential, flight, Tweak::None);
                    assert_eq!(error, expected, "{entries} entries");
                }
            }
        }
    });
}

/// The key of a P-256 credential.
fn p256_key(credential: &Credential) -> ECDSAPrivateKey<P256, SHA256> {
    let LeafKey::P256(key) = &credential.key else { panic!("not a P-256 credential") };
    key.clone()
}

#[test]
fn certificates_that_are_not_acceptable_are_refused_with_a_certificate_alert() {
    let pki = pki();
    let leaf = |profile: Profile| pki.leaf(profile);
    let missing_ca = Credential { chain: vec![pki.p256.chain[0].clone()], key: pki.leaf(LEAF).key };
    let garbage = Credential { chain: vec![vec![0x30, 0x03, 1, 1, 0]], key: pki.leaf(LEAF).key };
    let cases = [
        (leaf(Profile { years: (2026, 2029), ..LEAF }), AlertDescription::CertificateExpired),
        (leaf(Profile { years: (2031, 2036), ..LEAF }), AlertDescription::CertificateExpired),
        (leaf(Profile { name: "other.test", ..LEAF }), AlertDescription::BadCertificate),
        (
            leaf(Profile { key_usage: KeyUsage::keyAgreement, ..LEAF }),
            AlertDescription::UnsupportedCertificate,
        ),
        (
            leaf(Profile { client_auth_only: true, ..LEAF }),
            AlertDescription::UnsupportedCertificate,
        ),
        // A key usage that does not decode is not one that leaves signing out.
        (leaf(Profile { key_usage_undecodable: true, ..LEAF }), AlertDescription::BadCertificate),
        // Nor is a purpose that does not decode one that is not this authentication's.
        (
            leaf(Profile { extended_key_usage_undecodable: true, ..LEAF }),
            AlertDescription::BadCertificate,
        ),
        (missing_ca, AlertDescription::UnknownCA),
        (garbage, AlertDescription::BadCertificate),
    ];
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        for (credential, alert) in &cases {
            let error =
                refused_with(&config, AES128, credential, Flight::new(P256_SHA256), Tweak::None);
            assert_eq!(error.alert(), Some(*alert), "{error:?}");
        }
        // A path to a root that is not a trust anchor.
        let error =
            refused_with(&config, AES128, &pki.stranger, Flight::new(P256_SHA256), Tweak::None);
        assert_eq!(error, TLSError::UnknownCA);

        // No key usage extension at all allows every use.
        let credential = leaf(Profile { key_usage: 0, ..LEAF });
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &credential,
            Flight::new(P256_SHA256),
        );

        // The certificates may come in any order after the first, with others among them.
        let credential = Credential {
            chain: vec![pki.p256.chain[0].clone(), pki.other_root.clone(), pki.ca.clone()],
            key: pki.leaf(LEAF).key,
        };
        let error =
            refused_with(&config, AES128, &credential, Flight::new(P256_SHA256), Tweak::None);
        // (The key is not the certificate's, so it ends at the signature: the path built.)
        assert_eq!(error, TLSError::SignatureMismatch);
    });
    // The time is the clock's when the certificates come, not when the verifier was made:
    // the one verifier refuses before their validity, accepts within it, and refuses
    // after it.
    let year = std::sync::atomic::AtomicU16::new(2020);
    let clock = || {
        let year = year.load(std::sync::atomic::Ordering::Relaxed);
        bouncycastle_pkix::x509::Time::new(year, 6, 1, 0, 0, 0).unwrap()
    };
    let root = X509Certificate::from_der(&pki.root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let verifier = PKIXServerVerifier::new(&anchors, &clock);
    let config = ClientConfig::new(HOST, &verifier).unwrap();
    let attempt = || {
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let mut server = Server::accept(&written(&mut client), AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        input.extend(server.flight(&pki.p256, Flight::new(P256_SHA256), Tweak::None, Layout::One));
        give(&mut client, &input).map(drop)
    };
    assert_eq!(attempt(), Err(TLSError::CertificateExpired));
    year.store(2030, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(attempt(), Ok(()));
    year.store(2037, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(attempt(), Err(TLSError::CertificateExpired));
}

#[test]
fn a_verifier_given_crls_refuses_a_revoked_or_unsettled_path() {
    let pki = pki();
    let root = X509Certificate::from_der(&pki.root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let year = std::sync::atomic::AtomicU16::new(2030);
    let clock = || {
        let year = year.load(std::sync::atomic::Ordering::Relaxed);
        bouncycastle_pkix::x509::Time::new(year, 6, 1, 0, 0, 0).unwrap()
    };
    let attempt = |crls: &[Vec<u8>]| {
        let crls: Vec<_> = crls.iter().map(|crl| CertificateList::from_der(crl).unwrap()).collect();
        let verifier = PKIXServerVerifier::new(&anchors, &clock).with_crls(&crls);
        let config = ClientConfig::new(HOST, &verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let mut server = Server::accept(&written(&mut client), AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        input.extend(server.flight(&pki.p256, Flight::new(P256_SHA256), Tweak::None, Layout::One));
        give(&mut client, &input).map(drop)
    };
    // The root's CRL settles the CA and the CA's the server: neither lists it.
    assert_eq!(attempt(&pki.crls(false, false)), Ok(()));
    // The server's certificate revoked, and the CA's.
    assert_eq!(attempt(&pki.crls(false, true)), Err(TLSError::CertificateRevoked));
    assert_eq!(attempt(&pki.crls(true, false)), Err(TLSError::CertificateRevoked));
    // A certificate no CRL given settles: with the root's alone, the CA's alone, and none.
    let [of_root, of_ca] = pki.crls(false, false);
    for crls in [vec![of_root], vec![of_ca], vec![]] {
        let error = attempt(&crls).unwrap_err();
        assert!(matches!(error, TLSError::CertificateUnknown(_)), "{error:?}");
        assert_eq!(error.alert(), Some(AlertDescription::CertificateUnknown));
    }
    // CRLs past their `nextUpdate` settle nothing, of certificates still within their dates.
    year.store(2032, std::sync::atomic::Ordering::Relaxed);
    let error = attempt(&pki.crls(false, false)).unwrap_err();
    assert!(matches!(error, TLSError::CertificateUnknown(_)), "{error:?}");
}

#[test]
fn a_verifier_uses_a_crl_within_its_greatest_age() {
    let pki = pki();
    let root = X509Certificate::from_der(&pki.root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let attempt = |crls: &[Vec<u8>], max_crl_age: Option<Duration>| {
        let crls: Vec<_> = crls.iter().map(|crl| CertificateList::from_der(crl).unwrap()).collect();
        let verifier =
            PKIXServerVerifier::new(&anchors, &now).with_crls(&crls).with_max_crl_age(max_crl_age);
        let config = ClientConfig::new(HOST, &verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let mut server = Server::accept(&written(&mut client), AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        input.extend(server.flight(&pki.p256, Flight::new(P256_SHA256), Tweak::None, Layout::One));
        give(&mut client, &input).map(drop)
    };
    let unknown = |result: Result<(), TLSError>| {
        let error = result.unwrap_err();
        assert!(matches!(error, TLSError::CertificateUnknown(_)), "{error:?}");
        assert_eq!(error.alert(), Some(AlertDescription::CertificateUnknown));
    };
    // CRLs with no `nextUpdate` settle nothing without a greatest age, and are used
    // under one.
    let open_ended = pki.crls_without_next_update(false, false);
    unknown(attempt(&open_ended, None));
    assert_eq!(attempt(&open_ended, Some(CRL_AGE)), Ok(()));
    // CRLs within their `nextUpdate` are used at the greatest age and not a second past it.
    let dated = pki.crls(false, false);
    assert_eq!(attempt(&dated, Some(CRL_AGE)), Ok(()));
    unknown(attempt(&dated, Some(CRL_AGE - Duration::from_secs(1))));
    // A revocation is one under a greatest age too.
    let revoked = Err(TLSError::CertificateRevoked);
    assert_eq!(attempt(&pki.crls(false, true), Some(CRL_AGE)), revoked);
    assert_eq!(attempt(&pki.crls_without_next_update(false, true), Some(CRL_AGE)), revoked);
}

/// A verifier that accepts whatever it is shown.
struct AcceptAll;

/// Every scheme of RFC 9846 Section 4.3.3, the SHA-1 ones last.
const EVERY_SCHEME: [SignatureScheme; 16] = [
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ECDSA_SECP521R1_SHA512,
    SignatureScheme::ED25519,
    SignatureScheme::ED448,
    SignatureScheme::RSA_PSS_RSAE_SHA256,
    SignatureScheme::RSA_PSS_RSAE_SHA384,
    SignatureScheme::RSA_PSS_RSAE_SHA512,
    SignatureScheme::RSA_PSS_PSS_SHA256,
    SignatureScheme::RSA_PSS_PSS_SHA384,
    SignatureScheme::RSA_PSS_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA1,
    SignatureScheme::ECDSA_SHA1,
];

impl ServerCertificateVerifier for AcceptAll {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &EVERY_SCHEME
    }

    fn verify_certificates(&self, _: &Certificate<'_>, _: &ServerName<'_>) -> Result<(), TLSError> {
        Ok(())
    }

    fn verify_signature(
        &self,
        _: &[u8],
        _: SignatureScheme,
        _: &[u8],
        _: &[u8],
    ) -> Result<(), TLSError> {
        Ok(())
    }
}

#[test]
fn the_clients_own_checks_do_not_rest_on_the_verifier() {
    let config = ClientConfig::new(HOST, &AcceptAll).unwrap();
    let run = |tweak| refused_with(&config, AES128, &pki().p256, Flight::new(P256_SHA256), tweak);
    assert!(same(run(Tweak::NoCertificates), TLSError::Decode("")));
    assert_eq!(run(Tweak::FinishedWrong), TLSError::FinishedMismatch);
    // A Finished with no Certificate and no CertificateVerify before it, rightly keyed.
    assert!(same(run(Tweak::NoAuthentication), TLSError::UnexpectedMessage("")));
    assert!(same(run(Tweak::NoCertificateVerify), TLSError::UnexpectedMessage("")));
    // And such a verifier is all a connection needs.
    let mut buffers = Buffers::new();
    let mut client = connect(&config, &mut buffers);
    establish(
        &mut client,
        AES128,
        SupportedGroup::X25519,
        &pki().stranger,
        Flight::new(P256_SHA256),
    );
}

/// Every scheme is offered and the verifier accepts every signature: what is refused is
/// refused by the client.
#[test]
fn a_certificate_verify_scheme_is_the_clients_to_refuse() {
    let pki = pki();
    let config = ClientConfig::new(HOST, &AcceptAll).unwrap();
    let illegal = |credential: &Credential, label: SignatureScheme| {
        let tweak = Tweak::SchemeLabel(label);
        let error = refused_with(&config, AES128, credential, Flight::new(P256_SHA256), tweak);
        assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter), "{label:?}");
    };
    // The RSASSA-PKCS1-v1_5 schemes "are not defined for use in signed TLS handshake
    // messages" (Section 4.3.3), and "The SHA-1 algorithm MUST NOT be used in any
    // signatures of CertificateVerify messages" (Section 4.5.2).
    for label in [
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PKCS1_SHA1,
    ] {
        illegal(&pki.rsa, label);
    }
    illegal(&pki.p256, SignatureScheme::ECDSA_SHA1);
    // A scheme that is not the key's: another curve, another algorithm, and for an RSA
    // key under the rsaEncryption OID the schemes of one under the RSASSA-PSS OID.
    for label in [
        SignatureScheme::ECDSA_SECP384R1_SHA384,
        SignatureScheme::ECDSA_SECP521R1_SHA512,
        SignatureScheme::ED25519,
        SignatureScheme::ED448,
        SignatureScheme::RSA_PSS_RSAE_SHA256,
        SignatureScheme::RSA_PSS_PSS_SHA256,
    ] {
        illegal(&pki.p256, label);
    }
    illegal(&pki.p384, P256_SHA256);
    illegal(&pki.ed25519, SignatureScheme::ED448);
    for label in [
        P256_SHA256,
        SignatureScheme::ED25519,
        SignatureScheme::RSA_PSS_PSS_SHA256,
        SignatureScheme::RSA_PSS_PSS_SHA384,
        SignatureScheme::RSA_PSS_PSS_SHA512,
    ] {
        illegal(&pki.rsa, label);
    }
    // The schemes that are the keys' reach the verifier.
    for (credential, scheme) in [
        (&pki.p256, P256_SHA256),
        (&pki.p384, SignatureScheme::ECDSA_SECP384R1_SHA384),
        (&pki.ed25519, SignatureScheme::ED25519),
        (&pki.rsa, SignatureScheme::RSA_PSS_RSAE_SHA512),
    ] {
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        establish(&mut client, AES128, SupportedGroup::X25519, credential, Flight::new(scheme));
    }
}

/// A verifier whose schemes are not a list to offer.
struct Offers(&'static [SignatureScheme]);

impl ServerCertificateVerifier for Offers {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        self.0
    }

    fn verify_certificates(&self, _: &Certificate<'_>, _: &ServerName<'_>) -> Result<(), TLSError> {
        Ok(())
    }

    fn verify_signature(
        &self,
        _: &[u8],
        _: SignatureScheme,
        _: &[u8],
        _: &[u8],
    ) -> Result<(), TLSError> {
        Ok(())
    }
}

#[test]
fn a_verifiers_schemes_are_checked_as_a_callers_are() {
    let sha1_first: &[SignatureScheme] = &[SignatureScheme::ECDSA_SHA1, P256_SHA256];
    let lists: [&'static [SignatureScheme]; 5] = [
        &[],
        &[P256_SHA256, P256_SHA256],
        &[P256_SHA256, SignatureScheme(0x0101)],
        &[SignatureScheme::RSA_PKCS1_SHA256, SignatureScheme::RSA_PKCS1_SHA1],
        // "Clients offering these values MUST list them as the lowest priority".
        sha1_first,
    ];
    for list in lists {
        let error = ClientConfig::new(HOST, &Offers(list)).unwrap_err();
        assert!(same(error, TLSError::InvalidInput("")), "{list:?}");
    }
    let config = ClientConfig::new(HOST, &AcceptAll).unwrap();
    assert!(same(
        config.with_signature_schemes(sha1_first).unwrap_err(),
        TLSError::InvalidInput("")
    ));
    let last: &[SignatureScheme] =
        &[P256_SHA256, SignatureScheme::RSA_PKCS1_SHA1, SignatureScheme::ECDSA_SHA1];
    let config = ClientConfig::new(HOST, &AcceptAll).unwrap().with_signature_schemes(last).unwrap();
    let mut buffers = Buffers::new();
    let mut client = connect(&config, &mut buffers);
    let first = written(&mut client);
    let (_, hello) = record::read_plaintext(&first).unwrap();
    let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
    assert_eq!(hello.extensions.signature_algorithms().unwrap().iter().collect::<Vec<_>>(), last);
    // The default is the verifier's list.
    let config = ClientConfig::new(HOST, &AcceptAll).unwrap();
    let mut buffers = Buffers::new();
    let mut client = connect(&config, &mut buffers);
    let first = written(&mut client);
    let (_, hello) = record::read_plaintext(&first).unwrap();
    let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
    assert_eq!(
        hello.extensions.signature_algorithms().unwrap().iter().collect::<Vec<_>>(),
        EVERY_SCHEME
    );
}

#[test]
fn a_certificate_request_is_answered_with_no_certificates() {
    trusting(|verifier| {
        for suite in [AES128, AES256] {
            let config = ClientConfig::new(HOST, verifier).unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let flight = Flight { request_certificate: true, ..Flight::new(P256_SHA256) };
            // The server checks the empty Certificate and the Finished over it.
            let mut server =
                establish(&mut client, suite, SupportedGroup::X25519, &pki().p256, flight);
            assert_eq!(client.send(b"after"), Ok(5));
            assert_eq!(server.open(&written(&mut client)).unwrap().1, b"after");
        }
    });
}

/*** Client authentication ***/

/// The encoding of the issuer's name in a certificate of the tests', whose names are a
/// common name and no more.
fn issuer_of(certificate: &[u8]) -> Vec<u8> {
    let at = certificate.windows(5).position(|at| at == [6, 3, 0x55, 4, 3]).unwrap();
    let start = at - 6;
    certificate[start..start + 2 + usize::from(certificate[start + 1])].to_vec()
}

#[test]
fn a_certificate_request_is_answered_with_the_credential_if_its_key_signs_a_listed_scheme() {
    use SignatureScheme as S;
    let every = [S::ED25519, S::ECDSA_SECP384R1_SHA384, P256_SHA256, S::RSA_PSS_RSAE_SHA384];
    let rsa = [S::RSA_PKCS1_SHA256, S::RSA_PSS_RSAE_SHA512, S::RSA_PSS_RSAE_SHA256];
    let cases: [(&'static Credential, &[S], Option<S>); 8] = [
        (&pki().p256, &every, Some(P256_SHA256)),
        (&pki().p384, &every, Some(S::ECDSA_SECP384R1_SHA384)),
        (&pki().ed25519, &every, Some(S::ED25519)),
        (&pki().rsa, &every, Some(S::RSA_PSS_RSAE_SHA384)),
        // The first of the server's that the key signs under, and RSASSA-PKCS1-v1_5 never
        // (Section 4.5.2).
        (&pki().rsa, &rsa, Some(S::RSA_PSS_RSAE_SHA512)),
        (&pki().rsa, &[S::RSA_PKCS1_SHA256, S::RSA_PKCS1_SHA1], None),
        // No scheme of the key's: an empty Certificate (Section 4.5.1.3).
        (&pki().p256, &[S::ED25519, S::ECDSA_SECP384R1_SHA384], None),
        (&pki().ed25519, &[P256_SHA256], None),
    ];
    trusting(|verifier| {
        for suite in [AES128, AES256] {
            for (credential, schemes, scheme) in cases {
                let held = Held::new(credential);
                let config = ClientConfig::new(HOST, verifier)
                    .unwrap()
                    .with_credential(held.credential())
                    .unwrap();
                let mut buffers = Buffers::new();
                let mut client = connect(&config, &mut buffers);
                let flight = Flight {
                    request_certificate: true,
                    request_schemes: schemes,
                    ..Flight::new(P256_SHA256)
                };
                // The server checks the Certificate, the CertificateVerify over the
                // transcript through it, and the Finished over both.
                let mut server =
                    establish(&mut client, suite, SupportedGroup::X25519, &pki().p256, flight);
                let expected = scheme.map(|scheme| (credential.chain.clone(), scheme));
                assert_eq!(server.client, expected, "{schemes:?}");
                assert_eq!(held.key.signed.get(), usize::from(scheme.is_some()));
                assert_eq!(client.own_signature_scheme(), scheme);
                assert_eq!(client.send(b"after"), Ok(5));
                assert_eq!(server.open(&written(&mut client)).unwrap().1, b"after");
            }
        }
        // A server that does not ask is shown nothing, and nothing is signed.
        let held = Held::new(&pki().p256);
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_credential(held.credential()).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let flight = Flight::new(P256_SHA256);
        let server = establish(&mut client, AES128, SupportedGroup::X25519, &pki().p256, flight);
        assert_eq!((server.client, held.key.signed.get()), (None, 0));
    });
}

/// The request's `certificate_authorities` do not withhold the credential, whether or
/// not they name an issuer of its chain ("SHOULD be issued by one of the listed CAs",
/// Section 4.5.1.2), and neither do `oid_filters`, whose OIDs are not recognized (Section
/// 4.3.5) or a `signature_algorithms_cert`.
#[test]
fn the_credential_is_sent_whatever_authorities_and_filters_a_request_names() {
    let p256 = &pki().p256;
    let (ca, root) = (issuer_of(&p256.chain[0]), issuer_of(&p256.chain[1]));
    let other = issuer_of(&pki().stranger.chain[0]);
    assert!(ca != root && ca != other && root != other);
    // One filter: extendedKeyUsage, with a value.
    let filters: &[u8] = &[0, 11, 3, 0x55, 0x1D, 0x25, 0, 4, 0x30, 2, 6, 0];
    let filter = [(ExtensionType::OID_FILTERS, filters)];
    let cert_schemes: &[u8] = &[0, 2, 8, 7];
    let cert_scheme = [(ExtensionType::SIGNATURE_ALGORITHMS_CERT, cert_schemes)];
    type Extra<'a> = &'a [(ExtensionType, &'a [u8])];
    let (issuer, both, neither): ([&[u8]; 1], [&[u8]; 2], [&[u8]; 1]) =
        ([&ca], [&other, &root], [&other]);
    let cases: [(Option<&[&[u8]]>, Extra<'_>); 5] = [
        (Some(&issuer), &[]),
        (Some(&both), &[]),
        (Some(&neither), &[]),
        (None, &filter),
        (None, &cert_scheme),
    ];
    trusting(|verifier| {
        for (names, extra) in cases {
            let held = Held::new(p256);
            let config = ClientConfig::new(HOST, verifier)
                .unwrap()
                .with_credential(held.credential())
                .unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let flight = Flight {
                request_certificate: true,
                request_authorities: names,
                request_extra: extra,
                ..Flight::new(P256_SHA256)
            };
            let server =
                establish(&mut client, AES128, SupportedGroup::X25519, &pki().p256, flight);
            assert_eq!(server.client, Some((p256.chain.clone(), P256_SHA256)), "{names:?}");
            assert_eq!(held.key.signed.get(), 1);
            assert_eq!(client.own_signature_scheme(), Some(P256_SHA256));
        }
    });
}

/// The scheme the credential was sent under is told once the handshake is complete, and
/// not while the client's flight is still waiting to be written.
#[test]
fn the_scheme_of_the_credential_is_not_told_before_the_handshake_is_done() {
    let p256 = &pki().p256;
    trusting(|verifier| {
        let held = Held::new(p256);
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_groups(&[SupportedGroup::X25519], &[SupportedGroup::X25519])
            .unwrap()
            .with_credential(held.credential())
            .unwrap();
        // Room for the ClientHello, and not for the client's flight at once.
        let mut buffers = Buffers { outgoing: vec![0; 400], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        let mut server = Server::accept(&written(&mut client), AES128, SupportedGroup::X25519);
        let flight = Flight { request_certificate: true, ..Flight::new(P256_SHA256) };
        let mut input = server.server_hello(Tweak::None);
        input.extend(server.flight(p256, flight, Tweak::None, Layout::One));
        assert_eq!(client.read_tls(&input), input.len());
        let mut waits = 0;
        loop {
            match client.process(&mut rng()).unwrap() {
                Status::Established => break,
                Status::WantsWrite => {
                    assert_eq!(client.own_signature_scheme(), None);
                    assert!(client.is_handshaking());
                    assert!(!written(&mut client).is_empty());
                    waits += 1;
                }
                status => assert_eq!(status, Status::Progressed),
            }
        }
        assert!(waits > 0);
        assert_eq!(client.own_signature_scheme(), Some(P256_SHA256));
    });
}

/// "If the CertificateVerify message is sent by a server, the signature algorithm MUST be
/// one offered in the client's "signature_algorithms" extension" (Section 4.5.2): a
/// scheme that is the key's, and that the verifier would take, is refused when the
/// configuration did not offer it.
#[test]
fn a_certificate_verify_under_a_scheme_that_was_not_offered_is_refused() {
    trusting(|verifier| {
        let offered = [SignatureScheme::ECDSA_SECP384R1_SHA384, SignatureScheme::ED25519];
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_signature_schemes(&offered).unwrap();
        let flight = Flight::new(P256_SHA256);
        let error = refused_with(&config, AES128, &pki().p256, flight, Tweak::None);
        assert_eq!(error, TLSError::IllegalParameter("a signature scheme that was not offered"));
        let flight = Flight::new(SignatureScheme::ECDSA_SECP384R1_SHA384);
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        establish(&mut client, AES128, SupportedGroup::X25519, &pki().p384, flight);
        assert_eq!(client.own_signature_scheme(), None);
    });
}

/// A record of application data that does not open is `bad_record_mac`, one of no
/// octets included: nothing is passed over by a client, in the handshake or after it.
#[test]
fn an_empty_record_that_does_not_open_is_a_bad_record_mac() {
    let empty = [0x17, 3, 3, 0, 0];
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let mut server = Server::accept(&written(&mut client), AES128, SupportedGroup::X25519);
        give(&mut client, &server.server_hello(Tweak::None)).unwrap();
        let error = give(&mut client, &empty).unwrap_err();
        assert_eq!(error, TLSError::BadRecordMAC);
        assert_dead(&mut client, &mut server, true, error);
    });
    established(4096, |client, server| {
        let error = give(client, &empty).unwrap_err();
        assert_eq!(error, TLSError::BadRecordMAC);
        assert_dead(client, server, true, error);
    });
}

/// A `close_notify` before the handshake is complete is its failure, in the clear or
/// under the handshake keys: it is not the end of any data, and the end of the transport
/// after it is no clean one.
#[test]
fn a_close_notify_in_the_handshake_is_a_failure() {
    let closed = TLSError::AlertReceived(AlertDescription::CloseNotify);
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        for protected in [false, true] {
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let mut server = Server::accept(&written(&mut client), AES128, SupportedGroup::X25519);
            let mut input = Vec::new();
            if protected {
                input.extend(server.server_hello(Tweak::None));
                input.extend(server.alert(AlertDescription::CloseNotify));
            } else {
                input.extend(plaintext(ContentType::Alert, &[1, 0]));
            }
            assert_eq!(give(&mut client, &input), Err(closed));
            assert!(!client.wants_write(), "no alert answers it");
            assert_eq!(client.end_of_input(), Err(closed));
            assert_eq!(client.process(&mut rng()), Err(closed));
            assert!(client.is_handshaking());
        }
    });
}

/// The flight is written in the handshake buffer and goes out as the outgoing one has
/// room, in records no longer than the server's limit, after the `change_cipher_spec` of
/// the compatibility mode.
#[test]
fn the_clients_flight_goes_out_as_the_room_and_the_servers_limit_allow() {
    trusting(|verifier| {
        for (limit, outgoing, mode) in [
            (None, 17000, false),
            (None, MIN_OUTGOING_LEN, true),
            (Some(64), 17000, true),
            (Some(64), MIN_OUTGOING_LEN, false),
            (Some(300), MIN_OUTGOING_LEN, true),
        ] {
            let held = Held::new(&pki().rsa);
            let config = ClientConfig::new(HOST, verifier)
                .unwrap()
                .with_credential(held.credential())
                .unwrap()
                .with_groups(&[SupportedGroup::X25519], &[SupportedGroup::X25519])
                .unwrap()
                .with_compatibility_mode(mode);
            let mut buffers = Buffers { outgoing: vec![0; outgoing], ..Buffers::new() };
            // No longer than the flight and the server's messages need.
            buffers.handshake.truncate(config.flight_len().max(2048));
            let mut client = connect(&config, &mut buffers);
            let hello = written(&mut client);
            let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
            let mut input = server.server_hello(Tweak::None);
            let flight = Flight {
                request_certificate: true,
                request_schemes: &[SignatureScheme::RSA_PSS_RSAE_SHA256],
                record_size_limit: limit,
                ..Flight::new(P256_SHA256)
            };
            input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
            let seen = give(&mut client, &input).unwrap();
            assert_eq!(seen.statuses.last(), Some(&Status::Established), "{limit:?} {outgoing}");
            assert_eq!(
                seen.statuses.iter().filter(|status| **status == Status::Established).count(),
                1
            );
            assert!(!client.is_handshaking());
            // The records of the flight, after the change_cipher_spec if there is one.
            let mut rest = &seen.written[if mode { 6 } else { 0 }..];
            let mut records = 0;
            while !rest.is_empty() {
                let (record, after) = split_record(rest);
                // The content, its type and the tag.
                let most = limit.map_or(1 << 14, usize::from) + 16;
                assert!(record.len() - record::HEADER_LEN <= most, "{limit:?}");
                records += 1;
                rest = after;
            }
            // One record where there is the room and no limit says otherwise.
            assert_eq!(records == 1, limit.is_none() && outgoing == 17000);
            server.read_client_finished(&seen.written);
            assert_eq!(server.client.as_ref().unwrap().0, pki().rsa.chain);
            assert_eq!(client.send(b"after"), Ok(5));
            assert_eq!(server.open(&written(&mut client)).unwrap().1, b"after");
        }
    });
}

#[test]
fn a_clients_key_that_does_not_sign_ends_the_handshake() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        held.key.broken.set(true);
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_compatibility_mode(false)
            .with_credential(held.credential())
            .unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let hello = written(&mut client);
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        let flight = Flight { request_certificate: true, ..Flight::new(P256_SHA256) };
        input.extend(server.flight(&pki().p256, flight, Tweak::None, Layout::One));
        let error = give(&mut client, &input).unwrap_err();
        assert!(same(error, TLSError::Signing("")));
        assert_eq!(error.alert(), Some(AlertDescription::InternalError));
        assert!(client.is_handshaking());
        assert_dead(&mut client, &mut server, true, error);
    });
}

#[test]
fn a_credential_is_checked_as_it_is_given() {
    trusting(|verifier| {
        let config = || ClientConfig::new(HOST, verifier).unwrap();
        let invalid = |credential: KeyCredential<'_>| {
            let result = config().with_credential(credential);
            assert!(same(result.unwrap_err(), TLSError::InvalidInput("")));
        };
        let held = Held::new(&pki().p256);
        // No certificate, one that does not decode, and one of another key's algorithm.
        invalid(KeyCredential::new(&held.key, &[]));
        invalid(KeyCredential::new(&held.key, &[0x30, 0]));
        invalid(KeyCredential::new(&held.key, &pki().ed25519.chain[0]));
        // A key on a curve no scheme of this crate's is for.
        let (p521, _) = ECDSAPrivateKey::<P521, SHA512>::generate(&mut rng()).unwrap();
        let p521 = issue("ca", &pki().ca_key, "leaf", &p521, LEAF);
        invalid(KeyCredential::new(&held.key, &p521));
        // A key whose signatures are longer than there is room kept for.
        held.key.max_signature_len.set(MAX_SIGNATURE_LEN + 1);
        invalid(held.credential());
        held.key.max_signature_len.set(MAX_SIGNATURE_LEN);

        // The flight's length: an empty Certificate and a Finished, or the chain, a
        // CertificateVerify and a Finished.
        assert_eq!(config().flight_len(), 8 + 4 + 64);
        let with = config()
            .with_credential(held.credential())
            .unwrap()
            .with_groups(&[SupportedGroup::X25519], &[SupportedGroup::X25519])
            .unwrap();
        let entries: usize = pki().p256.chain.iter().map(|der| 3 + der.len() + 2).sum();
        let flight_len = 8 + entries + (4 + 4 + MAX_SIGNATURE_LEN) + 4 + 64;
        assert_eq!(with.flight_len(), flight_len);
        // The handshake buffer holds it, or no connection is made.
        let make = |handshake: usize| {
            let (mut incoming, mut outgoing) = (vec![0u8; 17000], vec![0u8; 4096]);
            let mut handshake = vec![0u8; handshake];
            let buffers = ConnectionBuffers {
                incoming: &mut incoming,
                outgoing: &mut outgoing,
                handshake: &mut handshake,
            };
            ClientConnection::new(&with, buffers, &mut DefaultRNG::default()).map(drop)
        };
        assert_eq!(
            make(flight_len - 1),
            Err(TLSError::BufferTooShort { buffer: "handshake", required: flight_len })
        );
        assert_eq!(make(flight_len), Ok(()));
    });
}

/// Each scheme of a CertificateVerify is for the key it names and no other (Section
/// 4.3.3): an ECDSA scheme for a key on "the corresponding curve", an EdDSA scheme for a
/// key of its algorithm, and an RSASSA-PSS RSAE scheme for a key under "the rsaEncryption
/// OID".
#[test]
fn a_certificate_verify_scheme_is_for_the_key_it_names_alone() {
    use SignatureScheme as S;
    use bouncycastle_ec::ed448::Ed448PrivateKey;
    use bouncycastle_tls::verify::check_certificate_verify_scheme;
    let (p521, _) = ECDSAPrivateKey::<P521, SHA512>::generate(&mut rng()).unwrap();
    let p521 = issue("ca", &pki().ca_key, "leaf", &p521, LEAF);
    let (ed448, _) = Ed448PrivateKey::generate(&mut rng()).unwrap();
    let ed448 = issue("ca", &pki().ca_key, "leaf", &ed448, LEAF);
    let keys: [(&[u8], &[S]); 6] = [
        (&pki().p256.chain[0], &[S::ECDSA_SECP256R1_SHA256]),
        (&pki().p384.chain[0], &[S::ECDSA_SECP384R1_SHA384]),
        (&p521, &[S::ECDSA_SECP521R1_SHA512]),
        (&pki().ed25519.chain[0], &[S::ED25519]),
        (&ed448, &[S::ED448]),
        (
            &pki().rsa.chain[0],
            &[S::RSA_PSS_RSAE_SHA256, S::RSA_PSS_RSAE_SHA384, S::RSA_PSS_RSAE_SHA512],
        ),
    ];
    let not_the_keys = TLSError::IllegalParameter("the scheme is not the certificate key's");
    for (certificate, own) in keys {
        for (_, schemes) in keys {
            for scheme in schemes {
                let expected = if own.contains(scheme) { Ok(()) } else { Err(not_the_keys) };
                assert_eq!(check_certificate_verify_scheme(*scheme, certificate), expected);
            }
        }
        // An RSASSA-PSS PSS scheme is for a key under the RSASSA-PSS OID, which none is.
        let pss = S::RSA_PSS_PSS_SHA256;
        assert_eq!(check_certificate_verify_scheme(pss, certificate), Err(not_the_keys));
    }
}

/*** How the server's octets arrive ***/

#[test]
fn the_flight_is_taken_however_it_is_cut_into_records_and_reads() {
    trusting(|verifier| {
        let layouts = [
            Layout::One,
            Layout::Each,
            Layout::Fragments(1),
            Layout::Fragments(3),
            Layout::Fragments(4),
            Layout::Fragments(5),
            Layout::Fragments(100),
            Layout::Fragments(1000),
        ];
        for layout in layouts {
            for step in [1, 2, 5, 7, 1000, usize::MAX] {
                let config = ClientConfig::new(HOST, verifier).unwrap();
                let mut buffers = Buffers::new();
                let mut client = connect(&config, &mut buffers);
                let hello = written(&mut client);
                let mut server = Server::accept(&hello, CHACHA, SupportedGroup::X25519MLKEM768);
                let mut input = server.server_hello(Tweak::None);
                input.extend(server.flight(
                    &pki().rsa,
                    Flight::new(SignatureScheme::RSA_PSS_RSAE_SHA256),
                    Tweak::None,
                    layout,
                ));
                input.extend(server.seal(ContentType::ApplicationData, b"hello"));
                let seen = give_by(&mut client, &input, step).unwrap();
                assert_eq!(seen.statuses.last(), Some(&Status::Established), "{layout:?} {step}");
                assert_eq!(seen.statuses.iter().filter(|s| **s == Status::Established).count(), 1);
                assert_eq!(seen.data, b"hello");
                server.read_client_finished(&seen.written);
            }
        }
    });
}

#[test]
fn a_server_hello_may_be_cut_into_records_too() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let hello = written(&mut client);
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        let server_hello = server.server_hello(Tweak::None);
        let (_, message) = record::read_plaintext(&server_hello).unwrap();
        let mut input = Vec::new();
        for fragment in message.chunks(11) {
            input.extend(plaintext(ContentType::Handshake, fragment));
        }
        // A change_cipher_spec may follow the ServerHello (Appendix E.4).
        input.extend(plaintext(ContentType::ChangeCipherSpec, &[1]));
        input.extend(server.flight(
            &pki().p256,
            Flight::new(P256_SHA256),
            Tweak::None,
            Layout::One,
        ));
        let seen = give(&mut client, &input).unwrap();
        assert_eq!(seen.statuses.last(), Some(&Status::Established));
        server.read_client_finished(&seen.written);
    });
}

#[test]
fn messages_longer_than_the_handshake_buffer_end_the_handshake() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_groups(&[SupportedGroup::X25519], &[SupportedGroup::X25519])
            .unwrap();
        // Room for the ClientHello, and not for the Certificate and CertificateVerify.
        let mut buffers = Buffers { handshake: vec![0; 600], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        let hello = written(&mut client);
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        input.extend(server.flight(
            &pki().rsa,
            Flight::new(SignatureScheme::RSA_PSS_RSAE_SHA256),
            Tweak::None,
            Layout::Each,
        ));
        let error = give(&mut client, &input).unwrap_err();
        assert!(same(error, TLSError::LimitExceeded("")));
        assert_eq!(error.alert(), Some(AlertDescription::InternalError));
        assert_dead(&mut client, &mut server, true, error);
    });
}

#[test]
fn what_the_client_writes_can_be_taken_an_octet_at_a_time() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let mut hello = Vec::new();
        let mut one = [0u8; 1];
        assert_eq!(client.write_tls_out(&mut []), 0);
        while client.wants_write() {
            assert_eq!(client.write_tls_out(&mut one), 1);
            hello.push(one[0]);
        }
        assert_eq!(client.write_tls_out(&mut one), 0);
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        input.extend(server.flight(
            &pki().p256,
            Flight::new(P256_SHA256),
            Tweak::None,
            Layout::One,
        ));
        let seen = give(&mut client, &input).unwrap();
        server.read_client_finished(&seen.written);
    });
}

/*** The record layer of an established connection ***/

/// An established connection over AES-128-GCM and x25519, for `test`.
fn established(outgoing: usize, test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut Server)) {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_groups(&[SupportedGroup::X25519], &[SupportedGroup::X25519])
            .unwrap();
        let mut buffers = Buffers { outgoing: vec![0; outgoing], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        let mut server = establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &pki().p256,
            Flight::new(P256_SHA256),
        );
        test(&mut client, &mut server);
    });
}

/// Opens every record of `out` as application data.
fn opened(server: &mut Server, out: &[u8]) -> Vec<Vec<u8>> {
    let (mut rest, mut contents) = (out, Vec::new());
    while !rest.is_empty() {
        let (record, after) = split_record(rest);
        let (content_type, content) = server.open(record).unwrap();
        assert_eq!(content_type, ContentType::ApplicationData);
        contents.push(content);
        rest = after;
    }
    contents
}

#[test]
fn application_data_is_split_at_the_record_limit_and_at_the_room_there_is() {
    established(40000, |client, server| {
        let data: Vec<u8> = (0..40000u32).map(|i| (i % 251) as u8).collect();
        let mut sent = 0;
        let mut lens = Vec::new();
        let mut received = Vec::new();
        while sent < data.len() {
            let n = client.send(&data[sent..]).unwrap();
            assert!(n > 0);
            sent += n;
            for content in opened(server, &written(client)) {
                lens.push(content.len());
                received.extend(content);
            }
        }
        assert_eq!(received, data);
        // 2^14 octets a record, and what the 40000-octet buffer has room for after two.
        assert_eq!(lens[..2], [16384, 16384]);
        assert_eq!(lens.iter().sum::<usize>(), 40000);
    });
    established(1024, |client, server| {
        // A buffer of 1024 octets takes a record of 1002 octets of content, and with that
        // waiting takes nothing: the caller writes and gives the rest again.
        let data = [3u8; 3000];
        assert_eq!(client.send(&data), Ok(1002));
        assert_eq!(client.send(&data[1002..]), Ok(0));
        // Nothing is processed either while there is not the room to answer.
        assert_eq!(client.process(&mut rng()), Ok(Status::WantsWrite));
        assert_eq!(opened(server, &written(client)), [vec![3u8; 1002]]);
        assert_eq!(client.process(&mut rng()), Ok(Status::WantsRead));
        assert_eq!(client.send(&[]), Ok(0));
        assert!(!client.wants_write());
    });
}

#[test]
fn application_data_is_given_out_as_it_is_asked_for() {
    established(4096, |client, server| {
        let mut input = server.seal(ContentType::ApplicationData, b"abcdefgh");
        // An empty record is allowed, and gives nothing.
        input.extend(server.seal(ContentType::ApplicationData, b""));
        input.extend(server.seal_padded(ContentType::ApplicationData, b"ij", 30));
        assert_eq!(client.read_tls(&input), input.len());
        assert_eq!(client.recv_out(&mut [0; 8]), 0);
        assert_eq!(client.process(&mut rng()), Ok(Status::Data));
        let mut out = [0u8; 3];
        assert_eq!(client.recv_out(&mut out), 3);
        assert_eq!(&out, b"abc");
        // The record is not passed until all of it is taken.
        assert_eq!(client.process(&mut rng()), Ok(Status::Data));
        assert_eq!(client.recv_out(&mut []), 0);
        let mut out = [0u8; 16];
        assert_eq!(client.recv_out(&mut out), 5);
        assert_eq!(&out[..5], b"defgh");
        assert_eq!(client.process(&mut rng()), Ok(Status::Progressed));
        assert_eq!(client.process(&mut rng()), Ok(Status::Data));
        assert_eq!(client.recv_out(&mut out), 2);
        assert_eq!(&out[..2], b"ij");
        assert_eq!(client.process(&mut rng()), Ok(Status::WantsRead));
    });
}

#[test]
fn application_data_cannot_be_sent_before_the_handshake_is_done() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        assert!(same(client.send(b"early").unwrap_err(), TLSError::InvalidInput("")));
        // The refusal is not a failure of the connection.
        establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &pki().p256,
            Flight::new(P256_SHA256),
        );
    });
}

/// A client that keeps its server's certificates shows them when the handshake is
/// complete, and not before: not when the CertificateVerify has been checked and the
/// Finished is still to come.
#[test]
fn the_servers_certificates_are_not_shown_before_the_handshake_is_complete() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap().with_server_certificates_kept(true);
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let mut server = Server::accept(&written(&mut client), AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        let messages = server.flight_messages(&pki().p256, Flight::new(P256_SHA256), Tweak::None);
        let (finished, before) = messages.split_last().unwrap();
        input.extend(server.handshake_records(before, Layout::Each));
        let seen = give(&mut client, &input).unwrap();
        assert!(seen.statuses.iter().all(|status| *status == Status::Progressed));
        assert!(client.is_handshaking());
        assert!(client.peer_certificates().is_none() && client.peer_end_entity().is_none());
        let seen = give(&mut client, &server.seal(ContentType::Handshake, finished)).unwrap();
        assert_eq!(seen.statuses, [Status::Established]);
        assert_eq!(client.peer_end_entity(), Some(&pki().p256.chain[0][..]));
        assert_eq!(client.peer_certificates().unwrap().entries().count(), 2);
    });
}

#[test]
fn closing_sends_a_close_notify_and_leaves_reading_as_it_was() {
    established(4096, |client, server| {
        client.send(b"last").unwrap();
        client.close().unwrap();
        client.close().unwrap();
        assert_eq!(client.send(b"more"), Err(TLSError::Closed));
        let out = written(client);
        let (data, alert) = split_record(&out);
        assert_eq!(server.open(data).unwrap().1, b"last");
        assert_eq!(server.open(alert).unwrap(), (ContentType::Alert, vec![1, 0]));
        // The server goes on sending, and then closes.
        let mut input = server.seal(ContentType::ApplicationData, b"still");
        input.extend(server.alert(AlertDescription::CloseNotify));
        // "Any data received after a closure alert has been received MUST be ignored."
        input.extend(server.seal(ContentType::ApplicationData, b"ignored"));
        input.extend_from_slice(&[0xff; 9]);
        let seen = give(client, &input).unwrap();
        assert_eq!(seen.data, b"still");
        assert_eq!(seen.statuses, [Status::PeerClosed]);
        assert_eq!(client.process(&mut rng()), Ok(Status::PeerClosed));
        assert!(!client.wants_write());
    });
}

#[test]
fn nothing_is_sent_after_a_close_notify_not_even_an_alert() {
    established(4096, |client, server| {
        client.close().unwrap();
        assert_eq!(written(client).len(), 24);
        let error = give(client, &plaintext(ContentType::ChangeCipherSpec, &[1])).unwrap_err();
        assert!(same(error, TLSError::UnexpectedMessage("")));
        assert!(!client.wants_write());
        // Closing again is no longer nothing to do: the connection has failed.
        assert_eq!(client.close(), Err(error));
        let _ = server;
    });
}

#[test]
fn the_servers_close_notify_leaves_writing_as_it_was() {
    established(4096, |client, server| {
        let seen = give(client, &server.alert(AlertDescription::CloseNotify)).unwrap();
        assert_eq!(seen.statuses, [Status::PeerClosed]);
        assert!(seen.written.is_empty());
        assert_eq!(client.send(b"reply"), Ok(5));
        assert_eq!(opened(server, &written(client)), [b"reply".to_vec()]);
        client.close().unwrap();
        assert_eq!(server.open(&written(client)).unwrap(), (ContentType::Alert, vec![1, 0]));
    });
}

#[test]
fn closing_waits_for_room_for_its_alert() {
    established(1024, |client, _server| {
        assert_eq!(client.send(&[0; 2000]), Ok(1002));
        assert_eq!(client.close(), Err(TLSError::OutputTooShort { required: 24 }));
        // Nothing has changed: the rest can be sent once there is room, and then closed.
        let mut out = [0u8; 100];
        assert_eq!(client.write_tls_out(&mut out), 100);
        assert_eq!(client.send(&[0; 100]), Ok(78));
        assert_eq!(client.close(), Err(TLSError::OutputTooShort { required: 24 }));
        written(client);
        client.close().unwrap();
        assert_eq!(written(client).len(), 24);
    });
}

#[test]
fn an_alert_from_the_server_ends_the_connection_without_an_answer() {
    for description in [
        AlertDescription::HandshakeFailure,
        AlertDescription::BadRecordMAC,
        AlertDescription::from_u8(200),
    ] {
        established(4096, |client, server| {
            let error = give(client, &server.alert(description)).unwrap_err();
            assert_eq!(error, TLSError::AlertReceived(description));
            assert_eq!(error.alert(), None);
            assert_dead(client, server, true, error);
        });
    }
    // user_canceled is followed by a close_notify, which is what closes.
    established(4096, |client, server| {
        let mut input = server.alert(AlertDescription::UserCanceled);
        input.extend(server.alert(AlertDescription::CloseNotify));
        let seen = give(client, &input).unwrap();
        assert_eq!(seen.statuses, [Status::Progressed, Status::PeerClosed]);
    });
    // An alert that is not two octets.
    established(4096, |client, server| {
        let error = give(client, &server.seal(ContentType::Alert, &[2, 40, 0])).unwrap_err();
        assert!(same(error, TLSError::Decode("")));
        assert_dead(client, server, true, error);
    });
}

#[test]
fn an_alert_in_the_clear_before_the_server_hello_is_taken() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        written(&mut client);
        let alert = plaintext(ContentType::Alert, &[2, 40]);
        let error = give(&mut client, &alert).unwrap_err();
        assert_eq!(error, TLSError::AlertReceived(AlertDescription::HandshakeFailure));
        assert!(!client.wants_write());
        assert_eq!(client.process(&mut rng()), Err(error));
    });
}

#[test]
fn records_that_may_not_come_end_the_connection() {
    let unexpected = TLSError::UnexpectedMessage("");
    // After the handshake: a change_cipher_spec, in the clear or protected, a record in
    // the clear, an unknown type, an empty handshake record, one that does not open.
    type Make = fn(&mut Server) -> Vec<u8>;
    let cases: [(Make, TLSError); 6] = [
        (|_| plaintext(ContentType::ChangeCipherSpec, &[1]), unexpected),
        (|_| plaintext(ContentType::Alert, &[2, 40]), unexpected),
        (|_| plaintext(ContentType::Handshake, &[4, 0, 0, 0]), unexpected),
        (|_| vec![99, 3, 3, 0, 1, 0], unexpected),
        (
            |server| {
                let mut record = server.seal(ContentType::ApplicationData, b"data");
                record[7] ^= 1;
                record
            },
            TLSError::BadRecordMAC,
        ),
        (|_| vec![23, 3, 3, 0x41, 0x01], TLSError::RecordOverflow),
    ];
    for (i, (make, kind)) in cases.into_iter().enumerate() {
        established(4096, |client, server| {
            let input = make(server);
            let error = give(client, &input).expect_err("refused");
            assert!(same(error, kind), "{i}: {error:?}");
            assert_dead(client, server, true, error);
        });
    }
}

#[test]
fn records_out_of_place_in_the_handshake_end_it() {
    trusting(|verifier| {
        let unexpected = TLSError::UnexpectedMessage("");
        // What comes after the ServerHello in place of the flight, or within it.
        type Make = fn(&mut Server, &[Vec<u8>]) -> Vec<u8>;
        let cases: [Make; 6] = [
            // Application data before the Finished.
            |server, _| server.seal(ContentType::ApplicationData, b"early"),
            // A handshake message in the clear.
            |_, messages| plaintext(ContentType::Handshake, &messages[0]),
            // A change_cipher_spec that is not 0x01, and one that is protected.
            |_, _| plaintext(ContentType::ChangeCipherSpec, &[2]),
            |_, _| plaintext(ContentType::ChangeCipherSpec, &[1, 1]),
            // A change_cipher_spec between the two records of one message.
            |server, messages| {
                let (a, b) = messages[0].split_at(3);
                let mut input = server.seal(ContentType::Handshake, a);
                input.extend(plaintext(ContentType::ChangeCipherSpec, &[1]));
                input.extend(server.seal(ContentType::Handshake, b));
                input
            },
            // An alert between them.
            |server, messages| {
                let mut input = server.seal(ContentType::Handshake, &messages[1][..10]);
                input.extend(server.alert(AlertDescription::CloseNotify));
                input
            },
        ];
        for (i, make) in cases.into_iter().enumerate() {
            let config = ClientConfig::new(HOST, verifier).unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let hello = written(&mut client);
            let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
            give(&mut client, &server.server_hello(Tweak::None)).unwrap();
            let messages =
                server.flight_messages(&pki().p256, Flight::new(P256_SHA256), Tweak::None);
            let input = make(&mut server, &messages);
            let error = give(&mut client, &input).expect_err("refused");
            assert!(same(error, unexpected), "{i}: {error:?}");
            assert_dead(&mut client, &mut server, true, error);
        }
    });
}

#[test]
fn a_new_session_ticket_is_dropped_unread() {
    established(4096, |client, server| {
        let ticket = server.ticket();
        let mut input =
            server.seal(ContentType::Handshake, &[ticket.clone(), ticket.clone()].concat());
        // One cut across two records.
        input.extend(server.seal(ContentType::Handshake, &ticket[..9]));
        input.extend(server.seal(ContentType::Handshake, &ticket[9..]));
        input.extend(server.seal(ContentType::ApplicationData, b"then"));
        let seen = give(client, &input).unwrap();
        assert_eq!(seen.statuses, [Status::Progressed; 3]);
        assert_eq!(seen.data, b"then");
        assert!(seen.written.is_empty());

        // RFC 9846 Section 4.7.1: "Clients which receive a NewSessionTicket message but
        // do not support resumption MUST silently ignore this message", so one that is
        // not the structure, with an empty ticket here, is ignored like any other.
        let mut bad = ticket.clone();
        bad.truncate(bad.len() - 34 - 2);
        bad.extend_from_slice(&[0, 0, 0, 0]);
        bad[3] = (bad.len() - 4) as u8;
        assert!(NewSessionTicket::decode(&bad[4..]).is_err());
        let mut input = server.seal(ContentType::Handshake, &bad);
        input.extend(server.seal(ContentType::ApplicationData, b"and on"));
        let seen = give(client, &input).unwrap();
        assert_eq!((seen.data.as_slice(), seen.written.len()), (&b"and on"[..], 0));
    });
}

/// A NewSessionTicket message of `len` octets, which is not looked into.
fn long_ticket(len: usize) -> Vec<u8> {
    let body = len - 4;
    let mut ticket = vec![4, (body >> 16) as u8, (body >> 8) as u8, body as u8];
    ticket.extend((0..body).map(|i| (i % 249) as u8 + 1));
    ticket
}

#[test]
fn a_new_session_ticket_longer_than_the_handshake_buffer_is_passed_over() {
    // The handshake buffer is 8192 octets: these are over it, and the last is as long
    // as a handshake message's length says one can be.
    for len in [8193, 9000, 60_000, (1 << 24) + 3] {
        established(4096, |client, server| {
            let ticket = long_ticket(len);
            // In records of up to 2^14 octets, a KeyUpdate in the last of them after the
            // ticket's end, and data under the next key after that.
            let mut chunks: Vec<&[u8]> = ticket.chunks(16_000).collect();
            let last = [chunks.pop().unwrap(), &[24, 0, 0, 1, 0]].concat();
            let mut input = Vec::new();
            for chunk in chunks {
                input.extend(server.seal(ContentType::Handshake, chunk));
            }
            input.extend(server.seal(ContentType::Handshake, &last));
            server.update_write();
            input.extend(server.seal(ContentType::ApplicationData, b"after"));
            let seen = give_by(client, &input, 5000).unwrap();
            assert_eq!(seen.data, b"after", "{len}");
            assert!(seen.written.is_empty());
            assert!(seen.statuses.iter().all(|status| *status == Status::Progressed));
            // Nothing of it was kept: a second, its header cut across two records,
            // comes and goes the same way.
            let ticket = long_ticket(9000);
            let mut input = server.seal(ContentType::Handshake, &ticket[..2]);
            input.extend(server.seal(ContentType::Handshake, &ticket[2..]));
            input.extend(server.seal(ContentType::ApplicationData, b"more"));
            assert_eq!(give(client, &input).unwrap().data, b"more");
        });
    }
    // The rules of a handshake message hold within one that is passed over: no record of
    // another type before its end (Section 5.1).
    type Make = fn(&mut Server) -> Vec<u8>;
    let within: [Make; 2] = [
        |server| server.seal(ContentType::ApplicationData, b"data"),
        |server| server.alert(AlertDescription::CloseNotify),
    ];
    for make in within {
        established(4096, |client, server| {
            let ticket = long_ticket(9000);
            let mut input = server.seal(ContentType::Handshake, &ticket[..8500]);
            input.extend(make(server));
            let error = give(client, &input).expect_err("refused");
            assert!(same(error, TLSError::UnexpectedMessage("")), "{error:?}");
            assert_dead(client, server, true, error);
        });
    }
    // And a transport that ends inside one has been cut.
    established(4096, |client, server| {
        let ticket = long_ticket(9000);
        give(client, &server.seal(ContentType::Handshake, &ticket[..8500])).unwrap();
        assert_eq!(client.end_of_input(), Err(TLSError::Truncated));
    });
}

#[test]
fn a_message_longer_than_the_handshake_buffer_is_refused_from_its_header() {
    // A message that is not passed over is held whole, in a buffer of 8192 octets here:
    // one of that length is waited for, and one of an octet more is refused when its
    // header has come, before any of its body.
    let header = |body: usize| [13, (body >> 16) as u8, (body >> 8) as u8, body as u8];
    established(4096, |client, server| {
        let input = server.seal(ContentType::Handshake, &header(8192 - 4));
        assert_eq!(give(client, &input).unwrap().statuses, [Status::Progressed]);
    });
    established(4096, |client, server| {
        let input = server.seal(ContentType::Handshake, &header(8192 - 3));
        let error = give(client, &input).expect_err("refused");
        assert!(same(error, TLSError::LimitExceeded("")), "{error:?}");
        assert_dead(client, server, true, error);
    });
}

#[test]
fn a_key_update_moves_the_read_key_and_one_that_asks_moves_the_write_key() {
    established(4096, |client, server| {
        // Not requested: the server's key moves on, the client's does not.
        let mut input = server.key_update(KeyUpdate::NotRequested);
        input.extend(server.seal(ContentType::ApplicationData, b"one"));
        let seen = give(client, &input).unwrap();
        assert_eq!((seen.data.as_slice(), seen.written.len()), (&b"one"[..], 0));
        assert_eq!(client.send(b"old key"), Ok(7));
        assert_eq!(opened(server, &written(client)), [b"old key".to_vec()]);

        // Requested, twice before the client next sends: one KeyUpdate answers, under the
        // old key, and what follows is under the new one.
        let mut input = server.key_update(KeyUpdate::Requested);
        input.extend(server.key_update(KeyUpdate::Requested));
        input.extend(server.seal(ContentType::ApplicationData, b"two"));
        let seen = give(client, &input).unwrap();
        assert_eq!(seen.data, b"two");
        assert_eq!(client.send(b"new key"), Ok(7));
        let mut out = seen.written;
        out.extend(written(client));
        let (update, data) = split_record(&out);
        assert_eq!(server.open(update).unwrap(), (ContentType::Handshake, vec![24, 0, 0, 1, 0]));
        assert!(server.open(data).is_err());
    });
    established(4096, |client, server| {
        let input = server.key_update(KeyUpdate::Requested);
        let seen = give(client, &input).unwrap();
        // The answer goes as soon as there is something to process, data or not.
        let (update, rest) = split_record(&seen.written);
        assert!(rest.is_empty());
        assert_eq!(server.open(update).unwrap().1, [24, 0, 0, 1, 0]);
        server.update_read();
        assert_eq!(client.send(b"new key"), Ok(7));
        assert_eq!(opened(server, &written(client)), [b"new key".to_vec()]);
    });
}

#[test]
fn the_key_written_under_is_changed_when_the_application_asks() {
    established(MIN_OUTGOING_LEN, |client, server| {
        let asked = [KeyUpdate::NotRequested, KeyUpdate::Requested, KeyUpdate::NotRequested];
        for (request, octet) in asked.into_iter().zip([0, 1, 0]) {
            assert_eq!(client.send(b"before"), Ok(6));
            assert_eq!(client.update_keys(request), Ok(()));
            assert_eq!(client.send(b"after"), Ok(5));
            let out = written(client);
            // The KeyUpdate is under the key in use, and what follows under the next.
            let (before, rest) = split_record(&out);
            let (update, after) = split_record(rest);
            assert_eq!(server.open(before).unwrap().1, b"before");
            let update = server.open(update).unwrap();
            assert_eq!(update, (ContentType::Handshake, vec![24, 0, 0, 1, octet]));
            server.update_read();
            assert_eq!(opened(server, after), [b"after".to_vec()]);
            if request == KeyUpdate::Requested {
                // The server's own, which asks for none, is answered with none.
                let mut input = server.key_update(KeyUpdate::NotRequested);
                input.extend(server.seal(ContentType::ApplicationData, b"next"));
                let seen = give(client, &input).unwrap();
                assert_eq!((seen.data.as_slice(), seen.written.len()), (&b"next"[..], 0));
            }
        }
    });
    // With no room for it, the KeyUpdate waits, and is one however often it was asked
    // for: it goes before the next application data, or when the client next processes.
    for by_sending in [true, false] {
        established(MIN_OUTGOING_LEN, |client, server| {
            while client.send(&[7; 512]).unwrap() > 0 {}
            assert_eq!(client.update_keys(KeyUpdate::Requested), Ok(()));
            assert_eq!(client.update_keys(KeyUpdate::NotRequested), Ok(()));
            let full = written(client);
            assert!(opened(server, &full).iter().all(|data| data.iter().all(|x| *x == 7)));
            let out = if by_sending {
                assert_eq!(client.send(b"after"), Ok(5));
                written(client)
            } else {
                assert_eq!(client.process(&mut rng()), Ok(Status::WantsRead));
                let mut out = written(client);
                assert_eq!(client.send(b"after"), Ok(5));
                out.extend(written(client));
                out
            };
            let (update, after) = split_record(&out);
            assert_eq!(server.open(update).unwrap().1, [24, 0, 0, 1, 1]);
            server.update_read();
            assert_eq!(opened(server, after), [b"after".to_vec()]);
        });
    }
}

#[test]
fn a_key_is_not_changed_before_the_handshake_is_done_or_after_the_connection_is() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let hello = written(&mut client);
        for request in [KeyUpdate::NotRequested, KeyUpdate::Requested] {
            let error = client.update_keys(request).unwrap_err();
            assert!(same(error, TLSError::InvalidInput("")), "{error:?}");
        }
        assert!(written(&mut client).is_empty());
        // The refusal is not a failure of the connection.
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        // Nor is there one between the ServerHello and the end of the handshake.
        assert_eq!(give(&mut client, &input).unwrap().statuses, [Status::Progressed]);
        let error = client.update_keys(KeyUpdate::NotRequested).unwrap_err();
        assert!(same(error, TLSError::InvalidInput("")), "{error:?}");
        input = server.flight(&pki().p256, Flight::new(P256_SHA256), Tweak::None, Layout::One);
        let seen = give(&mut client, &input).unwrap();
        server.read_client_finished(&seen.written);
        // With the room for it, the KeyUpdate is written as it is asked for.
        assert_eq!(client.update_keys(KeyUpdate::NotRequested), Ok(()));
        assert_eq!(server.open(&written(&mut client)).unwrap().1, [24, 0, 0, 1, 0]);
    });
    established(4096, |client, server| {
        client.close().unwrap();
        let closure = written(client);
        assert_eq!(client.update_keys(KeyUpdate::Requested), Err(TLSError::Closed));
        // The connection is as it was: nothing more is written, and it still reads.
        assert!(written(client).is_empty());
        assert_eq!(server.open(&closure).unwrap().0, ContentType::Alert);
        let seen = give(client, &server.seal(ContentType::ApplicationData, b"more")).unwrap();
        assert_eq!(seen.data, b"more");
    });
    established(4096, |client, server| {
        let record = server.seal(ContentType::Handshake, &[24, 0, 0, 1, 2]);
        let error = give(client, &record).unwrap_err();
        assert_eq!(client.update_keys(KeyUpdate::Requested), Err(error));
        assert_dead(client, server, true, error);
    });
}

/*** Exporters ***/

fn exported(
    client: &ClientConnection<'_, '_>,
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<KeyMaterial<128>, TLSError> {
    // What is there before is not there after, whatever comes of the call.
    let mut out = KeyMaterial::<128>::from_bytes_as_type(&[0xA5; 128], KeyType::MACKey).unwrap();
    let result = client.export_keying_material_out(label, context, len, &mut out);
    match result {
        Ok(n) => assert_eq!((n, out.key_len()), (len, len)),
        Err(_) => {
            assert_eq!((out.key_len(), out.key_type()), (0, KeyType::Zeroized));
        }
    }
    result.map(|_| out)
}

/// Section 7.5, against the scripted server's own computation from the key schedule, under
/// each suite: what is exported is the label's, the context's and the length's.
#[test]
fn keying_material_is_exported_as_the_server_computes_it() {
    trusting(|verifier| {
        for (suite, group, strength) in [
            (AES128, SupportedGroup::X25519, SecurityStrength::_128bit),
            (AES256, SupportedGroup::Secp384r1, SecurityStrength::_192bit),
            (CHACHA, SupportedGroup::Secp256r1, SecurityStrength::_128bit),
        ] {
            let groups = [group];
            let config =
                ClientConfig::new(HOST, verifier).unwrap().with_groups(&groups, &groups).unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let flight = Flight::new(P256_SHA256);
            let mut server = establish(&mut client, suite, group, &pki().p256, flight);
            assert_eq!(client.security_strength(), strength);
            let cases: [(&[u8], &[u8], usize); 7] = [
                (b"EXPORTER-one", b"", 32),
                (b"EXPORTER-one", b"context", 32),
                (b"EXPORTER-one", b"contexu", 32),
                (b"EXPORTER-two", b"context", 32),
                (b"EXPORTER-one", b"context", 31),
                (b"E", &[0; 300], 1),
                (&[b'x'; 249], b"context", 128),
            ];
            let mut all = Vec::new();
            for (label, context, len) in cases {
                let key = exported(&client, label, context, len).unwrap();
                assert_eq!(key.ref_to_bytes(), server.export(label, context, len), "{len}");
                // Typed as HKDF types what it derives from a key, and no stronger than
                // the connection's keys or its own length.
                assert_eq!(key.key_type(), KeyType::CryptographicRandom);
                let most = SecurityStrength::from_bytes(len);
                let expected = if most < strength { most } else { strength };
                assert_eq!(key.security_strength(), expected, "{len}");
                // The same again.
                assert_eq!(exported(&client, label, context, len).unwrap(), key);
                all.push(key.ref_to_bytes().to_vec());
            }
            // No two alike, and a shorter one is not the start of a longer.
            for (i, one) in all.iter().enumerate() {
                for other in &all[i + 1..] {
                    let shared = one.len().min(other.len()).min(16);
                    assert!(shared < 16 || one[..shared] != other[..shared]);
                }
            }
            assert_ne!(all[4][..], all[1][..31]);
            // Key updates leave it as it was.
            let before = exported(&client, b"EXPORTER-one", b"context", 32).unwrap();
            client.update_keys(KeyUpdate::Requested).unwrap();
            written(&mut client);
            server.update_read();
            give(&mut client, &server.key_update(KeyUpdate::NotRequested)).unwrap();
            assert_eq!(exported(&client, b"EXPORTER-one", b"context", 32).unwrap(), before);

            // What the key schedule cannot take, which leaves the connection as it was.
            let hash_len = if suite == AES256 { 48 } else { 32 };
            for (label, len) in [
                (&b""[..], 32),
                (&[b'x'; 250][..], 32),
                (b"EXPORTER-one", 0),
                (b"EXPORTER-one", 129),
            ] {
                let error = exported(&client, label, b"", len).unwrap_err();
                assert!(same(error, TLSError::InvalidInput("")), "{error:?}");
            }
            let mut long = KeyMaterial::<16384>::default();
            let most = 255 * hash_len;
            let n = client.export_keying_material_out(b"EXPORTER-one", b"", most, &mut long);
            assert_eq!(n, Ok(most));
            assert_eq!(long.ref_to_bytes(), server.export(b"EXPORTER-one", b"", most));
            let error =
                client.export_keying_material_out(b"EXPORTER-one", b"", most + 1, &mut long);
            assert!(same(error.unwrap_err(), TLSError::InvalidInput("")));
            assert_eq!(long.key_len(), 0);
            assert_eq!(exported(&client, b"EXPORTER-one", b"context", 32).unwrap(), before);
            assert_eq!(client.send(b"still"), Ok(5));
            assert_eq!(opened(&mut server, &written(&mut client)), [b"still".to_vec()]);
        }
    });
}

#[test]
fn nothing_is_exported_before_the_handshake_is_done_or_after_the_connection_is() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let refused = |client: &ClientConnection<'_, '_>| {
            let error = exported(client, b"EXPORTER-one", b"", 32).unwrap_err();
            assert!(same(error, TLSError::InvalidInput("")), "{error:?}");
        };
        refused(&client);
        let hello = written(&mut client);
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        give(&mut client, &server.server_hello(Tweak::None)).unwrap();
        refused(&client);
        // The refusal is not a failure of the connection.
        let input = server.flight(&pki().p256, Flight::new(P256_SHA256), Tweak::None, Layout::One);
        let seen = give(&mut client, &input).unwrap();
        server.read_client_finished(&seen.written);
        let key = exported(&client, b"EXPORTER-one", b"", 32).unwrap();
        assert_eq!(key.ref_to_bytes(), server.export(b"EXPORTER-one", b"", 32));

        // Closing clears the secret.
        client.close().unwrap();
        assert_eq!(exported(&client, b"EXPORTER-one", b"", 32), Err(TLSError::Closed));
    });
    established(4096, |client, server| {
        let record = server.seal(ContentType::Handshake, &[24, 0, 0, 1, 2]);
        let error = give(client, &record).unwrap_err();
        assert_eq!(exported(client, b"EXPORTER-one", b"", 32), Err(error));
    });
}

#[test]
fn a_key_update_that_breaks_a_rule_ends_the_connection() {
    // A value that is neither: "it MUST terminate the connection with an
    // "illegal_parameter" alert".
    established(4096, |client, server| {
        let record = server.seal(ContentType::Handshake, &[24, 0, 0, 1, 2]);
        let error = give(client, &record).unwrap_err();
        assert!(same(error, TLSError::IllegalParameter("")), "{error:?}");
        assert_dead(client, server, true, error);
    });
    // One that does not end its record.
    established(4096, |client, server| {
        let ticket = server.ticket();
        let record =
            server.seal(ContentType::Handshake, &[&[24, 0, 0, 1, 0][..], &ticket].concat());
        let error = give(client, &record).unwrap_err();
        assert!(same(error, TLSError::UnexpectedMessage("")), "{error:?}");
        assert_dead(client, server, true, error);
    });
    // A record under the old key after one.
    established(4096, |client, server| {
        let stale = server.seal(ContentType::ApplicationData, b"stale");
        let mut input = server.key_update(KeyUpdate::NotRequested);
        input.extend(stale);
        let error = give(client, &input).unwrap_err();
        assert_eq!(error, TLSError::BadRecordMAC);
    });
}

#[test]
fn a_handshake_message_that_may_not_follow_the_handshake_is_unexpected() {
    // A CertificateRequest, no post_handshake_auth having been sent; a Finished; a
    // ServerHello.
    for message in
        [&[13u8, 0, 0, 9, 0, 0, 6, 0, 13, 0, 2, 4, 3][..], &[20, 0, 0, 1, 0], &[2, 0, 0, 0]]
    {
        established(4096, |client, server| {
            let error = give(client, &server.seal(ContentType::Handshake, message)).unwrap_err();
            assert!(same(error, TLSError::UnexpectedMessage("")), "{error:?}");
            assert_dead(client, server, true, error);
        });
    }
}

/*** Cancelling, the end of the transport, and what is cleared ***/

#[test]
fn a_name_acknowledgement_when_no_name_was_sent_is_an_unsupported_extension() {
    let config = ClientConfig::new("192.0.2.1", &AcceptAll).unwrap();
    let flight = Flight { acknowledge_name: true, ..Flight::new(P256_SHA256) };
    let error = refused_with(&config, AES128, &pki().p256, flight, Tweak::None);
    assert_eq!(error.alert(), Some(AlertDescription::UnsupportedExtension));
}

#[test]
fn a_certificate_signed_under_md5_or_sha1_is_a_bad_certificate() {
    use bouncycastle_pkix::asn1::oid;
    use bouncycastle_pkix::x509::AlgorithmIdentifier;
    let pki = pki();
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let alert = |algorithm| {
            let credential = pki.leaf_signed_under(AlgorithmIdentifier::new(algorithm));
            refused_with(&config, AES128, &credential, Flight::new(P256_SHA256), Tweak::None)
                .alert()
        };
        // md5WithRSAEncryption, sha-1WithRSAEncryption, id-dsa-with-sha1 and
        // ecdsa-with-SHA1 (RFC 3279 Section 2.2).
        for legacy in [
            oid!("1.2.840.113549.1.1.4"),
            oid!("1.2.840.113549.1.1.5"),
            oid!("1.2.840.10040.4.3"),
            oid!("1.2.840.10045.4.1"),
        ] {
            assert_eq!(alert(legacy), Some(AlertDescription::BadCertificate));
        }
        // An algorithm that is only not served here stays what it was.
        assert_eq!(alert(oid!("1.2.3.4")), Some(AlertDescription::UnsupportedCertificate));
    });
}

/// The two alerts of a handshake that was cancelled, as their contents.
const CANCELLED: [[u8; 2]; 2] = [[1, 90], [1, 0]];

fn assert_cancelled(client: &mut ClientConnection<'_, '_>) {
    assert!(client.is_handshaking());
    assert_eq!(client.process(&mut rng()), Err(TLSError::Closed));
    assert_eq!(client.send(b"x"), Err(TLSError::Closed));
    assert_eq!(client.end_of_input(), Err(TLSError::Closed));
    client.close().unwrap();
    assert!(!client.wants_write());
    assert!(client.is_handshaking());
}

#[test]
fn closing_before_the_server_hello_cancels_the_handshake() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let hello = written(&mut client);
        client.close().unwrap();
        let out = written(&mut client);
        let (first, second) = split_record(&out);
        // Of user_canceled: "This alert MUST be followed by a "close_notify"" (Section
        // 6.1).
        for (record, alert) in [first, second].into_iter().zip(CANCELLED) {
            assert_eq!(record::read_plaintext(record).unwrap(), (ContentType::Alert, &alert[..]));
        }
        assert_cancelled(&mut client);
        // The server's answer is not acted on.
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        let mut input = server.server_hello(Tweak::None);
        input.extend(server.flight(
            &pki().p256,
            Flight::new(P256_SHA256),
            Tweak::None,
            Layout::One,
        ));
        assert_eq!(give(&mut client, &input), Err(TLSError::Closed));
        assert_cancelled(&mut client);
    });
}

#[test]
fn closing_after_the_server_hello_cancels_the_handshake() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let hello = written(&mut client);
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        let seen = give(&mut client, &server.server_hello(Tweak::None)).unwrap();
        assert_eq!(seen.statuses, [Status::Progressed]);
        client.close().unwrap();
        // The alerts are under the handshake key, and nothing follows them: no Finished.
        let out = written(&mut client);
        let (first, second) = split_record(&out);
        for (record, alert) in [first, second].into_iter().zip(CANCELLED) {
            assert_eq!(server.open(record).unwrap(), (ContentType::Alert, alert.to_vec()));
        }
        assert_cancelled(&mut client);
        let flight = server.flight(&pki().p256, Flight::new(P256_SHA256), Tweak::None, Layout::One);
        assert_eq!(give(&mut client, &flight), Err(TLSError::Closed));
        assert_cancelled(&mut client);
    });
}

#[test]
fn cancelling_waits_for_room_for_its_two_alerts() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let hello_len = written(&mut connect(&config, &mut buffers)).len();
        // Room for one alert in the clear, of seven octets, and not for two.
        let mut buffers = Buffers { outgoing: vec![0; hello_len + 13], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        assert_eq!(client.close(), Err(TLSError::OutputTooShort { required: 14 }));
        // Nothing has changed: the ClientHello is still to be written, and whole.
        assert_eq!(client.process(&mut rng()), Ok(Status::WantsWrite));
        assert_eq!(written(&mut client).len(), hello_len);
        client.close().unwrap();
        assert_eq!(written(&mut client).len(), 14);
        // With exactly the room for the two, they follow the ClientHello.
        let mut buffers = Buffers { outgoing: vec![0; hello_len + 14], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        client.close().unwrap();
        assert_eq!(written(&mut client).len(), hello_len + 14);
    });
}

#[test]
fn the_end_of_the_transport_before_a_close_notify_is_a_truncation() {
    // In the handshake.
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let hello = written(&mut client);
        let mut server = Server::accept(&hello, AES128, SupportedGroup::X25519);
        assert_eq!(client.end_of_input(), Err(TLSError::Truncated));
        assert_dead(&mut client, &mut server, false, TLSError::Truncated);
    });
    // With application data received, and no alert of the server's.
    established(4096, |client, server| {
        let seen = give(client, &server.seal(ContentType::ApplicationData, b"part")).unwrap();
        assert_eq!(seen.data, b"part");
        assert_eq!(client.end_of_input(), Err(TLSError::Truncated));
        assert_eq!(client.end_of_input(), Err(TLSError::Truncated));
        assert_dead(client, server, true, TLSError::Truncated);
    });
    // After the server's close_notify it is the end.
    established(4096, |client, server| {
        let seen = give(client, &server.alert(AlertDescription::CloseNotify)).unwrap();
        assert_eq!(seen.statuses, [Status::PeerClosed]);
        assert_eq!(client.end_of_input(), Ok(()));
        assert_eq!(client.send(b"reply"), Ok(5));
    });
    // After an error it is the error.
    established(4096, |client, server| {
        let error = give(client, &server.alert(AlertDescription::InternalError)).unwrap_err();
        assert_eq!(client.end_of_input(), Err(error));
    });
}

#[test]
fn the_smallest_incoming_buffer_takes_the_longest_server_hello() {
    trusting(|verifier| {
        // ML-KEM-1024's ciphertext is the longest server share.
        let groups = [SupportedGroup::MLKEM1024];
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_compatibility_mode(false)
            .with_groups(&groups, &groups)
            .unwrap()
            .with_record_size_limit(Some(64))
            .unwrap();
        let mut buffers = Buffers { incoming: vec![0; MIN_INCOMING_LEN], ..Buffers::new() };
        let mut client = connect(&config, &mut buffers);
        let hello = written(&mut client);
        let mut server = Server::accept(&hello, AES128, SupportedGroup::MLKEM1024);
        let server_hello = server.server_hello(Tweak::None);
        // The client's session id is empty, and it offered no session; a server may be
        // echoing an id of 32 octets and selecting a pre-shared key in 6.
        assert_eq!(server_hello.len() + 32 + 6, MIN_INCOMING_LEN);
        let mut input = server_hello;
        let flight = server.flight(
            &pki().p256,
            Flight::new(P256_SHA256),
            Tweak::None,
            Layout::Fragments(63),
        );
        input.extend(flight);
        let seen = give(&mut client, &input).unwrap();
        assert_eq!(seen.statuses.last(), Some(&Status::Established));
    });
}

#[test]
fn an_output_buffer_is_cleared_before_it_is_written_to() {
    established(4096, |client, server| {
        client.send(b"abc").unwrap();
        let mut out = [0xffu8; 100];
        let n = client.write_tls_out(&mut out);
        assert_eq!(n, 5 + 3 + 1 + 16);
        assert_eq!(out[n..], [0; 75]);
        // With nothing to write, and with nothing received, as well.
        let mut out = [0xffu8; 8];
        assert_eq!(client.write_tls_out(&mut out), 0);
        assert_eq!(out, [0; 8]);
        let mut out = [0xffu8; 8];
        assert_eq!(client.recv_out(&mut out), 0);
        assert_eq!(out, [0; 8]);
        give_only(client, &server.seal(ContentType::ApplicationData, b"abc"));
        assert_eq!(client.process(&mut rng()), Ok(Status::Data));
        let mut out = [0xffu8; 8];
        assert_eq!(client.recv_out(&mut out), 3);
        assert_eq!(out, *b"abc\0\0\0\0\0");
    });
}

/// Gives the client `input` and does nothing with it.
fn give_only(client: &mut ClientConnection<'_, '_>, input: &[u8]) {
    assert_eq!(client.read_tls(input), input.len());
}

/// What a connection is holding when it ends.
#[derive(Clone, Copy)]
enum Holding {
    /// Half a handshake message, and part of a record.
    Parts,
    /// Application data that was not taken.
    Data,
}

/// An established connection that holds something: `end` ends it, and the buffers are
/// returned as it left them.
fn buffers_after(
    holding: Holding,
    end: impl FnOnce(ClientConnection<'_, '_>, &mut Server),
) -> Buffers {
    let mut buffers = Buffers::new();
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut client = connect(&config, &mut buffers);
        let mut server = establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &pki().p256,
            Flight::new(P256_SHA256),
        );
        match holding {
            Holding::Parts => {
                // All of a KeyUpdate but its last octet.
                let half = server.seal(ContentType::Handshake, &[24, 0, 0, 1]);
                give_only(&mut client, &half);
                assert_eq!(client.process(&mut rng()), Ok(Status::Progressed));
                give_only(&mut client, &[0x17, 3, 3, 0, 40, 0xaa, 0xbb]);
                assert_eq!(client.process(&mut rng()), Ok(Status::WantsRead));
            }
            Holding::Data => {
                give_only(&mut client, &server.seal(ContentType::ApplicationData, b"secret"));
                assert_eq!(client.process(&mut rng()), Ok(Status::Data));
            }
        }
        end(client, &mut server);
    });
    buffers
}

fn assert_cleared(buffers: &Buffers) {
    assert!(buffers.incoming.iter().all(|octet| *octet == 0), "incoming");
    assert!(buffers.handshake.iter().all(|octet| *octet == 0), "handshake");
}

#[test]
fn what_was_read_is_cleared_when_a_connection_ends() {
    // A connection that is forgotten, so that it does not end, leaves what it holds.
    let left = buffers_after(Holding::Parts, |client, _| std::mem::forget(client));
    assert_eq!(left.incoming[5..7], [0xaa, 0xbb]);
    assert!(left.handshake.iter().any(|octet| *octet != 0));
    let left = buffers_after(Holding::Data, |client, _| std::mem::forget(client));
    assert_eq!(left.incoming[5..11], *b"secret");

    for holding in [Holding::Parts, Holding::Data] {
        // Dropped.
        assert_cleared(&buffers_after(holding, |client, _| drop(client)));
        // Failed, by the transport's end: the failure clears, without the drop.
        assert_cleared(&buffers_after(holding, |mut client, _| {
            assert_eq!(client.end_of_input(), Err(TLSError::Truncated));
            std::mem::forget(client);
        }));
    }
    // Failed, by a record that does not open.
    assert_cleared(&buffers_after(Holding::Parts, |mut client, _| {
        give_only(&mut client, &[0xcc; 38]);
        assert_eq!(client.process(&mut rng()), Err(TLSError::BadRecordMAC));
        std::mem::forget(client);
    }));
}

#[test]
fn a_handshake_message_is_cleared_from_the_buffers_once_it_is_processed() {
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let mut server = establish(
            &mut client,
            AES128,
            SupportedGroup::X25519,
            &pki().p256,
            Flight::new(P256_SHA256),
        );
        let ticket = server.ticket();
        let seen = give(&mut client, &server.seal(ContentType::Handshake, &ticket)).unwrap();
        assert_eq!(seen.statuses, [Status::Progressed]);
        std::mem::forget(client);
        assert_cleared(&buffers);
    });
}

/// What a configuration, its verifier and a connection are shown as: the configuration's
/// choices, with the length of its credential's chain and whether it has a clock and a
/// device; the verifier's trust anchors and policy; and of a connection where its
/// handshake is and what ended it, with nothing of its keys or its buffers.
#[test]
fn a_configuration_and_a_connection_are_shown_without_their_keys() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_cipher_suites(&[AES128])
            .unwrap()
            .with_groups(&[SupportedGroup::X25519], &[SupportedGroup::X25519])
            .unwrap()
            .with_signature_schemes(&[P256_SHA256])
            .unwrap()
            .with_credential(held.credential())
            .unwrap();
        assert_eq!(
            format!("{config:?}"),
            "ClientConfig { server_name: DNS(DNSName(\"server.test\")), \
             cipher_suites: [TLS_AES_128_GCM_SHA256], supported_groups: [X25519], \
             key_shares: [X25519], signature_schemes: [ecdsa_secp256r1_sha256], \
             alpn_protocols: [], record_size_limit: Some(16385), compatibility_mode: true, \
             credential: Some(Credential { certificates: 2 }), resumption: false, \
             device: false, post_handshake_auth: false, server_certificates_kept: false, .. }"
        );
        let shown = format!("{verifier:?}");
        assert!(shown.starts_with("PKIXServerVerifier { trust_anchors: [TrustAnchor {"), "{shown}");
        assert!(shown.contains("], policy: ") && shown.ends_with(", .. }"), "{shown}");
        let mut buffers = Buffers::new();
        let client = connect(&config, &mut buffers);
        assert_eq!(
            format!("{client:?}"),
            "ClientConnection { state: WaitServerHello, failed: None, .. }"
        );
    });
    established(4096, |client, server| {
        assert_eq!(
            format!("{client:?}"),
            "ClientConnection { state: Connected, failed: None, .. }"
        );
        let alert = server.alert(AlertDescription::InternalError);
        assert!(give(client, &alert).is_err());
        assert_eq!(
            format!("{client:?}"),
            "ClientConnection { state: Connected, failed: Some(AlertReceived(InternalError)), .. }"
        );
    });
}
