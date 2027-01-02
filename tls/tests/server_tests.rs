//! The server's state machine: against this crate's client, joined to it in memory, for
//! what the two negotiate and exchange, and against a scripted client for what a server
//! must refuse, each refusal's alert and the dead connection after it.

mod client_common;
mod server_common;

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA512;
use bouncycastle_ec::P521;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::operator::VerifierPolicy;
use bouncycastle_pkix::operator::{AnyPrivateKey, Credential};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::KeyUsage;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, Certificate as X509Certificate, CertificateList, oid,
};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::GCM;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::{Alert, AlertDescription};
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::codec::Writer;
use bouncycastle_tls::codepoint::{
    CipherSuite, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use bouncycastle_tls::connection::{BufferLens, ConnectionBuffers, Endpoint, Status};
use bouncycastle_tls::group::{AnyClientKeyShare, SupportedGroup};
use bouncycastle_tls::handshake::messages::{
    Certificate, Finished, HELLO_RETRY_REQUEST_RANDOM, KeyUpdate,
};
use bouncycastle_tls::hazmat::record::{RecordOpener, RecordSealer};
use bouncycastle_tls::record::{self, ContentType};
use bouncycastle_tls::server::{
    MAX_EARLY_DATA_SKIPPED, MAX_SIGNATURE_LEN, MIN_INCOMING_LEN, MIN_OUTGOING_LEN, ServerConfig,
    ServerConnection,
};
use bouncycastle_tls::verify::{
    ClientCertificateVerifier, DEFAULT_SIGNATURE_SCHEMES, MAX_CERTIFICATES, PKIXClientVerifier,
    check_credential_key,
};
use client_common::{
    Buffers, HOST, LEAF, LeafKey, Profile, issue, pki, plaintext, rng, split_record,
};
use server_common::*;
use std::mem::discriminant;
use std::time::Duration;

const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;

fn serve<'c, 'b>(
    config: &'c ServerConfig<'c>,
    buffers: &'b mut Buffers,
) -> ServerConnection<'c, 'b> {
    ServerConnection::new(config, buffers.lend()).unwrap()
}

fn connect<'c, 'b>(
    config: &'c ClientConfig<'c>,
    buffers: &'b mut Buffers,
) -> ClientConnection<'c, 'b> {
    ClientConnection::new(config, buffers.lend(), &mut rng()).unwrap()
}

/// Runs `test` with a client and a server of the two configurations, before either has
/// been given anything.
fn with_pair<T>(
    client: &ClientConfig<'_>,
    server: &ServerConfig<'_>,
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut ServerConnection<'_, '_>) -> T,
) -> T {
    let (mut one, mut two) = (Buffers::new(), Buffers::new());
    let mut client = connect(client, &mut one);
    let mut server = serve(server, &mut two);
    test(&mut client, &mut server)
}

/// Runs the two ends until neither has more to do: what the client saw, then the server.
fn run(
    client: &mut ClientConnection<'_, '_>,
    server: &mut ServerConnection<'_, '_>,
    chunk: usize,
) -> [Seen; 2] {
    let mut seen = <[Seen; 2]>::default();
    shuttle(client, server, chunk, &mut seen);
    seen
}

fn assert_established(seen: &[Seen; 2]) {
    assert_eq!((seen[0].error, seen[1].error), (None, None));
    assert!(seen[0].established() && seen[1].established());
}

fn same(error: TLSError, kind: TLSError) -> bool {
    discriminant(&error) == discriminant(&kind)
}

/*** A client and a server of this crate ***/

/// One configuration serves connections on several threads at once, and each connection goes on
/// in another thread than the one its handshake was in, as in a server whose tasks move.
#[test]
fn one_configuration_serves_connections_that_move_between_threads() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let server_config = ServerConfig::new(&credentials).unwrap();
    trusting(|verifier| {
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        let serve = || {
            with_pair(&client_config, &server_config, |client, server| {
                assert_established(&run(client, server, usize::MAX));
                std::thread::scope(|threads| {
                    threads.spawn(|| {
                        assert_eq!(client.send(b"ping"), Ok(4));
                        assert_eq!(run(client, server, usize::MAX)[1].data, b"ping");
                    });
                });
            });
        };
        std::thread::scope(|threads| {
            for _ in 0..4 {
                threads.spawn(serve);
            }
        });
    });
    assert_eq!(held.key.signed.get(), 4);
}

#[test]
fn every_suite_with_every_group_under_every_kind_of_credential() {
    trusting(|verifier| {
        let kinds = [&pki().p256, &pki().p384, &pki().ed25519, &pki().rsa];
        for suite in [AES128, AES256, CHACHA] {
            for group in SupportedGroup::ALL {
                for kind in kinds {
                    let held = Held::new(kind);
                    let credentials = [held.credential()];
                    // The ML-KEM groups are not a default of either end's.
                    let (suites, groups) = ([suite], [group]);
                    let server_config =
                        ServerConfig::new(&credentials).unwrap().with_groups(&groups).unwrap();
                    let client_config = ClientConfig::new(HOST, verifier)
                        .unwrap()
                        .with_cipher_suites(&suites)
                        .unwrap()
                        .with_groups(&groups, &groups)
                        .unwrap();
                    with_pair(&client_config, &server_config, |client, server| {
                        assert!(server.is_handshaking());
                        assert_eq!(server.cipher_suite(), None);
                        assert_eq!(server.security_strength(), SecurityStrength::None);
                        assert_established(&run(client, server, usize::MAX));
                        assert!(!server.is_handshaking() && !client.is_handshaking());
                        assert_eq!(server.cipher_suite(), Some(suite));
                        assert_eq!(client.cipher_suite(), Some(suite));
                        assert_eq!(server.group(), Some(group));
                        assert_eq!(client.group(), Some(group));
                        // The keys are as strong as the exchange and the suite's hash
                        // leave them, whatever the cipher's key length, and both ends say
                        // the same.
                        let strength = server.security_strength();
                        assert_eq!(client.security_strength(), strength);
                        assert!(SecurityStrength::_128bit <= strength);
                        assert!(strength <= group.security_strength());
                        assert_eq!(server.server_name(), Some(HOST));
                        assert_eq!(held.key.signed.get(), 1);

                        assert_eq!(client.send(b"ping"), Ok(4));
                        assert_eq!(server.send(b"pong!"), Ok(5));
                        let seen = run(client, server, usize::MAX);
                        assert_eq!(seen[1].data, b"ping");
                        assert_eq!(seen[0].data, b"pong!");
                    });
                }
            }
        }
    });
}

/// A key read from a `PrivateKeyInfo`, as a store hands one out, signs for the server as
/// a token's does.
#[test]
fn a_key_out_of_a_private_key_info_signs_the_handshake() {
    trusting(|verifier| {
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        let mut scratch = vec![0u8; 4096];
        let keys: [(Box<AnyPrivateKey>, &[Vec<u8>]); 2] = [
            match &pki().p256.key {
                LeafKey::P256(key) => {
                    let info = key.to_private_key_info(&mut scratch).unwrap();
                    (
                        Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap()),
                        &pki().p256.chain,
                    )
                }
                _ => unreachable!(),
            },
            match &pki().ed25519.key {
                LeafKey::Ed25519(key) => {
                    let info = key.to_private_key_info(&mut scratch).unwrap();
                    (
                        Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap()),
                        &pki().ed25519.chain,
                    )
                }
                _ => unreachable!(),
            },
        ];
        for (key, chain) in &keys {
            let chain = chain.concat();
            let credentials = [Credential::new(&**key, &chain)];
            let server_config = ServerConfig::new(&credentials).unwrap();
            with_pair(&client_config, &server_config, |client, server| {
                assert_established(&run(client, server, usize::MAX));
            });
        }
    });
}

#[test]
fn the_suite_and_the_group_are_the_first_of_the_servers_that_the_client_has() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let suites = [CHACHA, AES256, AES128];
        let groups = [SupportedGroup::Secp384r1, SupportedGroup::Secp256r1, SupportedGroup::X25519];
        let server_config = ServerConfig::new(&credentials)
            .unwrap()
            .with_cipher_suites(&suites)
            .unwrap()
            .with_groups(&groups)
            .unwrap();
        // The client prefers otherwise, and sends no share for the server's first group.
        let offered = [AES128, AES256, CHACHA];
        let supported =
            [SupportedGroup::X25519, SupportedGroup::Secp256r1, SupportedGroup::Secp384r1];
        let shares = [SupportedGroup::X25519, SupportedGroup::Secp256r1];
        let client_config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_cipher_suites(&offered)
            .unwrap()
            .with_groups(&supported, &shares)
            .unwrap();
        with_pair(&client_config, &server_config, |client, server| {
            assert_established(&run(client, server, usize::MAX));
            assert_eq!(server.cipher_suite(), Some(CHACHA));
            assert_eq!(server.group(), Some(SupportedGroup::Secp256r1));
        });
    });
}

#[test]
fn a_group_the_servers_rng_is_too_weak_for_is_passed_over() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let server_config = ServerConfig::new(&credentials).unwrap();
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        let run_with = |strength, expected: Result<SupportedGroup, TLSError>| {
            let (mut one, mut two) = (Buffers::new(), Buffers::new());
            let mut client = connect(&client_config, &mut one);
            let mut server = serve(&server_config, &mut two);
            let seed: [u8; 251] = core::array::from_fn(|i| i as u8);
            let mut weak = FixedSeedRNG::new(seed);
            weak.set_security_strength(strength);
            let mut seen = <[Seen; 2]>::default();
            shuttle_with(
                [&mut client, &mut server],
                [&mut rng(), &mut weak],
                usize::MAX,
                &mut seen,
            );
            match expected {
                Ok(group) => {
                    assert_established(&seen);
                    assert_eq!(server.group(), Some(group));
                }
                Err(error) => assert!(same(seen[1].error.unwrap(), error)),
            }
        };
        // The client's defaults send shares for the hybrid, which needs 192 bits, and
        // for x25519.
        run_with(SecurityStrength::_256bit, Ok(SupportedGroup::X25519MLKEM768));
        run_with(SecurityStrength::_128bit, Ok(SupportedGroup::X25519));
        run_with(SecurityStrength::_112bit, Err(TLSError::HandshakeFailure("")));
    });
}

#[test]
fn the_application_protocol_is_the_first_of_the_servers_that_the_client_offers() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let served: [&[u8]; 2] = [b"h2", b"http/1.1"];
        let with_protocols =
            ServerConfig::new(&credentials).unwrap().with_alpn_protocols(&served).unwrap();
        let without = ServerConfig::new(&credentials).unwrap();
        let offered: [&[u8]; 3] = [b"spdy/3", b"http/1.1", b"h2"];
        let other: [&[u8]; 1] = [b"spdy/3"];
        let client = |protocols| {
            ClientConfig::new(HOST, verifier).unwrap().with_alpn_protocols(protocols).unwrap()
        };

        let (offers, offers_other, offers_none) = (client(&offered), client(&other), client(&[]));
        with_pair(&offers, &with_protocols, |client, server| {
            assert_established(&run(client, server, usize::MAX));
            assert_eq!(server.alpn_protocol(), Some(&b"h2"[..]));
            assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));
        });
        // A server that selects none says nothing of the client's, and a client that
        // offers none is not asked for one.
        for (client_config, server_config) in [(&offers, &without), (&offers_none, &with_protocols)]
        {
            with_pair(client_config, server_config, |client, server| {
                assert_established(&run(client, server, usize::MAX));
                assert_eq!(server.alpn_protocol(), None);
                assert_eq!(client.alpn_protocol(), None);
            });
        }
        // RFC 7301 Section 3.2: none in common is a no_application_protocol.
        with_pair(&offers_other, &with_protocols, |client, server| {
            let seen = run(client, server, usize::MAX);
            assert_eq!(seen[1].error, Some(TLSError::NoApplicationProtocol));
            assert_eq!(
                seen[0].error,
                Some(TLSError::AlertReceived(AlertDescription::NoApplicationProtocol))
            );
        });
    });
}

/// A credential for another name comes first; the one for the name the client asks for
/// is the one used, which the client's own check of the name shows.
#[test]
fn the_credential_is_the_one_for_the_name_the_client_asks_for() {
    trusting(|verifier| {
        let other = Box::leak(Box::new(pki().leaf(Profile { name: "other.test", ..LEAF })));
        let (other, named) = (Held::new(other), Held::new(&pki().ed25519));
        let credentials = [other.credential(), named.credential()];
        let server_config = ServerConfig::new(&credentials).unwrap();
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        with_pair(&client_config, &server_config, |client, server| {
            assert_established(&run(client, server, usize::MAX));
            assert_eq!(server.server_name(), Some(HOST));
        });
        assert_eq!((other.key.signed.get(), named.key.signed.get()), (0, 1));

        // The name is acknowledged when it chose the credential, and not otherwise.
        let acknowledged = |host: Option<&str>| {
            let mut buffers = Buffers::new();
            let mut server = serve(&server_config, &mut buffers);
            let hello =
                Hello { host: host.map(|host| host.as_bytes().to_vec()), ..Hello::default() };
            let (_, _, flight) = accept(&mut server, &hello).unwrap();
            assert_eq!(server.server_name(), host);
            let acknowledged = flight.extensions.contains(&(ExtensionType::SERVER_NAME, vec![]));
            (acknowledged, flight.scheme)
        };
        assert_eq!(acknowledged(Some(HOST)), (true, SignatureScheme::ED25519));
        assert_eq!(
            acknowledged(Some("other.test")),
            (true, SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        // No credential is for the name, or no name was sent: the first is used.
        assert_eq!(
            acknowledged(Some("else.test")),
            (false, SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        assert_eq!(acknowledged(None), (false, SignatureScheme::ECDSA_SECP256R1_SHA256));
    });
}

/// Text in `server_name` that is not a DNS host name: RFC 6066 Section 3 has "Literal IPv4
/// and IPv6 addresses are not permitted in "HostName"", and a server that "does not
/// recognize the server name" may "continue the handshake". Its client is served as one
/// that sent no name: the first credential, no acknowledgement, and no name to give.
#[test]
fn a_server_name_that_is_not_a_dns_name_is_passed_over() {
    let other = Box::leak(Box::new(pki().leaf(Profile { name: "other.test", ..LEAF })));
    let (other, named) = (Held::new(other), Held::new(&pki().ed25519));
    let credentials = [other.credential(), named.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    let long_label = format!("{}.test", "a".repeat(64));
    let names: [&[u8]; 11] = [
        b"192.0.2.1",
        b"2001:db8::1",
        b"[2001:db8::1]",
        b"::ffff:192.0.2.1",
        b"my_server.test",
        b"-server.test",
        b"server..test",
        b"*.test",
        b"server.test:443",
        "caf\u{e9}.test".as_bytes(),
        long_label.as_bytes(),
    ];
    for name in names {
        let what = String::from_utf8_lossy(name);
        let mut buffers = Buffers::new();
        let mut server = serve(&config, &mut buffers);
        let hello = Hello { host: Some(name.to_vec()), ..Hello::default() };
        let (_, _, flight) = establish(&mut server, &hello);
        assert_eq!(server.server_name(), None, "{what}");
        assert_eq!(flight.scheme, SignatureScheme::ECDSA_SECP256R1_SHA256, "{what}");
        assert!(other.chain.starts_with(&flight.chain[0]), "{what}");
        assert!(!flight.extensions.iter().any(|(t, _)| *t == ExtensionType::SERVER_NAME), "{what}");
    }
    assert_eq!((other.key.signed.get(), named.key.signed.get()), (names.len(), 0));

    // The name is passed over in both ClientHellos where there are two.
    let first = Hello { host: Some(b"192.0.2.1".to_vec()), ..Hello::default() };
    retried(&first, |server, client, _| {
        let taken = give(server, &client.second_hello(&second(&first))).unwrap();
        let (_, rest) = client.read_server_hello(&taken.written);
        let flight = client.read_flight(rest);
        assert!(!flight.extensions.iter().any(|(t, _)| *t == ExtensionType::SERVER_NAME));
        assert_eq!(give(server, &client.finished()).unwrap().statuses, [Status::Established]);
        assert_eq!(server.server_name(), None);
    });
}

/// Which credential answers is the order of the credentials, whatever the order of the
/// schemes: each of two for the name is used when it is the first.
#[test]
fn the_credential_is_the_first_that_fits_what_the_client_offers() {
    trusting(|verifier| {
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        for first in [0, 1] {
            let held = [Held::new(&pki().p256), Held::new(&pki().ed25519)];
            let credentials = [held[first].credential(), held[1 - first].credential()];
            let server_config = ServerConfig::new(&credentials).unwrap();
            with_pair(&client_config, &server_config, |client, server| {
                assert_established(&run(client, server, usize::MAX));
            });
            let signed = held.each_ref().map(|held| held.key.signed.get());
            assert_eq!((signed[first], signed[1 - first]), (1, 0), "{first}");
        }
        // One the client offers no scheme for is passed over for one it does.
        let held = [Held::new(&pki().p256), Held::new(&pki().ed25519)];
        let credentials = [held[0].credential(), held[1].credential()];
        let server_config = ServerConfig::new(&credentials).unwrap();
        let client_config =
            client_config.with_signature_schemes(&[SignatureScheme::ED25519]).unwrap();
        with_pair(&client_config, &server_config, |client, server| {
            // (The path's P-256 signatures are not ones the client offered.)
            let _ = run(client, server, usize::MAX);
        });
        assert_eq!((held[0].key.signed.get(), held[1].key.signed.get()), (0, 1));
    });
}

/// The handshake buffer a configuration asks for holds the flight of any of its
/// credentials: the longest chain and the longest signature among them.
#[test]
fn the_flight_length_is_that_of_the_longest_credential() {
    let (p256, rsa) = (Held::new(&pki().p256), Held::new(&pki().rsa));
    p256.key.max_signature_len.set(72);
    assert!(p256.chain.len() < rsa.chain.len());
    let alone = ServerConfig::new(&[rsa.credential()]).unwrap().flight_len();
    let lesser = ServerConfig::new(&[p256.credential()]).unwrap().flight_len();
    assert_eq!(alone - lesser, rsa.chain.len() - p256.chain.len() + 256 - 72);
    for credentials in
        [[p256.credential(), rsa.credential()], [rsa.credential(), p256.credential()]]
    {
        assert_eq!(ServerConfig::new(&credentials).unwrap().flight_len(), alone);
    }
    // And the EncryptedExtensions of the longest protocol name there is to select.
    let protocols: [&[u8]; 2] = [b"h2", b"http/1.1"];
    let credentials = [rsa.credential()];
    let named = ServerConfig::new(&credentials).unwrap().with_alpn_protocols(&protocols);
    assert_eq!(named.unwrap().flight_len(), alone + 8);
}

/// A credential's key is its certificate's as far as its handle says: the algorithm,
/// and an EC key's curve.
#[test]
fn a_credential_whose_key_is_on_another_curve_than_its_certificate_is_refused() {
    let mut held = Held::new(&pki().p384);
    assert!(ServerConfig::new(&[held.credential()]).is_ok());
    held.chain = pki().p256.chain.concat();
    let refused = TLSError::InvalidInput("a credential's certificate is not its key's");
    assert_eq!(ServerConfig::new(&[held.credential()]).map(drop), Err(refused));
    trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        assert_eq!(config.with_credential(held.credential()).map(drop), Err(refused));
    });
}

/// An `rsaEncryption` key is its certificate's whether or not the certificate writes the
/// algorithm's NULL parameters.
#[test]
fn an_rsa_certificate_without_the_null_parameters_is_its_keys() {
    let mut held = Held::new(&pki().rsa);
    let chain = &pki().rsa.chain;
    let mut leaf = chain[0].clone();
    // The SubjectPublicKeyInfo's AlgorithmIdentifier: rsaEncryption, NULL.
    let with_null =
        [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
    let at = leaf.windows(with_null.len()).position(|w| w == with_null).unwrap();
    // The NULL goes, and with it two octets of the certificate, the TBSCertificate and
    // the SubjectPublicKeyInfo, each of a two-octet length.
    for header in [0, 4, at - 4] {
        assert_eq!(leaf[header..header + 2], [0x30, 0x82]);
        let len = u16::from_be_bytes([leaf[header + 2], leaf[header + 3]]) - 2;
        leaf[header + 2..header + 4].copy_from_slice(&len.to_be_bytes());
    }
    leaf[at + 1] = 0x0b;
    leaf.drain(at + 13..at + 15);
    let parsed = X509Certificate::from_der(&leaf).unwrap();
    assert!(parsed.tbs().subject_public_key_info.algorithm.parameters.is_none());
    held.chain = leaf;
    assert!(ServerConfig::new(&[held.credential()]).is_ok());
}

#[test]
fn records_are_no_longer_than_the_limit_each_end_gave() {
    trusting(|verifier| {
        let held = Held::new(&pki().rsa);
        let credentials = [held.credential()];
        for (clients, servers) in
            [(Some(64), Some(16385)), (Some(16385), Some(100)), (Some(70), Some(90))]
        {
            let server_config =
                ServerConfig::new(&credentials).unwrap().with_record_size_limit(servers).unwrap();
            let client_config =
                ClientConfig::new(HOST, verifier).unwrap().with_record_size_limit(clients).unwrap();
            with_pair(&client_config, &server_config, |client, server| {
                let mut seen = run(client, server, usize::MAX);
                assert_established(&seen);
                assert_eq!(client.send(&[1; 300]), Ok(300));
                assert_eq!(server.send(&[2; 300]), Ok(300));
                shuttle(client, server, usize::MAX, &mut seen);
                assert_eq!((seen[0].data.len(), seen[1].data.len()), (300, 300));
                // A protected record is its plaintext, the content type among it, and a
                // tag; the ClientHello and the ServerHello are not protected.
                let longest = |seen: &Seen| {
                    seen.records()
                        .iter()
                        .skip(1)
                        .filter(|r| r.0 == 0x17)
                        .map(|r| r.1)
                        .max()
                        .unwrap()
                };
                // 300 octets fill a record of the smaller limits.
                for (end, limit) in [(1, clients.unwrap()), (0, servers.unwrap())] {
                    let (longest, limit) = (longest(&seen[end]), usize::from(limit) + 16);
                    assert!(longest <= limit);
                    assert!(longest == limit || limit > 300);
                }
            });
        }
        // A server that sends no limit does not hold the client to one either, nor
        // itself to the client's: the extension is not negotiated (RFC 8449 Section 4).
        let server_config =
            ServerConfig::new(&credentials).unwrap().with_record_size_limit(None).unwrap();
        let client_config =
            ClientConfig::new(HOST, verifier).unwrap().with_record_size_limit(Some(64)).unwrap();
        let (mut one, mut two) = (Buffers::new(), Buffers::new());
        let mut client = connect(&client_config, &mut one);
        let mut server = serve(&server_config, &mut two);
        let seen = run(&mut client, &mut server, usize::MAX);
        assert_established(&seen);
        assert!(seen[1].records().iter().any(|record| record.1 > 64 + 16));
    });
}

/// Appendix E.4: "if the client sends a non-empty session ID, the server MUST send the
/// change_cipher_spec", after its ServerHello, and it takes the client's.
#[test]
fn the_compatibility_mode_is_the_clients_to_ask_for() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let server_config = ServerConfig::new(&credentials).unwrap();
        for mode in [false, true] {
            let client_config =
                ClientConfig::new(HOST, verifier).unwrap().with_compatibility_mode(mode);
            with_pair(&client_config, &server_config, |client, server| {
                let seen = run(client, server, usize::MAX);
                assert_established(&seen);
                let types = |seen: &Seen| seen.records().iter().map(|r| r.0).collect::<Vec<_>>();
                // The server: its ServerHello, then the change_cipher_spec or not.
                assert_eq!(types(&seen[1])[1] == 0x14, mode);
                assert_eq!(
                    types(&seen[1]).iter().filter(|t| **t == 0x14).count(),
                    usize::from(mode)
                );
                // The client: its ClientHello, the change_cipher_spec, its Finished.
                let expected: &[u8] = if mode { &[0x16, 0x14, 0x17] } else { &[0x16, 0x17] };
                assert_eq!(types(&seen[0]), expected);
            });
        }
    });
}

#[test]
fn data_goes_both_ways_however_the_transport_cuts_it() {
    trusting(|verifier| {
        let held = Held::new(&pki().rsa);
        let credentials = [held.credential()];
        let server_config = ServerConfig::new(&credentials).unwrap();
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        let (up, down): (Vec<u8>, Vec<u8>) = (
            (0..40_000u32).map(|i| i as u8).collect(),
            (0..50_000u32).map(|i| (i * 7) as u8).collect(),
        );
        for chunk in [1, 7, 1000, usize::MAX] {
            with_pair(&client_config, &server_config, |client, server| {
                let mut seen = run(client, server, chunk);
                assert_established(&seen);
                // More than the outgoing buffers hold: each end sends as there is room.
                let (mut sent_up, mut sent_down) = (0, 0);
                while sent_up < up.len() || sent_down < down.len() {
                    sent_up += client.send(&up[sent_up..]).unwrap();
                    sent_down += server.send(&down[sent_down..]).unwrap();
                    shuttle(client, server, chunk.max(4096), &mut seen);
                }
                assert_eq!(seen[1].data, up);
                assert_eq!(seen[0].data, down);
            });
        }
    });
}

/// The smallest buffers a server takes, a client that takes records of 64 octets, and a
/// transport of one octet at a time: the flight goes out as there is room for it.
#[test]
fn the_flight_goes_out_through_the_smallest_buffers() {
    trusting(|verifier| {
        let held = Held::new(&pki().rsa);
        let credentials = [held.credential()];
        let server_config =
            ServerConfig::new(&credentials).unwrap().with_record_size_limit(Some(64)).unwrap();
        let client_config = ClientConfig::new(HOST, verifier)
            .unwrap()
            .with_compatibility_mode(false)
            .with_record_size_limit(Some(64))
            .unwrap();
        // The least there may be, and a length that leaves room for 30 octets of a
        // record's 63 after the records that fit.
        let sliver = (MIN_OUTGOING_LEN - 52).next_multiple_of(85) + 52;
        for outgoing in [MIN_OUTGOING_LEN, sliver] {
            let mut one = Buffers::new();
            let mut two = Buffers {
                incoming: vec![0; MIN_INCOMING_LEN],
                outgoing: vec![0; outgoing],
                handshake: vec![0; server_config.flight_len().max(2048)],
            };
            let mut client = connect(&client_config, &mut one);
            let mut server = serve(&server_config, &mut two);
            let mut seen = run(&mut client, &mut server, 1);
            assert_established(&seen);
            // The flight's records are of the limit but for the last: none is a sliver of
            // the room that happened to be left.
            let flight: Vec<usize> =
                seen[1].records().iter().skip(1).map(|record| record.1).collect();
            let (last, full) = flight.split_last().unwrap();
            assert!(full.iter().all(|len| *len == 64 + 16) && *last <= 64 + 16, "{flight:?}");
            // What there is room for, in records of 63 octets.
            let sent = server.send(&[5; 3000]).unwrap();
            assert!(0 < sent && sent < 3000);
            shuttle(&mut client, &mut server, 1, &mut seen);
            assert_eq!(seen[0].data, vec![5; sent]);
            assert!(seen[1].records().iter().skip(1).all(|record| record.1 <= 64 + 16));
        }
    });
}

/// Nothing is read while a flight is waiting to go out: what a client sent on the heels
/// of its ClientHello is met only after the whole flight.
#[test]
fn nothing_is_read_until_the_flight_is_out() {
    let held = Held::new(&pki().rsa);
    // A chain long enough that the buffer is filled several times over.
    let mut chain = pki().rsa.chain.concat();
    chain.extend(pki().rsa.chain[1..].concat().repeat(8));
    let credentials = [Credential::new(&held.key, &chain)];
    let config = ServerConfig::new(&credentials).unwrap();
    let mut buffers = Buffers { outgoing: vec![0; MIN_OUTGOING_LEN], ..Buffers::new() };
    let mut server = serve(&config, &mut buffers);
    // Records of 64 octets, so that the flight is more than the buffer holds.
    let mut client = Client::new(&Hello { limit: Some(64), ..Hello::default() });
    let mut input = client.hello_record();
    input.extend([0x17, 3, 3, 0, 20]);
    input.extend([0xab; 20]);
    assert_eq!(server.read_tls(&input), input.len());
    let mut out = Vec::new();
    let mut waited = 0;
    let error = loop {
        match server.process(&mut rng()) {
            Ok(Status::WantsWrite) => {
                waited += 1;
                out.extend(written(&mut server));
            }
            Ok(_) => {}
            Err(error) => break error,
        }
    };
    assert_eq!(error, TLSError::BadRecordMAC);
    assert!(waited > 1);
    // The alert follows the flight.
    out.extend(written(&mut server));
    let alert = out.split_off(out.len() - (5 + 2 + 1 + 16));
    let (_, rest) = client.read_server_hello(&out);
    client.read_flight(rest);
    assert_eq!(client.open(&alert).unwrap(), (ContentType::Alert, vec![2, 20]));
}

#[test]
fn each_end_closes_its_side_and_the_other_goes_on() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let server_config = ServerConfig::new(&credentials).unwrap();
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        // The server closes first.
        with_pair(&client_config, &server_config, |client, server| {
            let mut seen = run(client, server, usize::MAX);
            assert_eq!(server.send(b"last"), Ok(4));
            assert_eq!(server.close(), Ok(()));
            assert_eq!(server.send(b"more"), Err(TLSError::Closed));
            assert_eq!(server.close(), Ok(()));
            assert_eq!(client.send(b"still"), Ok(5));
            shuttle(client, server, usize::MAX, &mut seen);
            assert!(seen[0].closed() && !seen[1].closed());
            assert_eq!((&seen[0].data[..], &seen[1].data[..]), (&b"last"[..], &b"still"[..]));
            assert_eq!(client.close(), Ok(()));
            shuttle(client, server, usize::MAX, &mut seen);
            assert!(seen[1].closed());
            assert_eq!(server.end_of_input(), Ok(()));
            assert_eq!(server.process(&mut rng()), Ok(Status::PeerClosed));
        });
        // The client closes first, and the transport ends before or after it has.
        with_pair(&client_config, &server_config, |client, server| {
            let mut seen = run(client, server, usize::MAX);
            assert_eq!(client.close(), Ok(()));
            shuttle(client, server, usize::MAX, &mut seen);
            assert!(seen[1].closed() && !seen[0].closed());
            assert_eq!(server.send(b"still"), Ok(5));
            shuttle(client, server, usize::MAX, &mut seen);
            assert_eq!(seen[0].data, b"still");
        });
        with_pair(&client_config, &server_config, |client, server| {
            run(client, server, usize::MAX);
            // "If a transport-level close is received prior to a "close_notify", the
            // receiver cannot know that all the data that was sent has been received".
            assert_eq!(server.end_of_input(), Err(TLSError::Truncated));
            assert_eq!(server.process(&mut rng()), Err(TLSError::Truncated));
            assert!(!server.wants_write());
        });
        // Before the handshake is done, closing cancels it.
        with_pair(&client_config, &server_config, |client, server| {
            assert_eq!(server.close(), Ok(()));
            let seen = run(client, server, usize::MAX);
            assert_eq!(seen[1].records(), [(0x15, 2), (0x15, 2)]);
            assert_eq!(seen[1].error, Some(TLSError::Closed));
            // What the client is left with is a handshake that failed, not a close.
            let canceled = TLSError::AlertReceived(AlertDescription::CloseNotify);
            assert_eq!((seen[0].error, seen[0].closed()), (Some(canceled), false));
            assert_eq!(client.end_of_input(), Err(canceled));
            assert!(server.is_handshaking());
        });
    });
}

/*** A scripted client ***/

fn default_config<T>(test: impl FnOnce(&ServerConfig<'_>, &Held) -> T) -> T {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    test(&ServerConfig::new(&credentials).unwrap(), &held)
}

/// Gives the server a ClientHello and reads its answer: the scripted client, with the
/// server's application key to read under, and what the server said.
fn accept(
    server: &mut ServerConnection<'_, '_>,
    hello: &Hello,
) -> Result<(Client, Answer, Flight), TLSError> {
    let mut client = Client::new(hello);
    let taken = give(server, &client.hello_record())?;
    assert_eq!(taken.statuses, [Status::Progressed]);
    let (answer, rest) = client.read_server_hello(&taken.written);
    let flight = client.read_flight(rest);
    // Nothing is sent to a client that has not finished the handshake.
    assert!(server.is_handshaking());
    assert!(same(server.send(b"early").unwrap_err(), TLSError::InvalidInput("")));
    assert!(!server.wants_write());
    Ok((client, answer, flight))
}

/// A whole handshake with a client that does as it should.
fn establish(server: &mut ServerConnection<'_, '_>, hello: &Hello) -> (Client, Answer, Flight) {
    let (mut client, answer, flight) = accept(server, hello).unwrap();
    let taken = give(server, &client.finished()).unwrap();
    assert_eq!(taken.statuses, [Status::Established]);
    assert!(taken.written.is_empty(), "nothing answers the client's Finished");
    assert!(!server.is_handshaking());
    (client, answer, flight)
}

/// The server has failed with `error`: its alert was written once, under the keys the
/// scripted client reads with if it has them, and everything now returns the error.
fn assert_dead(
    server: &mut ServerConnection<'_, '_>,
    client: Option<&mut Client>,
    error: TLSError,
) {
    let out = written(server);
    match error.alert() {
        Some(description) => {
            let (record, rest) = split_record(&out);
            assert!(rest.is_empty(), "one alert");
            let (content_type, content) = match client {
                Some(client) => client.open(record).unwrap(),
                None => {
                    let (content_type, content) = record::read_plaintext(record).unwrap();
                    (content_type, content.to_vec())
                }
            };
            assert_eq!(content_type, ContentType::Alert);
            assert_eq!(content, Alert::new(description).encode());
            assert_eq!(content[0], 2, "fatal");
        }
        None => assert!(out.is_empty()),
    }
    assert_eq!(server.process(&mut rng()), Err(error));
    assert_eq!(server.send(b"x"), Err(error));
    assert_eq!(server.close(), Err(error));
    assert_eq!(server.read_tls(&[0x17, 3, 3, 0, 1, 0]), 6);
    assert_eq!(server.process(&mut rng()), Err(error));
    assert!(!server.wants_write());
    assert_eq!(server.recv_out(&mut [0; 8]), 0);
}

/// The error a server ends with when it is given `input` first, after the checks of
/// [`assert_dead`].
fn refused_input(config: &ServerConfig<'_>, input: &[u8]) -> TLSError {
    let mut buffers = Buffers::new();
    let mut server = serve(config, &mut buffers);
    let error = give(&mut server, input).expect_err("the client was not refused");
    assert!(server.is_handshaking());
    assert_eq!(server.cipher_suite(), None, "the keys are gone");
    assert_dead(&mut server, None, error);
    error
}

fn refused(config: &ServerConfig<'_>, hello: &Hello) -> TLSError {
    refused_input(config, &Client::new(hello).hello_record())
}

/// The alert each rule on a ClientHello names, one departure at a time.
#[test]
fn a_client_hello_that_breaks_a_rule_is_refused_with_the_rules_alert() {
    use AlertDescription as A;
    use NamedGroup as G;
    let hello = Hello::default;
    let unknown_suite = CipherSuite(0x1304);
    let cases: Vec<(&str, Hello, A)> = vec![
        // Appendix E.2 and Section 4.3.1.
        ("no supported_versions", Hello { versions: None, ..hello() }, A::ProtocolVersion),
        (
            "TLS 1.2 alone",
            Hello { versions: Some(vec![ProtocolVersion::TLS_1_2]), ..hello() },
            A::ProtocolVersion,
        ),
        // Section 4.2.2.
        ("a compression method", Hello { compression: 1, ..hello() }, A::IllegalParameter),
        // Sections 9.2 and 4.3.3.
        ("no signature_algorithms", Hello { schemes: None, ..hello() }, A::MissingExtension),
        (
            "no supported_groups and no key_share",
            Hello { groups: None, shares: None, ..hello() },
            A::MissingExtension,
        ),
        ("no key_share", Hello { shares: None, ..hello() }, A::MissingExtension),
        ("no supported_groups", Hello { groups: None, ..hello() }, A::MissingExtension),
        // A pre-shared key is not taken, so what a full handshake needs is still needed.
        (
            "a pre-shared key and no signature_algorithms",
            Hello { psk: Psk::Offered, schemes: None, ..hello() },
            A::MissingExtension,
        ),
        (
            "a pre-shared key and no groups",
            Hello { psk: Psk::Offered, groups: None, shares: None, ..hello() },
            A::MissingExtension,
        ),
        // Section 4.3.9.
        (
            "a pre-shared key without its modes",
            Hello { psk: Psk::WithoutModes, ..hello() },
            A::MissingExtension,
        ),
        // Section 4.3.11: "The "pre_shared_key" extension MUST be the last extension".
        ("a pre-shared key not last", Hello { psk: Psk::NotLast, ..hello() }, A::IllegalParameter),
        // Section 4.2.1.
        (
            "no suite in common",
            Hello { suites: vec![unknown_suite], ..hello() },
            A::HandshakeFailure,
        ),
        (
            "no group in common",
            Hello { groups: Some(vec![G(0x0019)]), shares: Some(vec![G(0x0019)]), ..hello() },
            A::HandshakeFailure,
        ),
        // Section 4.3.8.
        (
            "a share for a group that is not listed",
            Hello { groups: Some(vec![G::X25519]), shares: Some(vec![G::SECP256R1]), ..hello() },
            A::IllegalParameter,
        ),
        (
            "two shares for a group",
            Hello { shares: Some(vec![G::X25519, G::X25519]), ..hello() },
            A::IllegalParameter,
        ),
        (
            "shares out of the order of the groups",
            Hello { shares: Some(vec![G::SECP256R1, G::X25519]), ..hello() },
            A::IllegalParameter,
        ),
        (
            "a share that is not one of its group",
            Hello { first_share: Some(vec![1; 31]), ..hello() },
            A::IllegalParameter,
        ),
        // Sections 4.2.1 and 4.5.2: an ECDSA key signs under no scheme offered here, the
        // SHA-1 one least of all.
        (
            "no scheme the key signs under",
            Hello {
                schemes: Some(vec![
                    SignatureScheme::ED25519,
                    SignatureScheme::RSA_PSS_RSAE_SHA256,
                    SignatureScheme::ECDSA_SECP384R1_SHA384,
                    SignatureScheme::ECDSA_SHA1,
                ]),
                ..hello()
            },
            A::HandshakeFailure,
        ),
        // RFC 6066 Section 3: a HostName that is not text a DNS name could be.
        (
            "a name that is not UTF-8",
            Hello { host: Some(vec![b'a', 0xff, b'b']), ..hello() },
            A::IllegalParameter,
        ),
        (
            "a name with a zero octet",
            Hello { host: Some(b"server\0.test".to_vec()), ..hello() },
            A::IllegalParameter,
        ),
        ("a name too long", Hello { host: Some(vec![b'a'; 254]), ..hello() }, A::IllegalParameter),
        // `opaque HostName<1..2^16-1>`.
        (
            "an empty name",
            Hello {
                host: None,
                extra: vec![(ExtensionType::SERVER_NAME, vec![0, 3, 0, 0, 0])],
                ..hello()
            },
            A::DecodeError,
        ),
        // RFC 8449 Section 4.
        ("a record size limit under 64", Hello { limit: Some(63), ..hello() }, A::IllegalParameter),
    ];
    default_config(|config, held| {
        for (what, hello, alert) in &cases {
            assert_eq!(refused(config, hello).alert(), Some(*alert), "{what}");
        }
        assert_eq!(held.key.signed.get(), 0);
    });
}

/*** The ML-KEM groups (draft-ietf-tls-mlkem-11) ***/

const MLKEM_GROUPS: [SupportedGroup; 3] =
    [SupportedGroup::MLKEM512, SupportedGroup::MLKEM768, SupportedGroup::MLKEM1024];

/// The registry has the three as not recommended (Section 6): a server takes one only
/// when its configuration names it, and a client of the defaults has none to give it.
#[test]
fn an_mlkem_group_is_taken_only_when_configured() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let defaults = ServerConfig::new(&credentials).unwrap();
    for group in MLKEM_GROUPS {
        let named = group.named_group();
        let hello =
            Hello { groups: Some(vec![named]), shares: Some(vec![named]), ..Hello::default() };
        let error = refused(&defaults, &hello);
        assert_eq!(error, TLSError::HandshakeFailure("no group in common"), "{group:?}");

        let groups = [group];
        let config = ServerConfig::new(&credentials).unwrap().with_groups(&groups).unwrap();
        let mut buffers = Buffers::new();
        let mut server = serve(&config, &mut buffers);
        let mut client = Client::new(&hello);
        let taken = give(&mut server, &client.hello_record()).unwrap();
        let (answer, rest) = client.read_server_hello(&taken.written);
        assert_eq!(answer.group, named);
        client.read_flight(rest);
        let taken = give(&mut server, &client.finished()).unwrap();
        assert_eq!(taken.statuses, [Status::Established]);
        assert_eq!(server.group(), Some(group));

        trusting(|verifier| {
            let client_config = ClientConfig::new(HOST, verifier).unwrap();
            with_pair(&client_config, &config, |client, server| {
                let seen = run(client, server, usize::MAX);
                assert_eq!(seen[1].error, Some(TLSError::HandshakeFailure("no group in common")));
            });
        });
    }
}

/// "the server MUST perform the encapsulation key check described in Section 7.2 of
/// [FIPS203] on the client's encapsulation key, and abort with an illegal_parameter
/// alert if it fails" (Section 4.2): the length, and every coefficient below q.
#[test]
fn an_mlkem_share_that_fails_the_encapsulation_key_check_is_an_illegal_parameter() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    for group in MLKEM_GROUPS {
        let groups = [group];
        let config = ServerConfig::new(&credentials).unwrap().with_groups(&groups).unwrap();
        let named = group.named_group();
        let hello =
            Hello { groups: Some(vec![named]), shares: Some(vec![named]), ..Hello::default() };
        let mut good = vec![0u8; group.client_share_len()];
        AnyClientKeyShare::generate(group, &mut rng()).unwrap().share_out(&mut good).unwrap();

        // The first coefficient as 0xFFF, which is not below q.
        let mut not_reduced = good.clone();
        not_reduced[0] = 0xFF;
        not_reduced[1] |= 0x0F;
        let error = refused(&config, &Hello { first_share: Some(not_reduced), ..hello.clone() });
        assert_eq!(
            error,
            TLSError::IllegalParameter("a key share that fails the encapsulation key check"),
            "{group:?}"
        );
        assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));

        for len in [good.len() - 1, good.len() + 1] {
            let mut share = good.clone();
            share.resize(len, 0);
            let error = refused(&config, &Hello { first_share: Some(share), ..hello.clone() });
            assert_eq!(
                error,
                TLSError::IllegalParameter("a client key share of the wrong length"),
                "{group:?}"
            );
        }
    }
}

/// The server's order between an ML-KEM group and another, enforced by a retry and not:
/// to the ML-KEM group from x25519, and from it to the hybrid.
#[test]
fn the_servers_group_order_is_enforced_for_an_mlkem_group() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let cases = [
            (SupportedGroup::MLKEM1024, SupportedGroup::X25519),
            (SupportedGroup::MLKEM768, SupportedGroup::Secp384r1),
            (SupportedGroup::X25519MLKEM768, SupportedGroup::MLKEM512),
        ];
        for (first, shared) in cases {
            for enforced in [false, true] {
                let server_groups = [first, shared];
                let server_config = ServerConfig::new(&credentials)
                    .unwrap()
                    .with_groups(&server_groups)
                    .unwrap()
                    .with_group_order_enforced(enforced);
                let client_groups = [shared, first];
                let client_config = ClientConfig::new(HOST, verifier)
                    .unwrap()
                    .with_compatibility_mode(false)
                    .with_groups(&client_groups, &client_groups[..1])
                    .unwrap();
                with_pair(&client_config, &server_config, |client, server| {
                    let seen = run(client, server, usize::MAX);
                    assert_established(&seen);
                    let group = if enforced { first } else { shared };
                    assert_eq!((client.group(), server.group()), (Some(group), Some(group)));
                    // A retry is a second ClientHello: one more handshake record from
                    // the client before its Finished.
                    let hellos =
                        seen[0].records().iter().take_while(|record| record.0 == 0x16).count();
                    assert_eq!(hellos, 1 + usize::from(enforced), "{first:?} {shared:?}");
                });
            }
        }
    });
}

/// A client that authenticates, under each ML-KEM group.
#[test]
fn a_client_authenticates_under_an_mlkem_group() {
    trusting(|verifier| {
        trusting_clients(|client_verifier| {
            for (group, suite) in MLKEM_GROUPS.into_iter().zip([CHACHA, AES128, AES256]) {
                let own = Held::new(&pki().p256);
                let credentials = [own.credential()];
                let (groups, suites) = ([group], [suite]);
                let server_config = ServerConfig::new(&credentials)
                    .unwrap()
                    .with_groups(&groups)
                    .unwrap()
                    .with_client_certificate_required(client_verifier)
                    .unwrap();
                let held = Held::new(&pki().ed25519);
                let client_config = ClientConfig::new(HOST, verifier)
                    .unwrap()
                    .with_cipher_suites(&suites)
                    .unwrap()
                    .with_groups(&groups, &groups)
                    .unwrap()
                    .with_credential(held.credential())
                    .unwrap();
                with_pair(&client_config, &server_config, |client, server| {
                    assert_established(&run(client, server, 500));
                    assert_eq!((client.group(), server.group()), (Some(group), Some(group)));
                    assert_eq!(server.cipher_suite(), Some(suite));
                    assert_eq!(held.key.signed.get(), 1);
                    assert_eq!(peer_chain(server), Some(pki().ed25519.chain.clone()));
                });
            }
        });
    });
}

/// Encapsulation refuses an RNG below the parameter set's strength, and such a group is
/// not one the server has: the next of its groups the client shared is taken.
#[test]
fn an_mlkem_group_the_servers_rng_is_too_weak_for_is_passed_over() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let groups =
            [SupportedGroup::MLKEM1024, SupportedGroup::MLKEM768, SupportedGroup::MLKEM512];
        let server_config = ServerConfig::new(&credentials).unwrap().with_groups(&groups).unwrap();
        let client_config =
            ClientConfig::new(HOST, verifier).unwrap().with_groups(&groups, &groups).unwrap();
        let cases = [
            (SecurityStrength::_256bit, Some(SupportedGroup::MLKEM1024)),
            (SecurityStrength::_192bit, Some(SupportedGroup::MLKEM768)),
            (SecurityStrength::_128bit, Some(SupportedGroup::MLKEM512)),
            (SecurityStrength::_112bit, None),
        ];
        for (strength, expected) in cases {
            let (mut one, mut two) = (Buffers::new(), Buffers::new());
            let mut client = connect(&client_config, &mut one);
            let mut server = serve(&server_config, &mut two);
            let seed: [u8; 251] = core::array::from_fn(|i| i as u8);
            let mut weak = FixedSeedRNG::new(seed);
            weak.set_security_strength(strength);
            let mut seen = <[Seen; 2]>::default();
            shuttle_with(
                [&mut client, &mut server],
                [&mut rng(), &mut weak],
                usize::MAX,
                &mut seen,
            );
            match expected {
                Some(group) => {
                    assert_established(&seen);
                    assert_eq!(server.group(), Some(group));
                    assert_eq!(client.group(), Some(group));
                }
                None => assert!(same(seen[1].error.unwrap(), TLSError::HandshakeFailure(""))),
            }
        }
    });
}

/*** HelloRetryRequest ***/

/// A client and a server of this crate whose first ClientHello has no share for the
/// group the server would rather have: every pair of a group shares are sent for and
/// another the server puts first, the hybrid among them, with the compatibility mode and
/// without. The server asks once, and the key exchange is in its group.
#[test]
fn a_client_without_a_share_for_the_servers_group_is_asked_for_one() {
    trusting(|verifier| {
        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        for sent in SupportedGroup::ALL {
            for wanted in SupportedGroup::ALL.into_iter().filter(|group| *group != sent) {
                for mode in [false, true] {
                    let server_groups = [wanted];
                    let server_config = ServerConfig::new(&credentials)
                        .unwrap()
                        .with_groups(&server_groups)
                        .unwrap();
                    let client_shares = [sent];
                    let client_config = ClientConfig::new(HOST, verifier)
                        .unwrap()
                        .with_groups(&SupportedGroup::ALL, &client_shares)
                        .unwrap()
                        .with_compatibility_mode(mode);
                    with_pair(&client_config, &server_config, |client, server| {
                        let seen = run(client, server, 300);
                        assert_established(&seen);
                        assert_eq!((client.group(), server.group()), (Some(wanted), Some(wanted)));
                        assert_eq!(client.cipher_suite(), server.cipher_suite());
                        let types =
                            |seen: &Seen| seen.records().iter().map(|r| r.0).collect::<Vec<_>>();
                        // Appendix E.4: one change_cipher_spec from each end, the
                        // server's after its HelloRetryRequest and the client's before its
                        // second ClientHello.
                        let server_types = types(&seen[1]);
                        assert_eq!(server_types[0], 0x16);
                        assert_eq!(server_types[1] == 0x14, mode, "{sent:?} {wanted:?}");
                        let client_types = types(&seen[0]);
                        assert_eq!(client_types[1] == 0x14, mode);
                        for types in [server_types, client_types] {
                            assert_eq!(
                                types.iter().filter(|t| **t == 0x14).count(),
                                usize::from(mode)
                            );
                        }
                        assert_eq!(client.send(b"after a retry"), Ok(13));
                        assert_eq!(server.send(b"and back"), Ok(8));
                        let seen = run(client, server, usize::MAX);
                        assert_eq!(seen[1].data, b"after a retry");
                        assert_eq!(seen[0].data, b"and back");
                    });
                }
            }
        }
    });
}

/// The first ClientHello of the HelloRetryRequest tests: x25519 and secp256r1 listed, a
/// share for x25519, to a server that has secp256r1 alone.
fn retried<T>(
    first: &Hello,
    test: impl FnOnce(&mut ServerConnection<'_, '_>, &mut Client, Answer) -> T,
) -> T {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config =
        ServerConfig::new(&credentials).unwrap().with_groups(&[SupportedGroup::Secp256r1]).unwrap();
    let mut buffers = Buffers::new();
    let mut server = serve(&config, &mut buffers);
    let mut client = Client::new(first);
    let taken = give(&mut server, &client.hello_record()).unwrap();
    assert_eq!(taken.statuses, [Status::Progressed]);
    assert!(server.is_handshaking());
    let answer = client.read_retry(&taken.written);
    test(&mut server, &mut client, answer)
}

fn second(first: &Hello) -> Hello {
    Hello { shares: Some(vec![NamedGroup::SECP256R1]), ..first.clone() }
}

/// Sections 4.2.3, 4.2.4 and 4.3.8 and Appendix E.4: what a HelloRetryRequest says, and
/// the handshake after it, which is over `message_hash`, the HelloRetryRequest and the
/// second ClientHello, under the suite and in the group of the HelloRetryRequest.
#[test]
fn the_hello_retry_request_says_what_was_settled_and_the_handshake_goes_on_from_it() {
    for session_id in [Vec::new(), vec![7u8; 32]] {
        let first = Hello {
            session_id: session_id.clone(),
            suites: vec![CHACHA, AES256],
            alpn: vec![b"h2"],
            ..Hello::default()
        };
        retried(&first, |server, client, retry| {
            assert_eq!(retry.random, HELLO_RETRY_REQUEST_RANDOM);
            assert_eq!(retry.session_id_echo, session_id);
            assert_eq!(retry.suite, AES256, "the server's first, of the client's");
            assert_eq!(retry.group, NamedGroup::SECP256R1);
            // "The server's extensions MUST contain "supported_versions"", and "the
            // minimal set of extensions necessary": no cookie.
            assert_eq!(
                retry.extensions,
                [ExtensionType::KEY_SHARE, ExtensionType::SUPPORTED_VERSIONS]
            );
            assert_eq!(retry.change_cipher_spec, !session_id.is_empty());
            assert_eq!(server.group(), None);

            // The client's change_cipher_spec before its second ClientHello is dropped.
            let mut input = plaintext(ContentType::ChangeCipherSpec, &[1]);
            input.extend(client.second_hello(&second(&first)));
            let taken = give(server, &input).unwrap();
            let (answer, rest) = client.read_server_hello(&taken.written);
            assert_eq!((answer.suite, answer.group), (AES256, NamedGroup::SECP256R1));
            assert!(!answer.change_cipher_spec, "one change_cipher_spec, after the first message");
            // The CertificateVerify and the Finished are over the transcript kept here.
            client.read_flight(rest);
            let taken = give(server, &client.finished()).unwrap();
            assert_eq!(taken.statuses, [Status::Established]);
            assert_eq!(server.group(), Some(SupportedGroup::Secp256r1));
            let record = client.seal(ContentType::ApplicationData, b"after a retry");
            assert_eq!(give(server, &record).unwrap().data, b"after a retry");
        });
    }
}

/// `with_group_order_enforced`: the first of the server's groups that the client lists
/// is the one selected, by a HelloRetryRequest when the client sent no share for it
/// (Section 4.3.8); without it a group the client sent a share for comes first. One
/// HelloRetryRequest is all there is either way.
#[test]
fn the_servers_group_order_is_enforced_by_a_retry_when_asked_for() {
    use NamedGroup as G;
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let groups = [SupportedGroup::X25519MLKEM768, SupportedGroup::X25519];
    let config = |enforced| {
        ServerConfig::new(&credentials)
            .unwrap()
            .with_groups(&groups)
            .unwrap()
            .with_group_order_enforced(enforced)
    };
    // The client lists both and shares x25519 alone.
    let first = Hello {
        groups: Some(vec![G::X25519, G::X25519MLKEM768]),
        shares: Some(vec![G::X25519]),
        ..Hello::default()
    };

    let unenforced = config(false);
    let mut buffers = Buffers::new();
    let mut server = serve(&unenforced, &mut buffers);
    let mut client = Client::new(&first);
    let taken = give(&mut server, &client.hello_record()).unwrap();
    let (answer, _) = client.read_server_hello(&taken.written);
    assert_eq!(answer.group, G::X25519);

    let enforced = config(true);
    let mut buffers = Buffers::new();
    let mut server = serve(&enforced, &mut buffers);
    let mut client = Client::new(&first);
    let taken = give(&mut server, &client.hello_record()).unwrap();
    assert_eq!(client.read_retry(&taken.written).group, G::X25519MLKEM768);
    let again = Hello { shares: Some(vec![G::X25519MLKEM768]), ..first.clone() };
    let taken = give(&mut server, &client.second_hello(&again)).unwrap();
    let (answer, rest) = client.read_server_hello(&taken.written);
    assert_eq!(answer.group, G::X25519MLKEM768);
    client.read_flight(rest);
    let taken = give(&mut server, &client.finished()).unwrap();
    assert_eq!(taken.statuses, [Status::Established]);
    assert_eq!(server.group(), Some(SupportedGroup::X25519MLKEM768));

    // A second ClientHello that still has the other share is not asked a second time.
    let mut buffers = Buffers::new();
    let mut server = serve(&enforced, &mut buffers);
    let mut client = Client::new(&first);
    let taken = give(&mut server, &client.hello_record()).unwrap();
    client.read_retry(&taken.written);
    let error = give(&mut server, &client.second_hello(&first)).unwrap_err();
    assert!(same(error, TLSError::IllegalParameter("")), "{error:?}");

    // With a share for the first group there is no retry, whatever else was shared.
    let both = Hello { shares: Some(vec![G::X25519, G::X25519MLKEM768]), ..first.clone() };
    let mut buffers = Buffers::new();
    let mut server = serve(&enforced, &mut buffers);
    let mut client = Client::new(&both);
    let taken = give(&mut server, &client.hello_record()).unwrap();
    let (answer, _) = client.read_server_hello(&taken.written);
    assert_eq!(answer.group, G::X25519MLKEM768);
}

/// "the client MUST send the same ClientHello without modification, except as follows"
/// (Section 4.2.2): a second ClientHello that differs in anything else, or that does not
/// have the one key share asked for (Section 4.3.8), or that still has `early_data`
/// (Section 4.3.10), is an `illegal_parameter`, and is never answered with a second
/// HelloRetryRequest. What the list lets change, changes.
#[test]
fn a_second_client_hello_is_the_first_but_for_what_may_change() {
    use NamedGroup as G;
    let first = Hello { alpn: vec![b"h2"], ..Hello::default() };
    let good = second(&first);
    let mut p256_share = vec![0u8; 65];
    AnyClientKeyShare::generate(SupportedGroup::Secp256r1, &mut rng())
        .unwrap()
        .share_out(&mut p256_share)
        .unwrap();
    let cases = [
        ("the suites", Hello { suites: vec![AES128, CHACHA], ..good.clone() }),
        (
            "a suite more",
            Hello { suites: vec![AES128, AES256, CHACHA, CipherSuite(0x1304)], ..good.clone() },
        ),
        ("the session id", Hello { session_id: vec![1; 32], ..good.clone() }),
        (
            "the groups",
            Hello {
                groups: Some(vec![G::SECP256R1, G::X25519]),
                shares: Some(vec![G::SECP256R1]),
                ..good.clone()
            },
        ),
        (
            "the schemes",
            Hello { schemes: Some(vec![SignatureScheme::ECDSA_SECP256R1_SHA256]), ..good.clone() },
        ),
        ("the name", Hello { host: Some(b"other.test".to_vec()), ..good.clone() }),
        ("no name", Hello { host: None, ..good.clone() }),
        ("the protocols", Hello { alpn: vec![b"h3"], ..good.clone() }),
        ("a record size limit", Hello { limit: Some(1000), ..good.clone() }),
        (
            "the versions",
            Hello {
                versions: Some(vec![ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2]),
                ..good.clone()
            },
        ),
        (
            "a cookie that was not sent",
            Hello { extra: vec![(ExtensionType::COOKIE, vec![0, 1, 9])], ..good.clone() },
        ),
        (
            "an extension more",
            Hello { extra: vec![(ExtensionType(0xFFF0), vec![])], ..good.clone() },
        ),
        ("the same shares again", first.clone()),
        ("no shares", Hello { shares: Some(vec![]), ..good.clone() }),
        ("two shares", Hello { shares: Some(vec![G::X25519, G::SECP256R1]), ..good.clone() }),
        // One that would be a share for the group asked for, had it said so.
        (
            "a share for another group",
            Hello { shares: Some(vec![G::X25519]), first_share: Some(p256_share), ..good.clone() },
        ),
        ("early data", Hello { early_data: true, ..good.clone() }),
    ];
    for (what, hello) in &cases {
        retried(&first, |server, client, _| {
            let error = give(server, &client.second_hello(hello)).unwrap_err();
            assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter), "{what}");
            assert_dead(server, None, error);
        });
    }
    // The share asked for, and one more after it.
    let three = Some(vec![G::X25519, G::SECP256R1, G::SECP384R1]);
    let first_of_three = Hello { groups: three, ..first.clone() };
    retried(&first_of_three, |server, client, _| {
        let hello =
            Hello { shares: Some(vec![G::SECP256R1, G::SECP384R1]), ..first_of_three.clone() };
        let error = give(server, &client.second_hello(&hello)).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));
        assert_dead(server, None, error);
    });
    // An extension of another type with the same content.
    let other = |extension_type| Hello {
        extra: vec![(ExtensionType(extension_type), vec![1])],
        ..first.clone()
    };
    retried(&other(0xFFF0), |server, client, _| {
        let error = give(server, &client.second_hello(&second(&other(0xFFF1)))).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));
        assert_dead(server, None, error);
    });
    // The random, which the scripted client repeats unless it is a new one.
    retried(&first, |server, _, _| {
        let error = give(server, &Client::new(&good).hello_record()).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));
        assert_dead(server, None, error);
    });

    // Padding added and taken away, a pre-shared key that is another, and early data
    // that is gone are what the list allows.
    let padding = |len: usize| (ExtensionType::PADDING, vec![0u8; len]);
    // `OfferedPsks` with one identity and one binder, of `fill`, after the modes it needs.
    let offering = |fill: u8, hello: &Hello| {
        let mut psks = vec![fill; 45];
        psks[..4].copy_from_slice(&[0, 8, 0, 2]);
        psks[10..13].copy_from_slice(&[0, 33, 32]);
        let extra = vec![
            (ExtensionType::PSK_KEY_EXCHANGE_MODES, vec![1, 1]),
            (ExtensionType::PRE_SHARED_KEY, psks),
        ];
        Hello { extra, ..hello.clone() }
    };
    let pairs = [
        (first.clone(), Hello { extra: vec![padding(9)], ..good.clone() }),
        (Hello { extra: vec![padding(3)], ..first.clone() }, good.clone()),
        (
            Hello { early_data: true, psk: Psk::Offered, ..first.clone() },
            Hello { psk: Psk::Offered, ..good.clone() },
        ),
        (offering(0x11, &first), offering(0x22, &good)),
    ];
    for (first, second) in &pairs {
        retried(first, |server, client, _| {
            let taken = give(server, &client.second_hello(second)).unwrap();
            let (_, rest) = client.read_server_hello(&taken.written);
            client.read_flight(rest);
            let taken = give(server, &client.finished()).unwrap();
            assert_eq!(taken.statuses, [Status::Established]);
        });
    }
}

/// Section 4.3.10: after a HelloRetryRequest "The server then ignores early data by
/// skipping all records with an external content type of "application_data" ..., up to
/// the configured max_early_data_size"; and after the second ClientHello nothing is
/// passed over.
#[test]
fn early_data_before_a_second_client_hello_is_passed_over() {
    let early = |len: usize| {
        let mut record = vec![0x17, 3, 3, (len >> 8) as u8, len as u8];
        record.resize(5 + len, 0xab);
        record
    };
    let first = Hello { early_data: true, psk: Psk::Offered, ..Hello::default() };
    let good = Hello { early_data: false, ..second(&first) };
    retried(&first, |server, client, _| {
        let mut input = early(3000);
        input.extend(early(100));
        input.extend(client.second_hello(&good));
        let taken = give_by(server, &input, 700).unwrap();
        let (_, rest) = client.read_server_hello(&taken.written);
        client.read_flight(rest);
        // What does not open after the second ClientHello is what it always is.
        let error = give(server, &early(20)).unwrap_err();
        assert_eq!(error, TLSError::BadRecordMAC);
        assert_dead(server, Some(client), error);
    });
    // The whole allowance.
    retried(&first, |server, client, _| {
        let mut input = early(MAX_EARLY_DATA_SKIPPED - 100);
        input.extend(early(100));
        input.extend(client.second_hello(&good));
        let taken = give(server, &input).unwrap();
        client.read_server_hello(&taken.written);
    });
    // An octet more than the allowance.
    retried(&first, |server, _, _| {
        let mut input = early(MAX_EARLY_DATA_SKIPPED - 100);
        input.extend(early(101));
        let error = give(server, &input).unwrap_err();
        assert!(same(error, TLSError::UnexpectedMessage("")), "{error:?}");
        assert_dead(server, None, error);
    });
    // A client that did not say it sends early data has none passed over.
    for len in [20, 0] {
        retried(&Hello::default(), |server, _, _| {
            let error = give(server, &early(len)).unwrap_err();
            assert!(same(error, TLSError::UnexpectedMessage("")), "{error:?}");
            assert_dead(server, None, error);
        });
    }
}

/// The group a HelloRetryRequest asks for is one the RNG of that call is strong enough
/// for, and the RNG of the call the second ClientHello comes in has to be too.
#[test]
fn the_group_asked_for_is_one_the_rng_is_strong_enough_for() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    let seed: [u8; 251] = core::array::from_fn(|i| i as u8);
    let mut weak = FixedSeedRNG::new(seed);
    weak.set_security_strength(SecurityStrength::_128bit);
    let groups = vec![
        NamedGroup::X25519MLKEM768,
        NamedGroup::SECP384R1,
        NamedGroup::SECP256R1,
        NamedGroup::X25519,
    ];
    // Of the server's groups in its order, the hybrid needs 192 bits and x25519 is next.
    let first = Hello { groups: Some(groups), shares: Some(vec![]), ..Hello::default() };
    let mut buffers = Buffers::new();
    let mut server = serve(&config, &mut buffers);
    let mut client = Client::new(&first);
    let record = client.hello_record();
    assert_eq!(server.read_tls(&record), record.len());
    assert_eq!(server.process(&mut weak), Ok(Status::Progressed));
    assert_eq!(client.read_retry(&written(&mut server)).group, NamedGroup::X25519);

    let mut weaker = FixedSeedRNG::new(seed);
    weaker.set_security_strength(SecurityStrength::_112bit);
    let record =
        client.second_hello(&Hello { shares: Some(vec![NamedGroup::X25519]), ..first.clone() });
    assert_eq!(server.read_tls(&record), record.len());
    let error = server.process(&mut weaker).unwrap_err();
    assert!(same(error, TLSError::KeyExchange("")), "{error:?}");
    assert_dead(&mut server, None, error);
}

/// The RSASSA-PKCS1-v1_5 schemes "are not defined for use in signed TLS handshake
/// messages" (Section 4.3.3).
#[test]
fn an_rsa_key_signs_under_pss_or_not_at_all() {
    let held = Held::new(&pki().rsa);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    let pkcs1 = vec![
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA1,
        SignatureScheme::ECDSA_SECP256R1_SHA256,
    ];
    let error = refused(&config, &Hello { schemes: Some(pkcs1.clone()), ..Hello::default() });
    assert!(same(error, TLSError::HandshakeFailure("")));
    assert_eq!(held.key.signed.get(), 0);

    // With a PSS scheme among them, last, it is the one; the server's order decides
    // between two.
    let mut schemes = pkcs1;
    schemes.push(SignatureScheme::RSA_PSS_RSAE_SHA512);
    let mut buffers = Buffers::new();
    let mut server = serve(&config, &mut buffers);
    let (_, _, flight) =
        accept(&mut server, &Hello { schemes: Some(schemes.clone()), ..Hello::default() }).unwrap();
    assert_eq!(flight.scheme, SignatureScheme::RSA_PSS_RSAE_SHA512);
    schemes.push(SignatureScheme::RSA_PSS_RSAE_SHA384);
    let mut buffers = Buffers::new();
    let mut server = serve(&config, &mut buffers);
    let (_, _, flight) =
        accept(&mut server, &Hello { schemes: Some(schemes), ..Hello::default() }).unwrap();
    assert_eq!(flight.scheme, SignatureScheme::RSA_PSS_RSAE_SHA384);
}

#[test]
fn the_server_hello_and_the_flight_say_what_was_settled() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let protocols: [&[u8]; 1] = [b"h2"];
    let config = ServerConfig::new(&credentials)
        .unwrap()
        .with_alpn_protocols(&protocols)
        .unwrap()
        .with_record_size_limit(Some(1000))
        .unwrap();
    let mut randoms = Vec::new();
    for session_id in [vec![], vec![7u8; 32], vec![1, 2, 3]] {
        let mut buffers = Buffers::new();
        let mut server = serve(&config, &mut buffers);
        let hello = Hello {
            session_id: session_id.clone(),
            alpn: vec![b"h2"],
            limit: Some(0x4001),
            ..Hello::default()
        };
        let (_, answer, flight) = establish(&mut server, &hello);
        // Section 4.2.3 and Appendix E.4.
        assert_eq!(answer.session_id_echo, session_id);
        assert_eq!(answer.change_cipher_spec, !session_id.is_empty());
        assert_eq!(answer.suite, AES128);
        assert_eq!(answer.group, NamedGroup::X25519);
        assert_eq!(
            answer.extensions,
            [ExtensionType::KEY_SHARE, ExtensionType::SUPPORTED_VERSIONS]
        );
        // The random is the RNG's: none of the values of Section 4.2.3.
        assert!(
            !answer.random.ends_with(b"DOWNGRD\x01") && !answer.random.ends_with(b"DOWNGRD\x00")
        );
        randoms.push(answer.random);
        assert_eq!(
            flight.extensions,
            [
                (ExtensionType::SERVER_NAME, vec![]),
                (ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION, vec![0, 3, 2, b'h', b'2']),
                (ExtensionType::RECORD_SIZE_LIMIT, vec![0x03, 0xe8]),
            ]
        );
        assert_eq!(flight.chain, pki().p256.chain);
        assert_eq!(flight.scheme, SignatureScheme::ECDSA_SECP256R1_SHA256);
    }
    assert!(randoms[0] != randoms[1] && randoms[1] != randoms[2]);

    // A client that asks for nothing is told nothing.
    let mut buffers = Buffers::new();
    let mut server = serve(&config, &mut buffers);
    let (_, _, flight) = establish(&mut server, &Hello { host: None, ..Hello::default() });
    assert_eq!(flight.extensions, []);
    assert_eq!(server.server_name(), None);
    assert_eq!(server.alpn_protocol(), None);
}

/// "Handshake messages MAY be coalesced into a single TLSPlaintext record or fragmented
/// across several records" (Section 5.1), and a transport gives what it gives.
#[test]
fn a_client_hello_is_taken_however_it_is_cut_into_records_and_reads() {
    default_config(|config, _| {
        for (fragment, step) in [(usize::MAX, 1), (1, usize::MAX), (50, 3), (200, usize::MAX)] {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let mut client = Client::new(&Hello::default());
            let records: Vec<u8> = client
                .hello
                .chunks(fragment)
                .flat_map(|part| plaintext(ContentType::Handshake, part))
                .collect();
            let taken = give_by(&mut server, &records, step).unwrap();
            let (_, rest) = client.read_server_hello(&taken.written);
            client.read_flight(rest);
            let taken = give_by(&mut server, &client.finished(), step).unwrap();
            assert_eq!(taken.statuses.last(), Some(&Status::Established));
        }
    });
}

#[test]
fn records_out_of_place_before_the_client_hello_end_the_connection() {
    default_config(|config, _| {
        let client = Client::new(&Hello::default());
        let hello = &client.hello;
        let unexpected = TLSError::UnexpectedMessage("");
        // Section 5.1: the handshake keys follow the ClientHello, so nothing shares its
        // record.
        let mut two = hello.clone();
        two.extend_from_slice(hello);
        let cases: [(&str, Vec<u8>); 5] = [
            (
                "a message after the ClientHello in its record",
                plaintext(ContentType::Handshake, &two),
            ),
            ("a change_cipher_spec before it", plaintext(ContentType::ChangeCipherSpec, &[1])),
            ("application data before it", vec![0x17, 3, 3, 0, 2, b'h', b'i']),
            ("another message first", plaintext(ContentType::Handshake, &[20, 0, 0, 2, 1, 2])),
            (
                "an alert within it",
                [
                    plaintext(ContentType::Handshake, &hello[..10]),
                    plaintext(ContentType::Alert, &[1, 0]),
                ]
                .concat(),
            ),
        ];
        for (what, input) in &cases {
            assert!(same(refused_input(config, input), unexpected), "{what}");
        }
        // A message the handshake buffer does not hold is over a local limit.
        let mut long = vec![1, 0, 0x40, 0];
        long.resize(300, 0);
        let error = refused_input(config, &plaintext(ContentType::Handshake, &long));
        assert!(same(error, TLSError::LimitExceeded("")));
        // A record the incoming buffer does not hold is an overflow.
        let mut buffers = Buffers { incoming: vec![0; MIN_INCOMING_LEN], ..Buffers::new() };
        let limited = config.with_record_size_limit(Some(64)).unwrap();
        let mut server = serve(&limited, &mut buffers);
        let error = give(&mut server, &[0x16, 3, 1, 0x08, 0x01]).unwrap_err();
        assert_eq!(error, TLSError::RecordOverflow);
        // An alert from the client ends the connection without an answer.
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let error = give(&mut server, &plaintext(ContentType::Alert, &[2, 40])).unwrap_err();
        assert_eq!(error, TLSError::AlertReceived(AlertDescription::HandshakeFailure));
        assert!(!server.wants_write());
    });
}

/// What a client may not send between the server's flight and its own Finished.
#[test]
fn the_clients_finished_is_checked_and_nothing_else_is_taken_before_it() {
    #[derive(Clone, Copy, Debug)]
    enum Sends {
        WrongFinished,
        SecondClientHello,
        ApplicationData,
        FinishedSharingItsRecord,
        KeyUpdate,
        ClearRecord,
    }
    default_config(|config, _| {
        for sends in [
            Sends::WrongFinished,
            Sends::SecondClientHello,
            Sends::ApplicationData,
            Sends::FinishedSharingItsRecord,
            Sends::KeyUpdate,
            Sends::ClearRecord,
        ] {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
            let unexpected = TLSError::UnexpectedMessage("");
            let (input, expected) = match sends {
                // Section 4.5.3: decrypt_error.
                Sends::WrongFinished => {
                    let finished = client.finished_message(false);
                    (client.seal(ContentType::Handshake, &finished), TLSError::FinishedMismatch)
                }
                // Section 4.2.2: "if a server has negotiated TLS 1.3 and receives a
                // ClientHello at any other time, it MUST terminate the connection with an
                // "unexpected_message" alert".
                Sends::SecondClientHello => {
                    let hello = client.hello.clone();
                    (client.seal(ContentType::Handshake, &hello), unexpected)
                }
                Sends::ApplicationData => {
                    (client.seal(ContentType::ApplicationData, b"early"), unexpected)
                }
                // Section 5.1: the application keys follow the Finished.
                Sends::FinishedSharingItsRecord => {
                    let mut finished = client.finished_message(true);
                    finished.extend_from_slice(&[24, 0, 0, 1, 0]);
                    (client.seal(ContentType::Handshake, &finished), unexpected)
                }
                Sends::KeyUpdate => {
                    (client.seal(ContentType::Handshake, &[24, 0, 0, 1, 0]), unexpected)
                }
                // What is not protected where it must be does not open.
                Sends::ClearRecord => {
                    (plaintext(ContentType::Handshake, &client.finished_message(true)), unexpected)
                }
            };
            let error = give(&mut server, &input).expect_err("the client was not refused");
            assert!(same(error, expected), "{sends:?}: {error:?}");
            assert!(server.is_handshaking());
            // The alert is under the application key the server already writes with.
            assert_dead(&mut server, Some(&mut client), error);
        }
    });
}

#[test]
fn a_change_cipher_spec_is_dropped_during_the_handshake_and_refused_after_it() {
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
        let change_cipher_spec = plaintext(ContentType::ChangeCipherSpec, &[1]);
        let mut input = change_cipher_spec.repeat(3);
        input.extend(client.finished());
        let taken = give(&mut server, &input).unwrap();
        assert_eq!(taken.statuses.last(), Some(&Status::Established));
        // Section 5: "after the peer's Finished message, it MUST be treated as an
        // unexpected record type".
        let error = give(&mut server, &change_cipher_spec).unwrap_err();
        assert!(same(error, TLSError::UnexpectedMessage("")));
        assert_dead(&mut server, Some(&mut client), error);

        // One that is not the single octet 0x01 is not one to drop.
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
        let error = give(&mut server, &plaintext(ContentType::ChangeCipherSpec, &[2])).unwrap_err();
        assert!(same(error, TLSError::UnexpectedMessage("")));
        assert_dead(&mut server, Some(&mut client), error);
    });
}

#[test]
fn application_data_and_key_updates_after_the_handshake() {
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = establish(&mut server, &Hello::default());
        let taken =
            give(&mut server, &client.seal(ContentType::ApplicationData, b"hello")).unwrap();
        assert_eq!(taken.data, b"hello");
        assert_eq!(server.send(b"world"), Ok(5));
        let open = |client: &mut Client, out: &[u8]| {
            let mut contents = Vec::new();
            let mut rest = out;
            while !rest.is_empty() {
                let (record, after) = split_record(rest);
                contents.push(client.open(record).unwrap());
                rest = after;
            }
            contents
        };
        assert_eq!(
            open(&mut client, &written(&mut server)),
            [(ContentType::ApplicationData, b"world".to_vec())]
        );

        // Section 4.7.3: a KeyUpdate that asks for none moves the key read under.
        let mut input = client.key_update(KeyUpdate::NotRequested);
        input.extend(client.seal(ContentType::ApplicationData, b"under the next key"));
        let taken = give(&mut server, &input).unwrap();
        assert_eq!(taken.data, b"under the next key");
        assert!(taken.written.is_empty());
        // One that asks is answered before the next application data, under the old key,
        // and what follows is under the new one.
        let taken = give(&mut server, &client.key_update(KeyUpdate::Requested)).unwrap();
        let answer = open(&mut client, &taken.written);
        assert_eq!(answer, [(ContentType::Handshake, vec![24, 0, 0, 1, 0])]);
        client.update_read();
        assert_eq!(server.send(b"after"), Ok(5));
        assert_eq!(
            open(&mut client, &written(&mut server)),
            [(ContentType::ApplicationData, b"after".to_vec())]
        );

        // Empty application data is taken and nothing is given out for it.
        let taken = give(&mut server, &client.seal(ContentType::ApplicationData, b"")).unwrap();
        assert_eq!((taken.statuses, taken.data), (vec![Status::Progressed], vec![]));
    });
}

/// A NewSessionTicket is a server's to send (Section 4.6.1): a server refuses one in the
/// handshake as it does after it.
#[test]
fn a_new_session_ticket_in_the_handshake_ends_the_connection() {
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
        let ticket = client.ticket();
        let error = give(&mut server, &client.handshake(&ticket)).unwrap_err();
        assert!(same(error, TLSError::UnexpectedMessage("")), "{error:?}");
        assert_eq!(error.alert(), Some(AlertDescription::UnexpectedMessage));
    });
}

/// What a client may not send after the handshake (Sections 4.2.2 and 4.7).
#[test]
fn handshake_messages_that_are_not_a_clients_to_send_end_the_connection() {
    default_config(|config, _| {
        for which in 0..4 {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let (mut client, _, _) = establish(&mut server, &Hello::default());
            let (message, expected) = match which {
                0 => (client.hello.clone(), TLSError::UnexpectedMessage("")),
                1 => (client.ticket(), TLSError::UnexpectedMessage("")),
                // A KeyUpdate whose request is neither value, and one sharing its record.
                2 => (vec![24, 0, 0, 1, 2], TLSError::IllegalParameter("")),
                _ => (vec![24, 0, 0, 1, 0, 24, 0, 0, 1, 0], TLSError::UnexpectedMessage("")),
            };
            let error =
                give(&mut server, &client.seal(ContentType::Handshake, &message)).unwrap_err();
            assert!(same(error, expected), "{which}: {error:?}");
            assert_dead(&mut server, Some(&mut client), error);
        }
        // A record that does not open, and an alert.
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = establish(&mut server, &Hello::default());
        let mut record = client.seal(ContentType::ApplicationData, b"data");
        *record.last_mut().unwrap() ^= 1;
        let error = give(&mut server, &record).unwrap_err();
        assert_eq!(error, TLSError::BadRecordMAC);
        assert_dead(&mut server, Some(&mut client), error);

        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = establish(&mut server, &Hello::default());
        let error = give(&mut server, &client.alert(AlertDescription::InternalError)).unwrap_err();
        assert_eq!(error, TLSError::AlertReceived(AlertDescription::InternalError));
        assert!(!server.wants_write());
    });
}

/// Section 4.3.10: a server that does not take early data returns "a regular 1-RTT
/// response" and "skips past early data by attempting to deprotect received records using
/// the handshake traffic key, discarding records which fail deprotection (up to the
/// configured max_early_data_size)".
#[test]
fn early_data_is_passed_over_as_far_as_the_allowance_goes() {
    default_config(|config, _| {
        let early = |len: usize| {
            let mut record = vec![0x17, 3, 3, (len >> 8) as u8, len as u8];
            record.resize(5 + len, 0xab);
            record
        };
        let offered = Hello { early_data: true, psk: Psk::Offered, ..Hello::default() };
        // Some of the allowance, in records, then the client's Finished.
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, answer, _) = accept(&mut server, &offered).unwrap();
        assert_eq!(
            answer.extensions,
            [ExtensionType::KEY_SHARE, ExtensionType::SUPPORTED_VERSIONS]
        );
        let mut input = early(3000);
        input.extend(early(1000));
        input.extend(client.finished());
        input.extend(client.seal(ContentType::ApplicationData, b"then this"));
        let taken = give_by(&mut server, &input, 500).unwrap();
        assert_eq!(taken.statuses.last(), Some(&Status::Established));
        assert_eq!(taken.data, b"then this");
        // Once a record has opened, one that does not is what it always is, whatever was
        // left of the allowance.
        let error = give(&mut server, &early(20)).unwrap_err();
        assert_eq!(error, TLSError::BadRecordMAC);
        assert_dead(&mut server, Some(&mut client), error);

        // The whole allowance.
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &offered).unwrap();
        let mut input = early(MAX_EARLY_DATA_SKIPPED - 100);
        input.extend(early(100));
        input.extend(client.finished());
        let taken = give(&mut server, &input).unwrap();
        assert_eq!(taken.statuses.last(), Some(&Status::Established));

        // An octet more than the allowance.
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &offered).unwrap();
        let mut input = early(MAX_EARLY_DATA_SKIPPED - 100);
        input.extend(early(101));
        let error = give(&mut server, &input).unwrap_err();
        assert_eq!(error, TLSError::BadRecordMAC);
        assert_dead(&mut server, Some(&mut client), error);

        // Early data is in records "with an external content type of "application_data""
        // (Section 4.3.10): one of another type is not passed over, with all of the
        // allowance left, whether it is refused as it stands or as over the limit given.
        let limited = config.with_record_size_limit(Some(100)).unwrap();
        let limit_offered = Hello { limit: Some(0x4001), ..offered.clone() };
        for (config, hello, len, refused) in [
            (config, &offered, 40, TLSError::UnexpectedMessage("")),
            (&limited, &limit_offered, 200, TLSError::BadRecordMAC),
        ] {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let (mut client, _, _) = accept(&mut server, hello).unwrap();
            let mut record = early(len);
            record[0] = 0x16;
            let error = give(&mut server, &record).unwrap_err();
            assert!(same(error, refused), "{len}: {error:?}");
            assert_dead(&mut server, Some(&mut client), error);
        }

        // A client that did not say it sends early data has none passed over, pre-shared
        // key or not.
        for hello in [Hello::default(), Hello { psk: Psk::Offered, ..Hello::default() }] {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let (mut client, _, _) = accept(&mut server, &hello).unwrap();
            let error = give(&mut server, &early(20)).unwrap_err();
            assert_eq!(error, TLSError::BadRecordMAC);
            assert_dead(&mut server, Some(&mut client), error);
        }
    });
}

/// RFC 8449 Section 4: "A TLS endpoint that receives a record larger than its advertised
/// limit MUST generate a fatal "record_overflow" alert".
#[test]
fn a_record_over_the_limit_the_server_gave_is_a_record_overflow() {
    default_config(|config, _| {
        let config = config.with_record_size_limit(Some(100)).unwrap();
        let hello = Hello { limit: Some(0x4001), ..Hello::default() };
        let mut buffers = Buffers::new();
        let mut server = serve(&config, &mut buffers);
        let (mut client, _, _) = establish(&mut server, &hello);
        // 99 octets and the content type are the limit.
        let taken =
            give(&mut server, &client.seal(ContentType::ApplicationData, &[1; 99])).unwrap();
        assert_eq!(taken.data, [1; 99]);
        let error =
            give(&mut server, &client.seal(ContentType::ApplicationData, &[1; 100])).unwrap_err();
        assert_eq!(error, TLSError::RecordOverflow);
        assert_dead(&mut server, Some(&mut client), error);

        // The limit is not the server's to keep to a client that sent none.
        let mut buffers = Buffers::new();
        let mut server = serve(&config, &mut buffers);
        let (mut client, _, flight) = establish(&mut server, &Hello::default());
        assert_eq!(flight.extensions, [(ExtensionType::SERVER_NAME, vec![])]);
        let taken =
            give(&mut server, &client.seal(ContentType::ApplicationData, &[1; 100])).unwrap();
        assert_eq!(taken.data, [1; 100]);

        // A client's limit over the protocol's is taken as the protocol's.
        let mut buffers = Buffers::new();
        let mut server = serve(&config, &mut buffers);
        let (mut client, _, _) =
            establish(&mut server, &Hello { limit: Some(0xffff), ..Hello::default() });
        assert_eq!(server.send(&vec![3; 16390]), Ok(16390));
        let out = written(&mut server);
        let (first, rest) = split_record(&out);
        assert_eq!(client.open(first).unwrap().1.len(), 16384);
        assert_eq!(client.open(rest).unwrap().1.len(), 6);
    });
}

/// A key that refuses to sign ends the handshake with internal_error, under the
/// handshake keys.
#[test]
fn a_key_that_does_not_sign_ends_the_handshake() {
    default_config(|config, held| {
        held.key.broken.set(true);
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let mut client = Client::new(&Hello::default());
        let error = give(&mut server, &client.hello_record()).unwrap_err();
        assert!(same(error, TLSError::Signing("")));
        assert_eq!(error.alert(), Some(AlertDescription::InternalError));
        let out = written(&mut server);
        let (_, rest) = client.read_server_hello(&out);
        let (content_type, alert) = client.open(rest).unwrap();
        assert_eq!((content_type, alert), (ContentType::Alert, vec![2, 80]));
        assert_eq!(server.cipher_suite(), None);
    });
}

/// Section 4.2.3: the end of a random says a server negotiated an earlier version, and
/// one whole value that a ServerHello is a HelloRetryRequest. An RNG that gives either
/// has failed.
#[test]
fn a_random_with_a_reserved_value_is_not_sent() {
    default_config(|config, _| {
        let mut downgrade = vec![1u8; 24];
        downgrade.extend_from_slice(b"DOWNGRD\x01");
        let mut earlier = vec![2u8; 24];
        earlier.extend_from_slice(b"DOWNGRD\x00");
        for seed in [downgrade, earlier, HELLO_RETRY_REQUEST_RANDOM.to_vec()] {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let record = Client::new(&Hello::default()).hello_record();
            assert_eq!(server.read_tls(&record), record.len());
            let error = server.process(&mut FixedSeedRNG::new(seed)).unwrap_err();
            assert!(same(error, TLSError::KeyExchange("")));
            assert_dead(&mut server, None, error);
        }
    });
}

#[test]
fn a_configuration_is_checked_as_it_is_built() {
    let invalid = |result: Result<ServerConfig<'_>, TLSError>| {
        assert!(same(result.unwrap_err(), TLSError::InvalidInput("")));
    };
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    invalid(ServerConfig::new(&[]));
    // No certificate, one that does not decode, and one for another kind of key.
    invalid(ServerConfig::new(&[Credential::new(&held.key, &[])]));
    invalid(ServerConfig::new(&[Credential::new(&held.key, &[0x30, 0x03, 2, 1, 0])]));
    let chain = pki().ed25519.chain.concat();
    invalid(ServerConfig::new(&[Credential::new(&held.key, &chain)]));

    // A key on a curve no scheme of the server's is for.
    let (p521, _) = ECDSAPrivateKey::<P521, SHA512>::generate(&mut rng()).unwrap();
    let p521 = issue("ca", &pki().ca_key, "leaf", &p521, LEAF);
    invalid(ServerConfig::new(&[Credential::new(&held.key, &p521)]));
    // A key whose signatures are longer than the server keeps room for.
    held.key.max_signature_len.set(MAX_SIGNATURE_LEN + 1);
    invalid(ServerConfig::new(&credentials));
    held.key.max_signature_len.set(MAX_SIGNATURE_LEN);
    assert!(ServerConfig::new(&credentials).is_ok());

    invalid(config.with_cipher_suites(&[]));
    invalid(config.with_cipher_suites(&[AES128, AES128]));
    invalid(config.with_cipher_suites(&[CipherSuite(0x1304)]));
    invalid(config.with_groups(&[]));
    invalid(config.with_groups(&[SupportedGroup::X25519, SupportedGroup::X25519]));
    invalid(config.with_alpn_protocols(&[b""]));
    invalid(config.with_alpn_protocols(&[b"h2", b"h2"]));
    invalid(config.with_alpn_protocols(&[&[b'a'; 256]]));
    invalid(config.with_record_size_limit(Some(63)));
    invalid(config.with_record_size_limit(Some(16386)));
    assert!(config.with_record_size_limit(Some(64)).is_ok());
    assert!(config.with_record_size_limit(Some(16385)).is_ok());

    use SignatureScheme as S;
    invalid(config.with_signature_schemes(&[]));
    invalid(config.with_signature_schemes(&[S::ECDSA_SECP256R1_SHA256, S::ECDSA_SECP256R1_SHA256]));
    // Not for a CertificateVerify, and one this crate does not sign.
    invalid(config.with_signature_schemes(&[S::ECDSA_SECP256R1_SHA256, S::RSA_PKCS1_SHA256]));
    invalid(config.with_signature_schemes(&[S::ECDSA_SECP256R1_SHA256, S::ECDSA_SHA1]));
    invalid(config.with_signature_schemes(&[S::ECDSA_SECP256R1_SHA256, S::ED448]));
    // None that the credential's key signs under.
    invalid(config.with_signature_schemes(&[S::ED25519, S::RSA_PSS_RSAE_SHA256]));
    assert!(config.with_signature_schemes(&[S::ED25519, S::ECDSA_SECP256R1_SHA256]).is_ok());
}

#[test]
fn the_buffers_are_checked_when_a_connection_is_made() {
    default_config(|config, _| {
        let flight = config.flight_len();
        // The chain's two certificates, a signature and a Finished, at the least.
        assert!(flight > pki().p256.chain.concat().len() + 256 + 48 && flight < 2048);
        let limited = config.with_record_size_limit(Some(64)).unwrap();
        let made =
            |config: &ServerConfig<'_>, incoming: usize, outgoing: usize, handshake: usize| {
                let (mut i, mut o, mut h) =
                    (vec![0; incoming], vec![0; outgoing], vec![0; handshake]);
                let buffers =
                    ConnectionBuffers { incoming: &mut i, outgoing: &mut o, handshake: &mut h };
                ServerConnection::new(config, buffers).map(drop)
            };
        assert_eq!(made(&limited, MIN_INCOMING_LEN, MIN_OUTGOING_LEN, flight), Ok(()));
        // The least outgoing buffer holds the record of the longest ServerHello, which
        // is the least a client reads into, the six octets of a `change_cipher_spec`,
        // and the room a connection keeps, which is the least a client writes from.
        use bouncycastle_tls::client;
        assert_eq!(MIN_OUTGOING_LEN, client::MIN_INCOMING_LEN + 6 + client::MIN_OUTGOING_LEN);
        // The configuration gives the three, and a connection is made with exactly them.
        let least = limited.min_buffer_lens(0);
        let expected = BufferLens {
            incoming: MIN_INCOMING_LEN,
            outgoing: MIN_OUTGOING_LEN,
            handshake: flight,
        };
        assert_eq!(least, expected);
        assert_eq!(made(&limited, least.incoming, least.outgoing, least.handshake), Ok(()));
        assert_eq!(config.min_buffer_lens(0).incoming, 5 + 16385 + 16);
        assert_eq!(
            made(&limited, MIN_INCOMING_LEN, MIN_OUTGOING_LEN - 1, flight),
            Err(TLSError::BufferTooShort { buffer: "outgoing", required: MIN_OUTGOING_LEN })
        );
        assert_eq!(
            made(&limited, MIN_INCOMING_LEN, MIN_OUTGOING_LEN, flight - 1),
            Err(TLSError::BufferTooShort { buffer: "handshake", required: flight })
        );
        assert_eq!(
            made(&limited, MIN_INCOMING_LEN - 1, MIN_OUTGOING_LEN, flight),
            Err(TLSError::BufferTooShort { buffer: "incoming", required: MIN_INCOMING_LEN })
        );
        // The default limit is the protocol's: a header, 2^14 + 1 and a tag.
        assert_eq!(made(config, 5 + 16385 + 16, MIN_OUTGOING_LEN, flight), Ok(()));
        assert_eq!(
            made(config, 5 + 16385 + 15, MIN_OUTGOING_LEN, flight),
            Err(TLSError::BufferTooShort { buffer: "incoming", required: 5 + 16385 + 16 })
        );
    });
}

/// What a configuration, a verifier of clients and a connection are shown as: the
/// configuration's choices, with the lengths of its credentials' chains and whether it
/// has a ticket protector and a device; the verifier's trust anchors, policy and
/// authorities; and of a connection where its handshake is and what ended it, with
/// nothing of its keys or its buffers.
#[test]
fn a_configuration_and_a_connection_are_shown_without_their_keys() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    trusting_clients(|verifier| {
        let shown = format!("{verifier:?}");
        assert!(shown.starts_with("PKIXClientVerifier { trust_anchors: [TrustAnchor {"), "{shown}");
        assert!(shown.contains("], policy: "), "{shown}");
        assert!(shown.ends_with(", certificate_authorities: [], .. }"), "{shown}");
        let config = ServerConfig::new(&credentials)
            .unwrap()
            .with_cipher_suites(&[AES128])
            .unwrap()
            .with_groups(&[SupportedGroup::X25519])
            .unwrap()
            .with_client_certificate_required(verifier)
            .unwrap();
        let schemes = format!("{:?}", bouncycastle_tls::server::DEFAULT_SIGNATURE_SCHEMES);
        assert_eq!(
            format!("{config:?}"),
            format!(
                "ServerConfig {{ credentials: [Credential {{ certificates: 2 }}], \
                 cipher_suites: [TLS_AES_128_GCM_SHA256], groups: [X25519], \
                 signature_schemes: {schemes}, alpn_protocols: [], \
                 record_size_limit: Some(16385), client_certificate_required: Some(true), \
                 group_order_enforced: false, tickets: false, ticket_lifetime: 7200, \
                 ticket_count: 2, device: false }}"
            )
        );
        let mut buffers = Buffers::new();
        let mut server = serve(&config, &mut buffers);
        assert_eq!(
            format!("{server:?}"),
            "ServerConnection { state: WaitClientHello, failed: None, .. }"
        );
        let error = give(&mut server, &[0x17, 3, 3, 0, 1, 0]).unwrap_err();
        assert_eq!(
            format!("{server:?}"),
            format!("ServerConnection {{ state: WaitClientHello, failed: Some({error:?}), .. }}")
        );
    });
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        establish(&mut server, &Hello::default());
        assert_eq!(
            format!("{server:?}"),
            "ServerConnection { state: Connected, failed: None, .. }"
        );
    });
}

/// A record is read while the outgoing buffer has the room a connection keeps for what
/// the record may call for, 160 octets, and not with one octet less: the server then
/// wants what is waiting to be taken first.
#[test]
fn a_record_is_read_with_exactly_the_room_that_is_kept() {
    let reserve = bouncycastle_tls::client::MIN_OUTGOING_LEN / 2;
    assert_eq!(reserve, 160);
    for (short, expected) in [(0, Status::Data), (1, Status::WantsWrite)] {
        default_config(|config, _| {
            let mut buffers = Buffers { outgoing: vec![0; 4096], ..Buffers::new() };
            let mut server = serve(config, &mut buffers);
            let (mut client, _, _) = establish(&mut server, &Hello::default());
            // One record, of a header, the data, its type and a tag.
            let data = vec![7u8; 4096 - (5 + 1 + 16) - reserve + short];
            assert_eq!(server.send(&data), Ok(data.len()));
            let record = client.seal(ContentType::ApplicationData, b"ping");
            assert_eq!(server.read_tls(&record), record.len());
            assert_eq!(server.process(&mut rng()), Ok(expected), "{short}");
            // What was waiting has gone, and the record is read.
            let sent = written(&mut server);
            assert_eq!(client.open(&sent).unwrap().1, data);
            assert_eq!(server.process(&mut rng()), Ok(Status::Data));
            let mut read = [0u8; 8];
            assert_eq!(server.recv_out(&mut read), 4);
            assert_eq!(&read[..4], b"ping");
        });
    }
}

/// What is waiting to be written may be taken a part at a time: a ServerHello is put
/// after what is left of the HelloRetryRequest before it.
#[test]
fn a_server_hello_follows_what_is_left_of_the_hello_retry_request() {
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config =
        ServerConfig::new(&credentials).unwrap().with_groups(&[SupportedGroup::Secp256r1]).unwrap();
    let first = Hello::default();
    let mut client = Client::new(&first);
    // A HelloRetryRequest has nothing of the server's own making in it, so the one a
    // first server sends is the one the second will.
    let mut buffers = Buffers::new();
    let request = give(&mut serve(&config, &mut buffers), &client.hello_record()).unwrap().written;
    let mut buffers = Buffers::new();
    let mut server = serve(&config, &mut buffers);
    let hello = client.hello_record();
    assert_eq!(server.read_tls(&hello), hello.len());
    assert_eq!(server.process(&mut rng()), Ok(Status::Progressed));
    // Ten octets of it are taken, and the rest waits while the second ClientHello is
    // answered.
    let mut out = vec![0u8; 10];
    assert_eq!(server.write_tls_out(&mut out), 10);
    client.read_retry(&request);
    let taken = give(&mut server, &client.second_hello(&second(&first))).unwrap();
    out.extend(taken.written);
    assert_eq!(out[..request.len()], request);
    let (answer, rest) = client.read_server_hello(&out[request.len()..]);
    assert_eq!(answer.group, NamedGroup::SECP256R1);
    client.read_flight(rest);
    let taken = give(&mut server, &client.finished()).unwrap();
    assert_eq!(taken.statuses, [Status::Established]);
}

/*** RFC 8448 Section 3, "Simple 1-RTT Handshake", from the server's side ***/

/// "{client} construct a ClientHello handshake message".
const TRACE_CLIENT_HELLO: &str = concat!(
    "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef",
    "6283024dece7000006130113031302010000910000000b000900000673657276",
    "6572ff01000100000a00140012001d0017001800190100010101020103010400",
    "230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e",
    "51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603",
    "020308040805080604010501060102010402050206020202002d00020101001c",
    "00024001",
);
/// "{server} create an ephemeral x25519 key pair": the private key.
const TRACE_SERVER_PRIVATE: &str =
    "b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e";
/// "{server} construct a ServerHello handshake message".
const TRACE_SERVER_HELLO: &str = concat!(
    "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155",
    "772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdb",
    "f7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304",
);
/// "{server} derive write traffic keys for handshake data".
const TRACE_S_HS_KEY: &str = "3fce516009c21727d0f2e4e86ee403bc";
const TRACE_S_HS_IV: &str = "5d313eb2671276ee13000b30";
/// "{server} derive read traffic keys for handshake data".
const TRACE_C_HS_KEY: &str = "dbfaa693d1762c5b666af5d950258d01";
const TRACE_C_HS_IV: &str = "5bd3c71b836e0b76bb73265f";

fn trace_key(hex_str: &str) -> AES128Key<GCM> {
    let bytes = hex::decode(hex_str).unwrap();
    let mut material =
        KeyMaterial::<16>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap();
    material.set_security_strength(SecurityStrength::_128bit).unwrap();
    AES128Key::<GCM>::from_key_material_allow_weak(&material).unwrap()
}

/// Given the trace's ClientHello, and an RNG that gives the trace's server random and
/// then its x25519 private key, the server's ServerHello is the trace's, octet for octet,
/// and the keys it protects its flight under and reads the client's under are the
/// trace's handshake traffic keys. The trace is not followed further: its server signs
/// with an RSA key of 1024 bits, under a salt that is not given.
#[test]
fn the_server_hello_and_the_handshake_keys_of_rfc_8448() {
    default_config(|config, _| {
        let client_hello = hex::decode(TRACE_CLIENT_HELLO).unwrap();
        let server_hello = hex::decode(TRACE_SERVER_HELLO).unwrap();
        let mut seed = server_hello[6..38].to_vec();
        seed.extend(hex::decode(TRACE_SERVER_PRIVATE).unwrap());
        let mut rng = FixedSeedRNG::new(seed);

        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let record = plaintext(ContentType::Handshake, &client_hello);
        assert_eq!(server.read_tls(&record), record.len());
        assert_eq!(server.process(&mut rng), Ok(Status::Progressed));
        assert_eq!(server.cipher_suite(), Some(AES128));
        assert_eq!(server.group(), Some(SupportedGroup::X25519));
        assert_eq!(server.server_name(), Some("server"));

        let out = written(&mut server);
        let (first, rest) = split_record(&out);
        assert_eq!(first, plaintext(ContentType::Handshake, &server_hello));
        // The trace's client sent no session id, so no change_cipher_spec follows.
        let iv: [u8; 12] = hex::decode(TRACE_S_HS_IV).unwrap().try_into().unwrap();
        let mut opener = RecordOpener::new(trace_key(TRACE_S_HS_KEY), &iv);
        let mut flight = rest.to_vec();
        let (content_type, len) = opener.open_inplace(&mut flight).unwrap();
        assert_eq!(content_type, ContentType::Handshake);
        // EncryptedExtensions, answering the trace's record size limit of 0x4001.
        assert_eq!(flight[5..][..len][..14], [8, 0, 0, 8, 0, 6, 0, 0x1c, 0, 2, 0x40, 0x01, 11, 0]);

        // A Finished that is not the handshake's, under the trace's client key: it opens,
        // and is refused for what it is.
        let iv: [u8; 12] = hex::decode(TRACE_C_HS_IV).unwrap().try_into().unwrap();
        let mut sealer = RecordSealer::new(trace_key(TRACE_C_HS_KEY), &iv);
        let mut finished = [0u8; 36];
        let mut writer = Writer::new(&mut finished);
        Finished::write(&mut writer, &[0; 32]).unwrap();
        let mut record = [0u8; 5 + 36 + 17];
        sealer.seal_out(ContentType::Handshake, &finished, 0, &mut record).unwrap();
        assert_eq!(server.read_tls(&record), record.len());
        assert_eq!(server.process(&mut rng), Err(TLSError::FinishedMismatch));
    });
}

/*** Key updates ***/

/// Either side asks, both at once, and more than once before anything is read: each
/// reads what the other sent before and after.
#[test]
fn keys_are_updated_as_either_side_asks_however_the_requests_cross() {
    use KeyUpdate::{NotRequested, Requested};
    let rounds: [(&[KeyUpdate], &[KeyUpdate]); 8] = [
        (&[Requested], &[]),
        (&[], &[Requested]),
        (&[NotRequested], &[]),
        (&[], &[NotRequested]),
        (&[Requested], &[Requested]),
        (&[NotRequested], &[Requested]),
        (&[Requested, Requested, NotRequested], &[NotRequested, Requested]),
        (&[NotRequested, NotRequested], &[NotRequested, NotRequested, NotRequested]),
    ];
    trusting(|verifier| {
        default_config(|server_config, _| {
            for suite in [AES128, AES256, CHACHA] {
                for chunk in [usize::MAX, 7] {
                    let suites = [suite];
                    let client_config = ClientConfig::new(HOST, verifier)
                        .unwrap()
                        .with_cipher_suites(&suites)
                        .unwrap();
                    with_pair(&client_config, server_config, |client, server| {
                        assert_established(&run(client, server, chunk));
                        for _ in 0..2 {
                            for (ours, theirs) in rounds {
                                // Data between the requests, so that each is under its own
                                // key.
                                assert_eq!(client.send(b"c"), Ok(1));
                                for request in ours {
                                    assert_eq!(client.update_keys(*request), Ok(()));
                                    assert_eq!(client.send(b"c"), Ok(1));
                                }
                                assert_eq!(server.send(b"s"), Ok(1));
                                for request in theirs {
                                    assert_eq!(server.update_keys(*request), Ok(()));
                                    assert_eq!(server.send(b"s"), Ok(1));
                                }
                                let seen = run(client, server, chunk);
                                assert_eq!((seen[0].error, seen[1].error), (None, None));
                                assert_eq!(seen[1].data, vec![b'c'; ours.len() + 1]);
                                assert_eq!(seen[0].data, vec![b's'; theirs.len() + 1]);
                            }
                        }
                        // And after all of it.
                        assert_eq!(client.send(b"ping"), Ok(4));
                        assert_eq!(server.send(b"pong!"), Ok(5));
                        let seen = run(client, server, chunk);
                        assert_eq!(
                            (&seen[1].data[..], &seen[0].data[..]),
                            (&b"ping"[..], &b"pong!"[..])
                        );
                    });
                }
            }
        });
    });
}

#[test]
fn the_key_written_under_is_changed_when_the_application_asks() {
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        // Not before the client's Finished, and the refusal is not a failure.
        let error = server.update_keys(KeyUpdate::Requested).unwrap_err();
        assert!(same(error, TLSError::InvalidInput("")), "{error:?}");
        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
        let error = server.update_keys(KeyUpdate::NotRequested).unwrap_err();
        assert!(same(error, TLSError::InvalidInput("")), "{error:?}");
        assert!(written(&mut server).is_empty());
        let taken = give(&mut server, &client.finished()).unwrap();
        assert_eq!(taken.statuses, [Status::Established]);

        let asked = [KeyUpdate::NotRequested, KeyUpdate::Requested, KeyUpdate::NotRequested];
        for (request, octet) in asked.into_iter().zip([0, 1, 0]) {
            assert_eq!(server.send(b"before"), Ok(6));
            assert_eq!(server.update_keys(request), Ok(()));
            assert_eq!(server.send(b"after"), Ok(5));
            let out = written(&mut server);
            // The KeyUpdate is under the key in use, and what follows under the next.
            let (before, rest) = split_record(&out);
            let (update, after) = split_record(rest);
            assert_eq!(client.open(before).unwrap().1, b"before");
            let update = client.open(update).unwrap();
            assert_eq!(update, (ContentType::Handshake, vec![24, 0, 0, 1, octet]));
            client.update_read();
            assert_eq!(client.open(after).unwrap().1, b"after");
            if request == KeyUpdate::Requested {
                // The client's own, which asks for none, is answered with none.
                let mut input = client.key_update(KeyUpdate::NotRequested);
                input.extend(client.seal(ContentType::ApplicationData, b"next"));
                let taken = give(&mut server, &input).unwrap();
                assert_eq!((taken.data.as_slice(), taken.written.len()), (&b"next"[..], 0));
            }
        }

        server.close().unwrap();
        written(&mut server);
        assert_eq!(server.update_keys(KeyUpdate::Requested), Err(TLSError::Closed));
        assert!(written(&mut server).is_empty());
    });
    // One that the peer asked for and is not yet sent when the application asks as well
    // is one, and it asks.
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = establish(&mut server, &Hello::default());
        let input = client.key_update(KeyUpdate::Requested);
        assert_eq!(server.read_tls(&input), input.len());
        assert_eq!(server.process(&mut rng()), Ok(Status::Progressed));
        assert!(written(&mut server).is_empty());
        assert_eq!(server.update_keys(KeyUpdate::Requested), Ok(()));
        assert_eq!(server.process(&mut rng()), Ok(Status::WantsRead));
        let out = written(&mut server);
        let (update, rest) = split_record(&out);
        assert!(rest.is_empty());
        assert_eq!(client.open(update).unwrap(), (ContentType::Handshake, vec![24, 0, 0, 1, 1]));
        client.update_read();
        assert_eq!(server.send(b"after"), Ok(5));
        assert_eq!(client.open(&written(&mut server)).unwrap().1, b"after");
        // A failed connection changes no key.
        let record = client.seal(ContentType::Handshake, &[24, 0, 0, 1, 2]);
        let error = give(&mut server, &record).unwrap_err();
        assert_eq!(server.update_keys(KeyUpdate::NotRequested), Err(error));
    });
}

/// RFC 9846 Section 4.7.3: "Until receiving a subsequent KeyUpdate from the peer, the
/// sender MUST NOT send another KeyUpdate with request_update set to "update_requested"".
/// The key is changed each time; the request is made once until the peer has answered.
#[test]
fn a_key_update_does_not_ask_again_before_the_peers_has_come() {
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = establish(&mut server, &Hello::default());
        let sent = |server: &mut ServerConnection<'_, '_>, client: &mut Client| {
            assert_eq!(server.update_keys(KeyUpdate::Requested), Ok(()));
            let update = client.open(&written(server)).unwrap();
            client.update_read();
            assert_eq!((update.0, &update.1[..4]), (ContentType::Handshake, &[24, 0, 0, 1][..]));
            update.1[4]
        };
        assert_eq!(sent(&mut server, &mut client), 1);
        assert_eq!(sent(&mut server, &mut client), 0);
        assert_eq!(sent(&mut server, &mut client), 0);
        // The peer's, which is the answer or is not, and the next may ask.
        let taken = give(&mut server, &client.key_update(KeyUpdate::NotRequested)).unwrap();
        assert!(taken.written.is_empty());
        assert_eq!(sent(&mut server, &mut client), 1);
        assert_eq!(sent(&mut server, &mut client), 0);
        // One that asks is the peer's as well: it is answered, and the next may ask.
        let taken = give(&mut server, &client.key_update(KeyUpdate::Requested)).unwrap();
        let answer = client.open(&taken.written).unwrap();
        client.update_read();
        assert_eq!(answer, (ContentType::Handshake, vec![24, 0, 0, 1, 0]));
        assert_eq!(sent(&mut server, &mut client), 1);
        assert_eq!(server.send(b"after"), Ok(5));
        assert_eq!(client.open(&written(&mut server)).unwrap().1, b"after");
    });
}

/*** Exporters ***/

/// Section 7.5: both ends export the same, under every suite and group and whether or
/// not the handshake was retried or the client authenticated, and no two connections do.
#[test]
fn both_ends_export_the_same_keying_material() {
    let export_client = |client: &ClientConnection<'_, '_>, label: &[u8], context: &[u8], len| {
        let mut out = KeyMaterial::<64>::default();
        client.export_keying_material_out(label, context, len, &mut out).map(|_| out)
    };
    let export_server = |server: &ServerConnection<'_, '_>, label: &[u8], context: &[u8], len| {
        let mut out = KeyMaterial::<64>::default();
        server.export_keying_material_out(label, context, len, &mut out).map(|_| out)
    };
    trusting(|verifier| {
        trusting_clients(|client_verifier| {
            let mut seen_before = Vec::new();
            for suite in [AES128, AES256, CHACHA] {
                for (group, retry, authenticated) in [
                    (SupportedGroup::X25519, false, false),
                    (SupportedGroup::Secp384r1, true, false),
                    (SupportedGroup::Secp256r1, true, true),
                    (SupportedGroup::X25519, false, true),
                ] {
                    let own = Held::new(&pki().p256);
                    let credentials = [own.credential()];
                    let (suites, groups) = ([suite], [group]);
                    let config =
                        ServerConfig::new(&credentials).unwrap().with_groups(&groups).unwrap();
                    let config = if authenticated {
                        config.with_client_certificate_required(client_verifier).unwrap()
                    } else {
                        config
                    };
                    let held = Held::new(&pki().ed25519);
                    let other = SupportedGroup::Secp256r1;
                    let other = if group == other { SupportedGroup::X25519 } else { other };
                    let offered = [other, group];
                    let shares = if retry { &offered[..1] } else { &offered[1..] };
                    let client_config = ClientConfig::new(HOST, verifier)
                        .unwrap()
                        .with_cipher_suites(&suites)
                        .unwrap()
                        .with_groups(&offered, shares)
                        .unwrap()
                        .with_credential(held.credential())
                        .unwrap();
                    with_pair(&client_config, &config, |client, server| {
                        // Not before the handshake is done, at either end.
                        let early = export_server(server, b"EXPORTER-one", b"", 32).unwrap_err();
                        assert!(same(early, TLSError::InvalidInput("")));
                        assert_established(&run(client, server, usize::MAX));
                        let strength = server.security_strength();
                        // Either end says the same as a `dyn Endpoint`.
                        let ends: [&dyn Endpoint; 2] = [&*client, &*server];
                        for end in ends {
                            assert!(!end.is_handshaking() && !end.is_resumed());
                            assert_eq!(end.cipher_suite(), Some(suite));
                            assert_eq!(end.group(), Some(group));
                            assert_eq!(end.security_strength(), strength);
                            assert_eq!(end.alpn_protocol(), None);
                            let mut out = KeyMaterial::<64>::default();
                            end.export_keying_material_out(b"EXPORTER-one", b"", 32, &mut out)
                                .unwrap();
                            let own = export_server(server, b"EXPORTER-one", b"", 32).unwrap();
                            assert_eq!(out.ref_to_bytes(), own.ref_to_bytes());
                        }
                        for (label, context, len) in [
                            (&b"EXPORTER-one"[..], &b""[..], 32),
                            (b"EXPORTER-one", b"context", 32),
                            (b"EXPORTER-two", b"context", 64),
                            (b"EXPORTER-two", b"context", 16),
                            (b"EXPERIMENTAL", &[7; 400], 14),
                        ] {
                            let ours = export_client(client, label, context, len).unwrap();
                            let theirs = export_server(server, label, context, len).unwrap();
                            assert_eq!(ours.ref_to_bytes(), theirs.ref_to_bytes());
                            assert_eq!(ours.key_len(), len);
                            for key in [&ours, &theirs] {
                                assert_eq!(key.key_type(), KeyType::CryptographicRandom);
                                let most = SecurityStrength::from_bytes(len);
                                let expected = if most < strength { most } else { strength };
                                assert_eq!(key.security_strength(), expected);
                            }
                            // Nothing any other connection or call gave.
                            let bytes = ours.ref_to_bytes()[..14].to_vec();
                            assert!(!seen_before.contains(&bytes));
                            seen_before.push(bytes);
                        }
                        // After key updates and data as before them.
                        let before = export_server(server, b"EXPORTER-one", b"", 32).unwrap();
                        server.update_keys(KeyUpdate::Requested).unwrap();
                        client.send(b"ping").unwrap();
                        run(client, server, usize::MAX);
                        let after = export_client(client, b"EXPORTER-one", b"", 32).unwrap();
                        assert_eq!(after.ref_to_bytes(), before.ref_to_bytes());
                        // Closing clears the secret of the end that closed.
                        server.close().unwrap();
                        let closed = export_server(server, b"EXPORTER-one", b"", 32);
                        assert_eq!(closed.unwrap_err(), TLSError::Closed);
                        assert!(export_client(client, b"EXPORTER-one", b"", 32).is_ok());
                    });
                }
            }
        });
    });
}

/// The exporter secret is of the transcript to the server's Finished (Section
/// 7.1), so the scripted client's own computation is the server's.
#[test]
fn keying_material_is_exported_as_the_client_computes_it() {
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (client, _, _) = establish(&mut server, &Hello::default());
        let mut out = KeyMaterial::<64>::from_bytes_as_type(&[0xA5; 64], KeyType::MACKey).unwrap();
        for (label, context, len) in [
            (&b"EXPORTER-one"[..], &b""[..], 32),
            (b"EXPORTER-two", b"context", 64),
            (b"x", b"y", 1),
        ] {
            assert_eq!(server.export_keying_material_out(label, context, len, &mut out), Ok(len));
            assert_eq!(out.ref_to_bytes(), client.export(label, context, len));
        }
        // What the key schedule cannot take, which leaves the output cleared and the
        // connection as it was.
        for (label, len) in
            [(&b""[..], 32), (&[b'x'; 250][..], 32), (b"EXPORTER-one", 0), (b"EXPORTER-one", 65)]
        {
            let error = server.export_keying_material_out(label, b"", len, &mut out).unwrap_err();
            assert!(same(error, TLSError::InvalidInput("")), "{error:?}");
            assert_eq!((out.key_len(), out.key_type()), (0, KeyType::Zeroized));
        }
        assert_eq!(server.export_keying_material_out(b"x", b"y", 1, &mut out), Ok(1));
        assert_eq!(out.ref_to_bytes(), client.export(b"x", b"y", 1));
        // A failed connection exports nothing.
        let mut client = client;
        let record = client.seal(ContentType::Handshake, &[24, 0, 0, 1, 2]);
        let error = give(&mut server, &record).unwrap_err();
        assert_eq!(server.export_keying_material_out(b"x", b"y", 1, &mut out), Err(error));
        assert_eq!((out.key_len(), out.key_type()), (0, KeyType::Zeroized));
    });
}

/// RFC 9266 Section 2: the `tls-exporter` channel binding is the exporter's 32 octets for
/// "EXPORTER-Channel-Binding" and no context, the same at both ends of a connection for as
/// long as it lasts and another on every connection; and it is refused when the exporter is.
#[test]
fn both_ends_have_the_connections_channel_binding() {
    // What is there before is not there after a refusal.
    let binding = |end: &dyn Endpoint| {
        let mut out = [0xA5u8; 32];
        let result = end.tls_exporter_channel_binding_out(&mut out);
        assert!(result.is_ok() || out == [0; 32]);
        result.map(|n| {
            assert_eq!(n, 32);
            out
        })
    };
    let exported = |end: &dyn Endpoint| {
        let mut out = KeyMaterial::<32>::default();
        end.export_keying_material_out(b"EXPORTER-Channel-Binding", b"", 32, &mut out).unwrap();
        out.ref_to_bytes().to_vec()
    };
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    let mut seen_before = Vec::new();
    trusting(|verifier| {
        // Two connections under each suite.
        for suite in [AES128, AES128, AES256, AES256, CHACHA, CHACHA] {
            let suites = [suite];
            let client_config =
                ClientConfig::new(HOST, verifier).unwrap().with_cipher_suites(&suites).unwrap();
            with_pair(&client_config, &config, |client, server| {
                let early = TLSError::InvalidInput("keying material before the handshake is done");
                assert_eq!((binding(client), binding(server)), (Err(early), Err(early)));
                // The client has it with its own Finished; the server, which could export
                // from its own on, when it has checked the client's.
                let hello = client_common::written(client);
                let flight = give(server, &hello).unwrap().written;
                assert_eq!((binding(client), binding(server)), (Err(early), Err(early)));
                let finished = client_common::give(client, &flight).unwrap().written;
                let ours = binding(client).unwrap();
                assert_eq!(binding(server), Err(early));
                let tickets = give(server, &finished).unwrap().written;
                assert_eq!(binding(server), Ok(ours));
                client_common::give(client, &tickets).unwrap();
                assert_eq!(exported(client), ours);
                assert_eq!(exported(server), ours);
                assert!(!seen_before.contains(&ours));
                seen_before.push(ours);

                // After key updates as before them.
                server.update_keys(KeyUpdate::Requested).unwrap();
                run(client, server, usize::MAX);
                assert_eq!((binding(client), binding(server)), (Ok(ours), Ok(ours)));
                // Not at the end that has closed; still at the other, which has been told.
                server.close().unwrap();
                assert!(run(client, server, usize::MAX)[0].closed());
                assert_eq!((binding(client), binding(server)), (Ok(ours), Err(TLSError::Closed)));
            });
        }
    });
    // Nor on a connection that has failed, whose error it is.
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = establish(&mut server, &Hello::default());
        let record = client.seal(ContentType::Handshake, &[24, 0, 0, 1, 2]);
        let error = give(&mut server, &record).unwrap_err();
        assert_eq!(binding(&server), Err(error));
    });
}

/*** Client authentication, between this crate's client and server ***/

/// The chain the server shows for its client.
fn peer_chain(server: &ServerConnection<'_, '_>) -> Option<Vec<Vec<u8>>> {
    let certificates = server.peer_certificates()?;
    Some(certificates.entries().map(|entry| entry.cert_data.to_vec()).collect())
}

/// Every way of asking, against every kind of credential and none, with the middlebox
/// compatibility mode and a HelloRetryRequest and without, however the transport cuts
/// what is sent.
#[test]
fn a_client_authenticates_to_a_server_that_asks() {
    let kinds =
        [None, Some(&pki().p256), Some(&pki().p384), Some(&pki().ed25519), Some(&pki().rsa)];
    trusting(|verifier| {
        trusting_clients(|client_verifier| {
            let client_verifier: &dyn ClientCertificateVerifier = client_verifier;
            for asks in [None, Some(Asks::Requested), Some(Asks::Required)] {
                for kind in kinds {
                    for (mode, retry, chunk) in [
                        (false, false, usize::MAX),
                        (true, false, 11),
                        (false, true, 1000),
                        (true, true, usize::MAX),
                    ] {
                        let own = Held::new(&pki().p256);
                        let credentials = [own.credential()];
                        let groups: &[SupportedGroup] = if retry {
                            &[SupportedGroup::Secp256r1]
                        } else {
                            &[SupportedGroup::X25519]
                        };
                        let config =
                            ServerConfig::new(&credentials).unwrap().with_groups(groups).unwrap();
                        let config = match asks {
                            None => config,
                            Some(Asks::Requested) => {
                                config.with_client_certificate_requested(client_verifier).unwrap()
                            }
                            Some(Asks::Required) => {
                                config.with_client_certificate_required(client_verifier).unwrap()
                            }
                        };
                        let held = kind.map(Held::new);
                        let offered = [SupportedGroup::X25519, SupportedGroup::Secp256r1];
                        let mut client_config = ClientConfig::new(HOST, verifier)
                            .unwrap()
                            .with_groups(&offered, &offered[..1])
                            .unwrap()
                            .with_compatibility_mode(mode);
                        if let Some(held) = &held {
                            client_config =
                                client_config.with_credential(held.credential()).unwrap();
                        }
                        let case = format!("{asks:?} {} {mode} {retry} {chunk}", kind.is_some());
                        with_pair(&client_config, &config, |client, server| {
                            let seen = run(client, server, chunk);
                            let signed = held.as_ref().map_or(0, |held| held.key.signed.get());
                            if asks == Some(Asks::Required) && kind.is_none() {
                                // Section 4.5.1.3. The client had finished its handshake:
                                // what it learns of the refusal is the alert.
                                assert_eq!(seen[1].error, Some(TLSError::CertificateRequired));
                                let alert = AlertDescription::CertificateRequired;
                                assert_eq!(seen[0].error, Some(TLSError::AlertReceived(alert)));
                                assert!(seen[0].established() && !seen[1].established());
                                assert!(peer_chain(server).is_none());
                                return;
                            }
                            assert_established(&seen);
                            let authenticated = asks.is_some() && kind.is_some();
                            assert_eq!(signed, usize::from(authenticated), "{case}");
                            let chain =
                                kind.filter(|_| authenticated).map(|kind| kind.chain.clone());
                            assert_eq!(peer_chain(server), chain, "{case}");

                            assert_eq!(client.send(b"ping"), Ok(4));
                            assert_eq!(server.send(b"pong!"), Ok(5));
                            let seen = run(client, server, chunk);
                            assert_eq!(
                                (&seen[1].data[..], &seen[0].data[..]),
                                (&b"ping"[..], &b"pong!"[..])
                            );
                            assert_eq!(peer_chain(server), chain);
                        });
                    }
                }
            }
        });
    });
}

/// What the server's request leaves a client's credential out of, and what the server's
/// verifier refuses of what it is sent.
#[test]
fn a_credential_the_request_does_not_allow_is_not_sent_and_one_refused_ends_the_handshake() {
    use SignatureScheme as S;
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let own = Held::new(&pki().p256);
    let credentials = [own.credential()];
    let connect = |verifier: &dyn ClientCertificateVerifier,
                   credential: &'static client_common::Credential| {
        let held = Held::new(credential);
        let config = ServerConfig::new(&credentials)
            .unwrap()
            .with_client_certificate_requested(verifier)
            .unwrap();
        trusting(|server_verifier| {
            let client_config = ClientConfig::new(HOST, server_verifier)
                .unwrap()
                .with_credential(held.credential())
                .unwrap();
            with_pair(&client_config, &config, |client, server| {
                let seen = run(client, server, usize::MAX);
                (seen[0].error, seen[1].error, peer_chain(server))
            })
        })
    };
    let pkix = PKIXClientVerifier::new(&anchors, &client_common::now);
    let p256 = &pki().p256;
    // The verifier's schemes are the request's: a key with none of them sends nothing.
    let schemes = [S::ED25519, S::RSA_PSS_RSAE_SHA256];
    let narrow = Verdict { schemes: &schemes, ..Verdict::new(&pkix) };
    assert_eq!(connect(&narrow, p256), (None, None, None));
    assert_eq!(connect(&narrow, &pki().ed25519), (None, None, Some(pki().ed25519.chain.clone())));
    // Its certificate authorities are in the request and withhold nothing: a client sends
    // its credential whether or not they name an issuer of its chain.
    let name = |certificate: &[u8]| {
        let at = certificate.windows(5).position(|at| at == [6, 3, 0x55, 4, 3]).unwrap();
        certificate[at - 6..][..2 + usize::from(certificate[at - 5])].to_vec()
    };
    for named in [name(&p256.chain[0]), name(&pki().stranger.chain[0])] {
        let names: [&[u8]; 1] = [&named];
        let listed = PKIXClientVerifier::new(&anchors, &client_common::now)
            .with_certificate_authorities(&names);
        assert_eq!(connect(&listed, p256), (None, None, Some(p256.chain.clone())));
    }
    // A client no trust anchor issued: the server's alert is what the client is left with.
    let alert = TLSError::AlertReceived(AlertDescription::UnknownCA);
    assert_eq!(connect(&pkix, &pki().stranger), (Some(alert), Some(TLSError::UnknownCA), None));
    // A policy that takes no ECDSA: the path is refused.
    let accepted = [oid::ID_ED25519];
    let policy = VerifierPolicy::new().with_signatures(&accepted);
    let strict = PKIXClientVerifier::new(&anchors, &client_common::now).with_policy(policy);
    let (client, server, chain) = connect(&strict, p256);
    assert!(client.is_some() && server.is_some() && chain.is_none(), "{server:?}");
    // With CRLs, revocation is checked: a client they settle and do not list is taken, one
    // the CA's lists is refused as revoked, and one they do not settle as unknown.
    let attempt = |crls: &[Vec<u8>]| {
        let crls: Vec<_> = crls.iter().map(|crl| CertificateList::from_der(crl).unwrap()).collect();
        let checking = PKIXClientVerifier::new(&anchors, &client_common::now).with_crls(&crls);
        connect(&checking, p256).1
    };
    assert_eq!(attempt(&pki().crls(false, false)), None);
    assert_eq!(attempt(&pki().crls(false, true)), Some(TLSError::CertificateRevoked));
    assert!(matches!(attempt(&[]), Some(TLSError::CertificateUnknown(_))));
    // A greatest age of a CRL: CRLs with no `nextUpdate` settle nothing without one and
    // are used under one, CRLs within their `nextUpdate` are used at it and not a second
    // past it, and a revocation is one under it too.
    let age = client_common::CRL_AGE;
    let attempt = |crls: &[Vec<u8>], max_crl_age: Option<Duration>| {
        let crls: Vec<_> = crls.iter().map(|crl| CertificateList::from_der(crl).unwrap()).collect();
        let checking = PKIXClientVerifier::new(&anchors, &client_common::now)
            .with_crls(&crls)
            .with_max_crl_age(max_crl_age);
        connect(&checking, p256).1
    };
    let open_ended = pki().crls_without_next_update(false, false);
    assert!(matches!(attempt(&open_ended, None), Some(TLSError::CertificateUnknown(_))));
    assert_eq!(attempt(&open_ended, Some(age)), None);
    let dated = pki().crls(false, false);
    assert_eq!(attempt(&dated, Some(age)), None);
    let short = Some(age - Duration::from_secs(1));
    assert!(matches!(attempt(&dated, short), Some(TLSError::CertificateUnknown(_))));
    let revoked = Some(TLSError::CertificateRevoked);
    assert_eq!(attempt(&pki().crls(false, true), Some(age)), revoked);
    assert_eq!(attempt(&pki().crls_without_next_update(false, true), Some(age)), revoked);
}

/*** Client authentication, against a scripted client ***/

const CLIENT_CONTEXT: &str = "TLS 1.3, client CertificateVerify";
const SERVER_CONTEXT: &str = "TLS 1.3, server CertificateVerify";

/// A verifier of clients that answers as it is told to, and otherwise as the tests'
/// `pkix` one does.
struct Verdict<'a> {
    inner: &'a dyn ClientCertificateVerifier,
    schemes: &'a [SignatureScheme],
    authorities: &'a [&'a [u8]],
    certificates: Option<TLSError>,
    /// Any signature is taken.
    any_signature: bool,
}

impl<'a> Verdict<'a> {
    fn new(inner: &'a dyn ClientCertificateVerifier) -> Self {
        Verdict {
            inner,
            schemes: &DEFAULT_SIGNATURE_SCHEMES,
            authorities: &[],
            certificates: None,
            any_signature: false,
        }
    }
}

impl ClientCertificateVerifier for Verdict<'_> {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        self.schemes
    }

    fn certificate_authorities(&self) -> &[&[u8]] {
        self.authorities
    }

    fn verify_certificates(&self, certificates: &Certificate<'_>) -> Result<(), TLSError> {
        match self.certificates {
            Some(error) => Err(error),
            None => self.inner.verify_certificates(certificates),
        }
    }

    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        if self.any_signature {
            return Ok(());
        }
        self.inner.verify_signature(end_entity, scheme, content, signature)
    }
}

/// How a server asks for a client's certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asks {
    Requested,
    Required,
}

/// Runs `test` with a configuration of the tests' P-256 credential that asks clients for
/// a certificate, which `verifier` decides on.
fn asking<T>(
    asks: Asks,
    verifier: &dyn ClientCertificateVerifier,
    test: impl FnOnce(&ServerConfig<'_>) -> T,
) -> T {
    default_config(|config, _| {
        let config = match asks {
            Asks::Requested => config.with_client_certificate_requested(verifier),
            Asks::Required => config.with_client_certificate_required(verifier),
        };
        test(&config.unwrap())
    })
}

/// The client's Certificate and CertificateVerify under `credential`, each in its record.
fn authenticate(
    client: &mut Client,
    credential: &client_common::Credential,
    scheme: SignatureScheme,
) -> Vec<u8> {
    let mut records = client.handshake(&certificate_message(&credential.chain, &[], false));
    let verify = client.certificate_verify(&credential.key, scheme, CLIENT_CONTEXT);
    records.extend(client.handshake(&verify));
    records
}

#[test]
fn a_client_is_asked_for_a_certificate_as_the_configuration_says() {
    trusting_clients(|verifier| {
        // Not at all, without a verifier.
        default_config(|config, _| {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let (_, _, flight) = establish(&mut server, &Hello::default());
            assert_eq!(flight.request, None);
            assert!(server.peer_certificates().is_none());
        });
        let (first, second): (&[u8], &[u8]) = (&[0x30, 0], &[0x30, 3, 0x31, 1, 0]);
        let names = [first, second];
        let schemes = [SignatureScheme::ED25519, SignatureScheme::RSA_PSS_RSAE_SHA384];
        let listed = Verdict { schemes: &schemes, authorities: &names, ..Verdict::new(verifier) };
        let plain = Verdict::new(verifier);
        for asks in [Asks::Requested, Asks::Required] {
            for (verifier, request) in [
                (
                    &plain,
                    Request {
                        extensions: vec![ExtensionType::SIGNATURE_ALGORITHMS],
                        schemes: DEFAULT_SIGNATURE_SCHEMES.to_vec(),
                        authorities: None,
                    },
                ),
                (
                    &listed,
                    Request {
                        extensions: vec![
                            ExtensionType::SIGNATURE_ALGORITHMS,
                            ExtensionType::CERTIFICATE_AUTHORITIES,
                        ],
                        schemes: schemes.to_vec(),
                        authorities: Some(vec![first.to_vec(), second.to_vec()]),
                    },
                ),
            ] {
                asking(asks, verifier, |config| {
                    // The flight fits the length the configuration gives for it.
                    let mut buffers = Buffers::new();
                    buffers.handshake = vec![0; config.flight_len().max(600)];
                    let mut server = serve(config, &mut buffers);
                    let (_, _, flight) = accept(&mut server, &Hello::default()).unwrap();
                    assert_eq!(flight.request.as_ref(), Some(&request), "{asks:?}");
                });
            }
        }
    });
}

#[test]
fn a_client_authenticates_with_each_kind_of_key() {
    use SignatureScheme as S;
    let cases = [
        (&pki().p256, S::ECDSA_SECP256R1_SHA256),
        (&pki().p384, S::ECDSA_SECP384R1_SHA384),
        (&pki().ed25519, S::ED25519),
        (&pki().rsa, S::RSA_PSS_RSAE_SHA256),
        (&pki().rsa, S::RSA_PSS_RSAE_SHA384),
        (&pki().rsa, S::RSA_PSS_RSAE_SHA512),
    ];
    trusting_clients(|verifier| {
        for asks in [Asks::Requested, Asks::Required] {
            for (credential, scheme) in cases {
                for step in [usize::MAX, 7] {
                    asking(asks, verifier, |config| {
                        let mut buffers = Buffers::new();
                        let mut server = serve(config, &mut buffers);
                        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
                        // A change_cipher_spec is passed over for as long as the client's
                        // Finished is awaited (Section 5).
                        let change_cipher_spec = plaintext(ContentType::ChangeCipherSpec, &[1]);
                        let certificate = certificate_message(&credential.chain, &[], false);
                        let mut records = change_cipher_spec.clone();
                        records.extend(client.handshake(&certificate));
                        records.extend(&change_cipher_spec);
                        let verify =
                            client.certificate_verify(&credential.key, scheme, CLIENT_CONTEXT);
                        records.extend(client.handshake(&verify));
                        records.extend(&change_cipher_spec);
                        let taken = give_by(&mut server, &records, step).unwrap();
                        assert!(!taken.statuses.contains(&Status::Established));
                        // Nothing of the client is shown, and nothing is sent to it,
                        // before its Finished.
                        assert!(server.peer_certificates().is_none());
                        assert!(server.is_handshaking() && taken.written.is_empty());
                        assert!(same(server.send(b"x").unwrap_err(), TLSError::InvalidInput("")));

                        let taken = give_by(&mut server, &client.finished(), step).unwrap();
                        assert!(taken.statuses.contains(&Status::Established));
                        let chain = |server: &ServerConnection<'_, '_>| -> Vec<Vec<u8>> {
                            let certificates = server.peer_certificates().unwrap();
                            certificates.entries().map(|entry| entry.cert_data.to_vec()).collect()
                        };
                        assert_eq!(chain(&server), credential.chain, "{scheme:?}");

                        // The certificates stay where they are through what follows.
                        let mut input = client.seal(ContentType::ApplicationData, b"ping");
                        input.extend(client.key_update(KeyUpdate::Requested));
                        input.extend(client.seal(ContentType::ApplicationData, b"pong"));
                        let taken = give_by(&mut server, &input, step).unwrap();
                        assert_eq!(taken.data, b"pingpong");
                        let update = client.open(&taken.written).unwrap();
                        assert_eq!(update.0, ContentType::Handshake);
                        client.update_read();
                        assert_eq!(server.send(b"data"), Ok(4));
                        assert_eq!(client.open(&written(&mut server)).unwrap().1, b"data");
                        assert_eq!(chain(&server), credential.chain);

                        // They go with the connection's keys.
                        let error = give(&mut server, &plaintext(ContentType::Handshake, &[0]))
                            .unwrap_err();
                        assert!(server.peer_certificates().is_none(), "{error:?}");
                    });
                }
            }
        }
    });
}

#[test]
fn a_client_without_a_certificate_is_taken_only_where_one_is_not_required() {
    trusting_clients(|verifier| {
        let empty = certificate_message(&[], &[], false);
        asking(Asks::Requested, verifier, |config| {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
            let mut input = client.handshake(&empty);
            input.extend(client.finished());
            let taken = give(&mut server, &input).unwrap();
            assert_eq!(taken.statuses, [Status::Progressed, Status::Established]);
            assert!(server.peer_certificates().is_none());
            let taken = give(&mut server, &client.seal(ContentType::ApplicationData, b"anonymous"))
                .unwrap();
            assert_eq!(taken.data, b"anonymous");
        });
        // Section 4.5.1.3: certificate_required.
        asking(Asks::Required, verifier, |config| {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
            let error = give(&mut server, &client.handshake(&empty)).unwrap_err();
            assert_eq!(error, TLSError::CertificateRequired);
            assert_eq!(error.alert(), Some(AlertDescription::CertificateRequired));
            assert!(server.is_handshaking());
            assert_dead(&mut server, Some(&mut client), error);
        });
    });
}

/// What each rule on a client's authentication names, one departure at a time, and the
/// dead connection after it.
#[test]
fn a_clients_authentication_that_breaks_a_rule_is_refused_with_the_rules_alert() {
    use AlertDescription as A;
    use SignatureScheme as S;
    #[derive(Clone, Copy, Debug)]
    enum Sends {
        FinishedFirst,
        CertificateVerifyFirst,
        Context,
        EntryExtension,
        FinishedAfterCertificate,
        CertificateVerifyAfterNone,
        SecondCertificate,
        UnlistedScheme,
        SchemeOfAnotherKey,
        Pkcs1,
        ServerContext,
        AnotherKey,
        StaleTranscript,
        WrongFinished,
        NotACertificate,
    }
    let p256 = &pki().p256;
    let all = [
        (Sends::FinishedFirst, A::UnexpectedMessage),
        (Sends::CertificateVerifyFirst, A::UnexpectedMessage),
        (Sends::Context, A::IllegalParameter),
        (Sends::EntryExtension, A::UnsupportedExtension),
        (Sends::FinishedAfterCertificate, A::UnexpectedMessage),
        (Sends::CertificateVerifyAfterNone, A::UnexpectedMessage),
        (Sends::SecondCertificate, A::UnexpectedMessage),
        (Sends::UnlistedScheme, A::IllegalParameter),
        (Sends::SchemeOfAnotherKey, A::IllegalParameter),
        (Sends::Pkcs1, A::IllegalParameter),
        (Sends::ServerContext, A::DecryptError),
        (Sends::AnotherKey, A::DecryptError),
        (Sends::StaleTranscript, A::DecryptError),
        (Sends::WrongFinished, A::DecryptError),
        (Sends::NotACertificate, A::BadCertificate),
    ];
    trusting_clients(|verifier| {
        // Every scheme but the one for a P-384 key.
        let schemes: Vec<S> = DEFAULT_SIGNATURE_SCHEMES
            .into_iter()
            .filter(|scheme| *scheme != S::ECDSA_SECP384R1_SHA384)
            .collect();
        for asks in [Asks::Requested, Asks::Required] {
            for (sends, alert) in all {
                // The rules on the scheme are the server's to keep, whatever the verifier
                // would make of the signature.
                let any_signature = matches!(
                    sends,
                    Sends::UnlistedScheme | Sends::SchemeOfAnotherKey | Sends::Pkcs1
                );
                let verifier =
                    Verdict { schemes: &schemes, any_signature, ..Verdict::new(verifier) };
                asking(asks, &verifier, |config| {
                    let mut buffers = Buffers::new();
                    let mut server = serve(config, &mut buffers);
                    let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
                    let certificate = certificate_message(&p256.chain, &[], false);
                    let verify = |client: &Client| {
                        client.certificate_verify(
                            &p256.key,
                            S::ECDSA_SECP256R1_SHA256,
                            CLIENT_CONTEXT,
                        )
                    };
                    let input = match sends {
                        // Section 4.5.1: "The client MUST send a Certificate message if
                        // and only if the server has requested certificate-based client
                        // authentication".
                        Sends::FinishedFirst => client.finished(),
                        Sends::CertificateVerifyFirst => {
                            let verify = verify(&client);
                            client.handshake(&verify)
                        }
                        Sends::Context => {
                            client.handshake(&certificate_message(&p256.chain, &[1], false))
                        }
                        Sends::EntryExtension => {
                            client.handshake(&certificate_message(&p256.chain, &[], true))
                        }
                        // Section 4.5.2: "Clients MUST send this message whenever
                        // authenticating via a certificate".
                        Sends::FinishedAfterCertificate => {
                            let mut input = client.handshake(&certificate);
                            input.extend(client.finished());
                            input
                        }
                        Sends::CertificateVerifyAfterNone => {
                            if asks == Asks::Required {
                                return;
                            }
                            let mut input = client.handshake(&certificate_message(&[], &[], false));
                            let verify = verify(&client);
                            input.extend(client.handshake(&verify));
                            input
                        }
                        Sends::SecondCertificate => {
                            let mut input = client.handshake(&certificate);
                            input.extend(client.handshake(&certificate));
                            input
                        }
                        // Section 4.5.2: "the signature algorithm used in the signature
                        // MUST be one of those present in the
                        // supported_signature_algorithms field".
                        Sends::UnlistedScheme => {
                            authenticate(&mut client, &pki().p384, S::ECDSA_SECP384R1_SHA384)
                        }
                        Sends::SchemeOfAnotherKey => authenticate(&mut client, p256, S::ED25519),
                        // RSASSA-PKCS1-v1_5 is "not defined for use in signed TLS
                        // handshake messages" (Section 4.3.3).
                        Sends::Pkcs1 => authenticate(&mut client, &pki().rsa, S::RSA_PKCS1_SHA256),
                        Sends::ServerContext => {
                            let mut input = client.handshake(&certificate);
                            let verify = client.certificate_verify(
                                &p256.key,
                                S::ECDSA_SECP256R1_SHA256,
                                SERVER_CONTEXT,
                            );
                            input.extend(client.handshake(&verify));
                            input
                        }
                        Sends::AnotherKey => {
                            let mut input = client.handshake(&certificate);
                            let verify = client.certificate_verify(
                                &pki().stranger.key,
                                S::ECDSA_SECP256R1_SHA256,
                                CLIENT_CONTEXT,
                            );
                            input.extend(client.handshake(&verify));
                            input
                        }
                        // The signature is over the transcript through the Certificate.
                        Sends::StaleTranscript => {
                            let verify = verify(&client);
                            let mut input = client.handshake(&certificate);
                            input.extend(client.handshake(&verify));
                            input
                        }
                        Sends::WrongFinished => {
                            let mut input =
                                authenticate(&mut client, p256, S::ECDSA_SECP256R1_SHA256);
                            let finished = client.finished_message(false);
                            input.extend(client.seal(ContentType::Handshake, &finished));
                            input
                        }
                        Sends::NotACertificate => {
                            client.handshake(&certificate_message(&[vec![0x30, 0]], &[], false))
                        }
                    };
                    let error = give(&mut server, &input).expect_err("the client was not refused");
                    assert_eq!(error.alert(), Some(alert), "{sends:?}: {error:?}");
                    assert!(server.is_handshaking());
                    assert!(server.peer_certificates().is_none());
                    assert_dead(&mut server, Some(&mut client), error);
                });
            }
        }
    });
    // A Certificate that was not asked for.
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
        let input = client.handshake(&certificate_message(&p256.chain, &[], false));
        let error = give(&mut server, &input).unwrap_err();
        assert_eq!(error.alert(), Some(A::UnexpectedMessage));
        assert_dead(&mut server, Some(&mut client), error);
    });
}

#[test]
fn what_the_verifier_refuses_ends_the_handshake_with_its_alert() {
    use AlertDescription as A;
    let authenticated = |config: &ServerConfig<'_>, credential: &client_common::Credential| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
        let mut input =
            authenticate(&mut client, credential, SignatureScheme::ECDSA_SECP256R1_SHA256);
        input.extend(client.finished());
        let result = give(&mut server, &input)
            .map(|taken| taken.statuses.last().copied())
            .inspect(|_| assert!(server.peer_certificates().is_some()));
        if let Err(error) = result {
            assert!(server.peer_certificates().is_none());
            assert_dead(&mut server, Some(&mut client), error);
        }
        result
    };
    trusting_clients(|verifier| {
        // The verifier over `pkix`: a path to a trust anchor, the time, and the purpose.
        let leaf = |profile| pki().leaf(profile);
        let cases = [
            (leaf(LEAF), None),
            (leaf(Profile { client_auth_only: true, ..LEAF }), None),
            // No name is asked of a client.
            (leaf(Profile { name: "anyone.test", ..LEAF }), None),
            (leaf(Profile { key_usage: 0, ..LEAF }), None),
            (leaf(Profile { server_auth_only: true, ..LEAF }), Some(A::UnsupportedCertificate)),
            (leaf(Profile { years: (2026, 2029), ..LEAF }), Some(A::CertificateExpired)),
            (leaf(Profile { years: (2031, 2036), ..LEAF }), Some(A::CertificateExpired)),
            (
                leaf(Profile { key_usage: KeyUsage::keyAgreement, ..LEAF }),
                Some(A::UnsupportedCertificate),
            ),
        ];
        for (credential, alert) in &cases {
            asking(Asks::Required, verifier, |config| {
                let result = authenticated(config, credential);
                match alert {
                    None => assert_eq!(result, Ok(Some(Status::Established))),
                    Some(alert) => assert_eq!(result.unwrap_err().alert(), Some(*alert)),
                }
            });
        }
        asking(Asks::Requested, verifier, |config| {
            let error = authenticated(config, &pki().stranger).unwrap_err();
            assert_eq!(error.alert(), Some(A::UnknownCA));
        });
        // Whatever a verifier answers with is the error, and its alert the one sent.
        for error in [
            TLSError::BadCertificate("refused"),
            TLSError::UnsupportedCertificate("refused"),
            TLSError::CertificateRevoked,
            TLSError::CertificateExpired,
            TLSError::CertificateUnknown("refused"),
            TLSError::UnknownCA,
        ] {
            let verifier = Verdict { certificates: Some(error), ..Verdict::new(verifier) };
            asking(Asks::Requested, &verifier, |config| {
                assert_eq!(authenticated(config, &pki().p256), Err(error));
            });
        }
    });
}

#[test]
fn a_verifier_of_clients_is_checked_as_it_is_given() {
    trusting_clients(|verifier| {
        default_config(|config, _| {
            let refused = |verifier: &Verdict<'_>| {
                for result in [
                    config.with_client_certificate_requested(verifier),
                    config.with_client_certificate_required(verifier),
                ] {
                    assert!(same(result.unwrap_err(), TLSError::InvalidInput("")));
                }
            };
            refused(&Verdict { schemes: &[], ..Verdict::new(verifier) });
            // The schemes are a list to send, as a client's are (Section 4.3.3): no
            // scheme twice, none the section does not define, one for a
            // CertificateVerify, and SHA-1 last.
            use SignatureScheme as S;
            let p256 = S::ECDSA_SECP256R1_SHA256;
            let not_to_send: [&[S]; 4] = [
                &[p256, S::ED25519, p256],
                &[p256, S(0x0999)],
                &[S::RSA_PKCS1_SHA256, S::RSA_PKCS1_SHA1],
                &[S::ECDSA_SHA1, p256],
            ];
            for schemes in not_to_send {
                refused(&Verdict { schemes, ..Verdict::new(verifier) });
            }
            let legacy_last = [p256, S::RSA_PKCS1_SHA256, S::ECDSA_SHA1];
            let verdict = Verdict { schemes: &legacy_last, ..Verdict::new(verifier) };
            config.with_client_certificate_requested(&verdict).unwrap();
            // The names are each one DER SEQUENCE: not nothing, not another type, not
            // one cut short or with an octet after it.
            let (empty, name): (&[u8], &[u8]) = (&[], &[0x30, 0]);
            refused(&Verdict { authorities: &[name, empty], ..Verdict::new(verifier) });
            for other in [&[0x31u8, 0][..], &[0x30, 1], &[0x30, 0, 0], &[0x10, 0]] {
                refused(&Verdict { authorities: &[name, other], ..Verdict::new(verifier) });
            }
            let sequence = |len: usize| {
                let content = len - 4;
                let mut name = vec![0x30, 0x82, (content >> 8) as u8, content as u8];
                name.resize(len, 0);
                name
            };
            let long = sequence(0x7FFF);
            refused(&Verdict { authorities: &[&long, &long], ..Verdict::new(verifier) });
            // `DistinguishedName authorities<3..2^16-1>`: 65535 octets of names, each
            // with its length, and not one more.
            let (odd, even) = (sequence(0x7FFD), sequence(0x7FFE));
            refused(&Verdict { authorities: &[&even, &even], ..Verdict::new(verifier) });
            let most = Verdict { authorities: &[&odd, &even], ..Verdict::new(verifier) };
            config.with_client_certificate_required(&most).unwrap();
            let fits = sequence(0x7FFD);
            let verdict = Verdict { authorities: &[&fits, &fits], ..Verdict::new(verifier) };
            let config = config.with_client_certificate_required(&verdict).unwrap();
            // The request's length is in the flight's.
            let without = default_config(|config, _| config.flight_len());
            let request = 4 + 1 + 2 + (4 + 2 + 2 * 13) + (4 + 2 + 0xFFFE);
            assert_eq!(config.flight_len(), without + request);
        });
    });
}

/*** Records out of place, closure in the handshake, and credentials at their edges ***/

/// Section 5: a `change_cipher_spec` is dropped "at any time after the first ClientHello
/// message has been sent or received and before the peer's Finished message has been
/// received", and after it "MUST be treated as an unexpected record type", in a
/// handshake that had a HelloRetryRequest as in any other.
#[test]
fn a_change_cipher_spec_is_refused_after_a_handshake_with_a_hello_retry_request() {
    let first = Hello { shares: Some(vec![NamedGroup::X25519]), ..Hello::default() };
    retried(&first, |server, client, _| {
        let change_cipher_spec = plaintext(ContentType::ChangeCipherSpec, &[1]);
        let mut input = change_cipher_spec.clone();
        input.extend(client.second_hello(&second(&first)));
        let taken = give(server, &input).unwrap();
        let (_, rest) = client.read_server_hello(&taken.written);
        client.read_flight(rest);
        let mut input = change_cipher_spec.clone();
        input.extend(client.finished());
        let taken = give(server, &input).unwrap();
        assert_eq!(taken.statuses.last(), Some(&Status::Established));
        let error = give(server, &change_cipher_spec).unwrap_err();
        assert!(same(error, TLSError::UnexpectedMessage("")));
        assert_dead(server, Some(client), error);
    });
}

/// A record of application data that does not open is `bad_record_mac`, one of no
/// octets included, when no early data is being passed over: in the handshake of a
/// client that offered none, and after any handshake.
#[test]
fn an_empty_record_that_does_not_open_is_a_bad_record_mac() {
    let empty = [0x17, 3, 3, 0, 0];
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
        let error = give(&mut server, &empty).unwrap_err();
        assert_eq!(error, TLSError::BadRecordMAC);
        assert_dead(&mut server, Some(&mut client), error);

        // After a handshake in which early data was passed over, too.
        for early_data in [false, true] {
            let mut buffers = Buffers::new();
            let mut server = serve(config, &mut buffers);
            let hello = Hello { early_data, ..Hello::default() };
            let (mut client, _, _) = establish(&mut server, &hello);
            let error = give(&mut server, &empty).unwrap_err();
            assert_eq!(error, TLSError::BadRecordMAC);
            assert_dead(&mut server, Some(&mut client), error);
        }
    });
}

/// RFC 9846 Section 4.2.2: "A server which receives a legacy_version value not equal to
/// 0x0303 MUST abort the handshake with a "protocol_version" alert", though the hello
/// offers TLS 1.3 in `supported_versions`.
#[test]
fn a_client_hello_whose_legacy_version_is_not_tls_1_2_is_a_protocol_version() {
    default_config(|config, _| {
        for version in [[3, 0], [3, 1], [3, 2], [3, 4], [2, 0]] {
            let mut client = Client::new(&Hello::default());
            assert_eq!(client.hello[4..6], [3, 3]);
            client.hello[4..6].copy_from_slice(&version);
            let error = refused_input(config, &client.hello_record());
            assert_eq!(
                error,
                TLSError::ProtocolVersion("a ClientHello's legacy_version is not 0x0303")
            );
        }
    });
}

/// A `close_notify` before the handshake is complete is its failure, in the clear or
/// under the handshake keys, and the end of the transport after it is no clean one.
#[test]
fn a_close_notify_in_the_handshake_is_a_failure() {
    let closed = TLSError::AlertReceived(AlertDescription::CloseNotify);
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        assert_eq!(give(&mut server, &plaintext(ContentType::Alert, &[1, 0])), Err(closed));
        assert_eq!(server.end_of_input(), Err(closed));
        assert_dead(&mut server, None, closed);

        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
        let alert = client.alert(AlertDescription::CloseNotify);
        assert_eq!(give(&mut server, &alert), Err(closed));
        assert_eq!(server.end_of_input(), Err(closed));
        assert!(server.is_handshaking());
        assert_dead(&mut server, Some(&mut client), closed);
    });
}

/// Section 4.7.3: a KeyUpdate that asks for one is answered "prior to sending its next
/// Application Data record", and a side that has closed sends none: nothing follows a
/// `close_notify`. The key read under is changed all the same.
#[test]
fn a_key_update_asked_for_after_closing_is_not_answered() {
    default_config(|config, _| {
        let mut buffers = Buffers::new();
        let mut server = serve(config, &mut buffers);
        let (mut client, _, _) = establish(&mut server, &Hello::default());
        server.close().unwrap();
        let closing = written(&mut server);
        let (content_type, content) = client.open(&closing).unwrap();
        assert_eq!((content_type, &content[..]), (ContentType::Alert, &[1, 0][..]));
        let mut input = client.key_update(KeyUpdate::Requested);
        input.extend(client.seal(ContentType::ApplicationData, b"under the next key"));
        let taken = give(&mut server, &input).unwrap();
        assert_eq!(taken.data, b"under the next key");
        assert!(taken.written.is_empty() && !server.wants_write());
        assert_eq!(server.update_keys(KeyUpdate::NotRequested), Err(TLSError::Closed));
    });
}

/// What a server shows of a client's Certificate message: the whole of it, as it came,
/// and the one certificate the client proved the key of. Entries past the first are not
/// authenticated, and past [`MAX_CERTIFICATES`] are not read at all.
#[test]
fn the_clients_certificates_are_shown_as_they_came_and_the_first_is_the_authenticated_one() {
    let p256 = &pki().p256;
    let unrelated = pki().stranger.chain[0].clone();
    // The path's CA is found wherever it is among them, and what does not help is
    // passed over.
    let extra = vec![p256.chain[0].clone(), unrelated.clone(), pki().other_root.clone()];
    let mut reordered = extra.clone();
    reordered.push(p256.chain[1].clone());
    // More than are looked at, the CA among those that are and then past them.
    let mut many = vec![p256.chain[0].clone(), p256.chain[1].clone()];
    many.resize(MAX_CERTIFICATES + 3, unrelated.clone());
    let mut beyond = vec![p256.chain[0].clone()];
    beyond.resize(MAX_CERTIFICATES, unrelated.clone());
    beyond.push(p256.chain[1].clone());
    trusting_clients(|verifier| {
        asking(Asks::Required, verifier, |config| {
            for (chain, accepted) in [(&reordered, true), (&many, true), (&beyond, false)] {
                let mut buffers = Buffers::new();
                buffers.handshake.resize(16384, 0);
                let mut server = serve(config, &mut buffers);
                let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
                let mut input = client.handshake(&certificate_message(chain, &[], false));
                let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
                let verify = client.certificate_verify(&p256.key, scheme, CLIENT_CONTEXT);
                input.extend(client.handshake(&verify));
                if !accepted {
                    assert_eq!(give(&mut server, &input), Err(TLSError::UnknownCA));
                    assert_eq!(server.peer_end_entity(), None);
                    continue;
                }
                let finished = client.finished();
                give(&mut server, &input).unwrap();
                assert!(server.peer_end_entity().is_none(), "nothing before the Finished");
                assert!(server.peer_certificates().is_none());
                let taken = give(&mut server, &finished).unwrap();
                assert_eq!(taken.statuses.last(), Some(&Status::Established));
                assert_eq!(server.peer_end_entity(), Some(&p256.chain[0][..]));
                assert_eq!(peer_chain(&server).as_ref(), Some(chain));
            }
        });
    });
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
/// one is: before the CA or after it, the client is authenticated, and where it was the
/// CA, there is no path, as if it had not been sent. It is one of the entries looked at.
/// The first, the client's own, is refused.
#[test]
fn a_clients_extra_entry_that_is_not_a_der_certificate_is_passed_over() {
    let p256 = &pki().p256;
    let (leaf, ca) = (p256.chain[0].clone(), p256.chain[1].clone());
    let not_der = with_critical_01(&pki().other_root);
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
    trusting_clients(|verifier| {
        asking(Asks::Required, verifier, |config| {
            for (chain, expected) in &cases {
                let mut buffers = Buffers::new();
                buffers.handshake.resize(16384, 0);
                let mut server = serve(config, &mut buffers);
                let (mut client, _, _) = accept(&mut server, &Hello::default()).unwrap();
                let mut input = client.handshake(&certificate_message(chain, &[], false));
                let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
                let verify = client.certificate_verify(&p256.key, scheme, CLIENT_CONTEXT);
                input.extend(client.handshake(&verify));
                let finished = client.finished();
                let taken = give(&mut server, &input).map(drop);
                assert_eq!(taken, *expected, "{} entries", chain.len());
                if expected.is_ok() {
                    let taken = give(&mut server, &finished).unwrap();
                    assert_eq!(taken.statuses.last(), Some(&Status::Established));
                    assert_eq!(peer_chain(&server).as_ref(), Some(chain));
                }
            }
        });
    });
}

/// A credential whose key is not its certificate's, though of its algorithm, is taken by
/// a configuration, which cannot see the key, and refused by the peer: a client's
/// handshake is complete by then, and what it has is the server's `decrypt_error`.
#[test]
fn a_credential_whose_key_is_not_its_certificates_is_refused_by_the_peer() {
    let mixed: &'static client_common::Credential =
        Box::leak(Box::new(client_common::Credential {
            chain: pki().leaf(LEAF).chain,
            key: pki().leaf(LEAF).key,
        }));
    let held = Held::new(mixed);
    let own = Held::new(&pki().p256);
    let credentials = [own.credential()];
    trusting(|verifier| {
        trusting_clients(|client_verifier| {
            let server_config = ServerConfig::new(&credentials)
                .unwrap()
                .with_client_certificate_required(client_verifier)
                .unwrap();
            let client_config = ClientConfig::new(HOST, verifier)
                .unwrap()
                .with_credential(held.credential())
                .unwrap();
            with_pair(&client_config, &server_config, |client, server| {
                let seen = run(client, server, usize::MAX);
                assert!(seen[0].established() && !seen[1].established());
                let alert = TLSError::AlertReceived(AlertDescription::DecryptError);
                assert_eq!(
                    (seen[0].error, seen[1].error),
                    (Some(alert), Some(TLSError::SignatureMismatch))
                );
                assert_eq!(
                    client.own_signature_scheme(),
                    Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
                );
                assert!(server.peer_certificates().is_none() && server.peer_end_entity().is_none());
            });
        });
        // As the server's credential, it is the client that refuses.
        let credentials = [held.credential()];
        let server_config = ServerConfig::new(&credentials).unwrap();
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        with_pair(&client_config, &server_config, |client, server| {
            let seen = run(client, server, usize::MAX);
            let alert = TLSError::AlertReceived(AlertDescription::DecryptError);
            assert_eq!(
                (seen[0].error, seen[1].error),
                (Some(TLSError::SignatureMismatch), Some(alert))
            );
        });
    });
}

/// An RSA key of 4096 bits behind a handle.
struct Rsa4096Key {
    key: bouncycastle_modexp::rsa::RSAPrivateKey<Pss4096>,
    algorithm: bouncycastle_pkix::x509::AlgorithmIdentifier<'static>,
}

type Pss4096 = bouncycastle_modexp::rsa::RSASSA_PSS<
    bouncycastle_modexp::rsa::RSA4096,
    bouncycastle_digest::sha2::SHA256,
>;

impl bouncycastle_pkix::operator::PrivateKeyHandle for Rsa4096Key {
    fn algorithm(&self) -> bouncycastle_pkix::x509::AlgorithmIdentifier<'static> {
        self.algorithm.clone()
    }

    fn max_signature_len(&self) -> usize {
        512
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &bouncycastle_pkix::x509::AlgorithmIdentifier<'_>,
        rng: &mut dyn bouncycastle_core::traits::RNG,
        signature: &mut [u8],
    ) -> Result<usize, bouncycastle_pkix::PKIXError> {
        use bouncycastle_pkix::operator::{ContentSigner, KeySigner, PKIXSignatureAlgorithm};
        if *algorithm != <Pss4096 as PKIXSignatureAlgorithm<512>>::algorithm_identifier() {
            return Err(bouncycastle_pkix::PKIXError::AlgorithmMismatch);
        }
        let mut signer = KeySigner::<Pss4096, _, 512>::new(&self.key, rng)?;
        signer.do_update(message);
        signer.do_final_out(signature)
    }
}

/// An RSA key of 4096 bits, whose signatures are the longest of the classical keys',
/// authenticates either end.
#[test]
fn an_rsa_4096_credential_authenticates_either_end() {
    let (pk, key) =
        bouncycastle_modexp::rsa::RSAPrivateKey::<Pss4096>::generate(&mut rng()).unwrap();
    let leaf: &'static [u8] =
        Box::leak(issue("ca", &pki().ca_key, "leaf", &pk, LEAF).into_boxed_slice());
    let certificate = X509Certificate::from_der(leaf).unwrap();
    let algorithm = certificate.tbs().subject_public_key_info.algorithm.clone();
    let chain = [leaf, &pki().ca[..]].concat();
    let key = Rsa4096Key { key, algorithm };
    let credentials = [Credential::new(&key, &chain)];
    trusting(|verifier| {
        trusting_clients(|client_verifier| {
            let server_config = ServerConfig::new(&credentials)
                .unwrap()
                .with_client_certificate_required(client_verifier)
                .unwrap();
            let client_config = ClientConfig::new(HOST, verifier)
                .unwrap()
                .with_credential(Credential::new(&key, &chain))
                .unwrap();
            with_pair(&client_config, &server_config, |client, server| {
                assert_established(&run(client, server, usize::MAX));
                let scheme = SignatureScheme::RSA_PSS_RSAE_SHA256;
                assert_eq!(client.own_signature_scheme(), Some(scheme));
                assert_eq!(server.peer_end_entity(), Some(leaf));
            });
        });
    });
}

/// An ECDSA credential signs with a random `k`, which FIPS 186-5 Appendix A.3.1 step 3 has
/// drawn from an RNG at least as strong as the curve: a P-384 key under a 128-bit RNG does
/// not sign, in `check_credential_key` and in the handshake, which ends in `internal_error`
/// where the server's CertificateVerify would be made; under a 192-bit RNG it does both. A
/// P-256 key signs under either.
#[test]
fn an_ecdsa_credential_does_not_sign_under_an_rng_weaker_than_its_curve() {
    let pki = pki();
    let mut scratch = vec![0u8; 16384];
    let not_signed = Err(TLSError::Signing("the credential's key did not sign"));
    for (leaf, least) in
        [(&pki.p256, SecurityStrength::_128bit), (&pki.p384, SecurityStrength::_192bit)]
    {
        let key = match &leaf.key {
            LeafKey::P256(key) => {
                let info = key.to_private_key_info(&mut scratch).unwrap();
                Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap())
            }
            LeafKey::P384(key) => {
                let info = key.to_private_key_info(&mut scratch).unwrap();
                Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap())
            }
            _ => unreachable!("an ECDSA leaf"),
        };
        let chain = leaf.chain.concat();
        let credentials = [Credential::new(&*key, &chain)];
        let config = ServerConfig::new(&credentials).unwrap();
        for strength in [SecurityStrength::_128bit, SecurityStrength::_192bit] {
            let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 251, _>(|i| i as u8));
            rng.set_security_strength(strength);
            let signs = strength >= least;

            let checked = check_credential_key(&credentials[0], &mut rng);
            assert_eq!(checked, if signs { Ok(()) } else { not_signed }, "{strength:?}");

            let mut buffers = Buffers::new();
            let mut server = serve(&config, &mut buffers);
            let record = Client::new(&Hello::default()).hello_record();
            assert_eq!(server.read_tls(&record), record.len());
            let processed = server.process(&mut rng);
            if signs {
                assert_eq!(processed, Ok(Status::Progressed), "{strength:?}");
            } else {
                assert_eq!(processed, not_signed.map(|()| Status::Progressed));
                assert_eq!(
                    processed.err().and_then(|e| e.alert()),
                    Some(AlertDescription::InternalError)
                );
            }
        }
    }
}

/// `check_credential_key` signs with a credential's key and verifies with its
/// certificate's: each kind of key with its own certificate, a key with another's of its
/// kind, a key that does not sign, and one whose signatures are too long to hold.
#[test]
fn a_credentials_key_is_checked_against_its_certificate() {
    let pki = pki();
    for credential in [&pki.p256, &pki.p384, &pki.ed25519, &pki.rsa] {
        let held = Held::new(credential);
        assert_eq!(check_credential_key(&held.credential(), &mut rng()), Ok(()));
        assert_eq!(held.key.signed.get(), 1);
    }
    let mut held = Held::new(&pki.p256);
    let other = pki.leaf_signed_under(AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA256));
    held.chain = other.chain.concat();
    assert!(ServerConfig::new(&[held.credential()]).is_ok(), "the algorithms agree");
    assert_eq!(
        check_credential_key(&held.credential(), &mut rng()),
        Err(TLSError::InvalidInput("a credential's key is not its certificate's key"))
    );
    let held = Held::new(&pki.p256);
    held.key.broken.set(true);
    assert!(matches!(
        check_credential_key(&held.credential(), &mut rng()),
        Err(TLSError::Signing(_))
    ));
    held.key.broken.set(false);
    held.key.max_signature_len.set(MAX_SIGNATURE_LEN + 1);
    assert!(matches!(
        check_credential_key(&held.credential(), &mut rng()),
        Err(TLSError::InvalidInput(_))
    ));
    assert_eq!(check_credential_key(&Credential::new(&held.key, &[]), &mut rng()).ok(), None);
}
