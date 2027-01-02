//! ML-DSA as a signature scheme of TLS 1.3 (draft-ietf-tls-mldsa-06): a client and a
//! server of this crate under each parameter set, in the CertificateVerify and in the
//! certificates, and what is refused.
//!
//! With `BC_JAVA_CLASSPATH` naming bc-java's provider, util, pkix and tls jars and `java`
//! (11 or later, which runs a source file) on the path, the same against bc-java's BCJSSE
//! in both directions (`tests/bc_java/TlsInterop.java`).

mod client_common;
mod server_common;
#[cfg(feature = "std")]
mod stream_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::signature_key::OneShotSigningKey;
use bouncycastle_core::traits::{KeyPairGenerator, RNG};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::ed25519::Ed25519PrivateKey;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::operator::{AnyPrivateKey, Credential, KeySigner, PrivateKeyHandle};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, Certificate as X509Certificate, KeyUsage, Time, oid,
};
use bouncycastle_pqc::mldsa::{
    MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA65_SIG_LEN, MLDSA65PrivateKey, MLDSA87,
    MLDSA87_SIG_LEN, MLDSA87PrivateKey,
};
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::codepoint::{CipherSuite, SignatureScheme};
use bouncycastle_tls::connection::{
    ConnectionBuffers, RECOMMENDED_HANDSHAKE_LEN, peer_authentication_len,
};
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::handshake::messages::Certificate;
use bouncycastle_tls::server::ClientCertificate;
use bouncycastle_tls::server::{ServerConfig, ServerConnection};
use bouncycastle_tls::verify::{
    self, ClientCertificateVerifier, MAX_SIGNATURE_LEN, PKIXClientVerifier, PKIXServerVerifier,
    ServerCertificateVerifier, check_certificate_verify_scheme,
};
use client_common::{CA, HOST, LEAF, Profile, issue, issue_signed, now, pki, rng};
use server_common::{Seen, shuttle};
use std::sync::OnceLock;

use SignatureScheme as S;

const SETS: [S; 3] = [S::MLDSA44, S::MLDSA65, S::MLDSA87];

/// Who issued a credential's certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Issuer {
    /// The tests' P-256 CA, under their P-256 root.
    Classical,
    /// An ML-DSA-87 CA under an ML-DSA-87 root.
    PostQuantum,
}

/// An ML-DSA-87 root and a CA under it.
struct PostQuantum {
    root: Vec<u8>,
    ca: Vec<u8>,
    ca_key: MLDSA87PrivateKey,
}

fn post_quantum() -> &'static PostQuantum {
    static WORLD: OnceLock<PostQuantum> = OnceLock::new();
    WORLD.get_or_init(|| {
        let signer = |key| KeySigner::<MLDSA87, _, MLDSA87_SIG_LEN>::new(key, &mut rng()).unwrap();
        let (root_pk, root_key) = MLDSA87PrivateKey::generate(&mut rng()).unwrap();
        let (ca_pk, ca_key) = MLDSA87PrivateKey::generate(&mut rng()).unwrap();
        let root = issue_signed("pq-root", signer(&root_key), "pq-root", &root_pk, CA);
        let ca = issue_signed("pq-root", signer(&root_key), "pq-ca", &ca_pk, CA);
        PostQuantum { root, ca, ca_key }
    })
}

/// A certificate for `key` and the tests' host under `issuer`, and the issuer's own.
fn issue_under(issuer: Issuer, key: &impl SubjectPublicKey) -> Vec<Vec<u8>> {
    match issuer {
        Issuer::Classical => vec![issue("ca", &pki().ca_key, "leaf", key, LEAF), pki().ca.clone()],
        Issuer::PostQuantum => {
            let world = post_quantum();
            let signer =
                KeySigner::<MLDSA87, _, MLDSA87_SIG_LEN>::new(&world.ca_key, &mut rng()).unwrap();
            vec![issue_signed("pq-ca", signer, "leaf", key, LEAF), world.ca.clone()]
        }
    }
}

/// A credential as an application holds one: the key out of its `PrivateKeyInfo`, and
/// the chain as one run of DER.
struct Held {
    key: Box<AnyPrivateKey>,
    /// The key's PrivateKeyInfo.
    key_info: Vec<u8>,
    leaf: Vec<u8>,
    chain: Vec<u8>,
}

impl Held {
    fn new(key: &impl ExportablePrivateKey, chain: Vec<Vec<u8>>) -> Self {
        let mut scratch = vec![0u8; 16384];
        let info = key.to_private_key_info(&mut scratch).unwrap();
        let key = Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap());
        let mut key_info = vec![0u8; info.encoded_len().unwrap()];
        info.encode_out(&mut key_info).unwrap();
        Held { key, key_info, leaf: chain[0].clone(), chain: chain.concat() }
    }

    fn credential(&self) -> Credential<'_> {
        Credential::new(&*self.key, &self.chain)
    }
}

/// A credential of the parameter set of `scheme`.
fn held(scheme: S, issuer: Issuer) -> Held {
    match scheme {
        S::MLDSA44 => {
            let (pk, sk) = MLDSA44PrivateKey::generate(&mut rng()).unwrap();
            Held::new(&sk, issue_under(issuer, &pk))
        }
        S::MLDSA65 => {
            let (pk, sk) = MLDSA65PrivateKey::generate(&mut rng()).unwrap();
            Held::new(&sk, issue_under(issuer, &pk))
        }
        S::MLDSA87 => {
            let (pk, sk) = MLDSA87PrivateKey::generate(&mut rng()).unwrap();
            Held::new(&sk, issue_under(issuer, &pk))
        }
        _ => {
            let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng()).unwrap();
            Held::new(&sk, issue_under(issuer, &pk))
        }
    }
}

/// Runs `test` with verifiers of servers and of clients that trust both roots.
fn trusting<T>(test: impl FnOnce(&PKIXServerVerifier<'_>, &PKIXClientVerifier<'_>) -> T) -> T {
    let classical = X509Certificate::from_der(&pki().root).unwrap();
    let post_quantum = X509Certificate::from_der(&post_quantum().root).unwrap();
    let anchors =
        [TrustAnchor::from_certificate(&classical), TrustAnchor::from_certificate(&post_quantum)];
    test(&PKIXServerVerifier::new(&anchors, &now), &PKIXClientVerifier::new(&anchors, &now))
}

/// A handshake between a client and a server of the two configurations, with handshake
/// buffers of the two lengths, then a line of data each way: what each end saw, and what
/// `after` makes of the two.
fn connect<T>(
    client: &ClientConfig<'_>,
    server: &ServerConfig<'_>,
    handshake: [usize; 2],
    after: impl FnOnce(&ClientConnection<'_, '_>, &ServerConnection<'_, '_>) -> T,
) -> ([Seen; 2], T) {
    let mut buffers = [(); 2].map(|()| (vec![0u8; 17000], vec![0u8; 17000]));
    let mut handshakes = handshake.map(|len| vec![0u8; len]);
    let [(ci, co), (si, so)] = &mut buffers;
    let [ch, sh] = &mut handshakes;
    let lend = |incoming, outgoing, handshake| ConnectionBuffers { incoming, outgoing, handshake };
    let mut client = ClientConnection::new(client, lend(ci, co, ch), &mut rng()).unwrap();
    let mut server = ServerConnection::new(server, lend(si, so, sh)).unwrap();
    let mut seen = <[Seen; 2]>::default();
    shuttle(&mut client, &mut server, usize::MAX, &mut seen);
    if seen[0].established() && seen[1].established() {
        assert_eq!(
            (client.send(b"to the server"), server.send(b"to the client")),
            (Ok(13), Ok(13))
        );
        shuttle(&mut client, &mut server, usize::MAX, &mut seen);
    }
    let after = after(&client, &server);
    (seen, after)
}

fn assert_established(seen: &[Seen; 2]) {
    assert_eq!((seen[0].error, seen[1].error), (None, None));
    assert!(seen[0].established() && seen[1].established());
    assert_eq!(
        (&seen[0].data[..], &seen[1].data[..]),
        (&b"to the client"[..], &b"to the server"[..])
    );
}

const ROOMY: [usize; 2] = [32768; 2];

/// draft-ietf-tls-mldsa-06 Section 3: each parameter set authenticates a server and a
/// client, its certificate issued by a classical CA or by an ML-DSA one, under every
/// cipher suite and over a hybrid and two classical groups.
#[test]
fn each_parameter_set_authenticates_a_server_and_a_client() {
    let suites = [
        CipherSuite::TLS_AES_128_GCM_SHA256,
        CipherSuite::TLS_AES_256_GCM_SHA384,
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
    ];
    let groups =
        [SupportedGroup::X25519MLKEM768, SupportedGroup::X25519, SupportedGroup::Secp256r1];
    trusting(|servers, clients| {
        for scheme in SETS {
            for issuer in [Issuer::Classical, Issuer::PostQuantum] {
                let held = held(scheme, issuer);
                let credentials = [held.credential()];
                for suite in suites {
                    for group in groups {
                        let server = ServerConfig::new(&credentials)
                            .unwrap()
                            .with_client_certificate_required(clients)
                            .unwrap();
                        let (suites, groups) = ([suite], [group]);
                        let client = ClientConfig::new(HOST, servers)
                            .unwrap()
                            .with_credential(held.credential())
                            .unwrap()
                            .with_cipher_suites(&suites)
                            .unwrap()
                            .with_groups(&groups, &groups)
                            .unwrap();
                        let (seen, ()) = connect(&client, &server, ROOMY, |client, server| {
                            assert_eq!(client.own_signature_scheme(), Some(scheme));
                            assert_eq!(server.peer_end_entity(), Some(&held.leaf[..]));
                            assert_eq!(server.cipher_suite(), Some(suite));
                            assert_eq!(
                                (client.group(), server.group()),
                                (Some(group), Some(group))
                            );
                        });
                        assert_established(&seen);
                    }
                }
            }
        }
    });
}

/// A `Stream` at each end runs a handshake both ends authenticate with ML-DSA-65 in, its
/// flights longer than the octets the stream keeps, over a transport that would block
/// and holds less than either.
#[cfg(feature = "std")]
#[test]
fn a_stream_carries_an_mldsa_handshake() {
    use bouncycastle_tls::stream::Stream;
    use std::io::{ErrorKind, Read, Write};
    fn again<T>(result: std::io::Result<T>) -> Option<T> {
        match result {
            Err(error) if error.kind() == ErrorKind::WouldBlock => None,
            other => Some(other.unwrap()),
        }
    }
    trusting(|servers, clients| {
        let held = held(S::MLDSA65, Issuer::PostQuantum);
        let credentials = [held.credential()];
        let server =
            ServerConfig::new(&credentials).unwrap().with_client_certificate_required(clients);
        let server = server.unwrap();
        let client =
            ClientConfig::new(HOST, servers).unwrap().with_credential(held.credential()).unwrap();
        let mut buffers = [(); 2].map(|()| [vec![0u8; 17000], vec![0u8; 17000], vec![0u8; 32768]]);
        let [[ci, co, ch], [si, so, sh]] = &mut buffers;
        let lend =
            |incoming, outgoing, handshake| ConnectionBuffers { incoming, outgoing, handshake };
        let mut client = ClientConnection::new(&client, lend(ci, co, ch), &mut rng()).unwrap();
        let mut server = ServerConnection::new(&server, lend(si, so, sh)).unwrap();
        let (one, two) = stream_common::would_block_holding(700);
        let (mut client_rng, mut server_rng) = (rng(), rng());
        let mut client = Stream::new(&mut client, one, &mut client_rng);
        let mut server = Stream::new(&mut server, two, &mut server_rng);
        let mut done = [false; 2];
        while done != [true; 2] {
            done[0] = done[0] || again(client.handshake()).is_some();
            done[1] = done[1] || again(server.handshake()).is_some();
        }
        assert_eq!(client.connection().own_signature_scheme(), Some(S::MLDSA65));
        assert_eq!(server.connection().peer_end_entity(), Some(&held.leaf[..]));
        while again(client.write_all(b"signed for")).is_none() {}
        let mut read = [0u8; 10];
        let mut n = 0;
        while n < read.len() {
            again(client.flush());
            n += again(server.read(&mut read[n..])).unwrap_or(0);
        }
        assert_eq!(&read, b"signed for");
    });
}

/// The buffers of the stream's own example take a handshake both ends authenticate with
/// ML-DSA-87 in, over a transport that waits: each flight is longer than the outgoing
/// buffer it leaves by.
#[cfg(feature = "std")]
#[test]
fn a_stream_with_its_examples_buffers_carries_an_mldsa_87_handshake() {
    use bouncycastle_tls::connection::RECOMMENDED_HANDSHAKE_LEN;
    use bouncycastle_tls::stream::Stream;
    use std::io::{Read, Write};
    let buffers = || [vec![0u8; 17000], vec![0u8; 17000], vec![0u8; RECOMMENDED_HANDSHAKE_LEN]];
    fn lend(buffers: &mut [Vec<u8>; 3]) -> ConnectionBuffers<'_> {
        let [incoming, outgoing, handshake] = buffers;
        ConnectionBuffers { incoming, outgoing, handshake }
    }
    let (one, two) = stream_common::pipe([usize::MAX; 2]);
    let serving = std::thread::spawn(move || {
        trusting(|_, clients| {
            let held = held(S::MLDSA87, Issuer::PostQuantum);
            let credentials = [held.credential()];
            let config = ServerConfig::new(&credentials).unwrap();
            let config = config.with_client_certificate_required(clients).unwrap();
            assert!(config.flight_len() > 17000, "a flight longer than the outgoing buffer");
            let (mut buffers, mut rng) = (buffers(), rng());
            let mut server = ServerConnection::new(&config, lend(&mut buffers)).unwrap();
            let mut stream = Stream::new(&mut server, two, &mut rng);
            let mut read = [0u8; 10];
            stream.read_exact(&mut read).unwrap();
            let peer = stream.connection().peer_end_entity().unwrap().to_vec();
            stream.close().unwrap();
            (read, peer)
        })
    });
    let leaf = trusting(|servers, _| {
        let held = held(S::MLDSA87, Issuer::PostQuantum);
        let config = ClientConfig::new(HOST, servers).unwrap();
        let config = config.with_credential(held.credential()).unwrap();
        let (mut buffers, mut rng, mut hello_rng) = (buffers(), rng(), rng());
        let mut client = ClientConnection::new(&config, lend(&mut buffers), &mut hello_rng);
        let mut stream = Stream::new(client.as_mut().unwrap(), one, &mut rng);
        stream.write_all(b"signed for").unwrap();
        assert_eq!(stream.connection().own_signature_scheme(), Some(S::MLDSA87));
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0, "the server's close_notify");
        held.leaf.clone()
    });
    assert_eq!(serving.join().unwrap(), (*b"signed for", leaf));
}

/// draft-ietf-tls-mldsa-06 Section 3.1: an ML-DSA scheme in `signature_algorithms` is
/// also for the signatures on certificates, so a classical key's certificate may be an
/// ML-DSA CA's. The CertificateVerify is then the classical key's.
#[test]
fn a_classical_key_under_an_mldsa_ca_authenticates_either_end() {
    trusting(|servers, clients| {
        let held = held(S::ECDSA_SECP256R1_SHA256, Issuer::PostQuantum);
        let credentials = [held.credential()];
        let server = ServerConfig::new(&credentials)
            .unwrap()
            .with_client_certificate_required(clients)
            .unwrap();
        let client =
            ClientConfig::new(HOST, servers).unwrap().with_credential(held.credential()).unwrap();
        let (seen, scheme) =
            connect(&client, &server, ROOMY, |client, _| client.own_signature_scheme());
        assert_established(&seen);
        assert_eq!(scheme, Some(S::ECDSA_SECP256R1_SHA256));
    });
}

/// RFC 9846 Section 4.5.1.2: a sender with no other chain "SHOULD continue the handshake
/// by sending a certificate chain of its choice that may include algorithms that are not
/// known to be supported by the client". The schemes a client offers are for the
/// CertificateVerify, and a path signed under one it did not offer is still taken.
#[test]
fn a_path_signed_under_a_scheme_that_was_not_offered_is_taken() {
    trusting(|servers, _| {
        let held = held(S::MLDSA65, Issuer::Classical);
        let credentials = [held.credential()];
        let server = ServerConfig::new(&credentials).unwrap();
        let offered = [S::MLDSA65];
        let client =
            ClientConfig::new(HOST, servers).unwrap().with_signature_schemes(&offered).unwrap();
        let (seen, ()) = connect(&client, &server, ROOMY, |_, _| ());
        assert_established(&seen);
    });
}

/// A credential's key is checked against its certificate by signing: a key of each
/// parameter set with its own certificate, and with another key's of the same set, which
/// a configuration takes.
#[test]
fn a_credentials_key_is_checked_against_its_certificate() {
    for scheme in SETS {
        let (held, other) = (held(scheme, Issuer::PostQuantum), held(scheme, Issuer::Classical));
        assert_eq!(verify::check_credential_key(&held.credential(), &mut rng()), Ok(()));
        let mismatched = Credential::new(&*held.key, &other.chain);
        assert!(ServerConfig::new(&[mismatched]).is_ok());
        assert_eq!(
            verify::check_credential_key(&mismatched, &mut rng()),
            Err(TLSError::InvalidInput("a credential's key is not its certificate's key"))
        );
    }
}

/// The schemes are offered and listed by default, ahead of the classical ones.
#[test]
fn the_mldsa_schemes_come_first_by_default() {
    assert_eq!(verify::DEFAULT_SIGNATURE_SCHEMES[..3], SETS);
    assert_eq!(verify::DEFAULT_SIGNATURE_SCHEMES[3], S::ECDSA_SECP256R1_SHA256);
    assert_eq!(
        verify::DEFAULT_SIGNATURE_SCHEMES[9..12],
        [S::RSA_PKCS1_SHA256, S::RSA_PKCS1_SHA384, S::RSA_PKCS1_SHA512]
    );
    assert_eq!(bouncycastle_tls::server::DEFAULT_SIGNATURE_SCHEMES[..3], SETS);
    assert_eq!(
        bouncycastle_tls::server::DEFAULT_SIGNATURE_SCHEMES[3..9],
        verify::DEFAULT_SIGNATURE_SCHEMES[3..9]
    );
    assert_eq!(MAX_SIGNATURE_LEN, MLDSA87_SIG_LEN);
    assert_eq!((MLDSA44_SIG_LEN, MLDSA65_SIG_LEN, MLDSA87_SIG_LEN), (2420, 3309, 4627));
}

/// draft-ietf-tls-mldsa-06 Section 3.2: "The corresponding end-entity certificate MUST
/// use the corresponding AlgorithmIdentifier from Table 1 in its SubjectPublicKeyInfo".
/// A scheme is for the key of its own parameter set and no other, and no classical
/// scheme is for an ML-DSA key.
#[test]
fn an_mldsa_scheme_is_for_the_key_of_its_parameter_set_alone() {
    let classical =
        [S::ECDSA_SECP256R1_SHA256, S::ED25519, S::RSA_PSS_RSAE_SHA256, S::RSA_PSS_PSS_SHA256];
    let p256 = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    trusting(|servers, clients| {
        for of_key in SETS {
            let held = held(of_key, Issuer::Classical);
            for scheme in SETS.into_iter().chain(classical) {
                let checked = check_certificate_verify_scheme(scheme, &held.leaf);
                if scheme == of_key {
                    assert_eq!(checked, Ok(()));
                    continue;
                }
                assert_eq!(checked.unwrap_err().alert(), Some(AlertDescription::IllegalParameter));
                // The verifiers do not rest on their caller for it.
                let signature = [0u8; MLDSA87_SIG_LEN];
                let illegal = Some(AlertDescription::IllegalParameter);
                let served = servers.verify_signature(&held.leaf, scheme, b"", &signature);
                assert_eq!(served.unwrap_err().alert(), illegal);
                let served = clients.verify_signature(&held.leaf, scheme, b"", &signature);
                assert_eq!(served.unwrap_err().alert(), illegal);
            }
            assert!(check_certificate_verify_scheme(of_key, &p256.leaf).is_err());
        }
    });
}

/// How a key signs that is not how a CertificateVerify is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bend {
    /// As the draft has it: ML-DSA with the empty context.
    None,
    /// ML-DSA with a context that is not empty.
    Context,
    /// HashML-DSA with SHA-512, with the empty context.
    PreHash,
    /// ML-DSA, said to be an octet longer than the room there was for it.
    TooLong,
}

/// An ML-DSA key of any parameter set.
// One key at a time, in a test: the sets' sizes differ and nothing is saved by a box.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum AnyMLDSA {
    K44(MLDSA44PrivateKey),
    K65(MLDSA65PrivateKey),
    K87(MLDSA87PrivateKey),
}

/// A key of the parameter set of `scheme`, and its certificate under the classical CA
/// with the CA's.
fn any_mldsa(scheme: S) -> (AnyMLDSA, Vec<Vec<u8>>) {
    match scheme {
        S::MLDSA44 => {
            let (pk, key) = MLDSA44PrivateKey::generate(&mut rng()).unwrap();
            (AnyMLDSA::K44(key), issue_under(Issuer::Classical, &pk))
        }
        S::MLDSA65 => {
            let (pk, key) = MLDSA65PrivateKey::generate(&mut rng()).unwrap();
            (AnyMLDSA::K65(key), issue_under(Issuer::Classical, &pk))
        }
        _ => {
            let (pk, key) = MLDSA87PrivateKey::generate(&mut rng()).unwrap();
            (AnyMLDSA::K87(key), issue_under(Issuer::Classical, &pk))
        }
    }
}

/// An ML-DSA key that signs through `pqc` alone, bent or not.
struct Bent {
    key: AnyMLDSA,
    bend: Bend,
}

impl Bent {
    fn sizes(&self) -> (AlgorithmIdentifier<'static>, usize) {
        let (algorithm, len) = match self.key {
            AnyMLDSA::K44(_) => (oid::ID_ML_DSA_44, MLDSA44_SIG_LEN),
            AnyMLDSA::K65(_) => (oid::ID_ML_DSA_65, MLDSA65_SIG_LEN),
            AnyMLDSA::K87(_) => (oid::ID_ML_DSA_87, MLDSA87_SIG_LEN),
        };
        (AlgorithmIdentifier::new(algorithm), len)
    }
}

/// Signs `$message` with `$key` as `$bend` has it, into `$signature`: the length.
macro_rules! bent_signature {
    ($key:expr, $bend:expr, $message:expr, $rng:expr, $signature:expr) => {{
        let value = match $bend {
            Bend::None | Bend::TooLong => $key.sign($message, b"", $rng),
            Bend::Context => $key.sign($message, b"TLS 1.3", $rng),
            Bend::PreHash => $key.as_prehash::<SHA512>().sign($message, b"", $rng),
        }
        .map_err(|_| PKIXError::AlgorithmMismatch)?;
        $signature[..value.len()].copy_from_slice(&value);
        value.len()
    }};
}

impl PrivateKeyHandle for Bent {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.sizes().0
    }

    fn max_signature_len(&self) -> usize {
        self.sizes().1
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        assert_eq!(*algorithm, self.sizes().0);
        let len = match &self.key {
            AnyMLDSA::K44(key) => bent_signature!(key, self.bend, message, rng, signature),
            AnyMLDSA::K65(key) => bent_signature!(key, self.bend, message, rng, signature),
            AnyMLDSA::K87(key) => bent_signature!(key, self.bend, message, rng, signature),
        };
        Ok(if self.bend == Bend::TooLong { signature.len() + 1 } else { len })
    }
}

/// draft-ietf-tls-mldsa-06 Section 3.2: "the signature MUST be computed and verified as
/// specified in Section 4.5.2 of [RFC9846], using Algorithm 2 (ML-DSA.Sign) and Algorithm
/// 3 (ML-DSA.Verify) of [FIPS204] respectively. The context (ctx) parameter MUST be the
/// empty string." A CertificateVerify that `pqc` makes so is taken by either end, and one
/// made under a context or as HashML-DSA is a `decrypt_error` to either, under each
/// parameter set.
#[test]
fn a_certificate_verify_is_mldsa_itself_with_the_empty_context() {
    let p256 = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    let p256 = [p256.credential()];
    let cases = SETS
        .into_iter()
        .flat_map(|scheme| [Bend::None, Bend::Context, Bend::PreHash].map(|bend| (scheme, bend)));
    trusting(|servers, clients| {
        for (scheme, bend) in cases {
            let (key, chain) = any_mldsa(scheme);
            let chain_der = chain.concat();
            let bent = Bent { key: key.clone(), bend };
            let credentials = [Credential::new(&bent, &chain_der)];
            let refused = TLSError::SignatureMismatch;
            assert_eq!(refused.alert(), Some(AlertDescription::DecryptError));
            let alert = TLSError::AlertReceived(AlertDescription::DecryptError);

            // As the server's.
            let server = ServerConfig::new(&credentials).unwrap();
            let client = ClientConfig::new(HOST, servers).unwrap();
            let (seen, ()) = connect(&client, &server, ROOMY, |_, _| ());
            match bend {
                Bend::None => assert_established(&seen),
                _ => assert_eq!((seen[0].error, seen[1].error), (Some(refused), Some(alert))),
            }

            // As the client's.
            let server = ServerConfig::new(&p256)
                .unwrap()
                .with_client_certificate_required(clients)
                .unwrap();
            let client = ClientConfig::new(HOST, servers)
                .unwrap()
                .with_credential(Credential::new(&bent, &chain_der))
                .unwrap();
            let (seen, peer) = connect(&client, &server, ROOMY, |client, server| {
                let own = client.own_signature_scheme();
                assert_eq!(own, Some(scheme));
                server.peer_end_entity().map(<[u8]>::to_vec)
            });
            match bend {
                Bend::None => {
                    assert_established(&seen);
                    assert_eq!(peer.as_ref(), Some(&chain[0]));
                }
                _ => {
                    assert_eq!((seen[0].error, seen[1].error), (Some(alert), Some(refused)));
                    assert_eq!(peer, None);
                }
            }
        }
    });
}

/// RFC 9881 Section 5: "ML-DSA subject public keys cannot be used to establish keys or
/// encrypt data, so the keyUsage extension MUST NOT have any of the following bits set":
/// keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, decipherOnly. A
/// certificate of an ML-DSA key with one of them authenticates neither end, and one of
/// a P-256 key with it does.
#[test]
fn an_mldsa_certificate_with_a_key_usage_of_encryption_is_refused() {
    let excluded = [
        KeyUsage::keyEncipherment,
        KeyUsage::dataEncipherment,
        KeyUsage::keyAgreement,
        // Each alone, which RFC 5280 Section 4.2.1.3 leaves undefined and does not
        // forbid, and with the bit that gives it its meaning.
        KeyUsage::encipherOnly,
        KeyUsage::decipherOnly,
        KeyUsage::keyAgreement | KeyUsage::encipherOnly,
        KeyUsage::keyAgreement | KeyUsage::decipherOnly,
    ];
    let p256 = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    let p256 = [p256.credential()];
    trusting(|servers, clients| {
        let attempt = |held: &Held| {
            let credentials = [held.credential()];
            let server = ServerConfig::new(&credentials).unwrap();
            let client = ClientConfig::new(HOST, servers).unwrap();
            let as_server = connect(&client, &server, ROOMY, |_, _| ()).0;
            let server =
                ServerConfig::new(&p256).unwrap().with_client_certificate_required(clients);
            let client = client.with_credential(held.credential()).unwrap();
            let as_client = connect(&client, &server.unwrap(), ROOMY, |_, _| ()).0;
            (as_server[0].error, as_client[1].error)
        };
        for bits in excluded {
            let profile = Profile { key_usage: KeyUsage::digitalSignature | bits, ..LEAF };
            let refused =
                Some(TLSError::UnsupportedCertificate("a key usage is not one for its key"));
            fn certified(pk: &impl SubjectPublicKey, profile: Profile) -> Vec<Vec<u8>> {
                vec![issue("ca", &pki().ca_key, "leaf", pk, profile), pki().ca.clone()]
            }
            let (pk, sk) = MLDSA44PrivateKey::generate(&mut rng()).unwrap();
            let held = Held::new(&sk, certified(&pk, profile));
            assert_eq!(attempt(&held), (refused, refused), "ML-DSA-44 {bits:#x}");
            let (pk, sk) = MLDSA65PrivateKey::generate(&mut rng()).unwrap();
            let held = Held::new(&sk, certified(&pk, profile));
            assert_eq!(attempt(&held), (refused, refused), "ML-DSA-65 {bits:#x}");
            let (pk, sk) = MLDSA87PrivateKey::generate(&mut rng()).unwrap();
            let held = Held::new(&sk, certified(&pk, profile));
            assert_eq!(attempt(&held), (refused, refused), "ML-DSA-87 {bits:#x}");

            let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng()).unwrap();
            let chain = vec![issue("ca", &pki().ca_key, "leaf", &pk, profile), pki().ca.clone()];
            assert_eq!(attempt(&Held::new(&sk, chain)), (None, None), "{bits:#x}");
        }
    });
}

/// RFC 9295 Section 3: a certificate of an Ed25519 key with a key usage that an end
/// entity's may not have, keyCertSign among them, authenticates neither end, and one
/// with those that it may have does, as does one with what OpenSSL's example
/// configuration writes, keyEncipherment beside them.
#[test]
fn an_ed25519_certificate_with_a_key_usage_not_for_its_key_is_refused() {
    let p256 = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    let p256 = [p256.credential()];
    let refused = Some(TLSError::UnsupportedCertificate("a key usage is not one for its key"));
    let (pk, sk) = Ed25519PrivateKey::generate(&mut rng()).unwrap();
    trusting(|servers, clients| {
        for (bits, expected) in [
            (KeyUsage::nonRepudiation, None),
            (KeyUsage::nonRepudiation | KeyUsage::keyEncipherment, None),
            (KeyUsage::dataEncipherment, refused),
            (KeyUsage::keyAgreement, refused),
            (KeyUsage::keyCertSign, refused),
        ] {
            let profile = Profile { key_usage: KeyUsage::digitalSignature | bits, ..LEAF };
            let leaf = issue("ca", &pki().ca_key, "leaf", &pk, profile);
            let held = Held::new(&sk, vec![leaf, pki().ca.clone()]);
            let credentials = [held.credential()];

            let server = ServerConfig::new(&credentials).unwrap();
            let client = ClientConfig::new(HOST, servers).unwrap();
            let as_server = connect(&client, &server, ROOMY, |_, _| ()).0;
            assert_eq!(as_server[0].error, expected, "{bits:#x}");

            let server = ServerConfig::new(&p256).unwrap();
            let server = server.with_client_certificate_required(clients).unwrap();
            let client = client.with_credential(held.credential()).unwrap();
            let as_client = connect(&client, &server, ROOMY, |_, _| ()).0;
            assert_eq!(as_client[1].error, expected, "{bits:#x}");
        }
    });
}

/// The time a client's certificates are judged at is the clock's when they come: one
/// verifier of clients refuses before their validity, accepts within it, and refuses
/// after it.
#[test]
fn the_verifier_of_clients_reads_the_time_at_each_handshake() {
    use std::sync::atomic::{AtomicU16, Ordering};
    let year = AtomicU16::new(2020);
    let clock = || Time::new(year.load(Ordering::Relaxed), 6, 1, 0, 0, 0).unwrap();
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let clients = PKIXClientVerifier::new(&anchors, &clock);
    let held = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    let credentials = [held.credential()];
    let server =
        ServerConfig::new(&credentials).unwrap().with_client_certificate_required(&clients);
    let server = server.unwrap();
    trusting(|servers, _| {
        let client =
            ClientConfig::new(HOST, servers).unwrap().with_credential(held.credential()).unwrap();
        let attempt = |at: u16| {
            year.store(at, Ordering::Relaxed);
            connect(&client, &server, ROOMY, |_, _| ()).0[1].error
        };
        assert_eq!(attempt(2020), Some(TLSError::CertificateExpired));
        assert_eq!(attempt(2030), None);
        assert_eq!(attempt(2037), Some(TLSError::CertificateExpired));
    });
}

/// A clock in milliseconds past the year 9999 is that year's last second to a verifier,
/// at which the tests' certificates have expired, and not a time within their validity
/// that it would wrap to.
#[test]
fn a_clock_past_the_last_year_is_at_its_last_second() {
    use bouncycastle_tls::clock::Clock;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct Millis(AtomicU64);
    impl Clock for Millis {
        fn unix_millis(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }
    // The seconds to 2030-06-01, and to the first second of the year 10000.
    let (valid, beyond) = (1_906_502_400u64, 253_402_300_800u64);
    assert_eq!(Time::new(2030, 6, 1, 0, 0, 0).unwrap().to_unix_seconds(), valid as i64);
    let clock = Millis(AtomicU64::new(0));
    let root = X509Certificate::from_der(&pki().root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let servers = PKIXServerVerifier::new(&anchors, &clock);
    let held = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    let credentials = [held.credential()];
    let server = ServerConfig::new(&credentials).unwrap();
    let client = ClientConfig::new(HOST, &servers).unwrap();
    let attempt = |seconds: u64| {
        clock.0.store(seconds.saturating_mul(1000), Ordering::Relaxed);
        connect(&client, &server, ROOMY, |_, _| ()).0[0].error
    };
    assert_eq!(attempt(valid), None);
    assert_eq!(attempt(beyond + valid), Some(TLSError::CertificateExpired));
    assert_eq!(attempt(u64::MAX / 1000), Some(TLSError::CertificateExpired));
}

/// The signature is made in the handshake buffer, in the room the key says its longest
/// takes: a key that then claims more has signed nothing that is sent.
#[test]
fn a_key_that_claims_more_than_its_longest_signature_fails_the_handshake() {
    let (key, chain) = any_mldsa(S::MLDSA65);
    let chain = chain.concat();
    let bent = Bent { key, bend: Bend::TooLong };
    let credentials = [Credential::new(&bent, &chain)];
    trusting(|servers, _| {
        let server = ServerConfig::new(&credentials).unwrap();
        let client = ClientConfig::new(HOST, servers).unwrap();
        let (seen, ()) = connect(&client, &server, ROOMY, |_, _| ());
        assert_eq!(seen[1].error, Some(TLSError::Signing("a signature too long")));
        assert!(!seen[0].established());
    });
}

/// A verifier of clients that lists `schemes` and otherwise is `inner`.
struct Listing<'a> {
    inner: &'a dyn ClientCertificateVerifier,
    schemes: &'a [S],
}

impl ClientCertificateVerifier for Listing<'_> {
    fn supported_schemes(&self) -> &[S] {
        self.schemes
    }

    fn verify_certificates(&self, certificates: &Certificate<'_>) -> Result<(), TLSError> {
        self.inner.verify_certificates(certificates)
    }

    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: S,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        self.inner.verify_signature(end_entity, scheme, content, signature)
    }
}

/// An ML-DSA key signs under its own scheme or not at all: a peer that does not list the
/// scheme gets no CertificateVerify under another.
#[test]
fn an_mldsa_scheme_that_is_not_offered_is_not_signed_under() {
    let classical = [S::ECDSA_SECP256R1_SHA256, S::ED25519, S::RSA_PSS_RSAE_SHA256];
    let p256 = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    let p256 = [p256.credential()];
    trusting(|servers, clients| {
        for scheme in SETS {
            let held = held(scheme, Issuer::Classical);
            let credentials = [held.credential()];
            // A client that offers the other two parameter sets and the classical schemes.
            let offered: Vec<S> =
                classical.into_iter().chain(SETS).filter(|offered| *offered != scheme).collect();
            let server = ServerConfig::new(&credentials).unwrap();
            let client =
                ClientConfig::new(HOST, servers).unwrap().with_signature_schemes(&offered).unwrap();
            let (seen, ()) = connect(&client, &server, ROOMY, |_, _| ());
            let alert = TLSError::AlertReceived(AlertDescription::HandshakeFailure);
            assert_eq!(seen[0].error, Some(alert));
            assert!(matches!(seen[1].error, Some(TLSError::HandshakeFailure(_))));

            // A server whose request lists them: the client sends no certificate.
            let listing = Listing { inner: clients, schemes: &offered };
            let server = ServerConfig::new(&p256)
                .unwrap()
                .with_client_certificate_required(&listing)
                .unwrap();
            let client = ClientConfig::new(HOST, servers)
                .unwrap()
                .with_credential(held.credential())
                .unwrap();
            let (seen, sent) =
                connect(&client, &server, ROOMY, |client, _| client.own_signature_scheme());
            assert_eq!(sent, None);
            assert_eq!(seen[1].error, Some(TLSError::CertificateRequired));
            let alert = TLSError::AlertReceived(AlertDescription::CertificateRequired);
            assert_eq!(seen[0].error, Some(alert));
        }
    });
}

/// A record's handshake messages are taken one at a time: a server's whole flight in one
/// record is read with a handshake buffer of its Certificate and CertificateVerify, the
/// two that are held together, and not with one an octet shorter.
#[test]
fn a_flight_in_one_record_takes_the_buffer_of_its_two_held_messages() {
    let held = held(S::MLDSA44, Issuer::Classical);
    let credentials = [held.credential()];
    let certificate = 4 + 1 + 3 + (3 + held.leaf.len() + 2) + (3 + pki().ca.len() + 2);
    let both = certificate + 4 + 2 + 2 + MLDSA44_SIG_LEN;
    trusting(|servers, _| {
        let server = ServerConfig::new(&credentials).unwrap();
        // EncryptedExtensions, Certificate, CertificateVerify and Finished in one record.
        assert!(server.flight_len() < 1 << 14);
        let client = ClientConfig::new(HOST, servers).unwrap();
        let (seen, ()) = connect(&client, &server, [both, server.flight_len()], |_, _| ());
        assert_established(&seen);
        let (seen, ()) = connect(&client, &server, [both - 1, server.flight_len()], |_, _| ());
        assert!(matches!(seen[0].error, Some(TLSError::LimitExceeded(_))), "{:?}", seen[0].error);
    });
}

/// The handshake buffers an ML-DSA-87 key under an ML-DSA-87 CA needs, at either end
/// and for both to authenticate: a Certificate message of the two certificates and a
/// CertificateVerify of 4627 octets of signature, with nothing of that size anywhere
/// else: 19515 octets for a client and 19577 for a server, and 19447 for a client that
/// does not authenticate, which is the server's two messages and nothing of the record
/// they end in. A buffer an octet shorter is refused or ends the handshake.
#[test]
fn the_handshake_buffers_of_an_mldsa_87_chain() {
    let held = held(S::MLDSA87, Issuer::PostQuantum);
    let credentials = [held.credential()];
    // The Certificate message: a context, the list's length, and for each entry its
    // length, the certificate and its extensions' length.
    let certificate = 4 + 1 + 3 + (3 + held.leaf.len() + 2) + (3 + post_quantum().ca.len() + 2);
    let certificate_verify = 4 + 2 + 2 + MLDSA87_SIG_LEN;
    trusting(|servers, clients| {
        let server = ServerConfig::new(&credentials)
            .unwrap()
            .with_client_certificate_required(clients)
            .unwrap();
        let client =
            ClientConfig::new(HOST, servers).unwrap().with_credential(held.credential()).unwrap();
        // What each writes of its own, and what it has to hold of the other's: a client
        // the server's Certificate and CertificateVerify together, and a server the
        // client's Certificate, which it keeps, and the message after it.
        let finished = 4 + 64;
        assert_eq!(client.flight_len(), certificate + certificate_verify + finished);
        let extensions = 4 + 2 + 4 + (4 + 2 + 1) + (4 + 2);
        let request = 4 + 1 + 2 + (4 + 2 + 2 * 13);
        let flight = extensions + request + certificate + certificate_verify + finished;
        assert_eq!(server.flight_len(), flight);
        let both = certificate + certificate_verify;
        let certificates = held.leaf.len() + post_quantum().ca.len();
        assert_eq!(peer_authentication_len(2, certificates, MLDSA87_SIG_LEN), both);
        assert!(both < RECOMMENDED_HANDSHAKE_LEN);
        assert_eq!((client.flight_len(), flight), (19515, 19577));

        let (seen, ()) = connect(&client, &server, [client.flight_len(), flight], |_, _| ());
        assert_established(&seen);
        // A client that does not authenticate holds the server's two messages together,
        // and not the Finished that ends the record of the second.
        let plain = ClientConfig::new(HOST, servers).unwrap();
        let anonymous = ServerConfig::new(&credentials).unwrap();
        assert_eq!(both, 19447);
        let (seen, ()) = connect(&plain, &anonymous, [both - 1, flight], |_, _| ());
        assert!(matches!(seen[0].error, Some(TLSError::LimitExceeded(_))), "{:?}", seen[0].error);
        // Which is what each configuration gives for such a peer.
        let lens = [plain.min_buffer_lens(both).handshake, anonymous.min_buffer_lens(0).handshake];
        assert_eq!(lens[0], both);
        assert!(lens[1] < flight);
        let (seen, ()) = connect(&plain, &anonymous, lens, |_, _| ());
        assert_established(&seen);
        // A server's buffer is checked when the connection is made.
        let (mut incoming, mut outgoing, mut handshake) =
            (vec![0u8; 17000], vec![0u8; 17000], vec![0u8; flight - 1]);
        let buffers = ConnectionBuffers {
            incoming: &mut incoming,
            outgoing: &mut outgoing,
            handshake: &mut handshake,
        };
        assert_eq!(
            ServerConnection::new(&server, buffers).map(drop),
            Err(TLSError::BufferTooShort { buffer: "handshake", required: flight })
        );
    });
}

/// A client keeps its server's Certificate message when its configuration says so, and
/// not otherwise: at the front of the handshake buffer, with the client's own flight
/// written after it, so the buffer holds the two together and one an octet shorter does
/// not.
#[test]
fn a_client_keeps_its_servers_certificates_when_its_configuration_says_so() {
    let held = held(S::MLDSA87, Issuer::PostQuantum);
    let credentials = [held.credential()];
    let certificate = 4 + 1 + 3 + (3 + held.leaf.len() + 2) + (3 + post_quantum().ca.len() + 2);
    let both = certificate + 4 + 2 + 2 + MLDSA87_SIG_LEN;
    trusting(|servers, clients| {
        let server = ServerConfig::new(&credentials)
            .unwrap()
            .with_client_certificate_required(clients)
            .unwrap();
        let plain =
            ClientConfig::new(HOST, servers).unwrap().with_credential(held.credential()).unwrap();
        let keeping = plain.with_server_certificates_kept(true);
        let flight = plain.flight_len();
        assert_eq!(plain.min_buffer_lens(both).handshake, flight.max(both));
        assert_eq!(keeping.min_buffer_lens(both).handshake, flight + both);

        let of_the_client = |client: &ClientConnection<'_, '_>, _: &ServerConnection<'_, '_>| {
            let all = client.peer_certificates().map(|message| {
                message.entries().map(|entry| entry.cert_data.to_vec()).collect::<Vec<_>>()
            });
            (client.peer_end_entity().map(<[u8]>::to_vec), all)
        };
        let (seen, kept) = connect(&plain, &server, ROOMY, of_the_client);
        assert_established(&seen);
        assert_eq!(kept, (None, None));

        let lens = [keeping.min_buffer_lens(both).handshake, server.flight_len()];
        let (seen, kept) = connect(&keeping, &server, lens, of_the_client);
        assert_established(&seen);
        let sent = vec![held.leaf.clone(), post_quantum().ca.clone()];
        assert_eq!(kept, (Some(held.leaf.clone()), Some(sent)));

        // The certificates and the flight, and not less than the flight has: a Finished
        // is shorter than the longest there is, which `flight_len` allows for.
        let (seen, kept) =
            connect(&keeping, &server, [certificate + flight, ROOMY[1]], of_the_client);
        assert_established(&seen);
        assert_eq!(kept.0, Some(held.leaf.clone()));
        let (seen, kept) =
            connect(&keeping, &server, [certificate + flight - 64, ROOMY[1]], of_the_client);
        assert!(matches!(seen[0].error, Some(TLSError::LimitExceeded(_))), "{:?}", seen[0].error);
        assert_eq!(kept, (None, None));
    });
}

/// The handshake buffer a client's configuration gives holds a HelloRetryRequest and a
/// second ClientHello with the longest key share of its groups, with the server's
/// certificates kept or not; one that holds the first ClientHello and no more makes a
/// connection, whose handshake ends at the retry.
#[test]
fn the_buffers_a_configuration_gives_hold_a_retry_to_its_longest_key_share() {
    let held = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    let credentials = [held.credential()];
    let peer = peer_authentication_len(2, held.chain.len(), 72);
    let (offered, shared) =
        ([SupportedGroup::X25519, SupportedGroup::X25519MLKEM768], [SupportedGroup::X25519]);
    let hybrid = [SupportedGroup::X25519MLKEM768];
    trusting(|servers, _| {
        let server = ServerConfig::new(&credentials).unwrap().with_groups(&hybrid).unwrap();
        let plain = ClientConfig::new(HOST, servers).unwrap().with_groups(&offered, &shared);
        let plain = plain.unwrap();
        for keeps in [false, true] {
            let client = plain.with_server_certificates_kept(keeps);
            let lens = [client.min_buffer_lens(peer).handshake, ROOMY[1]];
            let (seen, (group, kept)) = connect(&client, &server, lens, |client, _| {
                (client.group(), client.peer_end_entity().map(<[u8]>::to_vec))
            });
            assert_established(&seen);
            assert_eq!(group, Some(SupportedGroup::X25519MLKEM768));
            let expected = keeps.then(|| held.leaf.clone());
            assert_eq!(kept, expected);
        }
        let first = plain.client_hello_len().max(plain.flight_len()).max(peer);
        assert!(first < plain.min_buffer_lens(peer).handshake);
        let (seen, ()) = connect(&plain, &server, [first, ROOMY[1]], |_, _| ());
        assert!(matches!(seen[0].error, Some(TLSError::LimitExceeded(_))), "{:?}", seen[0].error);
    });
}

/// The certificates a client keeps stay while tickets come and are taken and while a
/// request for its own certificate is answered, and a connection that resumes a session
/// has none: its server sent none.
#[test]
fn the_certificates_a_client_keeps_stay_under_its_tickets_and_its_answers() {
    use bouncycastle_tls::connection::Status;
    use bouncycastle_tls::resumption::{ClientSession, MAX_SESSION_LEN};
    use bouncycastle_tls::server::ClientAuthentication;
    let held = held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical);
    let credentials = [held.credential()];
    let clock = server_common::Clock::at(1_900_000_000_000);
    let protector = server_common::ticket_protector();
    trusting(|servers, clients| {
        let server = ServerConfig::new(&credentials)
            .unwrap()
            .with_tickets(&protector, &clock)
            .with_ticket_count(2)
            .with_client_certificate_on_request(clients)
            .unwrap();
        let client = ClientConfig::new(HOST, servers)
            .unwrap()
            .with_credential(held.credential())
            .unwrap()
            .with_resumption(&clock)
            .with_post_handshake_auth(true)
            .with_server_certificates_kept(true);
        let mut buffers = [(); 2].map(|()| [(); 3].map(|()| vec![0u8; 17000]));
        fn lend(buffers: &mut [Vec<u8>; 3]) -> ConnectionBuffers<'_> {
            let [incoming, outgoing, handshake] = buffers;
            ConnectionBuffers { incoming, outgoing, handshake }
        }
        let [client_buffers, server_buffers] = &mut buffers;
        let mut seen = <[Seen; 2]>::default();
        let sessions = {
            let mut ends = (
                ClientConnection::new(&client, lend(client_buffers), &mut rng()).unwrap(),
                ServerConnection::new(&server, lend(server_buffers)).unwrap(),
            );
            let (client, server) = (&mut ends.0, &mut ends.1);
            shuttle(client, server, usize::MAX, &mut seen);
            assert!(seen[0].established() && seen[1].established(), "{seen:?}");
            assert!(seen[0].statuses.contains(&Status::SessionReceived));
            assert_eq!(client.peer_end_entity(), Some(&held.leaf[..]));

            // The server asks for the client's certificate with both tickets waiting.
            server.request_client_authentication(ClientCertificate::Required, &mut rng()).unwrap();
            shuttle(client, server, usize::MAX, &mut seen);
            assert_eq!((seen[0].error, seen[1].error), (None, None));
            assert_eq!(server.client_authentication(), Some(ClientAuthentication::Authenticated));
            assert_eq!(server.peer_end_entity(), Some(&held.leaf[..]));
            assert_eq!(client.peer_end_entity(), Some(&held.leaf[..]));

            // The tickets are taken from behind the certificates, which stay.
            let mut sessions = Vec::new();
            loop {
                let mut record = vec![0u8; MAX_SESSION_LEN];
                let n = client.session_out(&mut record).unwrap();
                assert_eq!(client.peer_end_entity(), Some(&held.leaf[..]));
                if n == 0 {
                    break;
                }
                record.truncate(n);
                sessions.push(record);
            }
            assert_eq!(sessions.len(), 2);
            // And the connection goes on.
            assert_eq!(server.send(b"more"), Ok(4));
            shuttle(client, server, usize::MAX, &mut seen);
            assert_eq!((seen[0].error, &seen[0].data[..]), (None, &b"more"[..]));
            assert_eq!(client.peer_certificates().unwrap().entries().count(), 2);
            sessions
        };

        let session = ClientSession::from_bytes(&sessions[0]).unwrap();
        let mut resumed =
            ClientConnection::new_resuming(&client, lend(client_buffers), &mut rng(), &session)
                .unwrap();
        let mut accepting = ServerConnection::new(&server, lend(server_buffers)).unwrap();
        let mut seen = <[Seen; 2]>::default();
        shuttle(&mut resumed, &mut accepting, usize::MAX, &mut seen);
        assert!(seen[0].established() && resumed.is_resumed(), "{seen:?}");
        assert_eq!(resumed.peer_end_entity(), None);
        assert!(resumed.peer_certificates().is_none());
    });
}

/// Against bc-java's BCJSSE, when `BC_JAVA_CLASSPATH` is set.
mod bc_java {
    use super::*;
    use bouncycastle_tls::connection::Status;
    use client_common::Buffers;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const TIMEOUT: Duration = Duration::from_secs(20);

    /// A directory of one test of this run, for the keys and certificates the other end
    /// reads: under the target directory, for its owner alone, and removed when the test
    /// ends, however it ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let name = format!("tls-bc-java-{test}-{}", std::process::id());
            let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
            let _ = std::fs::remove_dir_all(&path);
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(&path).unwrap();
            Scratch(path)
        }

        fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The other end, which does not outlive a test that fails.
    struct Java(Option<Child>);

    impl Drop for Java {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Java {
        /// `TlsInterop.java` as a server or a client, with a credential or none.
        fn new(
            scratch: &Scratch,
            mode: &str,
            port: u16,
            credential: Option<&Held>,
            auth: bool,
            group: &str,
        ) -> Self {
            let classpath = std::env::var("BC_JAVA_CLASSPATH").unwrap();
            let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/TlsInterop.java");
            let roots = [pki().root.clone(), post_quantum().root.clone()].concat();
            let mut command = Command::new("java");
            command
                .args(["-cp", &classpath, source, mode, &port.to_string()])
                .arg(scratch.file("roots.der", &roots));
            match credential {
                Some(held) => command
                    .arg(scratch.file(&format!("{mode}.p8"), &held.key_info))
                    .arg(scratch.file(&format!("{mode}.chain"), &held.chain)),
                None => command.args(["-", "-"]),
            };
            let child = command
                .args([if auth { "auth" } else { "noauth" }, group])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("java");
            Java(Some(child))
        }

        /// What it printed when it was done: its `OK` line, or what went wrong.
        fn said(mut self, before: &str) -> String {
            let output = self.0.take().unwrap().wait_with_output().unwrap();
            let out = before.to_string() + &String::from_utf8_lossy(&output.stdout);
            match out.lines().find(|line| line.starts_with("OK")) {
                Some(line) => line.to_string(),
                None => String::from_utf8_lossy(&output.stderr).into_owned(),
            }
        }
    }

    /// The name BC gives the public key of a credential of `scheme`.
    fn key_name(scheme: Option<S>) -> &'static str {
        match scheme {
            Some(S::MLDSA44) => "ML-DSA-44",
            Some(S::MLDSA65) => "ML-DSA-65",
            Some(S::MLDSA87) => "ML-DSA-87",
            Some(_) => "EC",
            None => "-",
        }
    }

    /// The other end's account of the connection: a TLS 1.3 suite, the keys of the two
    /// certificates as it saw them, and the line it read.
    fn assert_said(said: &str, peer: Option<S>, local: Option<S>) {
        let expected = format!(" peer={} local={} line=from rust", key_name(peer), key_name(local));
        assert!(said.starts_with("OK suite=TLS_") && said.ends_with(&expected), "{said}");
    }

    /// This crate's client to a BCJSSE server that has `server`, authenticating with
    /// `own` when the server asks.
    fn to_java(
        scratch: &Scratch,
        server: (S, &Held),
        own: Option<(S, &Held)>,
        group: (&str, SupportedGroup),
    ) {
        let (schemes, server, own) =
            ((server.0, own.map(|own| own.0)), server.1, own.map(|own| own.1));
        let mut java = Java::new(scratch, "server", 0, Some(server), own.is_some(), group.0);
        let mut stdout = BufReader::new(java.0.as_mut().unwrap().stdout.take().unwrap());
        let mut ready = String::new();
        stdout.read_line(&mut ready).unwrap();
        let port: u16 = ready.trim().strip_prefix("READY ").expect("a port").parse().unwrap();
        trusting(|servers, _| {
            let only = [group.1];
            let mut config =
                ClientConfig::new(HOST, servers).unwrap().with_groups(&only, &only).unwrap();
            if let Some(own) = own {
                config = config.with_credential(own.credential()).unwrap();
            }
            let mut buffers = Buffers::new();
            buffers.handshake = vec![0; 20000];
            let mut rng = rng();
            let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng).unwrap();
            let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let (mut io, mut data) = ([0u8; 4096], Vec::new());
            loop {
                while client.wants_write() {
                    let n = client.write_tls_out(&mut io);
                    socket.write_all(&io[..n]).unwrap();
                }
                match client.process(&mut rng).unwrap() {
                    Status::Established => assert_eq!(client.send(b"from rust\n"), Ok(10)),
                    Status::Data => {
                        let n = client.recv_out(&mut io);
                        data.extend_from_slice(&io[..n]);
                    }
                    Status::WantsRead if data.ends_with(b"\n") => break,
                    Status::WantsRead => {
                        let n = socket.read(&mut io).unwrap();
                        assert_ne!(n, 0, "the server closed");
                        assert_eq!(client.read_tls(&io[..n]), n);
                    }
                    Status::PeerClosed => break,
                    _ => {}
                }
            }
            assert_eq!(data, b"from java\n");
            assert_eq!(client.group(), Some(group.1));
            assert_eq!(client.own_signature_scheme().is_some(), own.is_some());
        });
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        assert_said(&java.said(&rest), schemes.1, Some(schemes.0));
    }

    /// A BCJSSE client, with `theirs` when it is to authenticate, to this crate's server
    /// that has `server`.
    fn from_java(
        scratch: &Scratch,
        server: (S, &Held),
        theirs: Option<(S, &Held)>,
        group: (&str, SupportedGroup),
    ) {
        let (schemes, server, theirs) =
            ((server.0, theirs.map(|theirs| theirs.0)), server.1, theirs.map(|theirs| theirs.1));
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let java = Java::new(scratch, "client", port, theirs, theirs.is_some(), group.0);
        trusting(|_, clients| {
            let (credentials, only) = ([server.credential()], [group.1]);
            let mut config = ServerConfig::new(&credentials).unwrap().with_groups(&only).unwrap();
            if theirs.is_some() {
                config = config.with_client_certificate_required(clients).unwrap();
            }
            let mut buffers = Buffers::new();
            buffers.handshake = vec![0; 20000];
            let mut rng = rng();
            let mut connection = ServerConnection::new(&config, buffers.lend()).unwrap();
            let started = Instant::now();
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        assert!(started.elapsed() < TIMEOUT, "no client came");
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let (mut io, mut data) = ([0u8; 4096], Vec::new());
            loop {
                while connection.wants_write() {
                    let n = connection.write_tls_out(&mut io);
                    socket.write_all(&io[..n]).unwrap();
                }
                match connection.process(&mut rng).unwrap() {
                    Status::Data => {
                        let n = connection.recv_out(&mut io);
                        data.extend_from_slice(&io[..n]);
                        if data.ends_with(b"\n") {
                            assert_eq!(connection.send(b"from rust\n"), Ok(10));
                        }
                    }
                    Status::WantsRead => {
                        let n = socket.read(&mut io).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        assert_eq!(connection.read_tls(&io[..n]), n);
                    }
                    Status::PeerClosed => break,
                    _ => {}
                }
            }
            assert_eq!(data, b"from java\n");
            assert_eq!(connection.group(), Some(group.1));
            assert_eq!(connection.peer_end_entity(), theirs.map(|held| &held.leaf[..]));
        });
        assert_said(&java.said(""), Some(schemes.0), schemes.1);
    }

    /// Each ML-DSA parameter set as the server's credential, under an ML-DSA-87 CA, and a
    /// P-256 one as the control; with and without the client authenticating, which it
    /// does with an ML-DSA key; this crate as the client and as the server; over
    /// X25519MLKEM768 and x25519 by turns.
    #[test]
    fn every_parameter_set_against_bc_java_in_both_directions() {
        if std::env::var("BC_JAVA_CLASSPATH").is_err() {
            eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
            return;
        }
        let groups = [
            ("X25519MLKEM768", SupportedGroup::X25519MLKEM768),
            ("x25519", SupportedGroup::X25519),
        ];
        let scratch = Scratch::new("mldsa");
        let p256 = S::ECDSA_SECP256R1_SHA256;
        for (index, scheme) in SETS.into_iter().chain([p256]).enumerate() {
            let issuer = if scheme == p256 { Issuer::Classical } else { Issuer::PostQuantum };
            let server = held(scheme, issuer);
            let clients = if scheme == p256 { S::MLDSA65 } else { scheme };
            let client = held(clients, Issuer::PostQuantum);
            for (turn, own) in [None, Some((clients, &client))].into_iter().enumerate() {
                let group = groups[(index + turn) % 2];
                to_java(&scratch, (scheme, &server), own, group);
                from_java(&scratch, (scheme, &server), own, group);
            }
        }
    }
    /// The ML-KEM groups of draft-ietf-tls-mlkem-11, which BCJSSE has under the names
    /// `MLKEM512`, `MLKEM768` and `MLKEM1024` and, like this crate, not by default:
    /// `jdk.tls.namedGroups` names the one group each end is to have. This crate as the
    /// client and as the server, under a P-256 and an ML-DSA-65 server credential, the
    /// client authenticating in the second.
    #[test]
    fn every_mlkem_group_against_bc_java_in_both_directions() {
        if std::env::var("BC_JAVA_CLASSPATH").is_err() {
            eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
            return;
        }
        let groups = [
            ("MLKEM512", SupportedGroup::MLKEM512),
            ("MLKEM768", SupportedGroup::MLKEM768),
            ("MLKEM1024", SupportedGroup::MLKEM1024),
        ];
        let scratch = Scratch::new("mlkem");
        let classical =
            (S::ECDSA_SECP256R1_SHA256, held(S::ECDSA_SECP256R1_SHA256, Issuer::Classical));
        let post_quantum = (S::MLDSA65, held(S::MLDSA65, Issuer::PostQuantum));
        let client = held(S::MLDSA65, Issuer::PostQuantum);
        for group in groups {
            to_java(&scratch, (classical.0, &classical.1), None, group);
            from_java(&scratch, (classical.0, &classical.1), None, group);
            let own = Some((S::MLDSA65, &client));
            to_java(&scratch, (post_quantum.0, &post_quantum.1), own, group);
            from_java(&scratch, (post_quantum.0, &post_quantum.1), own, group);
        }
    }
}
