//! RFC 8998's profile of TLS 1.3: a client and a server of this crate under each of its
//! suites, each against a scripted peer that keeps its own transcript and key schedule,
//! what a configuration of the profile has and refuses, what each end refuses of the
//! other with the alert it sends, the two SM2 identifiers, and resumption under SM3; and
//! its signature scheme in configurations that are not of the profile, under the suites of
//! RFC 9846.
//!
//! With `BC_JAVA_CLASSPATH` naming bc-java's provider, util, pkix and tls jars and `java`
//! (11 or later, which runs a source file) on the path, each suite, and one of RFC 9846's
//! with SM2 certificates, against bc-java's BCJSSE in both directions
//! (`tests/bc_java/TlsInterop.java`).

mod client_common;
mod server_common;

use bouncycastle_tls::connection::Endpoint;

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_ec::sm2::{SM2PrivateKey, SM2SignerId};
use bouncycastle_pkix::certpath::TrustAnchor;
use bouncycastle_pkix::operator::sm2::SM2PrivateKeyHandle;
use bouncycastle_pkix::operator::{AnyPrivateKey, Credential, VerifierPolicy};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::Certificate as X509Certificate;
use bouncycastle_tls::alert::{Alert, AlertDescription};
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::codepoint::{
    CipherSuite, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use bouncycastle_tls::connection::Status;
use bouncycastle_tls::group::SupportedGroup;
use bouncycastle_tls::handshake;
use bouncycastle_tls::handshake::messages::{ClientHello, KeyUpdate};
use bouncycastle_tls::record::{self, ContentType};
use bouncycastle_tls::resumption::{ClientSession, MAX_SESSION_LEN};
use bouncycastle_tls::server::{ClientCertificate, ServerConfig, ServerConnection};
use bouncycastle_tls::verify::{
    ClientCertificateVerifier, DEFAULT_SIGNATURE_SCHEMES, PKIXClientVerifier, PKIXServerVerifier,
    ServerCertificateVerifier, check_certificate_verify_scheme, check_credential_key,
};
use bouncycastle_tls::{TLSError, shangmi};
use client_common::{
    Buffers, Credential as TestCredential, Flight, HOST, Layout, LeafKey, Server, TLS_SIGNER_ID,
    Tweak, now, pki, rng, sm2_pki, sm2_pki_of_another_id, sm2_pki_of_the_tls_id,
};
use server_common::{
    Client, Clock, Held, Hello, Offer, Seen, certificate_message, shuttle, ticket_protector,
};

const GCM: CipherSuite = CipherSuite::TLS_SM4_GCM_SM3;
const CCM: CipherSuite = CipherSuite::TLS_SM4_CCM_SM3;
const AES128: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;
const SM2SIG: SignatureScheme = SignatureScheme::SM2SIG_SM3;
const P256_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
const CURVE: SupportedGroup = SupportedGroup::CurveSM2;
const X25519: SupportedGroup = SupportedGroup::X25519;
const CLIENT_CONTEXT: &str = "TLS 1.3, client CertificateVerify";

fn key_of(credential: &TestCredential) -> &SM2PrivateKey {
    match &credential.key {
        LeafKey::SM2(key, _) => key,
        _ => panic!("not an SM2 credential"),
    }
}

/// One of the tests' SM2 credentials as a configuration is given it: the key behind
/// [`shangmi::private_key_handle`], and the chain as one run of DER.
struct Own {
    handle: SM2PrivateKeyHandle<'static>,
    chain: Vec<u8>,
}

impl Own {
    fn new(credential: &'static TestCredential) -> Self {
        Own {
            handle: shangmi::private_key_handle(key_of(credential)),
            chain: credential.chain.concat(),
        }
    }

    fn credential(&self) -> Credential<'_> {
        Credential::new(&self.handle, &self.chain)
    }
}

/// Runs `test` with verifiers, of servers and of clients, that trust
/// `roots` at the tests' time and verify certificates within `policy`.
fn trusting_under<T>(
    roots: &[&[u8]],
    policy: VerifierPolicy<'_>,
    test: impl FnOnce(&PKIXServerVerifier<'_>, &PKIXClientVerifier<'_>) -> T,
) -> T {
    let roots: Vec<_> = roots.iter().map(|root| X509Certificate::from_der(root).unwrap()).collect();
    let anchors: Vec<_> = roots.iter().map(TrustAnchor::from_certificate).collect();
    test(
        &PKIXServerVerifier::new(&anchors, &now).with_policy(policy),
        &PKIXClientVerifier::new(&anchors, &now).with_policy(policy),
    )
}

/// [`trusting_under`] the tests' SM2 root and their P-256 one, certificates verified under
/// the default identifier.
fn trusting<T>(test: impl FnOnce(&PKIXServerVerifier<'_>, &PKIXClientVerifier<'_>) -> T) -> T {
    trusting_under(&[&sm2_pki().root, &pki().root], VerifierPolicy::new(), test)
}

/// As [`trusting`].
fn any_trusting<T>(test: impl FnOnce(&PKIXServerVerifier<'_>, &PKIXClientVerifier<'_>) -> T) -> T {
    any_trusting_within(VerifierPolicy::new(), test)
}

/// As [`any_trusting`], with verifiers that accept what `policy` does.
fn any_trusting_within<T>(
    policy: VerifierPolicy<'_>,
    test: impl FnOnce(&PKIXServerVerifier<'_>, &PKIXClientVerifier<'_>) -> T,
) -> T {
    let roots = [&sm2_pki().root, &pki().root].map(|root| X509Certificate::from_der(root).unwrap());
    let anchors = roots.each_ref().map(TrustAnchor::from_certificate);
    test(
        &PKIXServerVerifier::new(&anchors, &now).with_policy(policy),
        &PKIXClientVerifier::new(&anchors, &now).with_policy(policy),
    )
}

fn with_pair<T>(
    client: &ClientConfig<'_>,
    server: &ServerConfig<'_>,
    session: Option<&[u8]>,
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut ServerConnection<'_, '_>) -> T,
) -> T {
    let (mut one, mut two) = (Buffers::new(), Buffers::new());
    let session = session.map(|session| ClientSession::from_bytes(session).unwrap());
    let mut client = match &session {
        None => ClientConnection::new(client, one.lend(), &mut rng()),
        Some(session) => ClientConnection::new_resuming(client, one.lend(), &mut rng(), session),
    }
    .unwrap();
    let mut server = ServerConnection::new(server, two.lend()).unwrap();
    test(&mut client, &mut server)
}

fn run(client: &mut ClientConnection<'_, '_>, server: &mut ServerConnection<'_, '_>) -> [Seen; 2] {
    let mut seen = <[Seen; 2]>::default();
    shuttle(client, server, usize::MAX, &mut seen);
    seen
}

fn assert_established(seen: &[Seen; 2]) {
    assert_eq!((seen[0].error, seen[1].error), (None, None));
    assert!(seen[0].established() && seen[1].established());
}

fn invalid<T>(result: Result<T, TLSError>) -> bool {
    matches!(result, Err(TLSError::InvalidInput(_)))
}

/// A ClientHello of the profile: what Section 3.3.1.1 requires and nothing else.
fn sm_hello() -> Hello {
    Hello {
        suites: vec![GCM, CCM],
        groups: Some(vec![NamedGroup::CURVE_SM2]),
        shares: Some(vec![NamedGroup::CURVE_SM2]),
        schemes: Some(vec![SM2SIG]),
        ..Hello::default()
    }
}

/// The flight of a scripted server of the profile.
fn sm_flight() -> Flight<'static> {
    Flight { request_schemes: &[SM2SIG], ..Flight::new(SM2SIG) }
}

/*** What a configuration has ***/

/// RFC 8998 Section 2: the code points. Section 3.3.1.1, of a ClientHello: "a TLS 1.3
/// client includes the new cipher suites in the "cipher_suites" array of the ClientHello
/// structure", "For the supported_groups extension, "curveSM2" MUST be included", "For the
/// signature_algorithms extension, "sm2sig_sm3" MUST be included" and "For the key_share
/// extension, a KeyShareEntry for the "curveSM2" group MUST be included".
#[test]
fn a_client_of_the_profile_offers_its_four_and_nothing_else() {
    assert_eq!(shangmi::CIPHER_SUITES, [CipherSuite(0x00C6), CipherSuite(0x00C7)]);
    assert_eq!(shangmi::GROUPS.map(SupportedGroup::named_group), [NamedGroup(41)]);
    assert_eq!(shangmi::SIGNATURE_SCHEMES, [SignatureScheme(0x0708)]);
    assert_eq!(shangmi::SM2_SIGNER_ID, SM2SignerId(b"TLSv1.3+GM+Cipher+Suite"));
    trusting(|verifier, _| {
        let config = ClientConfig::shangmi(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng()).unwrap();
        let record = client_common::written(&mut client);
        let (_, hello) = record::read_plaintext(&record).unwrap();
        let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
        assert_eq!(hello.cipher_suites.iter().collect::<Vec<_>>(), [GCM, CCM]);
        let extensions = &hello.extensions;
        assert_eq!(
            extensions.supported_groups().unwrap().iter().collect::<Vec<_>>(),
            [NamedGroup(41)]
        );
        assert_eq!(extensions.signature_algorithms().unwrap().iter().collect::<Vec<_>>(), [SM2SIG]);
        assert!(extensions.signature_algorithms_cert().is_none());
        let shares: Vec<_> = extensions.key_shares().unwrap().iter().collect();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].group, NamedGroup(41));
        // An uncompressed point.
        assert_eq!((shares[0].key_exchange.len(), shares[0].key_exchange[0]), (65, 4));
    });
}

/// A verifier that serves what `0` does but for `sm2sig_sm3`.
struct Without<'a, V>(&'a V);

const NO_SM2: [SignatureScheme; 2] = [P256_SHA256, SignatureScheme::ED25519];

impl ServerCertificateVerifier for Without<'_, PKIXServerVerifier<'_>> {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &NO_SM2
    }
    fn verify_certificates(
        &self,
        certificates: &bouncycastle_tls::handshake::messages::Certificate<'_>,
        server_name: &bouncycastle_pkix::x509::ServerName<'_>,
    ) -> Result<(), TLSError> {
        self.0.verify_certificates(certificates, server_name)
    }
    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        ServerCertificateVerifier::verify_signature(self.0, end_entity, scheme, content, signature)
    }
}

impl ClientCertificateVerifier for Without<'_, PKIXClientVerifier<'_>> {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &NO_SM2
    }
    fn verify_certificates(
        &self,
        certificates: &bouncycastle_tls::handshake::messages::Certificate<'_>,
    ) -> Result<(), TLSError> {
        self.0.verify_certificates(certificates)
    }
    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        ClientCertificateVerifier::verify_signature(self.0, end_entity, scheme, content, signature)
    }
}

/// A configuration of the profile has nothing else, and another has neither suite of it
/// and not its group: each refuses the other's. `sm2sig_sm3` is a scheme of both, so a
/// configuration that is not of the profile takes it and an SM2 credential, and one of
/// the profile takes no other scheme. One verifier serves both, the profile being the
/// configuration's: one of the profile offers and lists `sm2sig_sm3` of what its verifier
/// serves, and is not made with a verifier that does not serve it.
#[test]
fn a_configuration_of_the_profile_has_nothing_else_and_another_its_scheme_alone() {
    let sm2 = Own::new(&sm2_pki().leaf);
    let p256 = Held::new(&pki().p256);
    trusting(|sm_servers, sm_clients| {
        server_common::trusting(|servers| {
            server_common::trusting_clients(|clients| {
                // A client's.
                let standard = || ClientConfig::new(HOST, servers).unwrap();
                let profile = || ClientConfig::shangmi(HOST, sm_servers).unwrap();
                assert!(ClientConfig::shangmi(HOST, servers).is_ok());
                assert!(ClientConfig::new(HOST, sm_servers).is_ok());
                assert!(invalid(ClientConfig::shangmi(HOST, &Without(sm_servers))));
                assert!(ClientConfig::new(HOST, &Without(sm_servers)).is_ok());
                for suite in shangmi::CIPHER_SUITES {
                    assert!(invalid(standard().with_cipher_suites(&[AES128, suite])));
                    assert!(invalid(profile().with_cipher_suites(&[suite, AES128])));
                    assert!(profile().with_cipher_suites(&[suite]).is_ok());
                }
                assert!(invalid(standard().with_groups(&[X25519, CURVE], &[X25519])));
                assert!(invalid(profile().with_groups(&[CURVE, X25519], &[CURVE])));
                // "a KeyShareEntry for the "curveSM2" group MUST be included".
                assert!(invalid(profile().with_groups(&[CURVE], &[])));
                assert!(profile().with_groups(&[CURVE], &[CURVE]).is_ok());
                assert!(standard().with_signature_schemes(&[P256_SHA256, SM2SIG]).is_ok());
                assert!(standard().with_signature_schemes(&[SM2SIG]).is_ok());
                assert!(invalid(profile().with_signature_schemes(&[SM2SIG, P256_SHA256])));
                assert!(invalid(profile().with_signature_schemes(&[P256_SHA256])));
                assert!(profile().with_signature_schemes(&[SM2SIG]).is_ok());
                assert!(standard().with_credential(sm2.credential()).is_ok());
                assert!(invalid(profile().with_credential(p256.credential())));
                assert!(profile().with_credential(sm2.credential()).is_ok());

                // A server's.
                let (sm2s, p256s) = ([sm2.credential()], [p256.credential()]);
                let standard = || ServerConfig::new(&p256s).unwrap();
                let profile = || ServerConfig::shangmi(&sm2s).unwrap();
                assert!(ServerConfig::new(&sm2s).is_ok());
                assert!(invalid(ServerConfig::shangmi(&p256s)));
                for suite in shangmi::CIPHER_SUITES {
                    assert!(invalid(standard().with_cipher_suites(&[AES128, suite])));
                    assert!(invalid(profile().with_cipher_suites(&[suite, AES128])));
                    assert!(profile().with_cipher_suites(&[suite]).is_ok());
                }
                assert!(invalid(standard().with_groups(&[X25519, CURVE])));
                assert!(invalid(profile().with_groups(&[CURVE, X25519])));
                assert!(profile().with_groups(&[CURVE]).is_ok());
                assert!(standard().with_signature_schemes(&[P256_SHA256, SM2SIG]).is_ok());
                // A list that leaves the credential no scheme.
                assert!(invalid(standard().with_signature_schemes(&[SM2SIG])));
                let sm2_server = ServerConfig::new(&sm2s).unwrap();
                assert!(sm2_server.with_signature_schemes(&[SM2SIG]).is_ok());
                assert!(invalid(sm2_server.with_signature_schemes(&[P256_SHA256])));
                assert!(invalid(profile().with_signature_schemes(&[SM2SIG, P256_SHA256])));
                assert!(profile().with_signature_schemes(&[SM2SIG]).is_ok());
                // Section 3.3.2: "The only valid signature algorithm present in
                // "signature_algorithms" extension MUST be "sm2sig_sm3"".
                let listing = profile().with_client_certificate_required(clients).unwrap();
                let hello = sm_hello();
                assert_eq!(requested(&listing, &hello).2, vec![SM2SIG]);
                assert!(profile().with_client_certificate_requested(sm_clients).is_ok());
                assert!(standard().with_client_certificate_required(sm_clients).is_ok());
                let trusting = profile().with_client_certificate_required(sm_clients).unwrap();
                assert_eq!(
                    authenticate(&trusting, &hello, &sm2_pki().leaf, SM2SIG).map(drop),
                    Ok(())
                );
                // A CertificateVerify is under the one scheme that was listed, though
                // the verifier serves others.
                assert_eq!(
                    authenticate(&trusting, &hello, &sm2_pki().leaf, P256_SHA256),
                    Err(TLSError::IllegalParameter("a scheme that was not listed"))
                );
                let without = Without(sm_clients);
                assert!(invalid(profile().with_client_certificate_required(&without)));
                assert!(invalid(profile().with_client_certificate_requested(&without)));
                assert!(standard().with_client_certificate_required(&without).is_ok());
            })
        })
    });
}

/// Section 3.3.3, of an end's own certificate: "The public key in the certificate MUST be
/// a valid SM2 public key" and "The signature algorithm used by the CA to sign the
/// current certificate MUST be "sm2sig_sm3"".
#[test]
fn a_credential_of_the_profile_has_an_sm2_key_in_a_certificate_signed_with_sm2() {
    trusting(|verifier, _| {
        let under_p256 = Own::new(&sm2_pki().under_p256);
        assert_eq!(
            ServerConfig::shangmi(&[under_p256.credential()]).err(),
            Some(TLSError::InvalidInput("a credential's certificate is not of the profile"))
        );
        let client = ClientConfig::shangmi(HOST, verifier).unwrap();
        assert_eq!(
            client.with_credential(under_p256.credential()).err(),
            Some(TLSError::InvalidInput("a credential's certificate is not of the profile"))
        );
        // A P-256 key the SM2 CA certified signs under no scheme of the profile, and is
        // refused for its certificate first.
        let mut p256 = Held::new(&pki().p256);
        p256.chain = sm2_pki().p256.chain.concat();
        assert_eq!(
            ServerConfig::shangmi(&[p256.credential()]).err(),
            Some(TLSError::InvalidInput("a credential's certificate is not of the profile"))
        );
    });
    assert_eq!(shangmi::check_certificate(&sm2_pki().leaf.chain[0]), Ok(()));
    for (chain, reason) in [
        (&sm2_pki().p256.chain, "the key is not an SM2 key"),
        (&pki().p256.chain, "the key is not an SM2 key"),
        (&sm2_pki().under_p256.chain, "the certificate is not signed with SM2"),
    ] {
        let refused = shangmi::check_certificate(&chain[0]).unwrap_err();
        assert_eq!(refused, TLSError::UnsupportedCertificate(reason));
        assert_eq!(refused.alert(), Some(AlertDescription::UnsupportedCertificate));
    }
    let refused = shangmi::check_certificate(&[0x30, 0]).unwrap_err();
    assert_eq!(refused.alert(), Some(AlertDescription::BadCertificate));
    // The end entity alone: a path is not one certificate.
    assert_eq!(
        shangmi::check_certificate(&sm2_pki().leaf.chain.concat()),
        Err(TLSError::BadCertificate("not one DER certificate"))
    );
}

/// Section 3.2.1: a CertificateVerify is under `TLSv1.3+GM+Cipher+Suite`, which is not
/// the identifier a key's handle signs under unless it is told. A configuration compares
/// algorithms and cannot tell; `check_credential_key` signs, and refuses a handle of the
/// default identifier, a key out of a `PrivateKeyInfo` among them, and another key.
#[test]
fn a_credentials_key_is_checked_under_the_identifier_of_a_certificate_verify() {
    let leaf = &sm2_pki().leaf;
    let chain = leaf.chain.concat();
    let own = Own::new(leaf);
    assert_eq!(check_credential_key(&own.credential(), &mut rng()), Ok(()));

    let refusal = Err(TLSError::InvalidInput(
        "an SM2 credential's key is not its certificate's, or signs under another identifier than \
         a CertificateVerify's",
    ));
    let default = SM2PrivateKeyHandle::new(key_of(leaf));
    assert!(ServerConfig::shangmi(&[Credential::new(&default, &chain)]).is_ok());
    assert_eq!(check_credential_key(&Credential::new(&default, &chain), &mut rng()), refusal);

    let mut scratch = vec![0u8; 4096];
    let info = key_of(leaf).to_private_key_info(&mut scratch).unwrap();
    let any = Box::new(AnyPrivateKey::from_private_key_info(&info).unwrap());
    assert!(ServerConfig::shangmi(&[Credential::new(&*any, &chain)]).is_ok());
    assert_eq!(check_credential_key(&Credential::new(&*any, &chain), &mut rng()), refusal);

    let other = shangmi::private_key_handle(key_of(&sm2_pki().under_p256));
    assert_eq!(check_credential_key(&Credential::new(&other, &chain), &mut rng()), refusal);
}

/*** A client and a server of this crate ***/

/// Each suite carries a connection both ends authenticate in with SM2: its keys are as
/// strong as curveSM2, both ends export the same, and the keys are updated. The server
/// takes TLS_SM4_GCM_SM3 before TLS_SM4_CCM_SM3 of a client that offers both.
#[test]
fn each_suite_carries_a_connection_both_ends_authenticate_in() {
    trusting(|servers, clients| {
        let own = Own::new(&sm2_pki().leaf);
        let credentials = [own.credential()];
        let server_config = ServerConfig::shangmi(&credentials)
            .unwrap()
            .with_client_certificate_required(clients)
            .unwrap();
        let both = shangmi::CIPHER_SUITES;
        for (offered, suite) in [(&both[..], GCM), (&both[..1], GCM), (&both[1..], CCM)] {
            let client_config = ClientConfig::shangmi(HOST, servers)
                .unwrap()
                .with_credential(own.credential())
                .unwrap()
                .with_cipher_suites(offered)
                .unwrap();
            with_pair(&client_config, &server_config, None, |client, server| {
                assert_established(&run(client, server));
                assert_eq!(
                    (client.cipher_suite(), server.cipher_suite()),
                    (Some(suite), Some(suite))
                );
                assert_eq!((client.group(), server.group()), (Some(CURVE), Some(CURVE)));
                assert_eq!(client.security_strength(), SecurityStrength::_128bit);
                assert_eq!(server.security_strength(), SecurityStrength::_128bit);
                assert_eq!(client.own_signature_scheme(), Some(SM2SIG));
                assert_eq!(server.peer_end_entity(), Some(&sm2_pki().leaf.chain[0][..]));

                let (mut ours, mut theirs) = <(KeyMaterial<64>, KeyMaterial<64>)>::default();
                let exported = |out: &mut KeyMaterial<64>| out.ref_to_bytes().to_vec();
                client
                    .export_keying_material_out(b"EXPORTER-sm", b"context", 48, &mut ours)
                    .unwrap();
                server
                    .export_keying_material_out(b"EXPORTER-sm", b"context", 48, &mut theirs)
                    .unwrap();
                assert_eq!(exported(&mut ours), exported(&mut theirs));
                assert_eq!(ours.security_strength(), SecurityStrength::_128bit);

                for update in [None, Some(KeyUpdate::Requested), Some(KeyUpdate::NotRequested)] {
                    if let Some(update) = update {
                        client.update_keys(update).unwrap();
                        server.update_keys(update).unwrap();
                    }
                    assert_eq!((client.send(b"ping"), server.send(b"pong!")), (Ok(4), Ok(5)));
                    let seen = run(client, server);
                    assert_eq!((seen[0].error, seen[1].error), (None, None));
                    assert_eq!(
                        (&seen[1].data[..], &seen[0].data[..]),
                        (&b"ping"[..], &b"pong!"[..])
                    );
                }
            });
        }
    });
}

/*** A client of the profile and a scripted server ***/

fn connect<'c, 'b>(
    config: &'c ClientConfig<'c>,
    buffers: &'b mut Buffers,
) -> ClientConnection<'c, 'b> {
    ClientConnection::new(config, buffers.lend(), &mut rng()).unwrap()
}

/// A whole handshake with a scripted server of the profile that does as it should.
fn establish(
    client: &mut ClientConnection<'_, '_>,
    suite: CipherSuite,
    credential: &TestCredential,
    flight: Flight<'_>,
) -> Server {
    establish_in(client, suite, CURVE, credential, flight)
}

/// A whole handshake with a scripted server that does as it should, under `suite` in
/// `group`.
fn establish_in(
    client: &mut ClientConnection<'_, '_>,
    suite: CipherSuite,
    group: SupportedGroup,
    credential: &TestCredential,
    flight: Flight<'_>,
) -> Server {
    let mut server = Server::accept(&client_common::written(client), suite, group);
    let mut input = server.server_hello(Tweak::None);
    input.extend(server.flight(credential, flight, Tweak::None, Layout::One));
    let seen = client_common::give(client, &input).unwrap();
    assert_eq!(seen.statuses, [Status::Progressed, Status::Established]);
    server.read_client_finished(&seen.written);
    server
}

/// The error a client ends with when a scripted server answers it under `suite` with
/// `credential` and `flight`; its alert went out once, under the keys it had.
fn refused_by_client(
    config: &ClientConfig<'_>,
    suite: CipherSuite,
    credential: &TestCredential,
    flight: Flight<'_>,
) -> TLSError {
    refused_by_client_in(config, suite, CURVE, credential, flight)
}

/// [`refused_by_client`], of a scripted server that answers in `group`.
fn refused_by_client_in(
    config: &ClientConfig<'_>,
    suite: CipherSuite,
    group: SupportedGroup,
    credential: &TestCredential,
    flight: Flight<'_>,
) -> TLSError {
    let mut buffers = Buffers::new();
    let mut client = connect(config, &mut buffers);
    let mut server = Server::accept(&client_common::written(&mut client), suite, group);
    let hello = server.server_hello(Tweak::None);
    let (protected, error) = match client_common::give(&mut client, &hello) {
        Err(error) => (false, error),
        Ok(_) => {
            let records = server.flight(credential, flight, Tweak::None, Layout::One);
            let refused = client_common::give(&mut client, &records);
            (true, refused.expect_err("the server was not refused"))
        }
    };
    let out = client_common::written(&mut client);
    let (content_type, content) = if protected {
        server.open(&out).unwrap()
    } else {
        let (content_type, content) = record::read_plaintext(&out).unwrap();
        (content_type, content.to_vec())
    };
    assert_eq!(content_type, ContentType::Alert);
    assert_eq!(content, Alert::new(error.alert().unwrap()).encode());
    assert_eq!(client.process(&mut rng()), Err(error));
    error
}

/// A client of the profile against a server that keeps its own transcript over SM3 and
/// its own schedule and record protection: the handshake, the exporter, data and a key
/// update under each suite.
#[test]
fn a_client_of_the_profile_and_a_scripted_server_under_each_suite() {
    trusting(|verifier, _| {
        let config = ClientConfig::shangmi(HOST, verifier).unwrap();
        for suite in shangmi::CIPHER_SUITES {
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let mut server = establish(&mut client, suite, &sm2_pki().leaf, sm_flight());
            assert_eq!(client.cipher_suite(), Some(suite));
            assert_eq!(client.group(), Some(CURVE));
            assert_eq!(client.security_strength(), SecurityStrength::_128bit);

            let mut out = KeyMaterial::<64>::default();
            client.export_keying_material_out(b"EXPORTER-sm", b"context", 40, &mut out).unwrap();
            assert_eq!(out.ref_to_bytes(), server.export(b"EXPORTER-sm", b"context", 40));

            for round in 0..2 {
                assert_eq!(client.send(b"to the server"), Ok(13));
                let (content_type, content) =
                    server.open(&client_common::written(&mut client)).unwrap();
                assert_eq!(
                    (content_type, &content[..]),
                    (ContentType::ApplicationData, &b"to the server"[..])
                );
                let record = server.seal(ContentType::ApplicationData, b"to the client");
                assert_eq!(
                    client_common::give(&mut client, &record).unwrap().data,
                    b"to the client"
                );
                if round == 0 {
                    // The server's key is updated, and the client's as it answers.
                    let update = server.key_update(KeyUpdate::Requested);
                    let answer = client_common::give(&mut client, &update).unwrap().written;
                    let (content_type, _) = server.open(&answer).unwrap();
                    assert_eq!(content_type, ContentType::Handshake);
                    server.update_read();
                }
            }
        }
    });
}

/// What a client of the profile refuses of a server: a suite it did not offer, with
/// `illegal_parameter`; a certificate that is not Section 3.3.3's, with
/// `unsupported_certificate`, whatever its verifier would make of the path; and a
/// CertificateVerify under the identifier certificates are signed under and not Section
/// 3.2.1's, with `decrypt_error`.
#[test]
fn a_client_of_the_profile_refuses_a_server_that_is_not_of_it() {
    trusting(|verifier, _| {
        let config = ClientConfig::shangmi(HOST, verifier).unwrap();
        let sm2 = sm2_pki();
        for suite in shangmi::CIPHER_SUITES {
            let refused =
                |credential, flight| refused_by_client(&config, suite, credential, flight);
            // The P-256 CA's certificate for an SM2 key has a path to a trust anchor.
            let error = refused(&sm2.under_p256, sm_flight());
            assert_eq!(
                error,
                TLSError::UnsupportedCertificate("the certificate is not signed with SM2")
            );
            assert_eq!(error.alert(), Some(AlertDescription::UnsupportedCertificate));
            let error = refused(&sm2.p256, Flight::new(P256_SHA256));
            assert_eq!(error, TLSError::UnsupportedCertificate("the key is not an SM2 key"));
            let error = refused(&pki().p256, Flight::new(P256_SHA256));
            assert_eq!(error, TLSError::UnsupportedCertificate("the key is not an SM2 key"));

            let error = refused(&sm2.leaf_signing_as_certificates_are, sm_flight());
            assert_eq!(error.alert(), Some(AlertDescription::DecryptError));
        }
        let error = refused_by_client(&config, AES128, &sm2.leaf, sm_flight());
        assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));
    });
}

/// Section 3.2.1: "the SM2 identifier used in a certificate signature depends on the
/// certificate authority (CA) who signs that certificate", so a path is verified under the
/// identifier of the verifier's policy, the default one without, and the CertificateVerify
/// under the section's own whatever the policy has.
#[test]
fn a_path_is_under_the_cas_identifier_and_the_certificate_verify_under_tls_13s() {
    let again = |credential: &TestCredential, id| TestCredential {
        chain: credential.chain.clone(),
        key: LeafKey::SM2(SM2PrivateKey::from_bytes(&key_of(credential).encode()).unwrap(), id),
    };
    for (world, id) in [
        (sm2_pki_of_another_id(), &b"ca@example.test"[..]),
        (sm2_pki_of_the_tls_id(), TLS_SIGNER_ID),
    ] {
        assert_eq!(world.id, id);
        // Under the default identifier the path has no signature that verifies.
        trusting_under(&[&world.root], VerifierPolicy::new(), |verifier, _| {
            let config = ClientConfig::shangmi(HOST, verifier).unwrap();
            let error = refused_by_client(&config, GCM, &world.leaf, sm_flight());
            assert_eq!(error.alert(), Some(AlertDescription::BadCertificate), "{error:?}");
        });
        // Under the CA's it does, and the CertificateVerify is still under TLS 1.3's.
        let policy = VerifierPolicy::new().sm2_signer_id(id).unwrap();
        trusting_under(&[&world.root], policy, |verifier, _| {
            let config = ClientConfig::shangmi(HOST, verifier).unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            establish(&mut client, GCM, &world.leaf, sm_flight());
            if id != TLS_SIGNER_ID {
                let signing_as_the_ca = again(&world.leaf, id);
                let error = refused_by_client(&config, GCM, &signing_as_the_ca, sm_flight());
                assert_eq!(error.alert(), Some(AlertDescription::DecryptError));
            }
        });
    }
    // A policy with the CA's identifier does not verify the default world's path.
    let policy = VerifierPolicy::new().sm2_signer_id(TLS_SIGNER_ID).unwrap();
    trusting_under(&[&sm2_pki().root], policy, |verifier, _| {
        let config = ClientConfig::shangmi(HOST, verifier).unwrap();
        let error = refused_by_client(&config, GCM, &sm2_pki().leaf, sm_flight());
        assert_eq!(error.alert(), Some(AlertDescription::BadCertificate), "{error:?}");
    });
}

/// A configuration that is not of the profile authenticates a peer by an SM2 key or
/// through an SM2 signature as by any other: a path with either in it, a trust anchor's
/// key among them, is accepted by a client and by a server, whoever signed the
/// certificate of an SM2 key, Section 3.3.3's rules being the profile's.
#[test]
fn a_path_with_sm2_in_it_is_accepted_outside_the_profile() {
    let sm2 = sm2_pki();
    any_trusting(|verifier, clients| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        for (credential, flight) in [
            // A P-256 key the SM2 CA certified, an SM2 key the P-256 CA did, and SM2
            // throughout.
            (&sm2.p256, Flight::new(P256_SHA256)),
            (&sm2.under_p256, sm_flight()),
            (&sm2.leaf, sm_flight()),
        ] {
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            establish_in(&mut client, AES128, X25519, credential, flight);
        }

        let held = Held::new(&pki().p256);
        let credentials = [held.credential()];
        let config = ServerConfig::new(&credentials).unwrap();
        let config = config.with_client_certificate_required(clients).unwrap();
        for (credential, scheme) in
            [(&sm2.p256, P256_SHA256), (&sm2.under_p256, SM2SIG), (&sm2.leaf, SM2SIG)]
        {
            let leaf = Some(credential.chain[0].clone());
            assert_eq!(authenticate(&config, &Hello::default(), credential, scheme), Ok(leaf));
        }

        // The verifiers serve the profile's scheme: this is not a signature.
        let sm2_leaf = &sm2.leaf.chain[0];
        assert_eq!(
            ServerCertificateVerifier::verify_signature(verifier, sm2_leaf, SM2SIG, b"", &[0; 70]),
            Err(TLSError::SignatureMismatch)
        );
        assert_eq!(
            ClientCertificateVerifier::verify_signature(clients, sm2_leaf, SM2SIG, b"", &[0; 70]),
            Err(TLSError::SignatureMismatch)
        );
    });
    // The trust anchor's key alone: the SM2 CA itself trusted, and its P-256 leaf.
    let ca = X509Certificate::from_der(&sm2.p256.chain[1]).unwrap();
    let ca_trusted = [TrustAnchor::from_certificate(&ca)];
    let of_the_ca = PKIXServerVerifier::new(&ca_trusted, &now);
    let trusting_the_ca = ClientConfig::new(HOST, &of_the_ca).unwrap();
    let mut buffers = Buffers::new();
    let mut client = connect(&trusting_the_ca, &mut buffers);
    establish_in(&mut client, AES128, X25519, &sm2.p256, Flight::new(P256_SHA256));
}

/// A configuration that is not of the profile takes no SM2 under a verifier whose policy
/// has none, by its curves or by its signature algorithms, though both trust the SM2 root
/// and offer or list `sm2sig_sm3`: a path with an SM2 signature in it, whatever its key,
/// is refused as the Certificate is read, with `unsupported_certificate`, and an SM2 key
/// in a path without one as its CertificateVerify is, with the same. A path without SM2
/// is accepted.
#[test]
fn a_policy_without_sm2_refuses_a_path_or_a_key_with_it_outside_the_profile() {
    use bouncycastle_pkix::x509::oid;
    let sm2 = sm2_pki();
    let curves = [oid::SECP256R1, oid::SECP384R1];
    let signatures = [oid::ECDSA_WITH_SHA256, oid::ECDSA_WITH_SHA384];
    let of_the_path = TLSError::UnsupportedCertificate("an algorithm of the path is not accepted");
    for (policy, of_the_key) in [
        (
            VerifierPolicy::new().with_curves(&curves),
            TLSError::UnsupportedCertificate("the key is not accepted by policy"),
        ),
        (
            VerifierPolicy::new().with_signatures(&signatures),
            TLSError::UnsupportedCertificate("the scheme is not accepted by policy"),
        ),
    ] {
        any_trusting_within(policy, |verifier, clients| {
            let refused = [
                (&sm2.p256, P256_SHA256, of_the_path),
                (&sm2.leaf, SM2SIG, of_the_path),
                (&sm2.under_p256, SM2SIG, of_the_key),
            ];
            let config = ClientConfig::new(HOST, verifier).unwrap();
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            establish_in(&mut client, AES128, X25519, &pki().p256, Flight::new(P256_SHA256));
            for (credential, scheme, expected) in refused {
                let flight = Flight::new(scheme);
                let error = refused_by_client_in(&config, AES128, X25519, credential, flight);
                assert_eq!(error, expected);
                assert_eq!(error.alert(), Some(AlertDescription::UnsupportedCertificate));
            }

            let held = Held::new(&pki().p256);
            let credentials = [held.credential()];
            let config = ServerConfig::new(&credentials).unwrap();
            let config = config.with_client_certificate_required(clients).unwrap();
            let hello = Hello::default();
            assert_eq!(requested(&config, &hello).2, DEFAULT_SIGNATURE_SCHEMES);
            let leaf = Some(pki().p256.chain[0].clone());
            assert_eq!(authenticate(&config, &hello, &pki().p256, P256_SHA256), Ok(leaf));
            for (credential, scheme, expected) in refused {
                let error = authenticate(&config, &hello, credential, scheme).unwrap_err();
                assert_eq!(error, expected);
                assert_eq!(error.alert(), Some(AlertDescription::UnsupportedCertificate));
            }
        });
    }
}

/// `sm2sig_sm3` is for an SM2 key and no other EC key (Section 3.2.1), by the check a
/// verifier and a credential's configuration share.
#[test]
fn sm2sig_sm3_is_the_scheme_of_an_sm2_key_alone() {
    let (sm2, p256) = (&sm2_pki().leaf.chain[0], &pki().p256.chain[0]);
    let not_the_keys = TLSError::IllegalParameter("the scheme is not the certificate key's");
    assert_eq!(check_certificate_verify_scheme(SM2SIG, sm2), Ok(()));
    assert_eq!(check_certificate_verify_scheme(SM2SIG, p256), Err(not_the_keys));
    assert_eq!(check_certificate_verify_scheme(SM2SIG, &pki().p384.chain[0]), Err(not_the_keys));
    assert_eq!(check_certificate_verify_scheme(P256_SHA256, sm2), Err(not_the_keys));
}

/// Section 3.3.3's rules are of "the server certificate", the one a peer authenticates
/// with, and Section 3.2.1 leaves the rest of a path to its issuers: an SM2 certificate
/// under an SM2 CA whose own certificate a P-256 CA signed with ECDSA is accepted by a
/// verifier that trusts the P-256 root, of the profile or not.
#[test]
fn a_path_above_the_peers_certificate_is_the_verifiers() {
    let sm2 = sm2_pki();
    let ca_key = sm2.ca_key.pub_key().unwrap();
    let cross = client_common::issue("ca", &pki().ca_key, "sm2-ca", &ca_key, client_common::CA);
    let credential = TestCredential {
        chain: vec![sm2.leaf.chain[0].clone(), cross, pki().ca.clone()],
        key: LeafKey::SM2(
            SM2PrivateKey::from_bytes(&key_of(&sm2.leaf).encode()).unwrap(),
            TLS_SIGNER_ID,
        ),
    };
    trusting_under(&[&pki().root], VerifierPolicy::new(), |verifier, _| {
        let config = ClientConfig::shangmi(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        establish(&mut client, GCM, &credential, sm_flight());
    });
    server_common::trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        establish_in(&mut client, AES128, X25519, &credential, sm_flight());
    });
}

/// A client of the profile and a HelloRetryRequest: `message_hash` is under SM3 (RFC 9846
/// Section 4.1), against a server that keeps its own, under each suite. A
/// HelloRetryRequest under a suite that was not offered is an `illegal_parameter`.
#[test]
fn a_client_of_the_profile_goes_on_after_a_hello_retry_request() {
    let cookie = |e: &mut handshake::extensions::ExtensionsWriter<'_, '_>| {
        e.cookie(b"only this")?;
        e.selected_version(ProtocolVersion::TLS_1_3)
    };
    trusting(|verifier, _| {
        let config = ClientConfig::shangmi(HOST, verifier).unwrap();
        for suite in shangmi::CIPHER_SUITES {
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let first = client_common::written(&mut client);
            let (request, transcript) = client_common::hello_retry_request(&first, suite, cookie);
            let second = client_common::give(&mut client, &request).unwrap().written;
            // The compatibility mode's change_cipher_spec comes first.
            let (_, second) = client_common::split_record(&second);
            let mut server = Server::accept_second(transcript, second, suite, CURVE);
            let mut input = server.server_hello(Tweak::None);
            input.extend(server.flight(&sm2_pki().leaf, sm_flight(), Tweak::None, Layout::One));
            let seen = client_common::give(&mut client, &input).unwrap();
            assert_eq!(seen.statuses, [Status::Progressed, Status::Established]);
            server.read_client_finished(&seen.written);
            assert_eq!(client.cipher_suite(), Some(suite));
        }
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let first = client_common::written(&mut client);
        let (request, _) = client_common::hello_retry_request(&first, AES128, cookie);
        let error = client_common::give(&mut client, &request).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter), "{error:?}");
    });
}

/// A client that is not of the profile is led to none of it: one of its suites in a
/// ServerHello or a HelloRetryRequest, and a HelloRetryRequest for curveSM2, are each an
/// `illegal_parameter`, as anything that was not offered is.
#[test]
fn a_client_that_is_not_of_the_profile_is_led_to_none_of_it() {
    server_common::trusting(|verifier| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let refused = |answer: &dyn Fn(&[u8]) -> Vec<u8>| {
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let first = client_common::written(&mut client);
            let error = client_common::give(&mut client, &answer(&first)).unwrap_err();
            assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter), "{error:?}");
        };
        for suite in shangmi::CIPHER_SUITES {
            refused(&|first| {
                Server::accept(first, suite, SupportedGroup::X25519).server_hello(Tweak::None)
            });
            refused(&|first| {
                let request = client_common::hello_retry_request(first, suite, |e| {
                    e.cookie(b"c")?;
                    e.selected_version(ProtocolVersion::TLS_1_3)
                });
                request.0
            });
        }
        refused(&|first| {
            let request = client_common::hello_retry_request(first, AES128, |e| {
                e.selected_group(NamedGroup::CURVE_SM2)?;
                e.selected_version(ProtocolVersion::TLS_1_3)
            });
            request.0
        });
    });
}

/// Section 3.3.2 has a CertificateRequest list `sm2sig_sm3` alone. A client of the profile
/// asked under more answers under `sm2sig_sm3`, and one asked without it sends no
/// certificate.
#[test]
fn a_client_of_the_profile_authenticates_under_sm2sig_sm3_or_not_at_all() {
    trusting(|verifier, _| {
        let own = Own::new(&sm2_pki().leaf);
        let config = ClientConfig::shangmi(HOST, verifier)
            .unwrap()
            .with_credential(own.credential())
            .unwrap();
        let cases: [(&[SignatureScheme], bool); 3] =
            [(&[SM2SIG], true), (&[P256_SHA256, SM2SIG], true), (&[P256_SHA256], false)];
        for (request_schemes, answered) in cases {
            let flight = Flight { request_certificate: true, request_schemes, ..sm_flight() };
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let server = establish(&mut client, CCM, &sm2_pki().leaf, flight);
            // The scripted server verified the CertificateVerify over its own transcript.
            let authenticated = server.client.as_ref().map(|(chain, scheme)| (&chain[..], *scheme));
            assert_eq!(authenticated, answered.then_some((&sm2_pki().leaf.chain[..], SM2SIG)));
            assert_eq!(client.own_signature_scheme(), answered.then_some(SM2SIG));
        }
    });
}

/*** A server of the profile and a scripted client ***/

/// The error a server ends with when it is given `hello` first; its alert went out once,
/// in the clear.
fn refused_by_server(config: &ServerConfig<'_>, hello: &Hello) -> TLSError {
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let input = Client::new(hello).hello_record();
    let error = server_common::give(&mut server, &input).expect_err("the client was not refused");
    let out = server_common::written(&mut server);
    let (content_type, content) = record::read_plaintext(&out).unwrap();
    assert_eq!(content_type, ContentType::Alert);
    assert_eq!(content, Alert::new(error.alert().unwrap()).encode());
    assert_eq!(server.process(&mut rng()), Err(error));
    error
}

/// A handshake of a scripted client with a server, to the server's flight: what the
/// ServerHello selected and the scheme of the CertificateVerify.
fn settled(config: &ServerConfig<'_>, hello: &Hello) -> (CipherSuite, NamedGroup, SignatureScheme) {
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let mut client = Client::new(hello);
    let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
    let (answer, rest) = client.read_server_hello(&taken.written);
    let flight = client.read_flight(rest);
    let taken = server_common::give(&mut server, &client.finished()).unwrap();
    assert_eq!(taken.statuses, [Status::Established]);
    (answer.suite, answer.group, flight.scheme)
}

/// A server of the profile against a client that keeps its own transcript over SM3 and
/// its own schedule and record protection, under each suite, with the exporter and data.
#[test]
fn a_server_of_the_profile_and_a_scripted_client_under_each_suite() {
    let own = Own::new(&sm2_pki().leaf);
    let credentials = [own.credential()];
    let config = ServerConfig::shangmi(&credentials).unwrap();
    for (suites, suite) in [(vec![GCM, CCM], GCM), (vec![CCM, GCM], GCM), (vec![CCM], CCM)] {
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
        let mut client = Client::new(&Hello { suites, ..sm_hello() });
        let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
        let (answer, rest) = client.read_server_hello(&taken.written);
        assert_eq!((answer.suite, answer.group), (suite, NamedGroup::CURVE_SM2));
        // The CertificateVerify verified under Section 3.2.1's identifier, over the
        // transcript kept here.
        let flight = client.read_flight(rest);
        assert_eq!((flight.scheme, &flight.chain), (SM2SIG, &sm2_pki().leaf.chain));
        assert!(flight.request.is_none());
        let taken = server_common::give(&mut server, &client.finished()).unwrap();
        assert_eq!(taken.statuses, [Status::Established]);
        assert_eq!((server.cipher_suite(), server.group()), (Some(suite), Some(CURVE)));
        assert_eq!(server.security_strength(), SecurityStrength::_128bit);

        let mut out = KeyMaterial::<64>::default();
        server.export_keying_material_out(b"EXPORTER-sm", b"context", 40, &mut out).unwrap();
        assert_eq!(out.ref_to_bytes(), client.export(b"EXPORTER-sm", b"context", 40));
        let record = client.seal(ContentType::ApplicationData, b"to the server");
        assert_eq!(server_common::give(&mut server, &record).unwrap().data, b"to the server");
        assert_eq!(server.send(b"to the client"), Ok(13));
        let (_, content) = client.open(&server_common::written(&mut server)).unwrap();
        assert_eq!(content, b"to the client");
    }
}

/// Section 3.3.1.2 has a server that selects one of the suites answer in curveSM2 under
/// sm2sig_sm3, which is all a configuration of the profile can select: a client without
/// one of the suites, without the group or without the scheme cannot be answered, and its
/// handshake ends with `handshake_failure` (RFC 9846 Section 4.2.1: "If the server is
/// unable to negotiate a supported set of parameters ..., it MUST abort the handshake with
/// either a "handshake_failure" or "insufficient_security" fatal alert"). A client that
/// lists the group without a share for it is asked for one.
#[test]
fn a_server_of_the_profile_takes_a_client_hello_of_it_and_no_other() {
    let own = Own::new(&sm2_pki().leaf);
    let credentials = [own.credential()];
    let config = ServerConfig::shangmi(&credentials).unwrap();
    let standard = Hello::default();
    for hello in [
        Hello { suites: standard.suites.clone(), ..sm_hello() },
        Hello { groups: standard.groups.clone(), shares: standard.shares.clone(), ..sm_hello() },
        Hello { schemes: standard.schemes.clone(), ..sm_hello() },
        standard.clone(),
    ] {
        let error = refused_by_server(&config, &hello);
        assert_eq!(error.alert(), Some(AlertDescription::HandshakeFailure), "{error:?}");
    }

    // A HelloRetryRequest for curveSM2 under the suite, and the handshake after it.
    let first = Hello {
        groups: Some(vec![NamedGroup::X25519, NamedGroup::CURVE_SM2]),
        shares: Some(vec![NamedGroup::X25519]),
        ..sm_hello()
    };
    for shares in [Some(vec![NamedGroup::X25519]), Some(Vec::new())] {
        let first = Hello { shares, ..first.clone() };
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
        let mut client = Client::new(&first);
        let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
        let retry = client.read_retry(&taken.written);
        assert_eq!((retry.suite, retry.group), (GCM, NamedGroup::CURVE_SM2));
        let second = Hello { shares: Some(vec![NamedGroup::CURVE_SM2]), ..first.clone() };
        let taken = server_common::give(&mut server, &client.second_hello(&second)).unwrap();
        let (answer, rest) = client.read_server_hello(&taken.written);
        assert_eq!((answer.suite, answer.group), (GCM, NamedGroup::CURVE_SM2));
        // Over `message_hash` under SM3, the HelloRetryRequest and the second ClientHello.
        client.read_flight(rest);
        let taken = server_common::give(&mut server, &client.finished()).unwrap();
        assert_eq!(taken.statuses, [Status::Established]);
        let record = client.seal(ContentType::ApplicationData, b"after a retry");
        assert_eq!(server_common::give(&mut server, &record).unwrap().data, b"after a retry");
    }
}

/// A ClientHello may offer the profile beside the rest (Section 3.3.1.2 has a server
/// that does not take the profile "choose another cipher suite in the list"): a server of
/// the profile selects from its four, and one that is not selects none of them. Of a
/// client that offers the profile alone it has nothing to select, and ends the handshake
/// as RFC 9846 Section 4.2.1 has it, with `handshake_failure`, where RFC 8998 has "the
/// server MUST abort the handshake with an "illegal_parameter" alert".
#[test]
fn a_client_hello_that_offers_both_is_answered_from_the_servers_own() {
    let mixed = Hello {
        suites: vec![AES128, CCM, GCM],
        groups: Some(vec![NamedGroup::X25519, NamedGroup::CURVE_SM2]),
        shares: Some(vec![NamedGroup::X25519, NamedGroup::CURVE_SM2]),
        schemes: Some(vec![P256_SHA256, SM2SIG]),
        ..Hello::default()
    };
    let own = Own::new(&sm2_pki().leaf);
    let credentials = [own.credential()];
    let config = ServerConfig::shangmi(&credentials).unwrap();
    assert_eq!(settled(&config, &mixed), (GCM, NamedGroup::CURVE_SM2, SM2SIG));

    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    assert_eq!(settled(&config, &mixed), (AES128, NamedGroup::X25519, P256_SHA256));
    let error = refused_by_server(&config, &sm_hello());
    assert_eq!(error.alert(), Some(AlertDescription::HandshakeFailure));
}

/// Section 3.3.2: "The only valid signature algorithm present in "signature_algorithms"
/// extension MUST be "sm2sig_sm3"" of a CertificateRequest, and "the signature algorithm
/// for the client's certificate MUST use the SM2/SM3 procedure specified by this
/// document". A client's certificate that is not Section 3.3.3's is refused with
/// `unsupported_certificate` whatever the verifier would make of its path, and a
/// CertificateVerify under the certificates' identifier with `decrypt_error`.
#[test]
fn a_server_of_the_profile_asks_for_and_takes_an_sm2_client() {
    trusting(|_, clients| {
        let own = Own::new(&sm2_pki().leaf);
        let credentials = [own.credential()];
        let config = ServerConfig::shangmi(&credentials).unwrap();
        let config = config.with_client_certificate_required(clients).unwrap();
        let authenticate = |credential: &TestCredential, scheme| {
            let mut buffers = Buffers::new();
            let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
            let mut client = Client::new(&sm_hello());
            let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
            let (_, rest) = client.read_server_hello(&taken.written);
            let request = client.read_flight(rest).request.expect("no CertificateRequest");
            assert_eq!(request.schemes, [SM2SIG]);
            assert!(!request.extensions.contains(&ExtensionType::SIGNATURE_ALGORITHMS_CERT));
            let mut input = client.handshake(&certificate_message(&credential.chain, &[], false));
            let verify = client.certificate_verify(&credential.key, scheme, CLIENT_CONTEXT);
            input.extend(client.handshake(&verify));
            input.extend(client.finished());
            let taken = server_common::give(&mut server, &input);
            if let Err(error) = taken {
                let (content_type, content) =
                    client.open(&server_common::written(&mut server)).unwrap();
                assert_eq!(content_type, ContentType::Alert);
                assert_eq!(content, Alert::new(error.alert().unwrap()).encode());
            }
            taken.map(|_| server.peer_end_entity().map(<[u8]>::to_vec))
        };
        let sm2 = sm2_pki();
        assert_eq!(authenticate(&sm2.leaf, SM2SIG), Ok(Some(sm2.leaf.chain[0].clone())));
        assert_eq!(
            authenticate(&sm2.under_p256, SM2SIG),
            Err(TLSError::UnsupportedCertificate("the certificate is not signed with SM2"))
        );
        assert_eq!(
            authenticate(&sm2.p256, P256_SHA256),
            Err(TLSError::UnsupportedCertificate("the key is not an SM2 key"))
        );
        let error = authenticate(&sm2.leaf_signing_as_certificates_are, SM2SIG).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::DecryptError));
    });
}

/// An authentication after the handshake (RFC 9846 Section 4.7.2) is the profile's too:
/// the request lists `sm2sig_sm3` alone, the client's certificate is as Section 3.3.3
/// has it, and its CertificateVerify is under the identifier of Section 3.2.1.
#[test]
fn an_authentication_after_the_handshake_is_of_the_profile() {
    use bouncycastle_tls::handshake::messages::CertificateRequest;
    use bouncycastle_tls::server::ClientAuthentication;
    trusting(|servers, clients| {
        let own = Own::new(&sm2_pki().leaf);
        let credentials = [own.credential()];
        let config = ServerConfig::shangmi(&credentials).unwrap();
        let config = config.with_client_certificate_on_request(clients).unwrap();
        let hello = || Hello {
            extra: vec![(ExtensionType::POST_HANDSHAKE_AUTH, Vec::new())],
            ..sm_hello()
        };
        let authenticate = |suite, credential: &TestCredential, scheme| {
            let mut buffers = Buffers::new();
            let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
            let mut client = Client::new(&Hello { suites: vec![suite], ..hello() });
            let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
            let (_, rest) = client.read_server_hello(&taken.written);
            assert!(client.read_flight(rest).request.is_none());
            server_common::give(&mut server, &client.finished()).unwrap();
            assert_eq!(server.cipher_suite(), Some(suite));

            server.request_client_authentication(ClientCertificate::Required, &mut rng()).unwrap();
            let request = client.read_handshake(&server_common::written(&mut server));
            let decoded = CertificateRequest::decode(&request[4..]).unwrap();
            assert!(decoded.extensions.signature_algorithms().unwrap().iter().eq([SM2SIG]));
            let kinds: Vec<_> = decoded.extensions.iter().map(|e| e.extension_type).collect();
            assert_eq!(kinds, [ExtensionType::SIGNATURE_ALGORITHMS]);
            let messages = client.authentication(&request, Some((credential, scheme)));
            let input: Vec<u8> = messages
                .iter()
                .flat_map(|message| client.seal(ContentType::Handshake, message))
                .collect();
            let taken = server_common::give(&mut server, &input);
            if let Err(error) = taken {
                let (content_type, content) =
                    client.open(&server_common::written(&mut server)).unwrap();
                assert_eq!(content_type, ContentType::Alert);
                assert_eq!(content, Alert::new(error.alert().unwrap()).encode());
            }
            taken.map(|_| {
                let done = Some(ClientAuthentication::Authenticated);
                assert_eq!(server.client_authentication(), done);
                server.peer_end_entity().map(<[u8]>::to_vec)
            })
        };
        let sm2 = sm2_pki();
        for suite in [GCM, CCM] {
            assert_eq!(authenticate(suite, &sm2.leaf, SM2SIG), Ok(Some(sm2.leaf.chain[0].clone())));
        }
        assert_eq!(
            authenticate(GCM, &sm2.under_p256, SM2SIG),
            Err(TLSError::UnsupportedCertificate("the certificate is not signed with SM2"))
        );
        assert_eq!(
            authenticate(GCM, &sm2.p256, P256_SHA256),
            Err(TLSError::UnsupportedCertificate("the key is not an SM2 key"))
        );
        // Signed under the identifier its certificates are, not TLS 1.3's.
        let error = authenticate(CCM, &sm2.leaf_signing_as_certificates_are, SM2SIG).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::DecryptError));

        // The crate's own client of the profile answers from its configuration.
        for suite in shangmi::CIPHER_SUITES {
            let client_config = ClientConfig::shangmi(HOST, servers)
                .unwrap()
                .with_credential(own.credential())
                .unwrap()
                .with_cipher_suites(core::slice::from_ref(&suite))
                .unwrap()
                .with_post_handshake_auth(true);
            with_pair(&client_config, &config, None, |client, server| {
                assert_established(&run(client, server));
                assert_eq!(server.peer_end_entity(), None);
                server
                    .request_client_authentication(ClientCertificate::Required, &mut rng())
                    .unwrap();
                let seen = run(client, server);
                assert_eq!((seen[0].error, seen[1].error), (None, None));
                let done = Some(ClientAuthentication::Authenticated);
                assert_eq!(server.client_authentication(), done);
                assert_eq!(server.peer_end_entity(), Some(&sm2_pki().leaf.chain[0][..]));
                assert_eq!(client.own_signature_scheme(), Some(SM2SIG));
            });
        }
    });
}

/*** sm2sig_sm3 in a configuration that is not of the profile ***/

/// The suites of RFC 9846, each with a group that is not curveSM2.
const STANDARD: [(CipherSuite, SupportedGroup); 3] =
    [(AES128, X25519), (AES256, SupportedGroup::Secp256r1), (CHACHA, X25519)];

/// A ClientHello that is not of the profile and offers `sm2sig_sm3` after its own schemes,
/// with `post_handshake_auth`.
fn hello_with_the_scheme() -> Hello {
    let mut schemes = Hello::default().schemes.unwrap();
    schemes.push(SM2SIG);
    Hello {
        schemes: Some(schemes),
        extra: vec![(ExtensionType::POST_HANDSHAKE_AUTH, Vec::new())],
        ..Hello::default()
    }
}

/// A scripted client of `hello` that authenticates to a server of `config` in the
/// handshake with `credential`, its CertificateVerify under `scheme`: the certificate the
/// server then has for it, or the error the server ends with, whose alert went out.
fn authenticate(
    config: &ServerConfig<'_>,
    hello: &Hello,
    credential: &TestCredential,
    scheme: SignatureScheme,
) -> Result<Option<Vec<u8>>, TLSError> {
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let mut client = Client::new(hello);
    let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
    let (_, rest) = client.read_server_hello(&taken.written);
    client.read_flight(rest).request.expect("no CertificateRequest");
    let mut input = client.handshake(&certificate_message(&credential.chain, &[], false));
    let verify = client.certificate_verify(&credential.key, scheme, CLIENT_CONTEXT);
    input.extend(client.handshake(&verify));
    input.extend(client.finished());
    let taken = server_common::give(&mut server, &input);
    if let Err(error) = taken {
        let (content_type, content) = client.open(&server_common::written(&mut server)).unwrap();
        assert_eq!(content_type, ContentType::Alert);
        assert_eq!(content, Alert::new(error.alert().unwrap()).encode());
    }
    taken.map(|_| server.peer_end_entity().map(<[u8]>::to_vec))
}

/// What a server of `config` selects for a scripted client of `hello` and the schemes its
/// CertificateRequest lists.
fn requested(
    config: &ServerConfig<'_>,
    hello: &Hello,
) -> (CipherSuite, NamedGroup, Vec<SignatureScheme>) {
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let mut client = Client::new(hello);
    let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
    let (answer, rest) = client.read_server_hello(&taken.written);
    let request = client.read_flight(rest).request.expect("no CertificateRequest");
    (answer.suite, answer.group, request.schemes)
}

/// As [`authenticate`], in answer to a request the server makes after the handshake.
fn authenticate_later(
    config: &ServerConfig<'_>,
    hello: &Hello,
    credential: &TestCredential,
    scheme: SignatureScheme,
) -> Result<Option<Vec<u8>>, TLSError> {
    use bouncycastle_tls::handshake::messages::CertificateRequest;
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(config, buffers.lend()).unwrap();
    let mut client = Client::new(hello);
    let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
    let (_, rest) = client.read_server_hello(&taken.written);
    assert!(client.read_flight(rest).request.is_none());
    server_common::give(&mut server, &client.finished()).unwrap();

    server.request_client_authentication(ClientCertificate::Required, &mut rng()).unwrap();
    let request = client.read_handshake(&server_common::written(&mut server));
    let decoded = CertificateRequest::decode(&request[4..]).unwrap();
    let listed: Vec<_> = decoded.extensions.signature_algorithms().unwrap().iter().collect();
    assert_eq!(listed, DEFAULT_SIGNATURE_SCHEMES);
    let messages = client.authentication(&request, Some((credential, scheme)));
    let input: Vec<u8> =
        messages.iter().flat_map(|message| client.seal(ContentType::Handshake, message)).collect();
    let taken = server_common::give(&mut server, &input);
    if let Err(error) = taken {
        let (content_type, content) = client.open(&server_common::written(&mut server)).unwrap();
        assert_eq!(content_type, ContentType::Alert);
        assert_eq!(content, Alert::new(error.alert().unwrap()).encode());
    }
    taken.map(|_| server.peer_end_entity().map(<[u8]>::to_vec))
}

/// `sm2sig_sm3` is the last of the schemes a configuration has by default, a client's and
/// a server's, and RFC 8998's suites and group are in neither: a ClientHello offers the
/// scheme after every other, and nothing else of the profile.
#[test]
fn the_scheme_is_the_last_of_the_defaults_and_the_suites_and_group_are_in_none() {
    assert_eq!(DEFAULT_SIGNATURE_SCHEMES.len(), 13);
    assert_eq!(DEFAULT_SIGNATURE_SCHEMES.last(), Some(&SM2SIG));
    assert_eq!(DEFAULT_SIGNATURE_SCHEMES.iter().filter(|scheme| **scheme == SM2SIG).count(), 1);
    let servers = bouncycastle_tls::server::DEFAULT_SIGNATURE_SCHEMES;
    assert_eq!((servers.len(), servers.last()), (10, Some(&SM2SIG)));
    assert_eq!(servers.iter().filter(|scheme| **scheme == SM2SIG).count(), 1);
    assert!(!SupportedGroup::ALL.contains(&CURVE));

    any_trusting(|verifier, clients| {
        assert_eq!(
            ServerCertificateVerifier::supported_schemes(verifier),
            DEFAULT_SIGNATURE_SCHEMES
        );
        assert_eq!(
            ClientCertificateVerifier::supported_schemes(clients),
            DEFAULT_SIGNATURE_SCHEMES
        );
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let record = client_common::written(&mut client);
        let (_, hello) = record::read_plaintext(&record).unwrap();
        let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
        assert_eq!(hello.cipher_suites.iter().collect::<Vec<_>>(), [AES128, AES256, CHACHA]);
        let extensions = &hello.extensions;
        let schemes: Vec<_> = extensions.signature_algorithms().unwrap().iter().collect();
        assert_eq!(schemes, DEFAULT_SIGNATURE_SCHEMES);
        assert_eq!(schemes.last(), Some(&SignatureScheme(0x0708)));
        assert!(extensions.supported_groups().unwrap().iter().all(|group| group != NamedGroup(41)));
        assert!(extensions.key_shares().unwrap().iter().all(|share| share.group != NamedGroup(41)));
    });
}

/// An SM2 key authenticates a server and a client of this crate under each suite of RFC
/// 9846, in a group that is not curveSM2, by configurations that are not of the profile:
/// the client in the handshake, and in answer to a request after it.
#[test]
fn an_sm2_key_authenticates_either_end_under_the_suites_of_rfc_9846() {
    use bouncycastle_tls::server::ClientAuthentication;
    any_trusting(|servers, clients| {
        let own = Own::new(&sm2_pki().leaf);
        let credentials = [own.credential()];
        let plain = ServerConfig::new(&credentials).unwrap();
        let in_handshake = plain.with_client_certificate_required(clients).unwrap();
        let on_request = plain.with_client_certificate_on_request(clients).unwrap();
        let leaf = Some(&sm2_pki().leaf.chain[0][..]);
        for (suite, group) in STANDARD {
            let (suites, groups) = ([suite], [group]);
            let client_config = ClientConfig::new(HOST, servers)
                .unwrap()
                .with_credential(own.credential())
                .unwrap()
                .with_cipher_suites(&suites)
                .unwrap()
                .with_groups(&groups, &groups)
                .unwrap()
                .with_post_handshake_auth(true);
            with_pair(&client_config, &in_handshake, None, |client, server| {
                assert_established(&run(client, server));
                assert_eq!(
                    (client.cipher_suite(), server.cipher_suite()),
                    (Some(suite), Some(suite))
                );
                assert_eq!((client.group(), server.group()), (Some(group), Some(group)));
                assert_eq!(client.own_signature_scheme(), Some(SM2SIG));
                assert_eq!(server.peer_end_entity(), leaf);
                assert_eq!((client.send(b"ping"), server.send(b"pong!")), (Ok(4), Ok(5)));
                let seen = run(client, server);
                assert_eq!((&seen[1].data[..], &seen[0].data[..]), (&b"ping"[..], &b"pong!"[..]));
            });
            with_pair(&client_config, &on_request, None, |client, server| {
                assert_established(&run(client, server));
                assert_eq!((server.peer_end_entity(), client.own_signature_scheme()), (None, None));
                server
                    .request_client_authentication(ClientCertificate::Required, &mut rng())
                    .unwrap();
                let seen = run(client, server);
                assert_eq!((seen[0].error, seen[1].error), (None, None));
                let done = Some(ClientAuthentication::Authenticated);
                assert_eq!(server.client_authentication(), done);
                assert_eq!(server.peer_end_entity(), leaf);
                assert_eq!(client.own_signature_scheme(), Some(SM2SIG));
            });
        }
    });
}

/// A server that is not of the profile signs with its SM2 key under `sm2sig_sm3` and
/// Section 3.2.1's identifier, which a scripted client verifies over its own transcript,
/// for a client that offers the scheme; and such a client, of this crate, takes the same
/// of a scripted server and answers its request under the scheme.
#[test]
fn an_sm2_key_and_a_scripted_peer_under_the_suites_of_rfc_9846() {
    let own = Own::new(&sm2_pki().leaf);
    let credentials = [own.credential()];
    let config = ServerConfig::new(&credentials).unwrap();
    for (suite, group) in STANDARD {
        let group = group.named_group();
        let hello = Hello {
            suites: vec![suite],
            groups: Some(vec![group]),
            shares: Some(vec![group]),
            ..hello_with_the_scheme()
        };
        assert_eq!(settled(&config, &hello), (suite, group, SM2SIG));
    }
    any_trusting(|verifier, _| {
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_credential(own.credential()).unwrap();
        for (suite, group) in STANDARD {
            let groups = [group];
            let config = config.with_groups(&groups, &groups).unwrap();
            // Asked under the default schemes, which have an SM2 key's last.
            let flight = Flight {
                request_certificate: true,
                request_schemes: &DEFAULT_SIGNATURE_SCHEMES,
                ..sm_flight()
            };
            let mut buffers = Buffers::new();
            let mut client = connect(&config, &mut buffers);
            let server = establish_in(&mut client, suite, group, &sm2_pki().leaf, flight);
            assert_eq!((client.cipher_suite(), client.group()), (Some(suite), Some(group)));
            // The scripted server verified the CertificateVerify over its own transcript.
            let authenticated = server.client.as_ref().map(|(chain, scheme)| (&chain[..], *scheme));
            assert_eq!(authenticated, Some((&sm2_pki().leaf.chain[..], SM2SIG)));
            assert_eq!(client.own_signature_scheme(), Some(SM2SIG));
        }
    });
}

/// A peer that did not offer `sm2sig_sm3` is not sent it. A server with an SM2 credential
/// alone has no scheme in common with such a client and ends the handshake with
/// `handshake_failure` (RFC 9846 Section 4.2.1), and one with another credential beside it
/// answers with that; a client with an SM2 credential that is asked under other schemes
/// sends no certificate.
#[test]
fn a_peer_that_did_not_offer_the_scheme_is_not_sent_it() {
    let own = Own::new(&sm2_pki().leaf);
    let held = Held::new(&pki().p256);
    let alone = [own.credential()];
    let config = ServerConfig::new(&alone).unwrap();
    let error = refused_by_server(&config, &Hello::default());
    assert_eq!(error, TLSError::HandshakeFailure("no signature scheme in common"));
    assert_eq!(error.alert(), Some(AlertDescription::HandshakeFailure));

    let both = [own.credential(), held.credential()];
    let config = ServerConfig::new(&both).unwrap();
    assert_eq!(settled(&config, &Hello::default()).2, P256_SHA256);
    assert_eq!(settled(&config, &hello_with_the_scheme()).2, SM2SIG);

    any_trusting(|verifier, _| {
        let config =
            ClientConfig::new(HOST, verifier).unwrap().with_credential(own.credential()).unwrap();
        let flight = Flight { request_certificate: true, ..Flight::new(P256_SHA256) };
        assert_eq!(flight.request_schemes, [P256_SHA256]);
        let mut buffers = Buffers::new();
        let mut client = connect(&config, &mut buffers);
        let server = establish_in(&mut client, AES128, X25519, &pki().p256, flight);
        assert!(server.requested && server.client.is_none());
        assert_eq!(client.own_signature_scheme(), None);
    });
}

/// What a client that is not of the profile refuses of a server's CertificateVerify: one
/// under `sm2sig_sm3` and the identifier certificates are signed under, not Section
/// 3.2.1's, with `decrypt_error` (RFC 9846 Section 4.5.2: "If the verification fails, the
/// receiver MUST terminate the handshake with a "decrypt_error" alert"); `sm2sig_sm3`
/// from a key that is not an SM2 key and an ECDSA scheme from one that is, which are not
/// "compatible with the key in the sender's end-entity certificate", with
/// `illegal_parameter`; and `sm2sig_sm3` where it was not offered, with the same.
#[test]
fn a_client_refuses_a_certificate_verify_that_is_not_the_sm2_keys_under_tls_13s_identifier() {
    let sm2 = sm2_pki();
    let not_the_keys = TLSError::IllegalParameter("the scheme is not the certificate key's");
    any_trusting(|verifier, _| {
        let config = ClientConfig::new(HOST, verifier).unwrap();
        let refused = |config: &ClientConfig<'_>, credential, flight| {
            refused_by_client_in(config, AES128, X25519, credential, flight)
        };
        let error = refused(&config, &sm2.leaf_signing_as_certificates_are, sm_flight());
        assert_eq!(error, TLSError::SignatureMismatch);
        assert_eq!(error.alert(), Some(AlertDescription::DecryptError));
        // An ECDSA signature labelled `sm2sig_sm3`, and an SM2 one labelled ECDSA's.
        for (credential, scheme) in [
            (&pki().p256, SM2SIG),
            (&sm2.p256, SM2SIG),
            (&sm2.leaf, P256_SHA256),
            (&sm2.under_p256, P256_SHA256),
        ] {
            let error = refused(&config, credential, Flight::new(scheme));
            assert_eq!(error, not_the_keys);
            assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));
        }

        let without = DEFAULT_SIGNATURE_SCHEMES.split_last().unwrap().1;
        let config = config.with_signature_schemes(without).unwrap();
        let error = refused(&config, &sm2.leaf, sm_flight());
        assert_eq!(error, TLSError::IllegalParameter("a signature scheme that was not offered"));
    });
}

/// What a server that is not of the profile refuses of a client's CertificateVerify, in
/// the handshake and after it: as a client does of a server's.
#[test]
fn a_server_refuses_a_certificate_verify_that_is_not_the_sm2_keys_under_tls_13s_identifier() {
    let sm2 = sm2_pki();
    let not_the_keys = TLSError::IllegalParameter("the scheme is not the certificate key's");
    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let hello = hello_with_the_scheme();
    any_trusting(|_, clients| {
        let plain = ServerConfig::new(&credentials).unwrap();
        let in_handshake = plain.with_client_certificate_required(clients).unwrap();
        let on_request = plain.with_client_certificate_on_request(clients).unwrap();
        type Authenticate<'a> =
            &'a dyn Fn(&TestCredential, SignatureScheme) -> Result<Option<Vec<u8>>, TLSError>;
        let ways: [Authenticate<'_>; 2] = [
            &|credential, scheme| authenticate(&in_handshake, &hello, credential, scheme),
            &|credential, scheme| authenticate_later(&on_request, &hello, credential, scheme),
        ];
        for authenticate in ways {
            assert_eq!(authenticate(&sm2.leaf, SM2SIG), Ok(Some(sm2.leaf.chain[0].clone())));
            let error = authenticate(&sm2.leaf_signing_as_certificates_are, SM2SIG).unwrap_err();
            assert_eq!(error, TLSError::SignatureMismatch);
            assert_eq!(error.alert(), Some(AlertDescription::DecryptError));
            for (credential, scheme) in [
                (&pki().p256, SM2SIG),
                (&sm2.p256, SM2SIG),
                (&sm2.leaf, P256_SHA256),
                (&sm2.under_p256, P256_SHA256),
            ] {
                let error = authenticate(credential, scheme).unwrap_err();
                assert_eq!(error, not_the_keys);
                assert_eq!(error.alert(), Some(AlertDescription::IllegalParameter));
            }
        }
    });
}

/// A credential's handle that signs under the identifier of certificates is taken by a
/// configuration that is not of the profile as by one that is, and its CertificateVerify
/// is refused by the peer with `decrypt_error`.
#[test]
fn a_handle_of_the_default_identifier_is_refused_by_the_peer_outside_the_profile() {
    let leaf = &sm2_pki().leaf;
    let chain = leaf.chain.concat();
    let default = SM2PrivateKeyHandle::new(key_of(leaf));
    let credentials = [Credential::new(&default, &chain)];
    let server_config = ServerConfig::new(&credentials).unwrap();
    any_trusting(|verifier, _| {
        let client_config = ClientConfig::new(HOST, verifier).unwrap();
        with_pair(&client_config, &server_config, None, |client, server| {
            let seen = run(client, server);
            assert_eq!(seen[0].error, Some(TLSError::SignatureMismatch));
            let alert = AlertDescription::DecryptError;
            assert_eq!(seen[1].error, Some(TLSError::AlertReceived(alert)));
        });
    });
}

/*** Resumption ***/

/// A session of the profile is of SM3: it is resumed under either suite of the profile,
/// and a configuration that is not of the profile does not offer it.
#[test]
fn a_session_of_the_profile_is_resumed_under_either_of_its_suites() {
    let (protector, clock) = (ticket_protector(), Clock::at(1_700_000_000_000));
    trusting(|verifier, _| {
        let own = Own::new(&sm2_pki().leaf);
        let credentials = [own.credential()];
        let server_config =
            ServerConfig::shangmi(&credentials).unwrap().with_tickets(&protector, &clock);
        let client_config = |suite: &'static [CipherSuite]| {
            let config = ClientConfig::shangmi(HOST, verifier).unwrap().with_resumption(&clock);
            config.with_cipher_suites(suite).unwrap()
        };
        let session = with_pair(&client_config(&[GCM]), &server_config, None, |client, server| {
            assert_established(&run(client, server));
            assert!(!client.is_resumed() && !server.is_resumed());
            let mut out = vec![0u8; MAX_SESSION_LEN];
            let len = client.session_out(&mut out).unwrap();
            assert!(len > 0, "no ticket came");
            out.truncate(len);
            out
        });
        for suite in [&[GCM][..], &[CCM][..]] {
            let config = client_config(suite);
            with_pair(&config, &server_config, Some(&session), |client, server| {
                assert_established(&run(client, server));
                assert!(client.is_resumed() && server.is_resumed());
                assert_eq!(server.cipher_suite(), Some(suite[0]));
                assert_eq!(client.security_strength(), SecurityStrength::_128bit);
                assert_eq!(server.security_strength(), SecurityStrength::_128bit);
                assert_eq!((client.send(b"ping"), server.send(b"pong!")), (Ok(4), Ok(5)));
                let seen = run(client, server);
                assert_eq!((&seen[1].data[..], &seen[0].data[..]), (&b"ping"[..], &b"pong!"[..]));
            });
        }

        // A configuration without a suite over SM3 leaves the session out of its hello,
        // and a server that would open the ticket is not shown it.
        server_common::trusting(|verifier| {
            let held = Held::new(&pki().p256);
            let credentials = [held.credential()];
            let server_config =
                ServerConfig::new(&credentials).unwrap().with_tickets(&protector, &clock);
            let config = ClientConfig::new(HOST, verifier).unwrap().with_resumption(&clock);
            with_pair(&config, &server_config, Some(&session), |client, server| {
                let seen = run(client, server);
                assert_established(&seen);
                assert!(!client.is_resumed() && !server.is_resumed());
                let (hello, _) = client_common::split_record(&seen[0].wire);
                let (_, hello) = record::read_plaintext(hello).unwrap();
                let hello = ClientHello::decode(&hello[handshake::HEADER_LEN..]).unwrap();
                assert!(hello.extensions.types().all(|kind| kind != ExtensionType::PRE_SHARED_KEY));
            });
        });
    });
}

/// The pre-shared key of a ticket of the profile is SM3's: a scripted client resumes with
/// a binder under SM3, one under SHA-256 with the same key is refused with
/// `decrypt_error`, and a server that is not of the profile, shown the ticket with its
/// right binder beside suites of its own, does not resume it (RFC 9846 Section 4.3.11:
/// "the server MUST ensure that it selects a compatible PSK (if any) and cipher suite").
#[test]
fn a_ticket_of_the_profile_is_bound_under_sm3() {
    let (protector, clock) = (ticket_protector(), Clock::at(1_700_000_000_000));
    let modes = (ExtensionType::PSK_KEY_EXCHANGE_MODES, vec![1, 1]);
    let own = Own::new(&sm2_pki().leaf);
    let credentials = [own.credential()];
    let config = ServerConfig::shangmi(&credentials).unwrap().with_tickets(&protector, &clock);

    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
    let mut client = Client::new(&Hello { extra: vec![modes], ..sm_hello() });
    let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
    let (_, rest) = client.read_server_hello(&taken.written);
    client.read_flight(rest);
    let taken = server_common::give(&mut server, &client.finished()).unwrap();
    let tickets = client.read_tickets(&taken.written);
    assert_eq!(tickets.len(), 2);
    assert_eq!((tickets[0].psk.len(), tickets[0].strength), (32, SecurityStrength::_128bit));

    let offer = |ticket: usize, sm3| {
        let ticket = &tickets[ticket];
        Some(Offer { sm3, strength: ticket.strength, ..Offer::new(&ticket.ticket, &ticket.psk) })
    };
    for suite in shangmi::CIPHER_SUITES {
        let mut buffers = Buffers::new();
        let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
        let hello = Hello { suites: vec![suite], session: offer(0, true), ..sm_hello() };
        let mut client = Client::new(&hello);
        let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
        let (answer, rest) = client.read_server_hello(&taken.written);
        assert!(client.resumed && answer.suite == suite);
        // EncryptedExtensions and a Finished under the key of the ticket.
        client.read_flight(rest);
        let taken = server_common::give(&mut server, &client.finished()).unwrap();
        assert_eq!(taken.statuses.first(), Some(&Status::Established));
        assert!(server.is_resumed());
    }

    let hello = Hello { session: offer(1, false), ..sm_hello() };
    let error = refused_by_server(&config, &hello);
    assert_eq!(error.alert(), Some(AlertDescription::DecryptError));

    let held = Held::new(&pki().p256);
    let credentials = [held.credential()];
    let config = ServerConfig::new(&credentials).unwrap().with_tickets(&protector, &clock);
    let mixed = Hello { suites: vec![AES128, GCM], session: offer(1, true), ..Hello::default() };
    let mut buffers = Buffers::new();
    let mut server = ServerConnection::new(&config, buffers.lend()).unwrap();
    let mut client = Client::new(&mixed);
    let taken = server_common::give(&mut server, &client.hello_record()).unwrap();
    let (answer, rest) = client.read_server_hello(&taken.written);
    assert!(!client.resumed && answer.suite == AES128);
    // A Certificate and a CertificateVerify: a full handshake.
    assert_eq!(client.read_flight(rest).scheme, P256_SHA256);
    let taken = server_common::give(&mut server, &client.finished()).unwrap();
    assert_eq!(taken.statuses.first(), Some(&Status::Established));
    assert!(!server.is_resumed());
}

/// Against bc-java's BCJSSE, when `BC_JAVA_CLASSPATH` is set. BCJSSE has the profile where
/// it is asked for: `jdk.tls.namedGroups` and the two `SignatureSchemes` properties name
/// curveSM2 and sm2sig_sm3, and the one suite is enabled on the socket.
mod bc_java {
    use super::*;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const TIMEOUT: Duration = Duration::from_secs(20);

    /// How many "from rust" and "from java" a line is: three records of it each way.
    const LINES: usize = 5000;

    fn line(of: &str) -> Vec<u8> {
        (of.repeat(LINES) + "\n").into_bytes()
    }

    /// A directory of one test of this run, for the key and certificates the other end reads: under
    /// the target directory, for its owner alone, and removed when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(of: &str) -> Self {
            let name = format!("tls-bc-java-shangmi-{of}-{}", std::process::id());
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
        /// `TlsInterop.java` as a server or a client under `suite`, with the groups and
        /// signature schemes of `has` and the tests' SM2 credential, which a client shows
        /// when `auth`.
        fn new(
            scratch: &Scratch,
            mode: &str,
            port: u16,
            auth: bool,
            suite: &str,
            has: (&str, &str),
        ) -> Self {
            let classpath = std::env::var("BC_JAVA_CLASSPATH").unwrap();
            let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/TlsInterop.java");
            let leaf = &sm2_pki().leaf;
            let mut key_info = vec![0u8; 4096];
            let info = key_of(leaf).to_private_key_info(&mut key_info).unwrap();
            let mut encoded = vec![0u8; info.encoded_len().unwrap()];
            info.encode_out(&mut encoded).unwrap();
            let mut command = Command::new("java");
            command
                .args(["-cp", &classpath, source, mode, &port.to_string()])
                .arg(scratch.file("roots.der", &sm2_pki().root));
            if mode == "server" || auth {
                command
                    .arg(scratch.file(&format!("{mode}.p8"), &encoded))
                    .arg(scratch.file(&format!("{mode}.chain"), &leaf.chain.concat()));
            } else {
                command.args(["-", "-"]);
            }
            let child = command
                .args([if auth { "auth" } else { "noauth" }, has.0, has.1, suite])
                .arg(LINES.to_string())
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

    /// The other end's account: the suite, an EC key in each certificate it saw, and the
    /// line it read.
    fn assert_said(said: &str, suite: &str, client_authenticated: bool, java_is_server: bool) {
        let (peer, local) = match (java_is_server, client_authenticated) {
            (_, true) => ("EC", "EC"),
            (true, false) => ("-", "EC"),
            (false, false) => ("EC", "-"),
        };
        assert_eq!(
            said,
            format!("OK suite={suite} peer={peer} local={local} line=from rust*{LINES}")
        );
    }

    /// The groups and signature schemes BCJSSE is given for a suite, and the group this
    /// crate has for it: curveSM2 and `sm2sig_sm3` alone for a suite of the profile, and
    /// for another x25519, with `sm2sig_sm3` after other schemes. BCJSSE has `sm2sig_sm3`
    /// only where curveSM2 is among its groups, so it is named second there, and is not
    /// the group of the connection.
    fn group_of(suite: CipherSuite) -> ((&'static str, &'static str), SupportedGroup) {
        if shangmi::CIPHER_SUITES.contains(&suite) {
            (("curveSM2", "sm2sig_sm3"), CURVE)
        } else {
            (("x25519,curveSM2", "ecdsa_secp256r1_sha256,ed25519,sm2sig_sm3"), X25519)
        }
    }

    /// Runs `test` with verifiers of the profile for a suite of it, and with verifiers
    /// that are not of it for another.
    fn trusting_for<T>(
        suite: CipherSuite,
        test: impl FnOnce(&PKIXServerVerifier<'_>, &PKIXClientVerifier<'_>) -> T,
    ) -> T {
        if shangmi::CIPHER_SUITES.contains(&suite) { trusting(test) } else { any_trusting(test) }
    }

    /// This crate's client to a BCJSSE server: of the profile for a suite of it, and
    /// otherwise one that is not, with the default schemes.
    fn to_java(scratch: &Scratch, suite: (&str, CipherSuite), auth: bool) {
        let (has, group) = group_of(suite.1);
        let mut java = Java::new(scratch, "server", 0, auth, suite.0, has);
        let mut stdout = BufReader::new(java.0.as_mut().unwrap().stdout.take().unwrap());
        let mut ready = String::new();
        stdout.read_line(&mut ready).unwrap();
        let port: u16 = ready.trim().strip_prefix("READY ").expect("a port").parse().unwrap();
        trusting_for(suite.1, |servers, _| {
            let (own, only) = (Own::new(&sm2_pki().leaf), [suite.1]);
            let config = if group == CURVE {
                ClientConfig::shangmi(HOST, servers).unwrap()
            } else {
                ClientConfig::new(HOST, servers).unwrap()
            };
            let config = config.with_credential(own.credential()).unwrap();
            let config = config.with_cipher_suites(&only).unwrap();
            let mut buffers = Buffers::new();
            let mut rng = rng();
            let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng).unwrap();
            let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let (mut io, mut data) = ([0u8; 4096], Vec::new());
            // The line goes as the buffer takes it, with a key update asked for half way.
            let (mine, mut sent, mut sending, mut updated) = (line("from rust"), 0, false, false);
            let mut unread = Vec::new();
            loop {
                if sending && sent < mine.len() {
                    if !updated && sent >= mine.len() / 2 {
                        client.update_keys(KeyUpdate::Requested).unwrap();
                        updated = true;
                    }
                    sent += client.send(&mine[sent..]).unwrap();
                }
                while client.wants_write() {
                    let n = client.write_tls_out(&mut io);
                    socket.write_all(&io[..n]).unwrap();
                }
                if sending && sent < mine.len() {
                    continue;
                }
                match client.process(&mut rng).unwrap() {
                    Status::Established => sending = true,
                    Status::Data => {
                        let n = client.recv_out(&mut io);
                        data.extend_from_slice(&io[..n]);
                    }
                    Status::WantsRead if data.ends_with(b"\n") => break,
                    Status::WantsRead => {
                        if unread.is_empty() {
                            let n = socket.read(&mut io).unwrap();
                            assert_ne!(n, 0, "the server closed");
                            unread.extend_from_slice(&io[..n]);
                        }
                        let taken = client.read_tls(&unread);
                        unread.drain(..taken);
                    }
                    Status::PeerClosed => break,
                    _ => {}
                }
            }
            assert!(updated && data == line("from java"));
            assert_eq!((client.cipher_suite(), client.group()), (Some(suite.1), Some(group)));
            assert_eq!(client.own_signature_scheme(), auth.then_some(SM2SIG));
        });
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        assert_said(&java.said(&rest), suite.0, auth, true);
    }

    /// A BCJSSE client to this crate's server: of the profile for a suite of it, and
    /// otherwise one that is not.
    fn from_java(scratch: &Scratch, suite: (&str, CipherSuite), auth: bool) {
        let (has, group) = group_of(suite.1);
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let java = Java::new(scratch, "client", port, auth, suite.0, has);
        trusting_for(suite.1, |_, clients| {
            let own = Own::new(&sm2_pki().leaf);
            let credentials = [own.credential()];
            let mut config = if group == CURVE {
                ServerConfig::shangmi(&credentials).unwrap()
            } else {
                ServerConfig::new(&credentials).unwrap()
            };
            if auth {
                config = config.with_client_certificate_required(clients).unwrap();
            }
            let mut buffers = Buffers::new();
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
            let (mine, mut sent, mut updated) = (line("from rust"), 0, false);
            let mut unread = Vec::new();
            loop {
                let sending = data.ends_with(b"\n") && sent < mine.len();
                if sending {
                    if !updated && sent >= mine.len() / 2 {
                        connection.update_keys(KeyUpdate::Requested).unwrap();
                        updated = true;
                    }
                    sent += connection.send(&mine[sent..]).unwrap();
                }
                while connection.wants_write() {
                    let n = connection.write_tls_out(&mut io);
                    socket.write_all(&io[..n]).unwrap();
                }
                if sending && sent < mine.len() {
                    continue;
                }
                match connection.process(&mut rng).unwrap() {
                    Status::Data => {
                        let n = connection.recv_out(&mut io);
                        data.extend_from_slice(&io[..n]);
                    }
                    Status::WantsRead => {
                        if unread.is_empty() {
                            let n = socket.read(&mut io).unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            unread.extend_from_slice(&io[..n]);
                        }
                        let taken = connection.read_tls(&unread);
                        unread.drain(..taken);
                    }
                    Status::PeerClosed => break,
                    _ => {}
                }
            }
            assert!(updated && data == line("from java"));
            assert_eq!(
                (connection.cipher_suite(), connection.group()),
                (Some(suite.1), Some(group))
            );
            let leaf = auth.then_some(&sm2_pki().leaf.chain[0][..]);
            assert_eq!(connection.peer_end_entity(), leaf);
        });
        assert_said(&java.said(""), suite.0, auth, false);
    }

    /// Each suite, this crate as the client and as the server, with and without the
    /// client authenticating: bc-java's curveSM2 shares, its SM3 key schedule, its SM4-GCM
    /// and SM4-CCM records, three of them each way with a key update this end asks for
    /// between, and its sm2sig_sm3 CertificateVerify, a DER `SEQUENCE { r, s }` under
    /// Section 3.2.1's identifier, made here and verified there and the other way.
    #[test]
    fn each_suite_against_bc_java_in_both_directions() {
        if std::env::var("BC_JAVA_CLASSPATH").is_err() {
            eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
            return;
        }
        let scratch = Scratch::new("profile");
        for suite in [("TLS_SM4_GCM_SM3", GCM), ("TLS_SM4_CCM_SM3", CCM)] {
            for auth in [false, true] {
                to_java(&scratch, suite, auth);
                from_java(&scratch, suite, auth);
            }
        }
    }

    /// TLS_AES_128_GCM_SHA256 over x25519 with an SM2 certificate at each end that
    /// shows one, by configurations of this crate that are not of the profile and have
    /// their default schemes, bc-java having `sm2sig_sm3` after two others: bc-java's
    /// sm2sig_sm3 CertificateVerify under Section 3.2.1's identifier, made here and
    /// verified there and the other way.
    #[test]
    fn a_suite_of_rfc_9846_with_sm2_certificates_against_bc_java_in_both_directions() {
        if std::env::var("BC_JAVA_CLASSPATH").is_err() {
            eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
            return;
        }
        let scratch = Scratch::new("rfc9846");
        for auth in [false, true] {
            to_java(&scratch, ("TLS_AES_128_GCM_SHA256", AES128), auth);
            from_java(&scratch, ("TLS_AES_128_GCM_SHA256", AES128), auth);
        }
    }
}
