//! The server against RFC 8448 Section 6, "Client Authentication", as far as the trace
//! can be followed. The ServerHello is the trace's, and so are the CertificateRequest, the
//! Certificate and, the key here handing out the trace's signature, the CertificateVerify.
//! The EncryptedExtensions is not, the trace's having a `supported_groups` this server
//! does not send, so the trace's flight is put in its place in the transcript, and the
//! trace's client flight is then taken as it is: its Certificate, its CertificateVerify,
//! which is checked with the certificate's key, and its Finished.

use crate::connection::Endpoint;

use super::*;
use crate::client::tests::client_auth::{
    CLIENT_FLIGHT, CLIENT_FLIGHT_RECORD, CLIENT_HELLO, SERVER_FLIGHT, SERVER_HELLO_RECORD,
    messages, only_certificate, verify_pss,
};
use crate::hazmat::record::RecordOpener;
use crate::record::write_plaintext_out;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_pkix::x509::AlgorithmParameters;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::GCM;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// The trace's server key, which the trace does not give: it answers with the signature
/// the trace's server made.
struct TraceKey {
    signature: Vec<u8>,
}

impl PrivateKeyHandle for TraceKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier {
            algorithm: oid::ID_EC_PUBLIC_KEY,
            parameters: Some(AlgorithmParameters::OID(oid::SECP256R1)),
        }
    }

    fn max_signature_len(&self) -> usize {
        self.signature.len()
    }

    fn sign_out(
        &self,
        _message: &[u8],
        _algorithm: &AlgorithmIdentifier<'_>,
        _rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        signature[..self.signature.len()].copy_from_slice(&self.signature);
        Ok(self.signature.len())
    }
}

/// The schemes of the trace's CertificateRequest.
const REQUESTED: [SignatureScheme; 15] = [
    SignatureScheme(0x0403),
    SignatureScheme(0x0503),
    SignatureScheme(0x0603),
    SignatureScheme(0x0203),
    SignatureScheme(0x0804),
    SignatureScheme(0x0805),
    SignatureScheme(0x0806),
    SignatureScheme(0x0401),
    SignatureScheme(0x0501),
    SignatureScheme(0x0601),
    SignatureScheme(0x0201),
    SignatureScheme(0x0402),
    SignatureScheme(0x0502),
    SignatureScheme(0x0602),
    SignatureScheme(0x0202),
];

/// Trust in the trace's client certificate by pinning it: its key is RSA-1024, which
/// `PKIXClientVerifier` does not serve. The CertificateVerify is checked for real.
struct Pinned {
    certificate: Vec<u8>,
}

impl ClientCertificateVerifier for Pinned {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &REQUESTED
    }

    fn verify_certificates(&self, certificates: &CertificateMessage<'_>) -> Result<(), TLSError> {
        let mut entries = certificates.entries();
        let pinned = entries.next().is_some_and(|entry| entry.cert_data == self.certificate);
        if pinned && entries.next().is_none() { Ok(()) } else { Err(TLSError::UnknownCA) }
    }

    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        assert_eq!(scheme, SignatureScheme::RSA_PSS_RSAE_SHA256);
        verify_pss(end_entity, content, signature)
    }
}

#[test]
fn the_client_authentication_handshake_of_rfc_8448() {
    let trace_flight = h(SERVER_FLIGHT);
    let trace = messages(&trace_flight);
    let certificate = only_certificate(&trace[2]);
    let key = TraceKey {
        signature: CertificateVerify::decode(trace[3].body).unwrap().signature.to_vec(),
    };
    let credentials = [Credential::new(&key, &certificate)];
    let client_flight = h(CLIENT_FLIGHT);
    let client_certificate = only_certificate(&messages(&client_flight)[0]);
    let verifier = Pinned { certificate: client_certificate.clone() };
    // The trace's request lists the DSA code points and SHA-1 ones before others, which
    // a configuration refuses of a verifier: the verifier is put where the check would
    // have left it.
    let mut config = ServerConfig::new(&credentials).unwrap();
    assert!(config.with_client_certificate_required(&verifier).is_err());
    config.client_verifier = Some(super::super::ClientVerifier {
        verifier: &verifier,
        required: true,
        in_handshake: true,
    });
    let mut held = buffers();
    let mut server = ServerConnection::new(&config, lend(&mut held)).unwrap();

    // The trace's ClientHello, answered from an RNG that gives the trace's random and
    // x25519 key: the ServerHello is the trace's.
    let hello = h(CLIENT_HELLO);
    let mut input = vec![0u8; HEADER_LEN + hello.len()];
    write_plaintext_out(ContentType::Handshake, &hello, &mut input).unwrap();
    assert_eq!(server.read_tls(&input), input.len());
    let server_hello = h(SERVER_HELLO_RECORD);
    let mut seed = server_hello[HEADER_LEN + 6..][..32].to_vec();
    seed.extend(h(SERVER_X25519_KEY));
    let mut rng = FixedSeedRNG::new(seed);
    assert_eq!(server.process(&mut rng), Ok(Status::Progressed));
    let mut out = vec![0u8; 4096];
    let n = server.write_tls_out(&mut out);
    let (own_hello, flight) = out[..n].split_at(server_hello.len());
    assert_eq!(own_hello, server_hello);

    // The flight opens under the trace's key. After the EncryptedExtensions, the
    // CertificateRequest, the Certificate and the CertificateVerify are the trace's.
    let material = KeyMaterial::<16>::from_bytes_as_type(
        &h(SERVER_HANDSHAKE_KEY),
        KeyType::SymmetricCipherKey,
    )
    .unwrap();
    let iv: [u8; 12] = h(SERVER_HANDSHAKE_IV).try_into().unwrap();
    let mut opener =
        RecordOpener::new(AES128Key::<GCM>::from_key_material(&material).unwrap(), &iv);
    let mut flight = flight.to_vec();
    let (content_type, len) = opener.open_inplace(&mut flight).unwrap();
    assert_eq!(content_type, ContentType::Handshake);
    let own = messages(&flight[HEADER_LEN..][..len]);
    assert_eq!(own.len(), 5);
    for i in 1..4 {
        assert_eq!(own[i].encoded, trace[i].encoded, "message {i}");
    }

    // The trace's flight in the transcript, and the trace's client flight: one
    // certificate, a signature by its key over the transcript, and the Finished.
    assert_eq!(server.inner.driver.state, State::WaitCertificate);
    server.inner.driver.transcript = Transcript::new(Profile::Standard);
    server.inner.driver.transcript.update(&hello);
    server.inner.driver.transcript.update(&server_hello[HEADER_LEN..]);
    server.inner.driver.transcript.update(&trace_flight);
    assert!(server.peer_certificates().is_none());
    let input = h(CLIENT_FLIGHT_RECORD);
    assert_eq!(server.read_tls(&input), input.len());
    assert_eq!(server.process(&mut rng), Ok(Status::Established));
    let peer = server.peer_certificates().unwrap();
    assert_eq!(
        peer.entries().map(|entry| entry.cert_data).collect::<Vec<_>>(),
        [client_certificate]
    );
}

/// The server's x25519 private key.
const SERVER_X25519_KEY: &str = "7382a5ad1cdd2056ae18cc708bd007d98130dbe2cd4d9ead9b96952becbb0888";

/// The key the server writes its flight under.
const SERVER_HANDSHAKE_KEY: &str = "6cb6e60619d8c7355c5d4c4bc2be90d5";

/// Its IV.
const SERVER_HANDSHAKE_IV: &str = "64f239530c3b888fde85e0be";
