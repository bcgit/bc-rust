//! The server against RFC 8448 Section 5, "HelloRetryRequest", as far as the trace can be
//! followed: the HelloRetryRequest is the trace's without its cookie, which this server
//! does not send, and with the trace's put in its place in the transcript the ServerHello
//! is the trace's, octet for octet, and the handshake keys are the trace's. The flight is
//! not: the trace's server signs with a key and a salt that are not given.

use crate::connection::Endpoint;

use super::*;
use crate::client::tests::hello_retry::{
    CLIENT_HELLO, HELLO_RETRY_REQUEST_RECORD, SECOND_CLIENT_HELLO, SERVER_HELLO_RECORD, p256_seed,
};
use crate::handshake::transcript::SuiteHash;
use crate::hazmat::record::{RecordOpener, RecordSealer};
use crate::record::write_plaintext_out;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::GCM;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn key(hex_str: &str) -> AES128Key<GCM> {
    let material =
        KeyMaterial::<16>::from_bytes_as_type(&h(hex_str), KeyType::SymmetricCipherKey).unwrap();
    AES128Key::<GCM>::from_key_material(&material).unwrap()
}

fn record(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; HEADER_LEN + message.len()];
    write_plaintext_out(ContentType::Handshake, message, &mut out).unwrap();
    out
}

fn written(server: &mut ServerConnection<'_, '_>) -> Vec<u8> {
    let mut out = vec![0u8; 4096];
    let n = server.write_tls_out(&mut out);
    out.truncate(n);
    out
}

#[test]
fn the_hello_retry_request_and_the_handshake_keys_of_rfc_8448() {
    let credential = Unsigning { certificate: hex::decode(SERVER_CERTIFICATE).unwrap() };
    let credentials = [Credential::new(&credential, &credential.certificate)];
    let groups = [SupportedGroup::Secp256r1];
    let config = ServerConfig::new(&credentials).unwrap().with_groups(&groups).unwrap();
    let mut held = buffers();
    let mut server = ServerConnection::new(&config, lend(&mut held)).unwrap();

    // The first ClientHello has a share for x25519 alone.
    let first = h(CLIENT_HELLO);
    let input = record(&first);
    assert_eq!(server.read_tls(&input), input.len());
    let mut rng = FixedSeedRNG::new([0u8; 64]);
    assert_eq!(server.process(&mut rng), Ok(Status::Progressed));
    // The trace's HelloRetryRequest with its cookie, an extension of 4 and 116 octets
    // after the key_share, taken out.
    let trace = h(HELLO_RETRY_REQUEST_RECORD);
    let cookie = trace.windows(4).position(|at| at == [0, 0x2c, 0, 0x74]).unwrap();
    let mut expected = trace.clone();
    expected.drain(cookie..cookie + 120);
    expected[4] -= 120;
    expected[8] -= 120;
    let extensions_len = HEADER_LEN + 4 + 2 + 32 + 1 + 2 + 1 + 1;
    expected[extensions_len] -= 120;
    assert_eq!(written(&mut server), expected);

    // The trace's HelloRetryRequest in the transcript, and its second ClientHello as the
    // one that repeats the first: it has the cookie the trace's server sent.
    let second = h(SECOND_CLIENT_HELLO);
    let driver = &mut server.inner.driver;
    driver.transcript = Transcript::new(Profile::Standard);
    driver.transcript.update(&first);
    driver.transcript.hello_retry(SuiteHash::SHA256);
    driver.transcript.update(&trace[HEADER_LEN..]);
    let body = &second[handshake::HEADER_LEN..];
    driver.retry.as_mut().unwrap().repeated =
        repeated_digest(body, &ClientHello::decode(body).unwrap());

    let server_hello = h(SERVER_HELLO_RECORD);
    let mut seed = server_hello[HEADER_LEN + 6..][..32].to_vec();
    seed.extend(p256_seed(SERVER_P256_KEY));
    let mut rng = FixedSeedRNG::new(seed);
    let input = record(&second);
    assert_eq!(server.read_tls(&input), input.len());
    assert_eq!(server.process(&mut rng), Ok(Status::Progressed));
    assert_eq!(server.cipher_suite(), Some(CipherSuite::TLS_AES_128_GCM_SHA256));
    assert_eq!(server.group(), Some(SupportedGroup::Secp256r1));
    let out = written(&mut server);
    let (hello, flight) = out.split_at(server_hello.len());
    assert_eq!(hello, server_hello);

    // The flight opens under the trace's key: EncryptedExtensions, answering the trace's
    // record size limit of 0x4001.
    let iv: [u8; 12] = h(SERVER_HANDSHAKE_IV).try_into().unwrap();
    let mut opener = RecordOpener::new(key(SERVER_HANDSHAKE_KEY), &iv);
    let mut flight = flight.to_vec();
    let (content_type, len) = opener.open_inplace(&mut flight).unwrap();
    assert_eq!(content_type, ContentType::Handshake);
    assert_eq!(flight[5..][..len][..14], [8, 0, 0, 8, 0, 6, 0, 0x1c, 0, 2, 0x40, 0x01, 11, 0]);

    // A Finished that is not the handshake's, under the trace's client key: it opens, and
    // is refused for what it is.
    let iv: [u8; 12] = h(CLIENT_HANDSHAKE_IV).try_into().unwrap();
    let mut sealer = RecordSealer::new(key(CLIENT_HANDSHAKE_KEY), &iv);
    let mut finished = [0u8; 36];
    let mut writer = Writer::new(&mut finished);
    Finished::write(&mut writer, &[0; 32]).unwrap();
    let mut input = [0u8; 5 + 36 + 17];
    sealer.seal_out(ContentType::Handshake, &finished, 0, &mut input).unwrap();
    assert_eq!(server.read_tls(&input), input.len());
    assert_eq!(server.process(&mut rng), Err(TLSError::FinishedMismatch));
}

/// The server's P-256 private key.
const SERVER_P256_KEY: &str = "8c510601f9765bfb8ed693449a48989859b5cfa879cb9f5443c41c5ff10634ed";

/// The key the server writes its flight under.
const SERVER_HANDSHAKE_KEY: &str = "4646bfac1712c426cd78d8a24a8a6f6b";

/// Its IV.
const SERVER_HANDSHAKE_IV: &str = "c7d395c08d62f297d13768ea";

/// The key the client writes its Finished under.
const CLIENT_HANDSHAKE_KEY: &str = "2f1f918663d590e7421149a29d94b0b6";

/// Its IV.
const CLIENT_HANDSHAKE_IV: &str = "414d5485235e1a688793bd74";
