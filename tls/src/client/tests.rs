//! The client against RFC 8448 Section 3, "Simple 1-RTT Handshake": the server's records
//! are the trace's, and the client's Finished, application data and closure are produced
//! to the trace's octets.
//!
//! This is a unit test for the one thing the public interface does not allow. The trace's
//! ClientHello offers what this client never does (`renegotiation_info`,
//! `session_ticket`, `psk_key_exchange_modes`, finite-field groups, SHA-1 and DSA
//! signature schemes), so the client's own ClientHello is not the trace's, and every later
//! value depends on the transcript. The client is made as usual from an RNG that gives the
//! trace's random and x25519 key, and the trace's ClientHello is then put in place of its
//! own.

extern crate std;

pub(crate) mod client_auth;
pub(crate) mod hello_retry;

use crate::connection::Endpoint;

use super::*;
use crate::codepoint::NamedGroup;
use crate::handshake::messages::Certificate as CertificateMessage;
use crate::record::ContentType;
use crate::suite::AES_GCM_RECORD_LIMIT;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::rsa::{RSA1024, RSAPublicKey, RSASSA_PSS};
use bouncycastle_pkix::operator::{
    ContentVerifier, ContentVerifierProvider, KeyVerifierProvider, PKIXSignatureAlgorithm,
};
use bouncycastle_pkix::x509::Certificate as X509Certificate;
use std::vec;
use std::vec::Vec;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

type TracePSS = RSASSA_PSS<RSA1024, SHA256>;

/// Trust in the trace's server certificate by pinning it: it is self-signed, names no
/// host, and its key is RSA-1024, which `PKIXServerVerifier` does not serve. The
/// CertificateVerify is checked for real, with the 1024-bit verify-only key type.
struct Pinned {
    certificate: Vec<u8>,
}

impl ServerCertificateVerifier for Pinned {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &[SignatureScheme::RSA_PSS_RSAE_SHA256]
    }

    fn verify_certificates(
        &self,
        certificates: &CertificateMessage<'_>,
        server_name: &ServerName<'_>,
    ) -> Result<(), TLSError> {
        assert!(matches!(server_name, ServerName::DNS(name) if name.as_str() == "server"));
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
        assert_eq!(end_entity, self.certificate);
        assert_eq!(scheme, SignatureScheme::RSA_PSS_RSAE_SHA256);
        let certificate = X509Certificate::from_der(end_entity).unwrap();
        let key: RSAPublicKey<TracePSS> = certificate.public_key().unwrap();
        let provider = KeyVerifierProvider::<TracePSS, _, 128>::new(&key);
        let algorithm = <TracePSS as PKIXSignatureAlgorithm<128>>::algorithm_identifier();
        let mut verifier =
            provider.verifier(&algorithm, signature).map_err(|_| TLSError::SignatureMismatch)?;
        verifier.do_update(content);
        verifier.do_verify_final().map_err(|_| TLSError::SignatureMismatch)
    }
}

/// The trace's server certificate, out of its server flight's Certificate message.
fn trace_certificate() -> Vec<u8> {
    h(SERVER_CERTIFICATE)
}

struct Buffers {
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    handshake: Vec<u8>,
}

impl Buffers {
    fn new() -> Self {
        Buffers { incoming: vec![0; 4096], outgoing: vec![0; 2048], handshake: vec![0; 2048] }
    }

    fn lend(&mut self) -> ConnectionBuffers<'_> {
        ConnectionBuffers {
            incoming: &mut self.incoming,
            outgoing: &mut self.outgoing,
            handshake: &mut self.handshake,
        }
    }
}

fn written(client: &mut ClientConnection<'_, '_>) -> Vec<u8> {
    let mut out = vec![0u8; 4096];
    let n = client.write_tls_out(&mut out);
    out.truncate(n);
    out
}

fn give(client: &mut ClientConnection<'_, '_>, record: &str) {
    let record = h(record);
    assert_eq!(client.read_tls(&record), record.len());
}

/// The trace's client: its configuration as far as this crate has it (the name, x25519
/// first, a record size limit of 0x4001), its random and its key.
fn trace_client<'c, 'b>(
    config: &'c ClientConfig<'c>,
    buffers: &'b mut Buffers,
) -> ClientConnection<'c, 'b> {
    let trace_hello = h(CLIENT_HELLO);
    // The random is the 32 octets after the message header and legacy_version.
    let mut seed = trace_hello[6..38].to_vec();
    seed.extend_from_slice(&h(CLIENT_PRIVATE_KEY));
    let mut rng = FixedSeedRNG::new(seed);
    let mut client = ClientConnection::new(config, buffers.lend(), &mut rng).unwrap();

    // The client's own ClientHello has the trace's random and key share.
    let own = written(&mut client);
    let (content_type, own) = crate::record::read_plaintext(&own).unwrap();
    assert_eq!(content_type, ContentType::Handshake);
    let own = ClientHello::decode(&own[handshake::HEADER_LEN..]).unwrap();
    let trace = ClientHello::decode(&trace_hello[handshake::HEADER_LEN..]).unwrap();
    assert_eq!(own.random, trace.random);
    let share = |hello: &ClientHello<'_>| {
        hello
            .extensions
            .key_shares()
            .unwrap()
            .find(NamedGroup::X25519)
            .unwrap()
            .key_exchange
            .to_vec()
    };
    assert_eq!(share(&own), share(&trace));
    assert_eq!(own.extensions.host_name(), trace.extensions.host_name());
    assert_eq!(own.extensions.record_size_limit(), trace.extensions.record_size_limit());

    // The trace's ClientHello in place of the one that was made, as the message sent and
    // as the start of the transcript.
    client.inner.driver.transcript = Transcript::new(Profile::Standard);
    client.inner.driver.transcript.update(&trace_hello);
    client.inner.layer.queue_client_hello(&trace_hello).unwrap();
    assert_eq!(written(&mut client), h(CLIENT_HELLO_RECORD));
    client
}

fn trace_config(verifier: &Pinned) -> ClientConfig<'_> {
    ClientConfig::new("server", verifier)
        .unwrap()
        .with_groups(&[SupportedGroup::X25519], &[SupportedGroup::X25519])
        .unwrap()
        .with_compatibility_mode(false)
        .with_record_size_limit(Some(0x4001))
        .unwrap()
}

#[test]
fn the_simple_handshake_of_rfc_8448() {
    let verifier = Pinned { certificate: trace_certificate() };
    let config = trace_config(&verifier);
    let mut buffers = Buffers { incoming: vec![0; 0x4001 + 21], ..Buffers::new() };
    let mut client = trace_client(&config, &mut buffers);

    assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Ok(Status::WantsRead));
    give(&mut client, SERVER_HELLO_RECORD);
    assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Ok(Status::Progressed));
    assert_eq!(client.cipher_suite(), Some(CipherSuite::TLS_AES_128_GCM_SHA256));
    assert_eq!(client.group(), Some(SupportedGroup::X25519));
    assert!(client.is_handshaking());
    assert!(!client.wants_write());

    // EncryptedExtensions, Certificate, CertificateVerify and Finished, in one record.
    give(&mut client, SERVER_FLIGHT_RECORD);
    assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Ok(Status::Established));
    assert!(!client.is_handshaking());
    assert_eq!(client.security_strength(), SecurityStrength::_128bit);
    assert_eq!(written(&mut client), h(CLIENT_FINISHED_RECORD));
    // A configuration without resumption keeps no resumption secret to make a ticket's
    // key from.
    let keys = client.inner.layer.keys.as_ref().unwrap().protection_ref();
    assert!(keys.ticket_psk(&[0, 0]).is_err());
    // What the trace's exporter secret gives, computed apart from this crate.
    let mut exported = KeyMaterial::<64>::default();
    let len = client.export_keying_material_out(b"EXPORTER-test", b"a context", 40, &mut exported);
    assert_eq!(len, Ok(40));
    assert_eq!(exported.ref_to_bytes(), h(EXPORTED));
    assert_eq!(exported.key_type(), KeyType::CryptographicRandom);
    assert_eq!(exported.security_strength(), SecurityStrength::_128bit);
    let mut binding = [0xA5u8; 32];
    assert_eq!(client.tls_exporter_channel_binding_out(&mut binding), Ok(32));
    assert_eq!(binding[..], h(CHANNEL_BINDING));

    // The NewSessionTicket, under the server's application traffic secret.
    give(&mut client, SERVER_TICKET_RECORD);
    assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Ok(Status::Progressed));
    assert!(!client.wants_write());

    let data = h(APPLICATION_DATA);
    assert_eq!(client.send(&data), Ok(data.len()));
    assert_eq!(written(&mut client), h(CLIENT_DATA_RECORD));

    give(&mut client, SERVER_DATA_RECORD);
    assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Ok(Status::Data));
    let mut received = [0u8; 64];
    let n = client.recv_out(&mut received);
    assert_eq!(&received[..n], data);
    assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Ok(Status::WantsRead));

    client.close().unwrap();
    assert_eq!(written(&mut client), h(CLIENT_ALERT_RECORD));
    assert_eq!(client.send(&data), Err(TLSError::Closed));
    // The exporter secret went with the closing, and not only the way to it.
    let keys = client.inner.layer.keys.as_ref().unwrap().protection_ref();
    assert!(keys.export_key_out(b"EXPORTER-test", b"a context", 40, &mut exported).is_err());
    give(&mut client, SERVER_ALERT_RECORD);
    assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Ok(Status::PeerClosed));
}

/// The client's keys and the count of the KeyUpdates it has sent, for the tests of the
/// server that run a client of this crate against it.
pub(crate) fn keys_and_key_updates_sent<'a>(
    client: &'a mut ClientConnection<'_, '_>,
) -> (&'a mut Keys, &'a mut u64) {
    (client.inner.layer.keys.as_mut().unwrap(), &mut client.inner.key_updates_sent)
}

#[test]
fn the_write_key_is_updated_when_it_has_protected_its_limit_of_records() {
    let verifier = Pinned { certificate: trace_certificate() };
    let config = trace_config(&verifier);
    let mut buffers = Buffers { incoming: vec![0; 0x4001 + 21], ..Buffers::new() };
    let mut client = trace_client(&config, &mut buffers);
    give(&mut client, SERVER_HELLO_RECORD);
    client.process(&mut FixedSeedRNG::new(&[0u8; 64])).unwrap();
    give(&mut client, SERVER_FLIGHT_RECORD);
    assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Ok(Status::Established));
    written(&mut client);

    // One record under the application key, as the trace has it, is made the limit.
    match client.inner.layer.keys.as_mut().unwrap() {
        Keys::AES128GCM(keys) => {
            assert_eq!(keys.record_limit, AES_GCM_RECORD_LIMIT);
            keys.record_limit = 1;
        }
        _ => panic!("the trace's suite is TLS_AES_128_GCM_SHA256"),
    }
    let data = h(APPLICATION_DATA);
    assert_eq!(client.send(&data), Ok(data.len()));
    assert_eq!(written(&mut client), h(CLIENT_DATA_RECORD));
    // The next is preceded by a KeyUpdate under the old key, and is under the new one.
    assert_eq!(client.send(&data), Ok(data.len()));
    let out = written(&mut client);
    let key_update_len = HEADER_LEN + 5 + 1 + TAG_LEN;
    assert_eq!(out.len(), key_update_len + h(CLIENT_DATA_RECORD).len());
    assert_ne!(out[key_update_len..], h(CLIENT_DATA_RECORD));
}

#[test]
fn the_keys_are_dropped_when_the_handshake_fails_or_is_cancelled() {
    let verifier = Pinned { certificate: trace_certificate() };
    let config = trace_config(&verifier);
    let after_the_server_hello = |buffers: &mut Buffers, end: fn(&mut ClientConnection<'_, '_>)| {
        let mut client = trace_client(&config, buffers);
        give(&mut client, SERVER_HELLO_RECORD);
        client.process(&mut FixedSeedRNG::new(&[0u8; 64])).unwrap();
        assert!(client.inner.layer.keys.is_some());
        end(&mut client);
        assert!(client.inner.layer.keys.is_none());
        assert!(client.inner.driver.shares.iter().all(Option::is_none));
    };
    let mut buffers = Buffers { incoming: vec![0; 0x4001 + 21], ..Buffers::new() };
    after_the_server_hello(&mut buffers, |client| {
        give(client, "17030300110000000000000000000000000000000000");
        assert_eq!(client.process(&mut FixedSeedRNG::new(&[0u8; 64])), Err(TLSError::BadRecordMAC));
    });
    after_the_server_hello(&mut buffers, |client| client.close().unwrap());
    after_the_server_hello(&mut buffers, |client| {
        assert_eq!(client.end_of_input(), Err(TLSError::Truncated));
    });
    // Before the ServerHello it is the key shares that are held.
    for end in [(|client| client.close().unwrap()) as fn(&mut ClientConnection<'_, '_>), |client| {
        assert_eq!(client.end_of_input(), Err(TLSError::Truncated))
    }] {
        let mut client = trace_client(&config, &mut buffers);
        assert!(client.inner.driver.shares.iter().any(Option::is_some));
        end(&mut client);
        assert!(client.inner.driver.shares.iter().all(Option::is_none));
    }
}

/// "{client} create an ephemeral x25519 key pair": the private key.
/// `TLS-Exporter("EXPORTER-test", "a context", 40)` from the trace's exporter
/// secret, by Python's `hmac` and `hashlib`.
const EXPORTED: &str = concat!(
    "dccbf4eb299017d77972d627716b2f39365451545024052d3285720577ad2570",
    "7c23be671117e811",
);

/// The `tls-exporter` channel binding of RFC 9266, `TLS-Exporter("EXPORTER-Channel-Binding",
/// "", 32)`, from the trace's "tls13 exp master" secret by Python's `hmac` and `hashlib`, in
/// a script that also gives `EXPORTED`.
const CHANNEL_BINDING: &str = "e3b0946bf2f4668144f22872e0afd51dc9608638c6f9b2584b98c6cd3a4affad";

const CLIENT_PRIVATE_KEY: &str = "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005";

/// "{client} send handshake record": the payload, the ClientHello.
const CLIENT_HELLO: &str = concat!(
    "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef",
    "6283024dece7000006130113031302010000910000000b000900000673657276",
    "6572ff01000100000a00140012001d0017001800190100010101020103010400",
    "230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e",
    "51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603",
    "020308040805080604010501060102010402050206020202002d00020101001c",
    "00024001",
);

/// The same step's complete record.
const CLIENT_HELLO_RECORD: &str = concat!(
    "16030100c4010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d99",
    "12ec18a2ef6283024dece7000006130113031302010000910000000b00090000",
    "06736572766572ff01000100000a00140012001d001700180019010001010102",
    "0103010400230000003300260024001d002099381de560e4bd43d23d8e435a7d",
    "bafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e04",
    "0305030603020308040805080604010501060102010402050206020202002d00",
    "020101001c00024001",
);

/// "{server} send handshake record": the complete record of the ServerHello.
const SERVER_HELLO_RECORD: &str = concat!(
    "160303005a020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb",
    "1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095",
    "fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304",
);

/// "{server} send handshake record": the complete record of EncryptedExtensions, Certificate, CertificateVerify and Finished.
const SERVER_FLIGHT_RECORD: &str = concat!(
    "17030302a2d1ff334a56f5bff6594a07cc87b580233f500f45e489e7f33af35e",
    "df7869fcf40aa40aa2b8ea73f848a7ca07612ef9f945cb960b4068905123ea78",
    "b111b429ba9191cd05d2a389280f526134aadc7fc78c4b729df828b5ecf7b13b",
    "d9aefb0e57f271585b8ea9bb355c7c79020716cfb9b1183ef3ab20e37d57a6b9",
    "d7477609aee6e122a4cf51427325250c7d0e509289444c9b3a648f1d71035d2e",
    "d65b0e3cdd0cbae8bf2d0b227812cbb360987255cc744110c453baa4fcd61092",
    "8d809810e4b7ed1a8fd991f06aa6248204797e36a6a73b70a2559c09ead68694",
    "5ba246ab66e5edd8044b4c6de3fcf2a89441ac66272fd8fb330ef8190579b368",
    "4596c960bd596eea520a56a8d650f563aad27409960dca63d3e688611ea5e22f",
    "4415cf9538d51a200c27034272968a264ed6540c84838d89f72c24461aad6d26",
    "f59ecaba9acbbb317b66d902f4f292a36ac1b639c637ce343117b65962224531",
    "7b49eeda0c6258f100d7d961ffb138647e92ea330faeea6dfa31c7a84dc3bd7e",
    "1b7a6c7178af36879018e3f252107f243d243dc7339d5684c8b0378bf30244da",
    "8c87c843f5e56eb4c5e8280a2b48052cf93b16499a66db7cca71e4599426f7d4",
    "61e66f99882bd89fc50800becca62d6c74116dbd2972fda1fa80f85df881edbe",
    "5a37668936b335583b599186dc5c6918a396fa48a181d6b6fa4f9d62d513afbb",
    "992f2b992f67f8afe67f76913fa388cb5630c8ca01e0c65d11c66a1e2ac4c859",
    "77b7c7a6999bbf10dc35ae69f5515614636c0b9b68c19ed2e31c0b3b66763038",
    "ebba42f3b38edc0399f3a9f23faa63978c317fc9fa66a73f60f0504de93b5b84",
    "5e275592c12335ee340bbc4fddd502784016e4b3be7ef04dda49f4b440a30cb5",
    "d2af939828fd4ae3794e44f94df5a631ede42c1719bfdabf0253fe5175be898e",
    "750edc53370d2b",
);

/// "{client} send handshake record": the complete record of the Finished.
const CLIENT_FINISHED_RECORD: &str = concat!(
    "170303003575ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc",
    "44d87f38f80338ac98fc46deb384bd1caeacab6867d726c40546",
);

/// "{server} send handshake record": the complete record of the NewSessionTicket.
const SERVER_TICKET_RECORD: &str = concat!(
    "17030300de3a6b8f90414a97d6959c3487680de5134a2b240e6cffac116e95d4",
    "1d6af8f6b580dcf3d11d63c758db289a015940252f55713e061dc13e078891a3",
    "8efbcf5753ad8ef170ad3c7353d16d9da773b9ca7f2b9fa1b6c0d4a3d03f75e0",
    "9c30ba1e62972ac46f75f7b981be63439b2999ce13064615139891d5e4c5b406",
    "f16e3fc181a77ca475840025db2f0a77f81b5ab05b94c01346755f69232c8651",
    "9d86cbeeac87aac347d143f9605d64f650db4d023e70e952ca49fe5137121c74",
    "bc2697687e248746d6df353005f3bce18696129c8153556b3b6c6779b37bf159",
    "85684f",
);

/// "{client} send application_data record": the payload, which is the server's too.
const APPLICATION_DATA: &str = concat!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f3031",
);

/// The same step's complete record.
const CLIENT_DATA_RECORD: &str = concat!(
    "1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f",
    "2b9819a8a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae6",
    "3aeebb21694915e4",
);

/// "{server} send application_data record": the complete record.
const SERVER_DATA_RECORD: &str = concat!(
    "17030300432e937e11ef4ac740e538ad36005fc4a46932fc3225d05f82aa1b36",
    "e30efaf97d90e6dffc602dcb501a59a8fcc49c4bf2e5f0a21c0047c2abf33254",
    "0dd032e167c2955d",
);

/// "{client} send alert record": the complete record of the close_notify.
const CLIENT_ALERT_RECORD: &str = "1703030013c9872760655666b74d7ff1153efd6db6d0b0e3";

/// "{server} send alert record": the complete record of the close_notify.
const SERVER_ALERT_RECORD: &str = "1703030013b58fd67166ebf599d24720cfbe7efa7a8864a9";

/// "{server} construct a Certificate handshake message": the one certificate in it.
pub(crate) const SERVER_CERTIFICATE: &str = concat!(
    "308201ac30820115a003020102020102300d06092a864886f70d01010b050030",
    "0e310c300a06035504031303727361301e170d3136303733303031323335395a",
    "170d3236303733303031323335395a300e310c300a0603550403130372736130",
    "819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f",
    "8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91",
    "d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b",
    "1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbf",
    "ae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f02030100",
    "01a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06",
    "092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a726717",
    "0618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6",
    "c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a4",
    "2a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d",
    "402dcc0cc8f8961229ac9187b42b4de1",
);
