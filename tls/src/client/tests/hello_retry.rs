//! The client against RFC 8448 Section 5, "HelloRetryRequest": the server's records are
//! the trace's, and the client's Finished and closure are produced to the trace's octets.
//!
//! As in the simple handshake's test, the trace's ClientHellos are put in the place of
//! the client's own, which offer less than the trace's do. The client is made from an RNG
//! that gives the trace's random and x25519 key, and answers the HelloRetryRequest from
//! one that gives the trace's P-256 key, so that its own second ClientHello has the
//! trace's key share and cookie before the trace's takes its place in the transcript.

use crate::connection::Endpoint;

use super::*;
use crate::handshake::transcript::SuiteHash;

fn config(verifier: &Pinned) -> ClientConfig<'_> {
    const GROUPS: [SupportedGroup; 3] =
        [SupportedGroup::X25519, SupportedGroup::Secp256r1, SupportedGroup::Secp384r1];
    ClientConfig::new("server", verifier)
        .unwrap()
        .with_groups(&GROUPS, &[SupportedGroup::X25519])
        .unwrap()
        .with_compatibility_mode(false)
        .with_record_size_limit(Some(0x4001))
        .unwrap()
}

/// The RNG output a P-256 key generation makes the private key `key` of: the key is the
/// 44 octets drawn, reduced modulo n - 1, plus one.
pub(crate) fn p256_seed(key: &str) -> Vec<u8> {
    let mut seed = vec![0u8; 12];
    seed.extend_from_slice(&h(key));
    for octet in seed.iter_mut().rev() {
        let (less, borrow) = octet.overflowing_sub(1);
        *octet = less;
        if !borrow {
            break;
        }
    }
    seed
}

#[test]
fn the_hello_retry_request_handshake_of_rfc_8448() {
    let verifier = Pinned { certificate: trace_certificate() };
    let config = config(&verifier);
    let mut buffers = Buffers { incoming: vec![0; 0x4001 + 21], ..Buffers::new() };
    let first = h(CLIENT_HELLO);
    let mut seed = first[6..38].to_vec();
    seed.extend_from_slice(&h(CLIENT_X25519_KEY));
    let mut rng = FixedSeedRNG::new(seed);
    let mut client = ClientConnection::new(&config, buffers.lend(), &mut rng).unwrap();
    written(&mut client);
    client.inner.driver.transcript = Transcript::new(Profile::Standard);
    client.inner.driver.transcript.update(&first);

    // The HelloRetryRequest asks for secp256r1 and sends a cookie.
    give(&mut client, HELLO_RETRY_REQUEST_RECORD);
    let mut rng = FixedSeedRNG::new(p256_seed(CLIENT_P256_KEY));
    assert_eq!(client.process(&mut rng), Ok(Status::Progressed));
    assert!(client.is_handshaking());
    let own = written(&mut client);
    let (content_type, own) = crate::record::read_plaintext(&own).unwrap();
    assert_eq!(content_type, ContentType::Handshake);
    let own = ClientHello::decode(&own[handshake::HEADER_LEN..]).unwrap();
    let second = h(SECOND_CLIENT_HELLO);
    let trace = ClientHello::decode(&second[handshake::HEADER_LEN..]).unwrap();
    assert_eq!(own.random, trace.random);
    assert_eq!(own.extensions.key_shares(), trace.extensions.key_shares());
    assert_eq!(own.extensions.key_shares().unwrap().iter().count(), 1);
    assert_eq!(own.extensions.cookie(), trace.extensions.cookie());
    assert_eq!(own.extensions.cookie().map(<[u8]>::len), Some(114));

    // The transcript the trace's client has: message_hash over its first ClientHello,
    // the HelloRetryRequest, and its second ClientHello.
    let request = h(HELLO_RETRY_REQUEST_RECORD);
    let transcript = &mut client.inner.driver.transcript;
    *transcript = Transcript::new(Profile::Standard);
    transcript.update(&first);
    transcript.hello_retry(SuiteHash::SHA256);
    transcript.update(&request[HEADER_LEN..]);
    transcript.update(&second);

    give(&mut client, SERVER_HELLO_RECORD);
    assert_eq!(client.process(&mut rng), Ok(Status::Progressed));
    assert_eq!(client.cipher_suite(), Some(CipherSuite::TLS_AES_128_GCM_SHA256));
    assert_eq!(client.group(), Some(SupportedGroup::Secp256r1));
    give(&mut client, SERVER_FLIGHT_RECORD);
    assert_eq!(client.process(&mut rng), Ok(Status::Established));
    assert_eq!(written(&mut client), h(CLIENT_FINISHED_RECORD));

    client.close().unwrap();
    assert_eq!(written(&mut client), h(CLIENT_ALERT_RECORD));
    give(&mut client, SERVER_ALERT_RECORD);
    assert_eq!(client.process(&mut rng), Ok(Status::PeerClosed));
}

/// The client's x25519 private key.
pub(crate) const CLIENT_X25519_KEY: &str =
    "0ed02f8e8117efc75ca7ac32aa7e34eda64cdc0ddad154a5e85289f959f63204";

/// The first ClientHello.
pub(crate) const CLIENT_HELLO: &str = concat!(
    "010000b00303b0b1c5a5aa37c5919f2ed1d5c6fff7fcb7849716945a2b8cee92",
    "58a346677b6f000006130113031302010000810000000b000900000673657276",
    "6572ff01000100000a00080006001d00170018003300260024001d0020e8e8e3",
    "f3b93a25ed97a14a7dcacb8a272c6288e585c6484d05262fcad062ad1f002b00",
    "03020304000d0020001e04030503060302030804080508060401050106010201",
    "0402050206020202002d00020101001c00024001",
);

/// The HelloRetryRequest's record.
pub(crate) const HELLO_RETRY_REQUEST_RECORD: &str = concat!(
    "16030300b0020000ac0303cf21ad74e59a6111be1d8c021e65b891c2a211167a",
    "bb8c5e079e09e2c8a8339c001301000084003300020017002c0074007271dcd0",
    "4bb88bc3189119398a00000000eefafc76c146b823b096f8aacad365dd003095",
    "3f4edf625636e5f21bb2e23fcc654b1b5b40318d10d137abcbb87574e36e8a1f",
    "025f7dfa5d6e50781b5eda4aa15b0c8be778257d16aa3030e9e7841dd9e4c034",
    "2267e8ca0caf571fb2b7cff0f934b0002b00020304",
);

/// The client's P-256 private key.
pub(crate) const CLIENT_P256_KEY: &str =
    "ab5473467e19346ceb0a0414e41da21d4d2445bc3025afe97c4e8dc8d513da39";

/// The second ClientHello.
pub(crate) const SECOND_CLIENT_HELLO: &str = concat!(
    "010001fc0303b0b1c5a5aa37c5919f2ed1d5c6fff7fcb7849716945a2b8cee92",
    "58a346677b6f000006130113031302010001cd0000000b000900000673657276",
    "6572ff01000100000a00080006001d001700180033004700450017004104a6da",
    "7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f01518126",
    "77c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780002b",
    "0003020304000d0020001e040305030603020308040805080604010501060102",
    "010402050206020202002c0074007271dcd04bb88bc3189119398a00000000ee",
    "fafc76c146b823b096f8aacad365dd0030953f4edf625636e5f21bb2e23fcc65",
    "4b1b5b40318d10d137abcbb87574e36e8a1f025f7dfa5d6e50781b5eda4aa15b",
    "0c8be778257d16aa3030e9e7841dd9e4c0342267e8ca0caf571fb2b7cff0f934",
    "b0002d00020101001c00024001001500af000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
);

/// The ServerHello's record.
pub(crate) const SERVER_HELLO_RECORD: &str = concat!(
    "160303007b020000770303bb341d847fd789c47c387172dc0c9bf147fccacb50",
    "43d86ca4c598d3ff571b9800130100004f003300450017004104583e054b7a66",
    "672ae020ad9d2686fcc85b5ad41a134a0f03ee72b893052bd85b4c8de6776f5b",
    "04ac07d83540eab3e3d9c547bc6528c4317d294686093a6cad7d002b00020304",
);

/// The server's flight, in one record.
pub(crate) const SERVER_FLIGHT_RECORD: &str = concat!(
    "170303029699bee20baf5b7fc727bfab6223928a381e6d0cf9c4da653f9d2a7b",
    "23f7de11cce842d5cf75631763450ffb8b0cc1d238e658af7a12adc86243114a",
    "b14a1da2fae42621ce483fb6242eabfaad52566b02b31d2eddedefeb80e66a99",
    "00d5f973b40c4fdf74719ecf1b68d7f9c3b6ceb903ca13dd1bb8f8187ae33417",
    "e1d152522c5822a1a03ad52c838c55953d610222874cce8e1790b229a2aa0b53",
    "c8d377ee720182951dc6181dc5d90bd1f0105ed1e84aa5f75957c6661897079e",
    "5ea5007449e3197bdc7c9beeedddeafdd844afa5c315ecfe65e576afe9098128",
    "80620ec7048b42d7f5c78d76f299d6d82534bdd8f512febc0ed3814aca470cd8",
    "000d3e1cb9962b052fbb950df683a52c2ba77ed3713b122937a6e5170964e2ab",
    "7969dcd980b3db9b458da7603124d6dc005e4d6e04b4d0c4baf3275db827dbba",
    "0a6db09672171fc057b3851d7e026841e2978fbd2346bbefdd0376bb1108fe9a",
    "cc92189f5650aa5e85d8e8c7b67ac510dba003d3d7e16350bb66d45013efd44c",
    "9b607c0d318c4c7d1a1f5cbc57e20611804e3787d7b4a4b5f08ed8fd70bdaead",
    "e02260b12ab842ef690b4a3ee7911e841b374ecd5ebbbc2a54d047b600336dd7",
    "d0c88b4bc10e58ee6cb656de7247fa20d8e91deb84628608cf80615b62e96c14",
    "91c7ac3755eb6901405d3474fe1ac79d106a0cee56c2577fc88480f96cb6b8c6",
    "81b7b68b53c146093908f350888175bdfb0b1e31ad61e30ba0adfe6d223aa03c",
    "0783b5001a57587c328a9afcfcfb978d1cd4328f7d9d60530e630befd96c0c81",
    "6ee20b0100768ae2a6df51fc68f172740a79af11398ee3be1252491fa9c69347",
    "9e877f94ab7c5f8cad480203e6ab7b87dd71e8a0729113df17f5eee86ce108d1",
    "d72007ec1cd13c85a6c149621e77b7d78d805a30f0be030c315e54",
);

/// The client's Finished, in its record.
pub(crate) const CLIENT_FINISHED_RECORD: &str = concat!(
    "1703030035d74f1923c662fd34137c6f502f3dd2b93d951d1b3bc97e42afe23c",
    "31abea92fe91b474999e85e3b791ce252fe8c3e9f939a4120cb2",
);

/// The client's close_notify.
pub(crate) const CLIENT_ALERT_RECORD: &str = "17030300132ea6cdf749196023e2b3a49491695536426047";

/// The server's close_notify.
pub(crate) const SERVER_ALERT_RECORD: &str = "1703030013519fc5075cb0884349759ff9ef6f011bb4c6f2";
