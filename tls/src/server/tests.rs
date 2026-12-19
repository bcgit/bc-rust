//! What the public API cannot reach: a server's write key at its limit of records. The
//! other end is this crate's client, and the credential the server certificate of RFC
//! 8448's trace under a key that signs nothing, which the client here does not check.

mod client_auth;
mod hello_retry;

use crate::connection::Endpoint;

use super::*;
use crate::client::tests::{SERVER_CERTIFICATE, keys_and_key_updates_sent};
use crate::client::{ClientConfig, ClientConnection};
use crate::connection::Status;
use crate::handshake::messages::Certificate as CertificateMessage;
use crate::record::ContentType;
use crate::suite::AES_GCM_RECORD_LIMIT;
use crate::verify::ServerCertificateVerifier;
use bouncycastle_core::errors::RNGError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::operator::PrivateKeyHandle;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, oid};
use std::vec;
use std::vec::Vec;

/// An RSA key, by its own word, whose signatures are zeros.
struct Unsigning {
    certificate: Vec<u8>,
}

impl PrivateKeyHandle for Unsigning {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier { algorithm: oid::RSA_ENCRYPTION, parameters: None }
    }

    fn max_signature_len(&self) -> usize {
        128
    }

    fn sign_out(
        &self,
        _message: &[u8],
        _algorithm: &AlgorithmIdentifier<'_>,
        _rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        signature[..128].fill(0);
        Ok(128)
    }
}

/// Takes any certificate and any signature.
struct Unchecking;

impl ServerCertificateVerifier for Unchecking {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &[SignatureScheme::RSA_PSS_RSAE_SHA256]
    }

    fn verify_certificates(
        &self,
        _certificates: &CertificateMessage<'_>,
        _server_name: &ServerName<'_>,
    ) -> Result<(), TLSError> {
        Ok(())
    }

    fn verify_signature(
        &self,
        _end_entity: &[u8],
        _scheme: SignatureScheme,
        _content: &[u8],
        _signature: &[u8],
    ) -> Result<(), TLSError> {
        Ok(())
    }
}

fn buffers() -> [Vec<u8>; 3] {
    [vec![0; 17000], vec![0; 4096], vec![0; 4096]]
}

fn lend(buffers: &mut [Vec<u8>; 3]) -> ConnectionBuffers<'_> {
    let [incoming, outgoing, handshake] = buffers;
    ConnectionBuffers { incoming, outgoing, handshake }
}

/// Carries what each end has written to the other, and processes it: what the client was
/// given as data, and the lengths of the records the server wrote.
fn carry(
    client: &mut ClientConnection<'_, '_>,
    server: &mut ServerConnection<'_, '_>,
    rng: &mut dyn RNG,
) -> (Vec<u8>, Vec<usize>) {
    let (mut data, mut records) = (Vec::new(), Vec::new());
    let mut piece = [0u8; 4096];
    loop {
        let up = client.write_tls_out(&mut piece);
        assert_eq!(server.read_tls(&piece[..up]), up);
        while !matches!(server.process(rng).unwrap(), Status::WantsRead | Status::WantsWrite) {}
        let down = server.write_tls_out(&mut piece);
        let mut rest = &piece[..down];
        while !rest.is_empty() {
            let len = HEADER_LEN + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            records.push(len);
            rest = &rest[len..];
        }
        assert_eq!(client.read_tls(&piece[..down]), down);
        loop {
            match client.process(rng).unwrap() {
                Status::WantsRead | Status::WantsWrite => break,
                Status::Data => {
                    let n = client.recv_out(&mut piece);
                    data.extend_from_slice(&piece[..n]);
                }
                _ => {}
            }
        }
        if up == 0 && down == 0 {
            return (data, records);
        }
    }
}

/// A verifier of clients that send no certificate.
struct Unasked;

impl ClientCertificateVerifier for Unasked {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &[SignatureScheme::RSA_PSS_RSAE_SHA256]
    }

    fn verify_certificates(&self, _certificates: &CertificateMessage<'_>) -> Result<(), TLSError> {
        Err(TLSError::BadCertificate("no certificate is taken"))
    }

    fn verify_signature(
        &self,
        _end_entity: &[u8],
        _scheme: SignatureScheme,
        _content: &[u8],
        _signature: &[u8],
    ) -> Result<(), TLSError> {
        Err(TLSError::BadCertificate("no certificate is taken"))
    }
}

/// Runs `test` over a client and a server of this crate that have completed a handshake
/// under TLS_AES_128_GCM_SHA256.
fn with_established(
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut ServerConnection<'_, '_>, &mut dyn RNG),
) {
    with_established_asking(false, test);
}

/// As [`with_established`], and if `asking` the client offers `post_handshake_auth`, with
/// no credential, and the server has a verifier to ask for a certificate with afterwards.
fn with_established_asking(
    asking: bool,
    test: impl FnOnce(&mut ClientConnection<'_, '_>, &mut ServerConnection<'_, '_>, &mut dyn RNG),
) {
    let key = Unsigning { certificate: hex::decode(SERVER_CERTIFICATE).unwrap() };
    let credentials = [Credential::new(&key, &key.certificate)];
    let suites = [CipherSuite::TLS_AES_128_GCM_SHA256];
    let mut server_config =
        ServerConfig::new(&credentials).unwrap().with_cipher_suites(&suites).unwrap();
    if asking {
        server_config = server_config.with_client_certificate_on_request(&Unasked).unwrap();
    }
    let client_config =
        ClientConfig::new("server", &Unchecking).unwrap().with_post_handshake_auth(asking);
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 251, _>(|i| i as u8));
    let (mut one, mut two) = (buffers(), buffers());
    let mut client = ClientConnection::new(&client_config, lend(&mut one), &mut rng).unwrap();
    let mut server = ServerConnection::new(&server_config, lend(&mut two)).unwrap();
    carry(&mut client, &mut server, &mut rng);
    assert!(!server.is_handshaking() && !client.is_handshaking());
    test(&mut client, &mut server, &mut rng);
}

/// The record the server sends next is made the limit of its write key.
fn spend_write_key(server: &mut ServerConnection<'_, '_>) {
    spend(server.inner.layer.keys.as_mut().unwrap());
}

/// One record is made the limit of the write key of `keys`.
fn spend(keys: &mut Keys) {
    match keys {
        Keys::AES128GCM(keys) => {
            assert_eq!(keys.record_limit, AES_GCM_RECORD_LIMIT);
            keys.record_limit = 1;
        }
        _ => panic!("the suite is TLS_AES_128_GCM_SHA256"),
    }
}

const DATA_RECORD: usize = HEADER_LEN + 4 + 1 + TAG_LEN;
const KEY_UPDATE_RECORD: usize = HEADER_LEN + 5 + 1 + TAG_LEN;

/// The limit of each suite's keys, with the KeyUpdate and the alert a key protects after
/// it, is within what the key may protect: under the 2^24.5 records of RFC 9846 Section
/// 5.5 for AES-GCM, and for SM4-GCM, which RFC 8998 gives no limit; the sequence numbers
/// there are for ChaCha20-Poly1305; and for SM4-CCM the 2^23 records of RFC 9147 Section
/// 4.5.3, of which Appendix B.1 has "endpoints cannot protect more than 2^23 packets with
/// the same set of keys".
#[test]
fn the_suites_keys_have_their_limits_of_records() {
    use crate::suite::{RECORDS_PAST_LIMIT, Role};
    assert_eq!(RECORDS_PAST_LIMIT, 2);
    for role in [Role::Client, Role::Server] {
        let limit = |suite| match Keys::new(suite, role) {
            Some(Keys::AES128GCM(keys)) => keys.record_limit,
            Some(Keys::AES256GCM(keys)) => keys.record_limit,
            Some(Keys::ChaCha20Poly1305(keys)) => keys.record_limit,
            Some(Keys::SM4GCM(keys)) => keys.record_limit,
            Some(Keys::SM4CCM(keys)) => keys.record_limit,
            None => panic!("not a suite of this crate"),
        };
        for suite in [
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_AES_256_GCM_SHA384,
            CipherSuite::TLS_SM4_GCM_SM3,
        ] {
            // 2^24.5 is 23726566 and a fraction.
            assert_eq!(limit(suite), 1 << 24);
            assert!(limit(suite) + 2 <= 23_726_566);
        }
        // The sequence numbers are 0 to 2^64 - 2.
        assert_eq!(limit(CipherSuite::TLS_CHACHA20_POLY1305_SHA256) + 2, u64::MAX);
        assert_eq!(limit(CipherSuite::TLS_SM4_CCM_SM3) + 2, 1 << 23);
    }
}

/// A key protects the records of its limit, and the KeyUpdate after them: the record
/// that reaches the limit is not the one the key is changed before.
#[test]
fn the_write_key_protects_its_limit_of_records_and_the_key_update() {
    with_established(|client, server, rng| {
        match server.inner.layer.keys.as_mut().unwrap() {
            Keys::AES128GCM(keys) => keys.record_limit = 2,
            _ => panic!("the suite is TLS_AES_128_GCM_SHA256"),
        }
        for data in [b"one.", b"two.", b"more"] {
            assert_eq!(server.send(data), Ok(4));
        }
        assert_eq!(
            carry(client, server, rng),
            (
                b"one.two.more".to_vec(),
                vec![DATA_RECORD, DATA_RECORD, KEY_UPDATE_RECORD, DATA_RECORD]
            )
        );
    });
}

#[test]
fn the_write_key_is_updated_when_it_has_protected_its_limit_of_records() {
    with_established(|client, server, rng| {
        spend_write_key(server);
        // A KeyUpdate follows it, when the server next processes, and the client reads on
        // under the next key.
        assert_eq!(server.send(b"one."), Ok(4));
        assert_eq!(
            carry(client, server, rng),
            (b"one.".to_vec(), vec![DATA_RECORD, KEY_UPDATE_RECORD])
        );
        assert_eq!(server.send(b"two."), Ok(4));
        // The limit is the next key's as well.
        assert_eq!(
            carry(client, server, rng),
            (b"two.".to_vec(), vec![DATA_RECORD, KEY_UPDATE_RECORD])
        );
    });
}

/// "sending implementations MUST NOT allow the epoch -- and hence the number of key
/// updates -- to exceed 2^48-1" (RFC 9846 Section 4.7.3), and a request that would is not
/// answered. Section 5.5: a key at its limit of records that cannot be changed protects
/// a `close_notify` and no more.
#[test]
fn no_key_update_is_sent_past_the_most_a_connection_may_send() {
    use crate::connection::{KeyUpdate, MAX_KEY_UPDATES};
    with_established(|client, server, rng| {
        assert_eq!(MAX_KEY_UPDATES, 0xFFFF_FFFF_FFFF);
        server.inner.key_updates_sent = MAX_KEY_UPDATES - 1;
        // The last one.
        assert_eq!(server.update_keys(KeyUpdate::NotRequested), Ok(()));
        assert_eq!(carry(client, server, rng), (vec![], vec![KEY_UPDATE_RECORD]));
        assert_eq!(server.inner.key_updates_sent, MAX_KEY_UPDATES);
        // The application's is refused, and the connection is as it was.
        for request in [KeyUpdate::NotRequested, KeyUpdate::Requested] {
            assert_eq!(server.update_keys(request), Err(TLSError::KeyUpdatesExhausted));
        }
        assert_eq!(carry(client, server, rng), (vec![], vec![]));
        // The peer's request is not answered, and what the peer sends is not counted.
        assert_eq!(client.update_keys(KeyUpdate::Requested), Ok(()));
        assert_eq!(carry(client, server, rng), (vec![], vec![]));
        assert_eq!(server.inner.key_updates_sent, MAX_KEY_UPDATES);
        // The key at its limit: the record that reaches it goes, and nothing after it.
        spend_write_key(server);
        assert_eq!(server.send(b"one."), Ok(4));
        assert_eq!(carry(client, server, rng), (b"one.".to_vec(), vec![DATA_RECORD]));
        assert_eq!(server.send(b"more"), Err(TLSError::KeyUpdatesExhausted));
        assert_eq!(server.process(rng), Err(TLSError::KeyUpdatesExhausted));
        // But the closure, which the client reads as the end of the server's data.
        let mut closure = [0u8; 64];
        let n = server.write_tls_out(&mut closure);
        assert_eq!(n, HEADER_LEN + 2 + 1 + TAG_LEN);
        assert!(!server.wants_write());
        assert_eq!(client.read_tls(&closure[..n]), n);
        assert_eq!(client.process(rng), Ok(Status::PeerClosed));
    });
}

/// The lengths of the records in `out`.
fn record_lens(mut out: &[u8]) -> Vec<usize> {
    let mut records = Vec::new();
    while !out.is_empty() {
        let len = HEADER_LEN + usize::from(u16::from_be_bytes([out[3], out[4]]));
        records.push(len);
        out = &out[len..];
    }
    records
}

/// Section 5.5: "Implementations MUST either close the connection or do a key update as
/// described in Section 4.7.3 prior to reaching these limits". The records of a flight are
/// all under the key it was written under, so a key that has not as many left as the
/// flight may take is changed before the flight is written: the client's before its
/// answer, whose Finished the server then checks under the next secret, and the server's
/// before its request.
#[test]
fn the_write_key_is_updated_before_a_flight_it_has_not_the_records_for() {
    use crate::server::ClientAuthentication;
    let declined = Some(ClientAuthentication::Declined);
    with_established_asking(true, |client, server, rng| {
        spend(keys_and_key_updates_sent(client).0);
        server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
        let mut piece = [0u8; 4096];
        let n = server.write_tls_out(&mut piece);
        assert_eq!(record_lens(&piece[..n]).len(), 1);
        assert_eq!(client.read_tls(&piece[..n]), n);
        assert_eq!(client.process(rng), Ok(Status::Progressed));
        let n = client.write_tls_out(&mut piece);
        let records = record_lens(&piece[..n]);
        assert_eq!((records[0], records.len()), (KEY_UPDATE_RECORD, 2));
        assert_eq!(*keys_and_key_updates_sent(client).1, 1);
        assert_eq!(server.read_tls(&piece[..n]), n);
        while server.process(rng).unwrap() != Status::WantsRead {}
        assert_eq!(server.client_authentication(), declined);
    });
    with_established_asking(true, |client, server, rng| {
        spend_write_key(server);
        server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
        assert_eq!(server.inner.key_updates_sent, 1);
        // The request's record is the next key's one, and that key is changed after it.
        let (_, records) = carry(client, server, rng);
        assert_eq!((records[0], records[2], records.len()), (KEY_UPDATE_RECORD, records[0], 3));
        assert_eq!(server.client_authentication(), declined);
    });
}

/// A key that has not the records left for a flight and cannot be changed, the
/// connection having sent all its KeyUpdates, ends the connection with its closure where
/// the flight would begin: the client's answer, and the server's request.
#[test]
fn a_flight_is_not_begun_under_a_key_that_cannot_be_changed() {
    use crate::connection::MAX_KEY_UPDATES;
    const CLOSURE_RECORD: usize = HEADER_LEN + 2 + 1 + TAG_LEN;
    with_established_asking(true, |client, server, rng| {
        let (keys, sent) = keys_and_key_updates_sent(client);
        *sent = MAX_KEY_UPDATES;
        spend(keys);
        server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
        let mut piece = [0u8; 4096];
        let n = server.write_tls_out(&mut piece);
        assert_eq!(client.read_tls(&piece[..n]), n);
        assert_eq!(client.process(rng), Err(TLSError::KeyUpdatesExhausted));
        let n = client.write_tls_out(&mut piece);
        assert_eq!(record_lens(&piece[..n]), [CLOSURE_RECORD]);
        assert_eq!(server.read_tls(&piece[..n]), n);
        assert_eq!(server.process(rng), Ok(Status::PeerClosed));
    });
    with_established_asking(true, |client, server, rng| {
        server.inner.key_updates_sent = MAX_KEY_UPDATES;
        spend_write_key(server);
        let exhausted = Err(TLSError::KeyUpdatesExhausted);
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, rng),
            exhausted
        );
        assert_eq!(server.client_authentication(), None);
        assert_eq!(server.process(rng), Err(TLSError::KeyUpdatesExhausted));
        let mut piece = [0u8; 4096];
        let n = server.write_tls_out(&mut piece);
        assert_eq!(record_lens(&piece[..n]), [CLOSURE_RECORD]);
        assert_eq!(client.read_tls(&piece[..n]), n);
        assert_eq!(client.process(rng), Ok(Status::PeerClosed));
    });
}

/// A request that is refused whatever room there is, is refused with that and not for
/// the want of room: of a client that did not offer `post_handshake_auth`, and while a
/// request waits for its answer, each with the key at its last record and the buffer full.
#[test]
fn a_request_that_may_not_be_made_is_refused_before_any_want_of_room() {
    let fill = |server: &mut ServerConnection<'_, '_>| {
        spend_write_key(server);
        server.send(&[7u8; 4096]).unwrap();
        assert!(server.inner.layer.outgoing_free() < KEY_UPDATE_RECORD);
    };
    with_established(|_, server, rng| {
        fill(server);
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, rng),
            Err(TLSError::InvalidInput("the client did not offer post_handshake_auth"))
        );
    });
    with_established_asking(true, |_, server, rng| {
        server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
        let mut piece = [0u8; 4096];
        while server.write_tls_out(&mut piece) > 0 {}
        fill(server);
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, rng),
            Err(TLSError::InvalidInput("a request is waiting for its answer"))
        );
    });
}

/// A request is not begun while the KeyUpdate that has to go before it has not the room:
/// it is refused, the connection is as it was, and it is made when the buffer has been
/// emptied.
#[test]
fn a_request_waits_for_the_room_of_the_key_update_before_it() {
    with_established_asking(true, |client, server, rng| {
        spend_write_key(server);
        // One record, which fills the buffer and is the key's last.
        let filler = [7u8; 4096];
        let sent = server.send(&filler).unwrap();
        assert_eq!(sent, 4096 - (HEADER_LEN + 1 + TAG_LEN));
        let required = KEY_UPDATE_RECORD;
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, rng),
            Err(TLSError::OutputTooShort { required })
        );
        assert_eq!(server.client_authentication(), None);
        assert_eq!(server.inner.key_updates_sent, 0);
        let (data, records) = carry(client, server, rng);
        assert_eq!((data.len(), &records[1..]), (sent, &[KEY_UPDATE_RECORD][..]));
        assert_eq!(server.inner.key_updates_sent, 1);
        server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
        carry(client, server, rng);
        let declined = Some(crate::server::ClientAuthentication::Declined);
        assert_eq!(server.client_authentication(), declined);
    });
}

/// The room for the KeyUpdate before a request is exactly its record: with that much
/// the key is changed and the request begun, and it goes when the buffer is emptied.
#[test]
fn a_request_is_made_with_exactly_the_room_of_the_key_update_before_it() {
    with_established_asking(true, |client, server, rng| {
        spend_write_key(server);
        // One record, the key's last, which leaves the room of a KeyUpdate's.
        let filler = [7u8; 4096 - (HEADER_LEN + 1 + TAG_LEN) - KEY_UPDATE_RECORD];
        assert_eq!(server.send(&filler), Ok(filler.len()));
        assert_eq!(server.inner.layer.outgoing_free(), KEY_UPDATE_RECORD);
        server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
        assert_eq!(server.inner.key_updates_sent, 1);
        assert_eq!(server.inner.layer.outgoing_free(), 0);
        let (data, records) = carry(client, server, rng);
        assert_eq!((data.len(), records[1]), (filler.len(), KEY_UPDATE_RECORD));
        let declined = Some(crate::server::ClientAuthentication::Declined);
        assert_eq!(server.client_authentication(), declined);
    });
}

/// A flight may take a record for each 64 octets of the room it is written in and one
/// more: a key with exactly that many left is not changed before a request, and one with
/// a record less is.
#[test]
fn the_write_key_is_changed_before_a_flight_by_the_most_records_it_may_take() {
    let most = 4096 / 64 + 1;
    for (limit, key_updates) in [(most, 0), (most - 1, 1)] {
        with_established_asking(true, |_, server, rng| {
            assert_eq!(server.inner.messages.scratch().len(), 4096);
            match server.inner.layer.keys.as_mut().unwrap() {
                Keys::AES128GCM(keys) => keys.record_limit = limit,
                _ => panic!("the suite is TLS_AES_128_GCM_SHA256"),
            }
            server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
            assert_eq!(server.inner.key_updates_sent, key_updates, "{limit}");
        });
    }
    // The client's answer is written after the request it keeps, of under 64 octets, in
    // what is left of its buffer.
    let most = (4096 - 64) / 64 + 1;
    for (limit, key_updates) in [(most, 0), (most - 1, 1)] {
        with_established_asking(true, |client, server, rng| {
            match keys_and_key_updates_sent(client).0 {
                Keys::AES128GCM(keys) => keys.record_limit = limit,
                _ => panic!("the suite is TLS_AES_128_GCM_SHA256"),
            }
            server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
            let (_, records) = carry(client, server, rng);
            assert!(records[0] - (HEADER_LEN + 1 + TAG_LEN) < 64);
            assert_eq!(*keys_and_key_updates_sent(client).1, key_updates, "{limit}");
        });
    }
}

/// An RNG that has nothing to give.
struct Spent;

const SPENT: RNGError = RNGError::GenericError("spent");

impl RNG for Spent {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(SPENT)
    }
    fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
        Err(SPENT)
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(SPENT)
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::None
    }
}

/// A request that is refused leaves the connection as it was: a write key that has not
/// the records left for it is not changed, and one that cannot be changed does not end
/// the connection. So of a client that did not offer `post_handshake_auth`, of a request
/// while one waits, and of an RNG that fails.
#[test]
fn a_request_that_is_refused_does_not_change_the_write_key() {
    use crate::connection::MAX_KEY_UPDATES;
    let unchanged = |server: &mut ServerConnection<'_, '_>, sent: u64| {
        let keys = server.inner.layer.keys.as_ref().unwrap().protection_ref();
        assert!(keys.write_key_is_short_of(1));
        assert_eq!((server.inner.key_updates_sent, server.wants_write()), (sent, false));
    };
    with_established(|client, server, rng| {
        spend_write_key(server);
        assert_eq!(server.send(b"one."), Ok(4));
        let mut piece = [0u8; 64];
        assert_eq!(server.write_tls_out(&mut piece), DATA_RECORD);
        let refused = Err(TLSError::InvalidInput("the client did not offer post_handshake_auth"));
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, rng),
            refused
        );
        unchanged(server, 0);
        server.inner.key_updates_sent = MAX_KEY_UPDATES;
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, rng),
            refused
        );
        unchanged(server, MAX_KEY_UPDATES);
        assert_eq!(server.process(rng), Ok(Status::WantsRead));
        assert_eq!(client.send(b"two."), Ok(4));
        let n = client.write_tls_out(&mut piece);
        assert_eq!(server.read_tls(&piece[..n]), n);
        assert_eq!(server.process(rng), Ok(Status::Data));
    });
    with_established_asking(true, |_, server, rng| {
        spend_write_key(server);
        assert_eq!(server.send(b"one."), Ok(4));
        let mut piece = [0u8; 128];
        assert_eq!(server.write_tls_out(&mut piece), DATA_RECORD);
        let refused = Err(TLSError::KeyExchange("the RNG failed"));
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, &mut Spent),
            refused
        );
        unchanged(server, 0);
        // The request that is made changes it, and the one after it is refused.
        server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
        assert_eq!(server.inner.key_updates_sent, 1);
        assert!(server.write_tls_out(&mut piece) > KEY_UPDATE_RECORD);
        let refused = Err(TLSError::InvalidInput("a request is waiting for its answer"));
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, rng),
            refused
        );
        unchanged(server, 1);
        server.inner.key_updates_sent = MAX_KEY_UPDATES;
        assert_eq!(
            server.request_client_authentication(ClientCertificate::Requested, rng),
            refused
        );
        unchanged(server, MAX_KEY_UPDATES);
        assert_eq!(server.process(rng), Ok(Status::WantsRead));
    });
}

/// Two requests "in close succession" (Section 4.7.2), which a server of this crate does
/// not send, and a client whose outgoing buffer has the room for part of its first
/// answer and whose key has not the records for another when the rest of it has gone: the second
/// request is not read into the few octets then free, and its answer follows the
/// KeyUpdate. Section 5.5: "Implementations MUST either close the connection or do a key
/// update as described in Section 4.7.3 prior to reaching these limits".
#[test]
fn a_request_is_not_read_without_the_room_for_the_key_update_before_its_answer() {
    let key = Unsigning { certificate: hex::decode(SERVER_CERTIFICATE).unwrap() };
    let credentials = [Credential::new(&key, &key.certificate)];
    let suites = [CipherSuite::TLS_AES_128_GCM_SHA256];
    let server_config = ServerConfig::new(&credentials)
        .unwrap()
        .with_cipher_suites(&suites)
        .unwrap()
        .with_client_certificate_on_request(&Unasked)
        .unwrap();
    let client_config = ClientConfig::new("server", &Unchecking)
        .unwrap()
        .with_post_handshake_auth(true)
        .with_credential(Credential::new(&key, &key.certificate))
        .unwrap();
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 251, _>(|i| i as u8));
    let rng: &mut dyn RNG = &mut rng;
    let (mut one, mut two) = (buffers(), buffers());
    let mut client = ClientConnection::new(&client_config, lend(&mut one), rng).unwrap();
    let mut server = ServerConnection::new(&server_config, lend(&mut two)).unwrap();
    carry(&mut client, &mut server, rng);
    assert!(!server.is_handshaking() && !client.is_handshaking());

    // The first request is forgotten so that the second is made.
    server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
    server.inner.driver.request = None;
    server.request_client_authentication(ClientCertificate::Requested, rng).unwrap();
    let mut requests = [0u8; 4096];
    let n = server.write_tls_out(&mut requests);
    assert_eq!(record_lens(&requests[..n]).len(), 2);

    // 200 octets of the client's outgoing buffer are free when the requests come.
    let filler = [7u8; 4096 - 200 - (HEADER_LEN + 1 + TAG_LEN)];
    assert_eq!(client.send(&filler), Ok(filler.len()));
    assert_eq!(client.read_tls(&requests[..n]), n);
    assert_eq!(client.process(rng), Ok(Status::Progressed));
    assert_eq!(client.process(rng), Ok(Status::WantsWrite));
    let mut out = [0u8; 4096];
    assert_eq!(client.write_tls_out(&mut out[..500]), 500);
    let mut wire = out[..500].to_vec();
    // The data and the first of the answer are two records, and the key is given no
    // more than the 63 an answer may take: the handshake buffer after the request, in
    // records of 64 octets.
    let (keys, _) = keys_and_key_updates_sent(&mut client);
    match keys {
        Keys::AES128GCM(keys) => keys.record_limit = 2 + 63,
        _ => panic!("the suite is TLS_AES_128_GCM_SHA256"),
    }
    assert!(!keys.protection().write_key_is_short_of(63));
    // The rest of the first answer goes, and the second request waits for the buffer.
    assert_eq!(client.process(rng), Ok(Status::WantsWrite));
    let (keys, sent) = keys_and_key_updates_sent(&mut client);
    assert!(keys.protection().write_key_is_short_of(63) && *sent == 0);
    let n = client.write_tls_out(&mut out);
    wire.extend_from_slice(&out[..n]);
    assert_eq!(client.process(rng), Ok(Status::Progressed));
    assert_eq!(*keys_and_key_updates_sent(&mut client).1, 1);
    assert_eq!(client.process(rng), Ok(Status::WantsRead));
    let n = client.write_tls_out(&mut out);
    wire.extend_from_slice(&out[..n]);
    // The second answer follows the KeyUpdate, and is under the next key.
    let records = record_lens(&wire);
    assert_eq!(records[..2], [HEADER_LEN + filler.len() + 1 + TAG_LEN, 200]);
    assert_eq!((records[3], records.len()), (KEY_UPDATE_RECORD, 5));
    assert_eq!(records[4], records[1] + records[2] - (HEADER_LEN + 1 + TAG_LEN));
}

/// Seals a state as itself, and opens nothing.
struct Unsealing;

impl TicketProtector for Unsealing {
    fn seal_out(
        &self,
        _rng: &mut dyn RNG,
        state: &[u8],
        out: &mut [u8],
    ) -> Result<Option<usize>, TLSError> {
        let room = TLSError::OutputTooShort { required: state.len() };
        out.get_mut(..state.len()).ok_or(room)?.copy_from_slice(state);
        Ok(Some(state.len()))
    }

    fn open_out(&self, _ticket: &[u8], _out: &mut [u8]) -> Result<Option<usize>, TLSError> {
        Ok(None)
    }
}

struct Noon;

impl Clock for Noon {
    fn unix_millis(&self) -> u64 {
        1_800_000_000_000
    }
}

/// A server has the resumption secret for as long as it takes to make its tickets' keys
/// of it, and no longer.
#[test]
fn the_resumption_secret_is_forgotten_when_the_tickets_have_gone() {
    let key = Unsigning { certificate: hex::decode(SERVER_CERTIFICATE).unwrap() };
    let credentials = [Credential::new(&key, &key.certificate)];
    let server_config = ServerConfig::new(&credentials).unwrap().with_tickets(&Unsealing, &Noon);
    let client_config = ClientConfig::new("server", &Unchecking).unwrap().with_resumption(&Noon);
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 251, _>(|i| i as u8));
    let (mut one, mut two) = (buffers(), buffers());
    let mut client = ClientConnection::new(&client_config, lend(&mut one), &mut rng).unwrap();
    let mut server = ServerConnection::new(&server_config, lend(&mut two)).unwrap();
    carry(&mut client, &mut server, &mut rng);
    assert!(!server.is_handshaking() && !client.is_handshaking());
    // The tickets went, with keys of the secret.
    let mut record = [0u8; 512];
    assert!(client.session_out(&mut record).unwrap() > 0);
    let keys = server.inner.layer.keys.as_ref().unwrap().protection_ref();
    assert!(keys.ticket_psk(&[0]).is_err());
}
