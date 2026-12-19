//! The pre-shared key stage of the key schedule against RFC 8448 Section 4, "Resumed 0-RTT
//! Handshake": the early secret, the binder key and the binder over the truncated
//! ClientHello, then the secrets, keys, ivs and Finished values that follow, from the
//! trace's messages, the PSK of Section 3's ticket and the X25519 shared secret. The
//! constants below are that section's octets as it prints them.
//!
//! The trace's ClientHello and ServerHello, and the NewSessionTicket of Section 3 that its
//! PSK came by, are also decoded and written again, octet for octet.
//!
//! The trace sends early data, which this crate does not: its EndOfEarlyData is in the
//! transcript of the client's Finished, and is here as one more message to hash.

use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::hkdf::HKDFParams;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::codec::Writer;
use bouncycastle_tls::codepoint::{CipherSuite, ExtensionType, NamedGroup, ProtocolVersion};
use bouncycastle_tls::handshake::extensions::{ExtensionsWriter, PskKeyExchangeMode};
use bouncycastle_tls::handshake::messages::{ClientHello, NewSessionTicket, ServerHello};
use bouncycastle_tls::handshake::{Handshake, MAX_BODY_LEN, Next, RawMessage, next_message};
use bouncycastle_tls::hazmat::key_schedule::{
    EarlySecret, PSKKind, PreSharedKey, TrafficSecret, hkdf_expand_label_out,
};

/// The ClientHello the client sends, binder included: the payload of its handshake record.
const CLIENT_HELLO: &str = concat!(
    "010001fc03031bc3ceb6bbe39cff938355b5a50adb6db21b7a6af649d7b4bc41",
    "9d7876487d95000006130113031302010001cd0000000b000900000673657276",
    "6572ff01000100000a00140012001d0017001800190100010101020103010400",
    "3300260024001d0020e4ffb68ac05f8d96c99da26698346c6be16482badddafe",
    "051a66b4f18d668f0b002a0000002b0003020304000d0020001e040305030603",
    "020308040805080604010501060102010402050206020202002d00020101001c",
    "0002400100150057000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "2900dd00b800b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a",
    "34cb33fa90bf1b0070ad3c498883c9367c09a2be785abc55cd226097a3a98211",
    "7283f82a03a143efd3ff5dd36d64e861be7fd61d2827db279cce145077d454a3",
    "664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da2677fa5906c5b",
    "3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c6",
    "21a79141ef5f7de6505e5bfbc388e93343694093934ae4d357fad6aacb002120",
    "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d",
);

/// The finished of `calculate PSK binder`.
const BINDER: &str = "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d";

/// The PRK of `calculate PSK binder`: the binder key.
const BINDER_KEY: &str = "69fe131a3bbad5d63c64eebcc30e395b9d8107726a13d074e389dbc8a4e47256";

/// The binder hash of `calculate PSK binder`.
const BINDER_HASH: &str = "63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14";

/// The IKM of `extract secret "early"`: the PSK of Section 3's ticket.
const PSK: &str = "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3";

/// The secret of `extract secret "early"`.
const EARLY_SECRET: &str = "9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c";

/// The ServerHello handshake message the server constructs.
const SERVER_HELLO: &str = concat!(
    "0200005c03033ccfd2dec890222763472ae8136777c9d7358777bb66e91ea512",
    "2495f559ea2d00130100003400290002000000330024001d0020121761ee42c3",
    "33e1b9e77b60dd57c2053cd94512ab47f115e86eff50942cea31002b00020304",
);

/// The IKM of `extract secret "handshake"`, the X25519 shared secret.
const SHARED_SECRET: &str = "f44194756ff9ec9d25180635d66ea6824c6ab3bf179977be37f723570e7ccb2e";

/// The hash of `derive secret "tls13 c hs traffic"`.
const C_HS_HASH: &str = "f736cb34fe25e701551bee6fd24c1cc7102a7daf9405cb15d97aafe16f757d03";

/// The EncryptedExtensions handshake message the server constructs.
const ENCRYPTED_EXTENSIONS: &str = concat!(
    "080000280026000a00140012001d00170018001901000101010201030104001c",
    "0002400100000000002a0000",
);

/// The Finished handshake message the server constructs.
const SERVER_FINISHED: &str =
    concat!("1400002048d3e0e1b3d907c6acff145e16090388c77b05c050b634ab1a88bbd0", "dd1a34b2",);

/// The hash of `derive secret "tls13 c ap traffic"`.
const C_AP_HASH: &str = "b0aeffc46a2cfe33114e6fd7d51f9f04b1ca3c497dab08934a774a9d9ad7dbf3";

/// The EndOfEarlyData handshake message the client constructs.
const END_OF_EARLY_DATA: &str = "05000000";

/// The Finished handshake message the client constructs.
const CLIENT_FINISHED: &str =
    concat!("140000207230a9c952c25cd6138fc5e6628308c41c5335dd81b9f96bcea50fd3", "2bda416d",);

/// The key of the server's `derive write traffic keys for handshake data`.
const S_HS_KEY: &str = "27c6bdc0a3dcea39a47326d79bc9e4ee";

/// Its iv.
const S_HS_IV: &str = "9569ecdd4d0536705e9ef725";

/// The key of the client's `derive write traffic keys for handshake data`.
const C_HS_KEY: &str = "b1530806f4adfeac83f1413032bbfa82";

/// Its iv.
const C_HS_IV: &str = "eb50c16be7654abf99dd06d9";

/// The key of the server's `derive write traffic keys for application data`.
const S_AP_KEY: &str = "e857c690a34c5a9129d833619684f95e";

/// Its iv.
const S_AP_IV: &str = "0685d6b561aab9ef1013faf9";

/// The key of the client's `derive write traffic keys for application data`.
const C_AP_KEY: &str = "3cf122f301c6358ca7989553250efd72";

/// Its iv.
const C_AP_IV: &str = "ab1aec26aa78b8fc1176b9ac";

/// The hash of `derive secret "tls13 res master"`.
const RES_MASTER_HASH: &str = "c3c122e0bd907a4a3ff6112d8fd53dbf89c773d9552e8b6b9d56d361b3a97bf6";

/// The NewSessionTicket handshake message of Section 3, whose ticket the ClientHello
/// offers.
const NEW_SESSION_TICKET: &str = concat!(
    "040000c90000001efad6aac502000000b22c035d829359ee5ff7af4ec9000000",
    "00262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785a",
    "bc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827",
    "db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529",
    "513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea61764",
    "6fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934a",
    "e4d3570008002a000400000400",
);

/// What `derive secret "tls13 res master"` expands to.
const RES_MASTER: &str = "5e95bdf1f89005ea2e9aa0ba85e728e3c19c5fe0c699e3f5bee59faebd0b5406";

/// The secret of `extract secret "master"`.
const MASTER_SECRET: &str = "e2d32d4ed66dd37897a0e80c84107503ce58bf8aad4cb55a5002d77ecb890ece";

/// The length of the ClientHello's `binders`: the vector's two octets of length, and one
/// entry of a length octet and a SHA-256 output.
const BINDERS_LEN: usize = 2 + 1 + 32;

fn h(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).unwrap()
}

/// `Transcript-Hash` of the messages, each given as hex.
fn transcript<H: HashOneShot>(messages: &[&str]) -> Vec<u8> {
    let bytes: Vec<u8> = messages.iter().flat_map(|message| h(message)).collect();
    let mut hash = vec![0u8; H::default().output_len()];
    H::hash_out(&bytes, &mut hash);
    hash
}

fn key(hex_str: &str) -> KeyMaterial<64> {
    KeyMaterial::from_bytes_as_type(&h(hex_str), KeyType::MACKey).unwrap()
}

/// A shared secret of the trace's bytes, as a key exchange of `strength` types it.
fn shared_secret(strength: SecurityStrength) -> KeyMaterial<64> {
    let mut secret =
        KeyMaterial::from_bytes_as_type(&h(SHARED_SECRET), KeyType::SharedSecret).unwrap();
    bouncycastle_core::hazmat::do_hazardous_operations(&mut secret, |secret| {
        secret.set_security_strength(strength)
    })
    .unwrap();
    secret
}

/// The trace's PSK: that of a ticket from Section 3's connection, whose key exchange was
/// X25519.
fn psk() -> PreSharedKey<SHA256> {
    PreSharedKey::from_bytes(&h(PSK), SecurityStrength::_128bit).unwrap()
}

fn key_and_iv<H: HKDFParams>(secret: &TrafficSecret<H>) -> (Vec<u8>, Vec<u8>) {
    let mut key = KeyMaterial::<32>::new();
    assert_eq!(secret.key_out(16, &mut key), Ok(16));
    (key.ref_to_bytes().to_vec(), secret.iv().unwrap().to_vec())
}

/// The ClientHello without its binders: "it includes all of the ClientHello but not the
/// binders list itself" (RFC 9846 Section 4.3.11.2).
fn truncated_client_hello() -> Vec<u8> {
    let hello = h(CLIENT_HELLO);
    hello[..hello.len() - BINDERS_LEN].to_vec()
}

/// The hashes the trace prints are the hashes of its messages, and its binder is where
/// the ClientHello ends.
#[test]
fn the_traces_hashes_are_of_its_messages() {
    let truncated = truncated_client_hello();
    assert_eq!(truncated.len(), 477);
    assert_eq!(SHA256::hash(&truncated).to_vec(), h(BINDER_HASH));
    let binders = [vec![0, 33, 32], h(BINDER)].concat();
    assert_eq!(h(CLIENT_HELLO)[477..], binders);
    assert_eq!(transcript::<SHA256>(&[CLIENT_HELLO, SERVER_HELLO]), h(C_HS_HASH));
    let to_server_finished = [CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS, SERVER_FINISHED];
    assert_eq!(transcript::<SHA256>(&to_server_finished), h(C_AP_HASH));
}

/// The binder key is the early secret's under the resumption label, and the binder the
/// Finished construction over the hash of the truncated ClientHello.
#[test]
fn the_psk_gives_the_traces_binder() {
    let early = EarlySecret::with_psk(&psk()).unwrap();
    let binder_key = early.binder_key(PSKKind::Resumption).unwrap();
    assert_eq!(binder_key.binder(&h(BINDER_HASH)).unwrap().to_vec(), h(BINDER));
    binder_key.verify_binder(&h(BINDER_HASH), &h(BINDER)).unwrap();

    // The trace's early secret and binder key are what the labels give.
    let empty = SHA256::hash(&[]);
    let mut out = [0u8; 32];
    hkdf_expand_label_out::<SHA256>(&key(EARLY_SECRET), b"res binder", &empty, &mut out).unwrap();
    assert_eq!(out.to_vec(), h(BINDER_KEY));
    hkdf_expand_label_out::<SHA256>(&key(BINDER_KEY), b"finished", &[], &mut out).unwrap();
    assert_eq!(out.to_vec(), h("5588673e72cb59c87d220caffe94f2dea9a3b1609f7d50e90a48227db9ed7eaa"));
}

/// A binder that is not the PSK's over the hello is a `decrypt_error`: one of another
/// PSK, of the label for an external PSK, over another hello, altered, or of another
/// length.
#[test]
fn a_wrong_binder_is_a_decrypt_error() {
    let binder_key =
        EarlySecret::with_psk(&psk()).unwrap().binder_key(PSKKind::Resumption).unwrap();
    let hash = h(BINDER_HASH);
    let binder = h(BINDER);
    let mismatch = |result: Result<(), TLSError>| {
        assert_eq!(result, Err(TLSError::BinderMismatch));
        assert_eq!(TLSError::BinderMismatch.alert(), Some(AlertDescription::DecryptError));
    };
    for i in 0..binder.len() {
        let mut altered = binder.clone();
        altered[i] ^= 0x01;
        mismatch(binder_key.verify_binder(&hash, &altered));
    }
    mismatch(binder_key.verify_binder(&hash, &binder[..31]));
    mismatch(binder_key.verify_binder(&hash, &[binder.clone(), vec![0]].concat()));
    mismatch(binder_key.verify_binder(&hash, &[]));
    mismatch(binder_key.verify_binder(&SHA256::hash(&h(CLIENT_HELLO)), &binder));

    // "The different labels prevent the substitution of one type of PSK for the other."
    let external = EarlySecret::with_psk(&psk()).unwrap().binder_key(PSKKind::External).unwrap();
    mismatch(external.verify_binder(&hash, &binder));
    assert_ne!(external.binder(&hash).unwrap().to_vec(), binder);

    let mut other = h(PSK);
    other[0] ^= 0x01;
    let other = PreSharedKey::<SHA256>::from_bytes(&other, SecurityStrength::_128bit).unwrap();
    let other = EarlySecret::with_psk(&other).unwrap().binder_key(PSKKind::Resumption).unwrap();
    mismatch(other.verify_binder(&hash, &binder));

    // A hash of the wrong length is the caller's fault.
    assert!(matches!(
        binder_key.verify_binder(&hash[..31], &binder),
        Err(TLSError::KeySchedule(_))
    ));
    assert!(matches!(binder_key.binder(&hash[..31]), Err(TLSError::KeySchedule(_))));
    // Without a PSK there is no binder.
    let error = EarlySecret::<SHA256>::without_psk().unwrap().binder_key(PSKKind::Resumption);
    assert!(matches!(error.err(), Some(TLSError::KeySchedule(_))));
}

/// The schedule under the PSK: the keys and ivs of the four traffic secrets, both
/// Finished values, and the hash the resumption secret is over.
#[test]
fn the_schedule_under_the_psk_gives_the_traces_keys_ivs_and_finished_values() {
    let handshake = EarlySecret::with_psk(&psk())
        .unwrap()
        .into_handshake_secret(&shared_secret(SecurityStrength::_128bit))
        .unwrap();
    let to_server_hello = h(C_HS_HASH);
    let client_hs = handshake.client_traffic_secret(&to_server_hello).unwrap();
    let server_hs = handshake.server_traffic_secret(&to_server_hello).unwrap();
    assert_eq!(key_and_iv(&client_hs), (h(C_HS_KEY), h(C_HS_IV)));
    assert_eq!(key_and_iv(&server_hs), (h(S_HS_KEY), h(S_HS_IV)));

    // The server's Finished follows its EncryptedExtensions: there is no certificate.
    let to_extensions = transcript::<SHA256>(&[CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS]);
    server_hs.verify_finished(&to_extensions, &h(SERVER_FINISHED)[4..]).unwrap();

    let main = handshake.into_main_secret().unwrap();
    let to_server_finished = h(C_AP_HASH);
    let client_ap = main.client_traffic_secret(&to_server_finished).unwrap();
    let server_ap = main.server_traffic_secret(&to_server_finished).unwrap();
    assert_eq!(key_and_iv(&client_ap), (h(C_AP_KEY), h(C_AP_IV)));
    assert_eq!(key_and_iv(&server_ap), (h(S_AP_KEY), h(S_AP_IV)));

    let mut messages =
        vec![CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS, SERVER_FINISHED, END_OF_EARLY_DATA];
    client_hs.verify_finished(&transcript::<SHA256>(&messages), &h(CLIENT_FINISHED)[4..]).unwrap();

    messages.push(CLIENT_FINISHED);
    let to_client_finished = transcript::<SHA256>(&messages);
    assert_eq!(to_client_finished, h(RES_MASTER_HASH));
    // The next ticket's PSK, from the trace's resumption secret and from the schedule's.
    let mut out = [0u8; 32];
    hkdf_expand_label_out::<SHA256>(
        &key(MASTER_SECRET),
        b"res master",
        &to_client_finished,
        &mut out,
    )
    .unwrap();
    assert_eq!(out.to_vec(), h(RES_MASTER));
    hkdf_expand_label_out::<SHA256>(&key(RES_MASTER), b"resumption", &[7], &mut out).unwrap();
    let next = main.resumption_secret(&to_client_finished).unwrap().ticket_psk(&[7]).unwrap();
    assert_eq!(next.bytes(), out);
}

/// What the secrets under a PSK carry: the weaker of the PSK's strength and the key
/// exchange's, capped by the hash, and so does the PSK of the next ticket.
#[test]
fn the_secrets_carry_the_weaker_of_the_psks_strength_and_the_key_exchanges() {
    use SecurityStrength::{_128bit, _192bit, _256bit};
    fn strengths<H: HKDFParams + HashOneShot>(
        psk: SecurityStrength,
        exchange: SecurityStrength,
    ) -> SecurityStrength {
        let bytes = vec![0x5A; H::default().output_len()];
        let psk = PreSharedKey::<H>::from_bytes(&bytes, psk).unwrap();
        let handshake =
            EarlySecret::with_psk(&psk).unwrap().into_handshake_secret(&shared_secret(exchange));
        let handshake = handshake.unwrap();
        let hash = transcript::<H>(&[CLIENT_HELLO]);
        let strength = handshake.security_strength();
        let traffic = handshake.client_traffic_secret(&hash).unwrap();
        assert_eq!(traffic.security_strength(), strength);
        let mut key = KeyMaterial::<32>::new();
        traffic.key_out(32, &mut key).unwrap();
        assert_eq!(key.security_strength(), strength);
        let main = handshake.into_main_secret().unwrap();
        assert_eq!(main.security_strength(), strength);
        assert_eq!(main.server_traffic_secret(&hash).unwrap().security_strength(), strength);
        let next = main.resumption_secret(&hash).unwrap().ticket_psk(&[0]).unwrap();
        assert_eq!(next.security_strength(), strength);
        strength
    }
    // SHA-256 holds 128 bits as a KDF, whatever is stated of the PSK.
    assert_eq!(strengths::<SHA256>(_128bit, _128bit), _128bit);
    assert_eq!(strengths::<SHA256>(_256bit, _256bit), _128bit);
    assert_eq!(strengths::<SHA256>(SecurityStrength::_112bit, _256bit), SecurityStrength::_112bit);
    assert_eq!(strengths::<SHA256>(_128bit, SecurityStrength::_112bit), SecurityStrength::_112bit);
    // SHA-384 holds 192: the PSK's strength caps a stronger key exchange, and a weaker key
    // exchange a stronger PSK.
    assert_eq!(strengths::<SHA384>(_128bit, _256bit), _128bit);
    assert_eq!(strengths::<SHA384>(_192bit, _128bit), _128bit);
    assert_eq!(strengths::<SHA384>(_192bit, _192bit), _192bit);
    assert_eq!(strengths::<SHA384>(_256bit, _256bit), _192bit);
    assert_eq!(strengths::<SHA384>(_192bit, _256bit), _192bit);
}

/// A PSK is `Hash.length` bytes with a strength, which is never more than was stated.
#[test]
fn a_psk_is_of_the_hashs_length_and_carries_what_was_stated() {
    use SecurityStrength::{_128bit, _192bit, _256bit};
    let bytes = [0x5Au8; 48];
    let strength = |psk: Result<PreSharedKey<SHA384>, TLSError>| psk.unwrap().security_strength();
    assert_eq!(
        strength(PreSharedKey::from_bytes(&bytes, SecurityStrength::_112bit)),
        SecurityStrength::_112bit
    );
    assert_eq!(strength(PreSharedKey::from_bytes(&bytes, _128bit)), _128bit);
    assert_eq!(strength(PreSharedKey::from_bytes(&bytes, _192bit)), _192bit);
    assert_eq!(strength(PreSharedKey::from_bytes(&bytes, _256bit)), _192bit);
    let psk = PreSharedKey::<SHA256>::from_bytes(&bytes[..32], _256bit).unwrap();
    assert_eq!(psk.security_strength(), _128bit);
    assert_eq!(psk.bytes(), &bytes[..32]);

    let refused = |error: Option<TLSError>| {
        let error = error.expect("the PSK is refused");
        assert!(matches!(error, TLSError::KeySchedule(_)), "{error:?}");
    };
    refused(PreSharedKey::<SHA384>::from_bytes(&bytes[..47], _128bit).err());
    refused(PreSharedKey::<SHA384>::from_bytes(&bytes[..32], _128bit).err());
    refused(PreSharedKey::<SHA256>::from_bytes(&bytes[..33], _128bit).err());
    refused(PreSharedKey::<SHA256>::from_bytes(&bytes[..31], _128bit).err());
    refused(PreSharedKey::<SHA256>::from_bytes(&[], _128bit).err());
    refused(PreSharedKey::<SHA256>::from_bytes(&bytes[..32], SecurityStrength::None).err());
    refused(PreSharedKey::<SHA256>::from_bytes(&[0; 32], _128bit).err());
}

/// Under a PSK the shared secret is still to be a key exchange's: the PSK's credit does
/// not stand in for it.
#[test]
fn a_shared_secret_that_is_no_key_is_refused_under_a_psk() {
    let refused = |shared: &KeyMaterial<64>| {
        let result = EarlySecret::with_psk(&psk()).unwrap().into_handshake_secret(shared);
        let error = result.err().expect("the shared secret is refused");
        assert!(matches!(error, TLSError::KeySchedule(_)), "{error:?}");
    };
    let bytes = h(SHARED_SECRET);
    refused(&KeyMaterial::new());
    refused(&KeyMaterial::from_bytes_as_type(&bytes, KeyType::Unknown).unwrap());
    let unstated = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SharedSecret).unwrap();
    assert_eq!(unstated.security_strength(), SecurityStrength::None);
    refused(&unstated);
    refused(&KeyMaterial::from_bytes_as_type(&bytes[..15], KeyType::MACKey).unwrap());
}

fn framed(encoded: &[u8]) -> RawMessage<'_> {
    match next_message(encoded, MAX_BODY_LEN).unwrap() {
        Next::Message { message, rest } => {
            assert!(rest.is_empty());
            message
        }
        Next::Incomplete { needed } => panic!("{needed} octets short"),
    }
}

fn encode(write: impl FnOnce(&mut Writer<'_>) -> Result<(), TLSError>) -> Vec<u8> {
    let mut buffer = vec![0u8; 1024];
    let mut out = Writer::new(&mut buffer);
    write(&mut out).unwrap();
    out.written().to_vec()
}

/// Section 3's NewSessionTicket: a lifetime of 30 seconds, a nonce of two octets, a ticket
/// of 178 and `early_data` with a `max_early_data_size` of 1024.
#[test]
fn the_traces_new_session_ticket_is_read_and_written() {
    let encoded = h(NEW_SESSION_TICKET);
    assert_eq!(encoded.len(), 205);
    let Handshake::NewSessionTicket(ticket) = Handshake::decode(framed(&encoded)).unwrap() else {
        panic!("not a NewSessionTicket");
    };
    assert_eq!(ticket.ticket_lifetime, 30);
    assert_eq!(ticket.ticket_age_add, 0xFAD6_AAC5);
    assert_eq!(ticket.ticket_nonce, [0, 0]);
    assert_eq!(ticket.ticket.len(), 178);
    assert_eq!(ticket.extensions.max_early_data_size(), Some(1024));
    assert_eq!(ticket.extensions.iter().count(), 1);

    let written = encode(|out| {
        NewSessionTicket::write(
            out,
            ticket.ticket_lifetime,
            ticket.ticket_age_add,
            ticket.ticket_nonce,
            ticket.ticket,
            |e| e.raw(ExtensionType::EARLY_DATA, &1024u32.to_be_bytes()),
        )
    });
    assert_eq!(written, encoded);
}

/// The trace's ClientHello: Section 3's ticket as its one identity, aged 6 milliseconds
/// under the ticket's `ticket_age_add`, and its binder, in a `pre_shared_key` that is
/// last; `psk_dhe_ke` as its one mode.
#[test]
fn the_traces_client_hello_is_read_and_written() {
    let encoded = h(CLIENT_HELLO);
    assert_eq!(encoded.len(), 512);
    let Handshake::ClientHello(hello) = Handshake::decode(framed(&encoded)).unwrap() else {
        panic!("not a ClientHello");
    };
    let extensions = hello.extensions;
    let ticket = h(NEW_SESSION_TICKET);
    let Handshake::NewSessionTicket(ticket) = Handshake::decode(framed(&ticket)).unwrap() else {
        panic!("not a NewSessionTicket");
    };
    let modes = extensions.psk_key_exchange_modes().unwrap();
    assert_eq!(modes.iter().collect::<Vec<_>>(), [PskKeyExchangeMode::PSK_DHE_KE]);
    let offered = extensions.offered_psks().unwrap();
    let identities: Vec<_> = offered.identities().collect();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].identity, ticket.ticket);
    assert_eq!(identities[0].obfuscated_ticket_age, ticket.ticket_age_add.wrapping_add(6));
    assert_eq!(offered.binders().collect::<Vec<_>>(), [h(BINDER)]);
    assert_eq!(offered.binders_len(), BINDERS_LEN);
    assert_eq!(extensions.iter().last().unwrap().extension_type, ExtensionType::PRE_SHARED_KEY);
    hello.check_mandatory_extensions().unwrap();

    // Written again: what this crate reads by its own writers, in the trace's order, with
    // the binder in its place from the start.
    let written = encode(|out| {
        ClientHello::write(
            out,
            &hello.random,
            hello.legacy_session_id,
            hello.cipher_suites.iter(),
            |e: &mut ExtensionsWriter<'_, '_>| {
                for extension in extensions.iter() {
                    match extension.extension_type {
                        ExtensionType::SERVER_NAME => e.server_name(b"server")?,
                        ExtensionType::SUPPORTED_GROUPS => {
                            e.supported_groups(extensions.supported_groups().unwrap().iter())?
                        }
                        ExtensionType::KEY_SHARE => {
                            e.key_shares(extensions.key_shares().unwrap().iter())?
                        }
                        ExtensionType::SUPPORTED_VERSIONS => {
                            e.supported_versions([ProtocolVersion::TLS_1_3])?
                        }
                        ExtensionType::SIGNATURE_ALGORITHMS => e.signature_algorithms(
                            extensions.signature_algorithms().unwrap().iter(),
                        )?,
                        ExtensionType::PSK_KEY_EXCHANGE_MODES => {
                            e.psk_key_exchange_modes(modes.iter())?
                        }
                        ExtensionType::RECORD_SIZE_LIMIT => {
                            e.record_size_limit(extensions.record_size_limit().unwrap())?
                        }
                        ExtensionType::PRE_SHARED_KEY => {
                            e.pre_shared_key(offered.identities(), offered.binders())?
                        }
                        // `renegotiation_info`, `early_data` and `padding`.
                        other => e.raw(other, extension.data)?,
                    }
                }
                Ok(())
            },
        )
    });
    assert_eq!(written, encoded);
    assert_eq!(extensions.host_name(), Some(&b"server"[..]));

    // With no binder yet, the octets before the binders are the same: the lengths are
    // "set as if binders of the correct lengths were present".
    let mut blank = encoded.clone();
    blank[512 - 32..].fill(0);
    assert_eq!(SHA256::hash(&blank[..512 - offered.binders_len()]).to_vec(), h(BINDER_HASH));
}

/// The trace's ServerHello: `selected_identity` 0, before its key share.
#[test]
fn the_traces_server_hello_is_read_and_written() {
    let encoded = h(SERVER_HELLO);
    assert_eq!(encoded.len(), 96);
    let Handshake::ServerHello(hello) = Handshake::decode(framed(&encoded)).unwrap() else {
        panic!("not a ServerHello");
    };
    assert_eq!(hello.extensions.selected_identity(), Some(0));
    assert_eq!(hello.cipher_suite, CipherSuite::TLS_AES_128_GCM_SHA256);
    let share = hello.extensions.key_share().unwrap();
    assert_eq!(share.group, NamedGroup::X25519);
    let written = encode(|out| {
        ServerHello::write(
            out,
            &hello.random,
            hello.legacy_session_id_echo,
            hello.cipher_suite,
            |e| {
                e.selected_identity(0)?;
                e.key_share(share)?;
                e.selected_version(ProtocolVersion::TLS_1_3)
            },
        )
    });
    assert_eq!(written, encoded);
}
