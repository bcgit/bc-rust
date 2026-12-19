//! The key schedule against RFC 8448 Section 3, "Simple 1-RTT Handshake": every secret,
//! key, iv and Finished value of the trace, from the trace's messages and its X25519 shared
//! secret. The constants below are that section's octets as it prints them.
//!
//! RFC 8448 has no trace over SHA-384, no key update and no exporter. Those are checked
//! against values computed from RFC 9846's definitions by a second implementation, Python's
//! `hmac` and `hashlib`, itself checked against the trace; the constants say which they are.
//! RFC 8998 has no vector for the schedule over SM3: its values are by the same Python,
//! whose SM3 is OpenSSL's.

use bouncycastle_core::hex;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::hazmat::key_schedule::{
    EarlySecret, ExporterSecret, MainSecret, ResumptionSecret, TrafficSecret, hkdf_expand_label_out,
};

/// The ClientHello handshake message the client constructs.
const CLIENT_HELLO: &str = concat!(
    "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef",
    "6283024dece7000006130113031302010000910000000b000900000673657276",
    "6572ff01000100000a00140012001d0017001800190100010101020103010400",
    "230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e",
    "51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603",
    "020308040805080604010501060102010402050206020202002d00020101001c",
    "00024001",
);

/// The ServerHello handshake message the server constructs.
const SERVER_HELLO: &str = concat!(
    "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155",
    "772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdb",
    "f7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304",
);

/// The EncryptedExtensions handshake message the server constructs.
const ENCRYPTED_EXTENSIONS: &str = concat!(
    "080000240022000a00140012001d00170018001901000101010201030104001c",
    "0002400100000000",
);

/// The Certificate handshake message the server constructs.
const CERTIFICATE: &str = concat!(
    "0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a",
    "864886f70d01010b0500300e310c300a06035504031303727361301e170d3136",
    "303733303031323335395a170d3236303733303031323335395a300e310c300a",
    "0603550403130372736130819f300d06092a864886f70d010101050003818d00",
    "30818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826",
    "d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced4312",
    "0998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda4308467480",
    "30530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a",
    "8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b060355",
    "1d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5",
    "b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a5",
    "8c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102",
    "702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0",
    "a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de10000",
);

/// The CertificateVerify handshake message the server constructs.
const CERTIFICATE_VERIFY: &str = concat!(
    "0f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145a",
    "b3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef780c5ea248ee",
    "aaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c",
    "9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea2",
    "0d53dfacd42f74f3",
);

/// The Finished handshake message the server constructs.
const SERVER_FINISHED: &str =
    concat!("140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454", "b78f0718",);

/// The Finished handshake message the client constructs.
const CLIENT_FINISHED: &str =
    concat!("14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2", "edd5ce61",);

/// The IKM of `extract secret "handshake"`, the X25519 shared secret.
const SHARED_SECRET: &str = "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d";

/// The secret of `extract secret "early"`.
const EARLY_SECRET: &str = "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a";

/// The secret of `extract secret "handshake"`.
const HANDSHAKE_SECRET: &str = "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac";

/// The secret of `extract secret "master"`.
const MASTER_SECRET: &str = "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919";

/// The hash of `derive secret for handshake "tls13 derived"`.
const DERIVED_FOR_HANDSHAKE_HASH: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// What `derive secret for handshake "tls13 derived"` expands to.
const DERIVED_FOR_HANDSHAKE: &str =
    "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba";

/// The hash of `derive secret "tls13 c hs traffic"`.
const C_HS_HASH: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";

/// What `derive secret "tls13 c hs traffic"` expands to.
const C_HS: &str = "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21";

/// The hash of `derive secret "tls13 s hs traffic"`.
const S_HS_HASH: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";

/// What `derive secret "tls13 s hs traffic"` expands to.
const S_HS: &str = "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38";

/// The hash of `derive secret for master "tls13 derived"`.
const DERIVED_FOR_MASTER_HASH: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// What `derive secret for master "tls13 derived"` expands to.
const DERIVED_FOR_MASTER: &str = "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4";

/// The hash of `derive secret "tls13 c ap traffic"`.
const C_AP_HASH: &str = "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13";

/// What `derive secret "tls13 c ap traffic"` expands to.
const C_AP: &str = "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5";

/// The hash of `derive secret "tls13 s ap traffic"`.
const S_AP_HASH: &str = "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13";

/// What `derive secret "tls13 s ap traffic"` expands to.
const S_AP: &str = "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643";

/// The hash of `derive secret "tls13 exp master"`.
const EXP_MASTER_HASH: &str = "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13";

/// What `derive secret "tls13 exp master"` expands to.
const EXP_MASTER: &str = "fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50";

/// The hash of `derive secret "tls13 res master"`.
const RES_MASTER_HASH: &str = "209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d";

/// What `derive secret "tls13 res master"` expands to.
const RES_MASTER: &str = "7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c";

/// The expanded of `generate resumption secret "tls13 resumption"`, the PSK of the
/// trace's ticket, whose `ticket_nonce` is two octets of zero.
const TICKET_PSK: &str = "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3";

/// The key of the server's `derive write traffic keys for handshake data`.
const S_HS_KEY: &str = "3fce516009c21727d0f2e4e86ee403bc";

/// The iv of the server's `derive write traffic keys for handshake data`.
const S_HS_IV: &str = "5d313eb2671276ee13000b30";

/// The key of the server's `derive read traffic keys for handshake data`.
const C_HS_KEY: &str = "dbfaa693d1762c5b666af5d950258d01";

/// The iv of the server's `derive read traffic keys for handshake data`.
const C_HS_IV: &str = "5bd3c71b836e0b76bb73265f";

/// The key of the server's `derive write traffic keys for application data`.
const S_AP_KEY: &str = "9f02283b6c9c07efc26bb9f2ac92e356";

/// The iv of the server's `derive write traffic keys for application data`.
const S_AP_IV: &str = "cf782b88dd83549aadf1e984";

/// The key of the client's `derive write traffic keys for application data`.
const C_AP_KEY: &str = "17422dda596ed5d9acd890e3c63f5051";

/// The iv of the client's `derive write traffic keys for application data`.
const C_AP_IV: &str = "5b78923dee08579033e523d9";

/// The finished of the server's `calculate finished`.
const SERVER_VERIFY_DATA: &str = "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718";

/// The finished of the client's `calculate finished`.
const CLIENT_VERIFY_DATA: &str = "a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61";

/// `TLS-Exporter("EXPORTER-test", "a context", 40)` from the trace's exporter secret, by the Python.
const EXPORTED: &str = concat!(
    "dccbf4eb299017d77972d627716b2f39365451545024052d3285720577ad2570",
    "7c23be671117e811",
);

/// The same with no context.
const EXPORTED_NO_CONTEXT: &str = concat!(
    "c0ae425c1e11b4fcafcd747d75b2ed10d72089970cd324f4e24383ceed7fc07e",
    "e8ee49f55601b510",
);

/// The key of the client's application traffic secret of the next generation, by the Python.
const C_AP_1_KEY: &str = "3879d82f5f14056e623f2ce5bfc66fce";

/// Its iv.
const C_AP_1_IV: &str = "5dfb2c5938c3379b6cc5d1f2";

/// Over SHA-384 with a 32-byte key: the client handshake key.
const SHA384_C_HS_KEY: &str = "d6b595d94f5960d3d789825ea1abc87155138e9a2ecd552a0948f18df1677b45";

/// Over SHA-384: the server handshake iv.
const SHA384_S_HS_IV: &str = "040a4d7734ac0a8ccc445e2d";

/// Over SHA-384: the server's verify_data over `SHA384_TRANSCRIPT_2`'s hash.
const SHA384_S_HS_VERIFY_DATA: &str = concat!(
    "382fa0f0ebdbe48b62089e65f887a103a4a0d592141e2f1c9ba8482c52568dcd",
    "c1d68e2d86a35ae267d4349121d1c483",
);

/// Over SHA-384: the server application key.
const SHA384_S_AP_KEY: &str = "288a386cc3f74f54f0aa7f4e912aa9e97b2828db1b824f6fd704d447c606bda5";

/// Over SHA-384: an export of 100 bytes.
const SHA384_EXPORTED: &str = concat!(
    "3652d31be2dda8cdc08e4862c3b30ec1a830f7fe9887f2f49094f11554a4ed69",
    "1354f3a72aba0a10a4e3aaf2f97d43b43b53a4f2e21c353d1b711cdcef459ab6",
    "2934787961d96ef02bd1508261825082738230c7cbfec36a286c680a7cc61009",
    "ad17e027",
);

/// Over SM3 with a 16-byte key: the client handshake key.
const SM3_C_HS_KEY: &str = "52569384f5efee326d0f430fe3461ccc";

/// Over SM3: the server handshake iv.
const SM3_S_HS_IV: &str = "95933ea4f5685001a194b2dc";

/// Over SM3: the server's verify_data over the hash of the messages through the
/// EncryptedExtensions.
const SM3_S_HS_VERIFY_DATA: &str =
    "2431d4fa9fab09b82ce3893cb522c666fbfc8ffe928fac9dc42fc660085df1cb";

/// Over SM3: the server application key.
const SM3_S_AP_KEY: &str = "5155e6bde2da3eb49f96d7e317925590";

/// Over SM3: the key of the server's application traffic secret of the next generation.
const SM3_S_AP_1_KEY: &str = "e896cda44518b7f5c062f186b233d9dc";

/// Over SM3: an export of 100 bytes.
const SM3_EXPORTED: &str = concat!(
    "5003759c77a12f05c84b679497f348019aaa86257a3d431924b73f673af289a6",
    "3c7fd94b1a03699c4c346d972d8831c26b60b24c6b24361da1e33116fd1b1ec9",
    "fd7fde8ccde42490a4600a43f281cb0d4639651682e096d1313f7ef7f1cbb51e",
    "eac7ff77",
);

/// Over SM3: the pre-shared key of a ticket with the nonce 0000, the resumption secret
/// being over the same messages.
const SM3_TICKET_PSK: &str = "2bce9e99e0fecad493c7d4fec179116c8f09b5221ed0ee95c231389c9eb0551d";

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

/// The trace's X25519 shared secret, as the agreement types it.
fn shared_secret() -> KeyMaterial<64> {
    let mut secret =
        KeyMaterial::from_bytes_as_type(&h(SHARED_SECRET), KeyType::SharedSecret).unwrap();
    bouncycastle_core::hazmat::do_hazardous_operations(&mut secret, |secret| {
        secret.set_security_strength(SecurityStrength::_128bit)
    })
    .unwrap();
    secret
}

fn key_and_iv<H: bouncycastle_digest::hkdf::HKDFParams>(
    secret: &TrafficSecret<H>,
    key_len: usize,
) -> (Vec<u8>, Vec<u8>) {
    let mut key = KeyMaterial::<32>::new();
    assert_eq!(secret.key_out(key_len, &mut key), Ok(key_len));
    assert_eq!(key.key_type(), KeyType::SymmetricCipherKey);
    (key.ref_to_bytes().to_vec(), secret.iv().unwrap().to_vec())
}

const TO_SERVER_HELLO: [&str; 2] = [CLIENT_HELLO, SERVER_HELLO];
const TO_CERTIFICATE_VERIFY: [&str; 5] =
    [CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS, CERTIFICATE, CERTIFICATE_VERIFY];
const TO_SERVER_FINISHED: [&str; 6] = [
    CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS, CERTIFICATE, CERTIFICATE_VERIFY,
    SERVER_FINISHED,
];

/// The hashes the trace prints are the hashes of its messages, and the hash of none.
#[test]
fn the_traces_hashes_are_of_its_messages() {
    assert_eq!(transcript::<SHA256>(&[]), h(DERIVED_FOR_HANDSHAKE_HASH));
    assert_eq!(DERIVED_FOR_HANDSHAKE_HASH, DERIVED_FOR_MASTER_HASH);
    assert_eq!(transcript::<SHA256>(&TO_SERVER_HELLO), h(C_HS_HASH));
    assert_eq!(C_HS_HASH, S_HS_HASH);
    assert_eq!(transcript::<SHA256>(&TO_SERVER_FINISHED), h(C_AP_HASH));
    assert_eq!(C_AP_HASH, S_AP_HASH);
    assert_eq!(C_AP_HASH, EXP_MASTER_HASH);
    // A Finished message is its four-byte header and the verify_data.
    assert_eq!(h(SERVER_FINISHED)[4..], h(SERVER_VERIFY_DATA));
    assert_eq!(h(CLIENT_FINISHED)[4..], h(CLIENT_VERIFY_DATA));
}

/// Each `Derive-Secret` of the trace, from the secret the trace prints for it.
#[test]
fn hkdf_expand_label_gives_each_derived_secret_of_the_trace() {
    let steps: [(&str, &[u8], &str, &str); 8] = [
        (EARLY_SECRET, b"derived", DERIVED_FOR_HANDSHAKE_HASH, DERIVED_FOR_HANDSHAKE),
        (HANDSHAKE_SECRET, b"c hs traffic", C_HS_HASH, C_HS),
        (HANDSHAKE_SECRET, b"s hs traffic", S_HS_HASH, S_HS),
        (HANDSHAKE_SECRET, b"derived", DERIVED_FOR_MASTER_HASH, DERIVED_FOR_MASTER),
        (MASTER_SECRET, b"c ap traffic", C_AP_HASH, C_AP),
        (MASTER_SECRET, b"s ap traffic", S_AP_HASH, S_AP),
        (MASTER_SECRET, b"exp master", EXP_MASTER_HASH, EXP_MASTER),
        (MASTER_SECRET, b"res master", RES_MASTER_HASH, RES_MASTER),
    ];
    for (secret, label, hash, expanded) in steps {
        let mut out = [0xFFu8; 32];
        assert_eq!(
            hkdf_expand_label_out::<SHA256>(&key(secret), label, &h(hash), &mut out),
            Ok(32)
        );
        assert_eq!(out.to_vec(), h(expanded), "{}", String::from_utf8_lossy(label));
    }
}

/// The resumption secret is over the handshake up to the client's Finished, and the PSK of
/// the trace's ticket is what its `ticket_nonce` gives from it, as strong as the
/// connection.
#[test]
fn the_resumption_secret_gives_the_psk_of_the_traces_ticket() {
    let to_client_finished: Vec<&str> =
        TO_SERVER_FINISHED.iter().copied().chain([CLIENT_FINISHED]).collect();
    let hash = transcript::<SHA256>(&to_client_finished);
    assert_eq!(hash, h(RES_MASTER_HASH));
    let main = EarlySecret::<SHA256>::without_psk()
        .unwrap()
        .into_handshake_secret(&shared_secret())
        .unwrap()
        .into_main_secret()
        .unwrap();
    let resumption: ResumptionSecret<SHA256> = main.resumption_secret(&hash).unwrap();
    let psk = resumption.ticket_psk(&[0, 0]).unwrap();
    assert_eq!(psk.bytes(), h(TICKET_PSK));
    assert_eq!(psk.security_strength(), SecurityStrength::_128bit);
    // The secret is the one the trace prints, from which the label gives the PSK.
    let mut out = [0u8; 32];
    hkdf_expand_label_out::<SHA256>(&key(RES_MASTER), b"resumption", &[0, 0], &mut out).unwrap();
    assert_eq!(out.to_vec(), h(TICKET_PSK));

    // "Because the ticket_nonce value is distinct for each NewSessionTicket message, a
    // different PSK will be derived for each ticket."
    assert_ne!(resumption.ticket_psk(&[0, 1]).unwrap().bytes(), h(TICKET_PSK));
    assert_ne!(resumption.ticket_psk(&[]).unwrap().bytes(), h(TICKET_PSK));
    // Over another transcript it is another secret.
    let other = main.resumption_secret(&transcript::<SHA256>(&TO_SERVER_FINISHED)).unwrap();
    assert_ne!(other.ticket_psk(&[0, 0]).unwrap().bytes(), h(TICKET_PSK));
    // `opaque ticket_nonce<0..255>`.
    assert!(resumption.ticket_psk(&[0; 255]).is_ok());
    let error = resumption.ticket_psk(&[0; 256]).err().unwrap();
    assert!(matches!(error, TLSError::KeySchedule(_)), "{error:?}");
    assert!(matches!(main.resumption_secret(&hash[..31]), Err(TLSError::KeySchedule(_))));
}

/// The whole schedule from the shared secret and the transcript: the four traffic
/// secrets' keys and ivs, both Finished values, and what the exporter secret gives.
#[test]
fn the_schedule_gives_the_traces_keys_ivs_and_finished_values() {
    let handshake = EarlySecret::<SHA256>::without_psk()
        .unwrap()
        .into_handshake_secret(&shared_secret())
        .unwrap();
    let to_server_hello = transcript::<SHA256>(&TO_SERVER_HELLO);
    let client_hs = handshake.client_traffic_secret(&to_server_hello).unwrap();
    let server_hs = handshake.server_traffic_secret(&to_server_hello).unwrap();
    assert_eq!(key_and_iv(&client_hs, 16), (h(C_HS_KEY), h(C_HS_IV)));
    assert_eq!(key_and_iv(&server_hs, 16), (h(S_HS_KEY), h(S_HS_IV)));

    // The server's Finished is over the handshake up to its CertificateVerify.
    let to_certificate_verify = transcript::<SHA256>(&TO_CERTIFICATE_VERIFY);
    let verify_data = server_hs.finished_verify_data(&to_certificate_verify).unwrap();
    assert_eq!(verify_data.to_vec(), h(SERVER_VERIFY_DATA));
    server_hs.verify_finished(&to_certificate_verify, &h(SERVER_VERIFY_DATA)).unwrap();

    let main: MainSecret<SHA256> = handshake.into_main_secret().unwrap();
    let to_server_finished = transcript::<SHA256>(&TO_SERVER_FINISHED);
    let client_ap = main.client_traffic_secret(&to_server_finished).unwrap();
    let server_ap = main.server_traffic_secret(&to_server_finished).unwrap();
    assert_eq!(key_and_iv(&client_ap, 16), (h(C_AP_KEY), h(C_AP_IV)));
    assert_eq!(key_and_iv(&server_ap, 16), (h(S_AP_KEY), h(S_AP_IV)));

    // The client's Finished is over the handshake up to the server's.
    let verify_data = client_hs.finished_verify_data(&to_server_finished).unwrap();
    assert_eq!(verify_data.to_vec(), h(CLIENT_VERIFY_DATA));
    client_hs.verify_finished(&to_server_finished, &h(CLIENT_VERIFY_DATA)).unwrap();

    let exporter: ExporterSecret<SHA256> = main.exporter_secret(&to_server_finished).unwrap();
    let mut exported = [0xFFu8; 40];
    assert_eq!(exporter.export_out(b"EXPORTER-test", b"a context", &mut exported), Ok(40));
    assert_eq!(exported.to_vec(), h(EXPORTED));
    exporter.export_out(b"EXPORTER-test", b"", &mut exported).unwrap();
    assert_eq!(exported.to_vec(), h(EXPORTED_NO_CONTEXT));
    // Another label is another secret.
    exporter.export_out(b"EXPORTER-other", b"", &mut exported).unwrap();
    assert_ne!(exported.to_vec(), h(EXPORTED_NO_CONTEXT));
    // As a key: the same bytes, typed as HKDF types what it derives from a key, at the
    // strength of the secret or of the length, whichever is the less.
    let mut key = KeyMaterial::<64>::default();
    assert_eq!(exporter.export_key_out(b"EXPORTER-test", b"a context", 40, &mut key), Ok(40));
    assert_eq!(key.ref_to_bytes(), h(EXPORTED));
    assert_eq!(key.key_type(), KeyType::CryptographicRandom);
    assert_eq!(key.security_strength(), SecurityStrength::_128bit);
    assert_eq!(exporter.export_key_out(b"EXPORTER-test", b"a context", 15, &mut key), Ok(15));
    assert_eq!(key.security_strength(), SecurityStrength::_112bit);
    // What is refused leaves nothing of what was there.
    for (label, len) in [(&b""[..], 40), (b"EXPORTER-test", 65), (b"EXPORTER-test", 0)] {
        exporter.export_key_out(b"EXPORTER-test", b"a context", 40, &mut key).unwrap();
        assert!(exporter.export_key_out(label, b"a context", len, &mut key).is_err());
        assert_eq!((key.key_len(), key.key_type()), (0, KeyType::Zeroized));
    }

    // The next generation of a traffic secret has its own key and iv.
    let client_ap_1 = client_ap.into_next_generation().unwrap();
    assert_eq!(key_and_iv(&client_ap_1, 16), (h(C_AP_1_KEY), h(C_AP_1_IV)));
}

/// The schedule over SHA-384, as TLS_AES_256_GCM_SHA384 runs it.
#[test]
fn the_schedule_runs_over_sha_384() {
    let handshake = EarlySecret::<SHA384>::without_psk()
        .unwrap()
        .into_handshake_secret(&shared_secret())
        .unwrap();
    let to_server_hello = transcript::<SHA384>(&TO_SERVER_HELLO);
    let client_hs = handshake.client_traffic_secret(&to_server_hello).unwrap();
    let server_hs = handshake.server_traffic_secret(&to_server_hello).unwrap();
    assert_eq!(key_and_iv(&client_hs, 32).0, h(SHA384_C_HS_KEY));
    assert_eq!(key_and_iv(&server_hs, 32).1, h(SHA384_S_HS_IV));

    let later = transcript::<SHA384>(&[CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS]);
    let verify_data: [u8; 48] = server_hs.finished_verify_data(&later).unwrap();
    assert_eq!(verify_data.to_vec(), h(SHA384_S_HS_VERIFY_DATA));
    server_hs.verify_finished(&later, &verify_data).unwrap();

    let main = handshake.into_main_secret().unwrap();
    let server_ap = main.server_traffic_secret(&later).unwrap();
    assert_eq!(key_and_iv(&server_ap, 32).0, h(SHA384_S_AP_KEY));
    let mut exported = [0u8; 100];
    main.exporter_secret(&later)
        .unwrap()
        .export_out(b"EXPORTER-test", b"a context", &mut exported)
        .unwrap();
    assert_eq!(exported.to_vec(), h(SHA384_EXPORTED));
}

/// The schedule over SM3, as TLS_SM4_GCM_SM3 and TLS_SM4_CCM_SM3 run it: "The hash function
/// for both cipher suites is SM3" (RFC 8998 Section 3.5), and nothing else of RFC 9846
/// Section 7.1 is changed.
#[test]
fn the_schedule_runs_over_sm3() {
    let handshake =
        EarlySecret::<SM3>::without_psk().unwrap().into_handshake_secret(&shared_secret()).unwrap();
    let to_server_hello = transcript::<SM3>(&TO_SERVER_HELLO);
    let client_hs = handshake.client_traffic_secret(&to_server_hello).unwrap();
    let server_hs = handshake.server_traffic_secret(&to_server_hello).unwrap();
    assert_eq!(key_and_iv(&client_hs, 16).0, h(SM3_C_HS_KEY));
    assert_eq!(key_and_iv(&server_hs, 16).1, h(SM3_S_HS_IV));

    let later = transcript::<SM3>(&[CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS]);
    let verify_data: [u8; 32] = server_hs.finished_verify_data(&later).unwrap();
    assert_eq!(verify_data.to_vec(), h(SM3_S_HS_VERIFY_DATA));
    server_hs.verify_finished(&later, &verify_data).unwrap();

    let main = handshake.into_main_secret().unwrap();
    let server_ap = main.server_traffic_secret(&later).unwrap();
    assert_eq!(key_and_iv(&server_ap, 16).0, h(SM3_S_AP_KEY));
    let server_ap_1 = server_ap.into_next_generation().unwrap();
    assert_eq!(key_and_iv(&server_ap_1, 16).0, h(SM3_S_AP_1_KEY));
    let mut exported = [0u8; 100];
    main.exporter_secret(&later)
        .unwrap()
        .export_out(b"EXPORTER-test", b"a context", &mut exported)
        .unwrap();
    assert_eq!(exported.to_vec(), h(SM3_EXPORTED));
    let psk = main.resumption_secret(&later).unwrap().ticket_psk(&[0, 0]).unwrap();
    assert_eq!(psk.bytes(), h(SM3_TICKET_PSK));
    // The secrets are as strong as the 128-bit key exchange they came of.
    assert_eq!(psk.security_strength(), SecurityStrength::_128bit);
}

/// A Finished that is not the handshake's is refused with the alert Section 4.5.3 names.
#[test]
fn a_wrong_finished_is_a_decrypt_error() {
    let secret = EarlySecret::<SHA256>::without_psk()
        .unwrap()
        .into_handshake_secret(&shared_secret())
        .unwrap()
        .server_traffic_secret(&transcript::<SHA256>(&TO_SERVER_HELLO))
        .unwrap();
    let hash = transcript::<SHA256>(&TO_CERTIFICATE_VERIFY);
    let good = h(SERVER_VERIFY_DATA);
    for i in [0, 15, 31] {
        let mut bad = good.clone();
        bad[i] ^= 1;
        assert_eq!(secret.verify_finished(&hash, &bad), Err(TLSError::FinishedMismatch));
    }
    // A verify_data of another length is not the structure: a decode_error.
    for wrong in [&good[..31], &[good.as_slice(), &[0]].concat(), &[]] {
        let result = secret.verify_finished(&hash, wrong);
        assert!(matches!(result, Err(TLSError::Decode(_))), "{result:?}");
        assert_eq!(result.unwrap_err().alert(), Some(AlertDescription::DecodeError));
    }
    // Over another transcript it is another value.
    let other = transcript::<SHA256>(&TO_SERVER_FINISHED);
    assert_eq!(secret.verify_finished(&other, &good), Err(TLSError::FinishedMismatch));
    assert_eq!(TLSError::FinishedMismatch.alert(), Some(AlertDescription::DecryptError));
    assert_eq!(TLSError::KeySchedule("").alert(), Some(AlertDescription::InternalError));
}

/// What does not fit `HkdfLabel`, or HKDF, is refused, and the output left zero.
#[test]
fn lengths_the_label_structure_does_not_hold_are_refused() {
    let secret = key(EARLY_SECRET);
    let refused = |label: &[u8], context: &[u8], out: &mut [u8]| {
        out.fill(0xFF);
        let result = hkdf_expand_label_out::<SHA256>(&secret, label, context, out);
        assert!(out.iter().all(|byte| *byte == 0));
        assert!(matches!(result, Err(TLSError::KeySchedule(_))), "{result:?}");
    };
    // "tls13 " and 249 bytes are the 255 the label's length octet holds.
    let mut out = [0u8; 32];
    hkdf_expand_label_out::<SHA256>(&secret, &[b'a'; 249], &[0; 255], &mut out).unwrap();
    assert_ne!(out, [0u8; 32]);
    refused(&[b'a'; 250], &[], &mut out);
    // `label<7..255>`: the prefix is six, so one byte of label is the least.
    hkdf_expand_label_out::<SHA256>(&secret, b"a", &[], &mut out).unwrap();
    refused(b"", &[], &mut out);
    refused(b"label", &[0; 256], &mut out);
    refused(b"label", &[], &mut []);
    // 255 blocks are HKDF's most.
    let mut long = vec![0u8; 255 * 32 + 1];
    hkdf_expand_label_out::<SHA256>(&secret, b"label", &[], &mut long[..255 * 32]).unwrap();
    refused(b"label", &[], &mut long);
    refused(b"label", &[], &mut vec![0u8; 0x1_0000]);
    // A secret shorter than the hash's output is no PRK.
    let short = KeyMaterial::<64>::from_bytes_as_type(&[0x5A; 31], KeyType::MACKey).unwrap();
    assert!(hkdf_expand_label_out::<SHA256>(&short, b"label", &[], &mut out).is_err());
}

/// A transcript hash of another length is not the suite's.
#[test]
fn a_transcript_hash_of_the_wrong_length_is_refused() {
    let handshake = EarlySecret::<SHA256>::without_psk()
        .unwrap()
        .into_handshake_secret(&shared_secret())
        .unwrap();
    let hash = transcript::<SHA256>(&TO_SERVER_HELLO);
    for wrong in [&hash[..31], &[hash.as_slice(), &[0]].concat(), &[]] {
        assert!(matches!(handshake.client_traffic_secret(wrong), Err(TLSError::KeySchedule(_))));
        assert!(matches!(handshake.server_traffic_secret(wrong), Err(TLSError::KeySchedule(_))));
    }
    let secret = handshake.server_traffic_secret(&hash).unwrap();
    assert!(matches!(
        secret.finished_verify_data::<32>(&hash[..31]),
        Err(TLSError::KeySchedule(_))
    ));
    assert!(matches!(
        secret.verify_finished(&hash[..31], &[0u8; 32]),
        Err(TLSError::KeySchedule(_))
    ));
    // A key of no length, and one longer than its buffer; the buffer is left zeroized.
    let mut key = KeyMaterial::<16>::from_bytes_as_type(&[0x5A; 16], KeyType::MACKey).unwrap();
    assert!(matches!(secret.key_out(0, &mut key), Err(TLSError::KeySchedule(_))));
    assert_eq!((key.key_len(), key.key_type()), (0, KeyType::Zeroized));
    key = KeyMaterial::<16>::from_bytes_as_type(&[0x5A; 16], KeyType::MACKey).unwrap();
    assert!(matches!(secret.key_out(17, &mut key), Err(TLSError::KeySchedule(_))));
    assert_eq!((key.key_len(), key.key_type()), (0, KeyType::Zeroized));
    assert!(secret.key::<0>().is_err());
    let main = handshake.into_main_secret().unwrap();
    assert!(main.client_traffic_secret(&hash[..31]).is_err());
    assert!(main.server_traffic_secret(&hash[..31]).is_err());
    assert!(main.exporter_secret(&hash[..31]).is_err());
    let exporter = main.exporter_secret(&hash).unwrap();
    let mut out = [0xFFu8; 16];
    assert!(exporter.export_out(&[b'a'; 250], b"", &mut out).is_err());
    assert_eq!(out, [0u8; 16]);
    out = [0xFF; 16];
    assert!(exporter.export_out(b"", b"", &mut out).is_err());
    assert_eq!(out, [0u8; 16]);
}

/// The secrets are as strong as the key exchange, whatever the hash.
#[test]
fn the_secrets_carry_the_key_exchanges_strength() {
    fn strengths<H: bouncycastle_digest::hkdf::HKDFParams + HashOneShot>(
        shared: &KeyMaterial<64>,
    ) -> [SecurityStrength; 6] {
        let handshake =
            EarlySecret::<H>::without_psk().unwrap().into_handshake_secret(shared).unwrap();
        let hash = transcript::<H>(&TO_SERVER_HELLO);
        let traffic = handshake.client_traffic_secret(&hash).unwrap();
        let handshake_strength = handshake.security_strength();
        let main = handshake.into_main_secret().unwrap();
        let application = main.server_traffic_secret(&hash).unwrap();
        [
            handshake_strength,
            traffic.security_strength(),
            main.security_strength(),
            application.security_strength(),
            traffic.into_next_generation().unwrap().security_strength(),
            application.into_next_generation().unwrap().security_strength(),
        ]
    }
    assert_eq!(strengths::<SHA256>(&shared_secret()), [SecurityStrength::_128bit; 6]);
    assert_eq!(strengths::<SHA384>(&shared_secret()), [SecurityStrength::_128bit; 6]);
    // SHA-256 holds 128 bits as a KDF, SHA-384 192.
    assert_eq!(strengths::<SHA256>(&strong_shared_secret()), [SecurityStrength::_128bit; 6]);
    assert_eq!(strengths::<SHA384>(&strong_shared_secret()), [SecurityStrength::_192bit; 6]);
}

/// The trace's shared secret as a 256-bit key exchange would type it.
fn strong_shared_secret() -> KeyMaterial<64> {
    let mut strong = shared_secret();
    bouncycastle_core::hazmat::do_hazardous_operations(&mut strong, |strong| {
        strong.set_security_strength(SecurityStrength::_256bit)
    })
    .unwrap();
    strong
}

/// A shared secret that is no key exchange's output starts no schedule: one that is
/// empty, zeroized, untyped, of no strength, or too short for HKDF to credit.
#[test]
fn a_shared_secret_that_is_no_key_is_refused() {
    fn refused<H: bouncycastle_digest::hkdf::HKDFParams>(shared: &KeyMaterial<64>) {
        let result = EarlySecret::<H>::without_psk().unwrap().into_handshake_secret(shared);
        let error = result.err().expect("the shared secret is refused");
        assert!(matches!(error, TLSError::KeySchedule(_)), "{error:?}");
        // The caller's fault, not the peer's.
        assert_eq!(error.alert(), Some(AlertDescription::InternalError));
    }
    let bytes = h(SHARED_SECRET);
    refused::<SHA256>(&KeyMaterial::new());
    let mut zeroized = shared_secret();
    zeroized.zeroize();
    refused::<SHA256>(&zeroized);
    refused::<SHA256>(&KeyMaterial::from_bytes_as_type(&bytes, KeyType::Unknown).unwrap());
    // A shared secret whose producer stated no strength.
    let unstated = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SharedSecret).unwrap();
    assert_eq!(unstated.security_strength(), SecurityStrength::None);
    refused::<SHA256>(&unstated);
    refused::<SHA384>(&unstated);
    // 16 bytes seed SHA-256's schedule, and are under the 24 SHA-384's wants.
    let mut short = KeyMaterial::<64>::from_bytes_as_type(&bytes[..16], KeyType::MACKey).unwrap();
    assert_eq!(short.security_strength(), SecurityStrength::_128bit);
    assert!(EarlySecret::<SHA256>::without_psk().unwrap().into_handshake_secret(&short).is_ok());
    refused::<SHA384>(&short);
    short.set_key_len(15).unwrap();
    refused::<SHA256>(&short);
}

/// A traffic key is as strong as its secret, not as its length: the label on the key
/// material, and what the cipher key made from it reports.
#[test]
fn a_traffic_key_carries_the_secrets_strength_into_the_cipher() {
    use bouncycastle_core::symmetric_key::{FromKeyMaterial, KeyStrength};
    use bouncycastle_symmetric::aes::{AES128Key, AES256Key};
    use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
    use bouncycastle_symmetric::modes::GCM;

    fn traffic<H: bouncycastle_digest::hkdf::HKDFParams + HashOneShot>(
        shared: &KeyMaterial<64>,
    ) -> TrafficSecret<H> {
        EarlySecret::<H>::without_psk()
            .unwrap()
            .into_handshake_secret(shared)
            .unwrap()
            .client_traffic_secret(&transcript::<H>(&TO_SERVER_HELLO))
            .unwrap()
    }

    // TLS_AES_256_GCM_SHA384 over a 128-bit key exchange: a 128-bit key of 32 bytes.
    let secret = traffic::<SHA384>(&shared_secret());
    let key: KeyMaterial<32> = secret.key().unwrap();
    assert_eq!(key.ref_to_bytes(), h(SHA384_C_HS_KEY));
    assert_eq!(key.key_type(), KeyType::SymmetricCipherKey);
    assert_eq!(key.security_strength(), SecurityStrength::_128bit);
    // The cipher refuses it as a 256-bit key, and takes it as the key it is.
    assert!(AES256Key::<GCM>::from_key_material(&key).is_err());
    let aes = AES256Key::<GCM>::from_key_material_allow_weak(&key).unwrap();
    assert_eq!(aes.security_strength(), SecurityStrength::_128bit);

    // TLS_CHACHA20_POLY1305_SHA256 likewise.
    let secret = traffic::<SHA256>(&shared_secret());
    let key: KeyMaterial<32> = secret.key().unwrap();
    assert_eq!(key.security_strength(), SecurityStrength::_128bit);
    assert!(ChaCha20Poly1305Key::from_key_material(&key).is_err());
    let chacha = ChaCha20Poly1305Key::from_key_material_allow_weak(&key).unwrap();
    assert_eq!(chacha.security_strength(), SecurityStrength::_128bit);

    // A key is no stronger than its length: 16 bytes of a 192-bit secret are 128 bits,
    // and 32 are the secret's 192.
    let secret = traffic::<SHA384>(&strong_shared_secret());
    assert_eq!(secret.security_strength(), SecurityStrength::_192bit);
    let key: KeyMaterial<16> = secret.key().unwrap();
    assert_eq!(key.security_strength(), SecurityStrength::_128bit);
    let aes = AES128Key::<GCM>::from_key_material(&key).unwrap();
    assert_eq!(aes.security_strength(), SecurityStrength::_128bit);
    let key: KeyMaterial<32> = secret.key().unwrap();
    assert_eq!(key.security_strength(), SecurityStrength::_192bit);
    let aes = AES256Key::<GCM>::from_key_material_allow_weak(&key).unwrap();
    assert_eq!(aes.security_strength(), SecurityStrength::_192bit);
}

/// A secret a device derived is `Hash.length` bytes that are not all zero, at a strength
/// that is one, and carries that strength or half the hash's output if that is less.
#[test]
fn a_secret_from_bytes_is_of_the_hashs_length_and_no_stronger_than_stated() {
    use SecurityStrength as S;
    use bouncycastle_tls::hazmat::key_schedule::ExporterSecret;
    let bytes = [0x5Au8; 48];
    let refused = |what| Some(TLSError::KeySchedule(what));
    let traffic = |bytes: &[u8], strength| TrafficSecret::<SHA256>::from_bytes(bytes, strength);
    let exporter = |bytes: &[u8], strength| ExporterSecret::<SHA256>::from_bytes(bytes, strength);
    for len in [31, 33, 48] {
        let wrong = refused("a secret is not of the hash's length");
        assert_eq!(traffic(&bytes[..len], S::_128bit).err(), wrong);
        assert_eq!(exporter(&bytes[..len], S::_128bit).err(), wrong);
    }
    assert_eq!(traffic(&[0; 32], S::_128bit).err(), refused("the secret is all zero"));
    assert_eq!(exporter(&[0; 32], S::_128bit).err(), refused("the secret is all zero"));
    assert_eq!(traffic(&bytes[..32], S::None).err(), refused("a secret with no strength"));
    assert_eq!(exporter(&bytes[..32], S::None).err(), refused("a secret with no strength"));
    for (stated, carried) in
        [(S::_112bit, S::_112bit), (S::_128bit, S::_128bit), (S::_256bit, S::_128bit)]
    {
        assert_eq!(traffic(&bytes[..32], stated).unwrap().security_strength(), carried);
    }
    let wide = TrafficSecret::<SHA384>::from_bytes(&bytes, S::_256bit).unwrap();
    assert_eq!(wide.security_strength(), S::_192bit);
}

/// The `HkdfLabel` written for a device is the info `hkdf_expand_label_out` expands
/// under, and what the structure or the buffer does not hold is refused.
#[test]
fn the_label_structure_is_the_info_of_the_expansion() {
    use bouncycastle_digest::hkdf::hazmat::expand_bytes_out;
    use bouncycastle_tls::hazmat::key_schedule::{MAX_HKDF_LABEL_LEN, hkdf_label_out};
    let secret = key("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
    let mut info = [0u8; MAX_HKDF_LABEL_LEN];
    for (label, context, len) in [(&b"key"[..], &b""[..], 16usize), (b"c hs traffic", &[7; 32], 32)]
    {
        let n = hkdf_label_out(label, context, len as u16, &mut info).unwrap();
        assert_eq!(n, 2 + 1 + 6 + label.len() + 1 + context.len());
        assert_eq!(&info[..3], &[0, len as u8, 6 + label.len() as u8]);
        assert_eq!(&info[3..9], b"tls13 ");
        let (mut direct, mut labelled) = (vec![0u8; len], vec![0u8; len]);
        expand_bytes_out::<SHA256>(&secret, &[&info[..n]], &mut direct).unwrap();
        hkdf_expand_label_out::<SHA256>(&secret, label, context, &mut labelled).unwrap();
        assert_eq!(direct, labelled);
        assert_eq!(
            hkdf_label_out(label, context, len as u16, &mut info[..n - 1]).err(),
            Some(TLSError::OutputTooShort { required: n })
        );
    }
    assert_eq!(hkdf_label_out(&[b'l'; 249], &[0; 255], 1, &mut info), Ok(MAX_HKDF_LABEL_LEN));
    let refused = |label: &[u8], context: &[u8]| {
        matches!(hkdf_label_out(label, context, 1, &mut [0u8; 600]), Err(TLSError::KeySchedule(_)))
    };
    assert!(refused(b"", b"") && refused(&[b'l'; 250], b"") && refused(b"l", &[0; 256]));
    // A refusal leaves nothing of what the buffer held.
    let mut stale = [0xa5u8; 16];
    assert!(hkdf_label_out(b"", b"", 1, &mut stale).is_err());
    assert_eq!(stale, [0u8; 16]);
    let mut stale = [0xa5u8; 8];
    assert!(hkdf_label_out(b"key", b"", 1, &mut stale).is_err());
    assert_eq!(stale, [0u8; 8]);
}
