//! The record layer against RFC 8448 Section 3, "Simple 1-RTT Handshake": each record of
//! the trace is written from its payload and read back to it, under the keys and IVs the
//! trace prints. The constants are that section's octets as it prints them.

use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, FromKeyMaterial, KeyStrength,
};
use bouncycastle_digest::hkdf::HKDFParams;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_symmetric::aes::{AES128Key, AES256Key};
use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
use bouncycastle_symmetric::modes::{CCM, GCM};
use bouncycastle_symmetric::sm4::SM4Key;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::hazmat::key_schedule::{EarlySecret, TrafficSecret};
use bouncycastle_tls::hazmat::record::{RecordOpener, RecordSealer, TAG_LEN};
use bouncycastle_tls::record::{
    ContentType, HEADER_LEN, MAX_ENCRYPTED_LEN, MAX_FRAGMENT_LEN, RecordHeader, read_plaintext,
    write_initial_client_hello_out, write_plaintext_out,
};

const S_HS_KEY: &str = "3fce516009c21727d0f2e4e86ee403bc";
const S_HS_IV: &str = "5d313eb2671276ee13000b30";
const C_HS_KEY: &str = "dbfaa693d1762c5b666af5d950258d01";
const C_HS_IV: &str = "5bd3c71b836e0b76bb73265f";
const S_AP_KEY: &str = "9f02283b6c9c07efc26bb9f2ac92e356";
const S_AP_IV: &str = "cf782b88dd83549aadf1e984";
const C_AP_KEY: &str = "17422dda596ed5d9acd890e3c63f5051";
const C_AP_IV: &str = "5b78923dee08579033e523d9";
const CLIENT_HELLO_PAYLOAD: &str = concat!(
    "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef",
    "6283024dece7000006130113031302010000910000000b000900000673657276",
    "6572ff01000100000a00140012001d0017001800190100010101020103010400",
    "230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e",
    "51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603",
    "020308040805080604010501060102010402050206020202002d00020101001c",
    "00024001",
);
const CLIENT_HELLO_RECORD: &str = concat!(
    "16030100c4010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d99",
    "12ec18a2ef6283024dece7000006130113031302010000910000000b00090000",
    "06736572766572ff01000100000a00140012001d001700180019010001010102",
    "0103010400230000003300260024001d002099381de560e4bd43d23d8e435a7d",
    "bafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e04",
    "0305030603020308040805080604010501060102010402050206020202002d00",
    "020101001c00024001",
);
const SERVER_HELLO_PAYLOAD: &str = concat!(
    "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155",
    "772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdb",
    "f7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304",
);
const SERVER_HELLO_RECORD: &str = concat!(
    "160303005a020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb",
    "1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095",
    "fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304",
);
const SERVER_FLIGHT_PAYLOAD: &str = concat!(
    "080000240022000a00140012001d00170018001901000101010201030104001c",
    "00024001000000000b0001b9000001b50001b0308201ac30820115a003020102",
    "020102300d06092a864886f70d01010b0500300e310c300a0603550403130372",
    "7361301e170d3136303733303031323335395a170d3236303733303031323335",
    "395a300e310c300a0603550403130372736130819f300d06092a864886f70d01",
    "0101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c",
    "0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19e",
    "aa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e2",
    "2a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a",
    "8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304",
    "023000300b0603551d0f0404030205a0300d06092a864886f70d01010b050003",
    "81810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594",
    "365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd",
    "335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb",
    "2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b4",
    "2b4de100000f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f82",
    "4cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef78",
    "0c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671",
    "459e46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda",
    "65cdf5aea20d53dfacd42f74f3140000209b9b141d906337fbd2cbdce71df4de",
    "da4ab42c309572cb7fffee5454b78f0718",
);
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
const CLIENT_FINISHED_PAYLOAD: &str =
    concat!("14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2", "edd5ce61",);
const CLIENT_FINISHED_RECORD: &str = concat!(
    "170303003575ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc",
    "44d87f38f80338ac98fc46deb384bd1caeacab6867d726c40546",
);
const NEW_SESSION_TICKET_PAYLOAD: &str = concat!(
    "040000c90000001efad6aac502000000b22c035d829359ee5ff7af4ec9000000",
    "00262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785a",
    "bc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827",
    "db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529",
    "513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea61764",
    "6fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934a",
    "e4d3570008002a000400000400",
);
const NEW_SESSION_TICKET_RECORD: &str = concat!(
    "17030300de3a6b8f90414a97d6959c3487680de5134a2b240e6cffac116e95d4",
    "1d6af8f6b580dcf3d11d63c758db289a015940252f55713e061dc13e078891a3",
    "8efbcf5753ad8ef170ad3c7353d16d9da773b9ca7f2b9fa1b6c0d4a3d03f75e0",
    "9c30ba1e62972ac46f75f7b981be63439b2999ce13064615139891d5e4c5b406",
    "f16e3fc181a77ca475840025db2f0a77f81b5ab05b94c01346755f69232c8651",
    "9d86cbeeac87aac347d143f9605d64f650db4d023e70e952ca49fe5137121c74",
    "bc2697687e248746d6df353005f3bce18696129c8153556b3b6c6779b37bf159",
    "85684f",
);
const CLIENT_DATA_PAYLOAD: &str = concat!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f3031",
);
const CLIENT_DATA_RECORD: &str = concat!(
    "1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f",
    "2b9819a8a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae6",
    "3aeebb21694915e4",
);
const SERVER_DATA_PAYLOAD: &str = concat!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f3031",
);
const SERVER_DATA_RECORD: &str = concat!(
    "17030300432e937e11ef4ac740e538ad36005fc4a46932fc3225d05f82aa1b36",
    "e30efaf97d90e6dffc602dcb501a59a8fcc49c4bf2e5f0a21c0047c2abf33254",
    "0dd032e167c2955d",
);
const CLIENT_ALERT_PAYLOAD: &str = "0100";
const CLIENT_ALERT_RECORD: &str = "1703030013c9872760655666b74d7ff1153efd6db6d0b0e3";
const SERVER_ALERT_PAYLOAD: &str = "0100";
const SERVER_ALERT_RECORD: &str = "1703030013b58fd67166ebf599d24720cfbe7efa7a8864a9";

type Key = AES128Key<GCM>;

fn h(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).unwrap()
}

/// A key of the trace as the key schedule hands it over: a cipher key at the strength of
/// the trace's X25519 exchange, made the way a suite makes its key.
fn key(hex_str: &str) -> Key {
    let mut material =
        KeyMaterial::<16>::from_bytes_as_type(&h(hex_str), KeyType::SymmetricCipherKey).unwrap();
    material.set_security_strength(SecurityStrength::_128bit).unwrap();
    Key::from_key_material_allow_weak(&material).unwrap()
}

fn iv(hex_str: &str) -> [u8; 12] {
    h(hex_str).try_into().unwrap()
}

fn sealer(key_hex: &str, iv_hex: &str) -> RecordSealer<Key> {
    RecordSealer::new(key(key_hex), &iv(iv_hex))
}

fn opener(key_hex: &str, iv_hex: &str) -> RecordOpener<Key> {
    RecordOpener::new(key(key_hex), &iv(iv_hex))
}

/// A protected record over `inner` as it is given, type and padding included, at the
/// sequence number, for what a sealer does not write.
fn crafted(key_hex: &str, iv_hex: &str, sequence: u64, inner: &[u8]) -> Vec<u8> {
    let mut nonce = iv(iv_hex);
    for (byte, s) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
        *byte ^= s;
    }
    let length = (inner.len() + TAG_LEN) as u16;
    let mut record = vec![23, 3, 3, (length >> 8) as u8, length as u8];
    let mut body = inner.to_vec();
    let (_, tag) =
        key(key_hex).encrypt_detached_inplace_nonce(&nonce, &record.clone(), &mut body).unwrap();
    record.extend_from_slice(&body);
    record.extend_from_slice(&tag);
    record
}

fn open(opener: &mut RecordOpener<Key>, record: &[u8]) -> Result<(ContentType, Vec<u8>), TLSError> {
    let mut record = record.to_vec();
    let (content_type, len) = opener.open_inplace(&mut record)?;
    // What follows the content is zero.
    assert!(record[HEADER_LEN + len..].iter().all(|byte| *byte == 0));
    Ok((content_type, record[HEADER_LEN..][..len].to_vec()))
}

/// An error leaves nothing of the record's body.
fn refused(opener: &mut RecordOpener<Key>, record: &[u8]) -> TLSError {
    let mut record = record.to_vec();
    let error = opener.open_inplace(&mut record).unwrap_err();
    assert!(record[HEADER_LEN.min(record.len())..].iter().all(|byte| *byte == 0), "{error:?}");
    error
}

/// The two records of the trace sent before any key: the ClientHello under 0x0301, the
/// ServerHello under 0x0303.
#[test]
fn the_traces_plaintext_records_are_written_and_read() {
    let mut out = [0xFFu8; 300];
    let n = write_initial_client_hello_out(&h(CLIENT_HELLO_PAYLOAD), &mut out).unwrap();
    assert_eq!(out[..n], h(CLIENT_HELLO_RECORD));
    // What is not the record is cleared.
    assert_eq!(out[n..], [0; 300][n..]);
    let n =
        write_plaintext_out(ContentType::Handshake, &h(SERVER_HELLO_PAYLOAD), &mut out).unwrap();
    assert_eq!(out[..n], h(SERVER_HELLO_RECORD));
    for (record, payload) in
        [(CLIENT_HELLO_RECORD, CLIENT_HELLO_PAYLOAD), (SERVER_HELLO_RECORD, SERVER_HELLO_PAYLOAD)]
    {
        let record = h(record);
        assert_eq!(read_plaintext(&record), Ok((ContentType::Handshake, h(payload).as_slice())));
        let header = RecordHeader::read(record[..5].try_into().unwrap()).unwrap();
        assert_eq!(
            header,
            RecordHeader { content_type: ContentType::Handshake, length: record.len() - 5 }
        );
    }
}

/// Every protected record of the trace, each direction's in the order it was sent, since
/// the sequence number is part of the nonce.
#[test]
fn the_traces_protected_records_are_sealed_and_opened() {
    use ContentType::{Alert, ApplicationData, Handshake};
    let directions: [(&str, &str, &[(ContentType, &str, &str)]); 4] = [
        (S_HS_KEY, S_HS_IV, &[(Handshake, SERVER_FLIGHT_PAYLOAD, SERVER_FLIGHT_RECORD)]),
        (C_HS_KEY, C_HS_IV, &[(Handshake, CLIENT_FINISHED_PAYLOAD, CLIENT_FINISHED_RECORD)]),
        (
            S_AP_KEY,
            S_AP_IV,
            &[
                (Handshake, NEW_SESSION_TICKET_PAYLOAD, NEW_SESSION_TICKET_RECORD),
                (ApplicationData, SERVER_DATA_PAYLOAD, SERVER_DATA_RECORD),
                (Alert, SERVER_ALERT_PAYLOAD, SERVER_ALERT_RECORD),
            ],
        ),
        (
            C_AP_KEY,
            C_AP_IV,
            &[
                (ApplicationData, CLIENT_DATA_PAYLOAD, CLIENT_DATA_RECORD),
                (Alert, CLIENT_ALERT_PAYLOAD, CLIENT_ALERT_RECORD),
            ],
        ),
    ];
    for (key_hex, iv_hex, records) in directions {
        let mut sealer = sealer(key_hex, iv_hex);
        let mut opener = opener(key_hex, iv_hex);
        for (i, (content_type, payload, record)) in records.iter().enumerate() {
            let (payload, record) = (h(payload), h(record));
            assert_eq!(RecordSealer::<Key>::seal_out_len(payload.len(), 0), Ok(record.len()));
            let mut out = vec![0xFFu8; record.len() + 3];
            let n = sealer.seal_out(*content_type, &payload, 0, &mut out).unwrap();
            assert_eq!(out[..n], record);
            // What is not the record is cleared.
            assert_eq!(out[n..], [0; 3]);
            assert_eq!(sealer.records_sealed(), i as u64 + 1);
            assert_eq!(open(&mut opener, &record), Ok((*content_type, payload)));
            assert_eq!(opener.records_opened(), i as u64 + 1);
        }
    }
}

/// Padding is zeros after the type, and is not part of what is opened (Section 5.4); a
/// record of application data may be all padding.
#[test]
fn padding_is_written_and_taken_off() {
    let mut sealer = sealer(C_AP_KEY, C_AP_IV);
    let mut opener = opener(C_AP_KEY, C_AP_IV);
    let mut out = vec![0xFFu8; MAX_ENCRYPTED_LEN + HEADER_LEN];
    for (content_type, content, padding) in [
        (ContentType::ApplicationData, &b"hello"[..], 0),
        (ContentType::ApplicationData, b"hello", 1),
        (ContentType::ApplicationData, b"hello", 300),
        (ContentType::ApplicationData, b"", 0),
        (ContentType::ApplicationData, b"", 64),
        (ContentType::Handshake, b"\x18\x00\x00\x01\x00", 7),
        (ContentType::Alert, b"\x01\x00", 5),
        // Content that ends in zeros keeps them.
        (ContentType::ApplicationData, b"\x00\x00\x00", 9),
    ] {
        let n = sealer.seal_out(content_type, content, padding, &mut out).unwrap();
        assert_eq!(Ok(n), RecordSealer::<Key>::seal_out_len(content.len(), padding));
        assert_eq!(n, HEADER_LEN + content.len() + 1 + padding + TAG_LEN);
        assert_eq!(out[..3], [23, 3, 3]);
        assert_eq!(usize::from(u16::from_be_bytes([out[3], out[4]])), n - HEADER_LEN);
        assert_eq!(open(&mut opener, &out[..n]), Ok((content_type, content.to_vec())));
    }
    // What the sealer wrote as padding is what a record over the same plaintext holds.
    let mut sealer = self::sealer(C_AP_KEY, C_AP_IV);
    let n = sealer.seal_out(ContentType::ApplicationData, b"hello", 3, &mut out).unwrap();
    assert_eq!(out[..n], crafted(C_AP_KEY, C_AP_IV, 0, b"hello\x17\x00\x00\x00"));
}

/// The largest record, and what is over it (Sections 5.1, 5.2 and 5.4).
#[test]
fn the_size_limits_hold_both_ways() {
    let mut sealer = sealer(C_AP_KEY, C_AP_IV);
    let mut opener = opener(C_AP_KEY, C_AP_IV);
    let content = vec![0x5Au8; MAX_FRAGMENT_LEN + 1];
    let mut out = vec![0u8; MAX_ENCRYPTED_LEN + HEADER_LEN + 32];
    let n = sealer
        .seal_out(ContentType::ApplicationData, &content[..MAX_FRAGMENT_LEN], 0, &mut out)
        .unwrap();
    assert_eq!(n, HEADER_LEN + MAX_FRAGMENT_LEN + 1 + TAG_LEN);
    assert_eq!(
        open(&mut opener, &out[..n]),
        Ok((ContentType::ApplicationData, content[..MAX_FRAGMENT_LEN].to_vec()))
    );
    let n = sealer
        .seal_out(ContentType::ApplicationData, &content[..100], MAX_FRAGMENT_LEN - 100, &mut out)
        .unwrap();
    assert_eq!(open(&mut opener, &out[..n]).unwrap().1, content[..100]);

    let sealed = sealer.records_sealed();
    for (len, padding) in [
        (MAX_FRAGMENT_LEN + 1, 0),
        (MAX_FRAGMENT_LEN, 1),
        (0, MAX_FRAGMENT_LEN + 1),
        (1, usize::MAX),
    ] {
        out[..64].fill(0xFF);
        let result =
            sealer.seal_out(ContentType::ApplicationData, &content[..len], padding, &mut out);
        assert!(matches!(result, Err(TLSError::InvalidForSending(_))), "{result:?}");
        assert_eq!(RecordSealer::<Key>::seal_out_len(len, padding), result);
        // A refusal leaves nothing in the buffer.
        assert!(out.iter().all(|byte| *byte == 0));
    }
    // The longest record's length, and lengths whose sum does not fit a usize.
    assert_eq!(
        RecordSealer::<Key>::seal_out_len(MAX_FRAGMENT_LEN, 0),
        Ok(HEADER_LEN + MAX_FRAGMENT_LEN + 1 + TAG_LEN)
    );
    for (len, padding) in [(usize::MAX, 1), (usize::MAX, usize::MAX), (usize::MAX - 21, 0)] {
        assert!(RecordSealer::<Key>::seal_out_len(len, padding).is_err());
    }
    // A refusal uses no sequence number.
    assert_eq!(sealer.records_sealed(), sealed);

    // A plaintext of 2^14 + 2 that does open is still over the limit.
    let mut inner = vec![0x5Au8; MAX_FRAGMENT_LEN + 2];
    inner[MAX_FRAGMENT_LEN + 1] = 23;
    let record = crafted(C_AP_KEY, C_AP_IV, 2, &inner);
    assert_eq!(refused(&mut opener, &record), TLSError::RecordOverflow);
    // And a record over 2^14 + 256 is not tried.
    let mut opener = self::opener(C_AP_KEY, C_AP_IV);
    let mut long = vec![0u8; HEADER_LEN + MAX_ENCRYPTED_LEN + 1];
    long[..5].copy_from_slice(&[23, 3, 3, 0x41, 0x01]);
    assert_eq!(opener.open_inplace(&mut long), Err(TLSError::RecordOverflow));
    assert_eq!(RecordHeader::read(&[23, 3, 3, 0x41, 0x01]), Err(TLSError::RecordOverflow));
    assert_eq!(
        RecordHeader::read(&[23, 3, 3, 0x41, 0x00]),
        Ok(RecordHeader { content_type: ContentType::ApplicationData, length: MAX_ENCRYPTED_LEN })
    );
    assert_eq!(opener.records_opened(), 0);
}

/// A record changed anywhere, or opened out of its turn, does not open.
#[test]
fn a_record_that_is_not_the_one_sent_is_a_bad_record_mac() {
    let record = h(SERVER_DATA_RECORD);
    // The trace's second record under the key: not the first.
    assert_eq!(refused(&mut opener(S_AP_KEY, S_AP_IV), &record), TLSError::BadRecordMAC);
    let at_one = || {
        let mut opener = opener(S_AP_KEY, S_AP_IV);
        open(&mut opener, &h(NEW_SESSION_TICKET_RECORD)).unwrap();
        opener
    };
    open(&mut at_one(), &record).unwrap();
    for i in [1, 2, 5, 6, record.len() / 2, record.len() - TAG_LEN, record.len() - 1] {
        let mut changed = record.clone();
        changed[i] ^= 0x01;
        let mut opener = at_one();
        assert_eq!(refused(&mut opener, &changed), TLSError::BadRecordMAC, "octet {i}");
        // The failure used no sequence number, though the connection is over.
        assert_eq!(opener.records_opened(), 1);
    }
    // Another key, another IV.
    assert_eq!(
        refused(&mut opener(C_AP_KEY, S_AP_IV), &h(NEW_SESSION_TICKET_RECORD)),
        TLSError::BadRecordMAC
    );
    assert_eq!(
        refused(&mut opener(S_AP_KEY, C_AP_IV), &h(NEW_SESSION_TICKET_RECORD)),
        TLSError::BadRecordMAC
    );
    // Shorter than a tag, and a tag alone over nothing.
    for len in [0usize, 1, 15] {
        let mut short = vec![23, 3, 3, 0, len as u8];
        short.extend(vec![0xA5u8; len]);
        assert_eq!(refused(&mut at_one(), &short), TLSError::BadRecordMAC, "{len}");
    }
}

/// What opens and is not a record a peer may send (Sections 5 and 5.4).
#[test]
fn a_record_that_opens_to_what_may_not_be_sent_is_unexpected() {
    let unexpected = |inner: &[u8]| {
        let mut opener = opener(C_HS_KEY, C_HS_IV);
        let error = refused(&mut opener, &crafted(C_HS_KEY, C_HS_IV, 0, inner));
        assert!(matches!(error, TLSError::UnexpectedMessage(_)), "{inner:02x?}: {error:?}");
        // It did open.
        assert_eq!(opener.records_opened(), 1);
    };
    // No content type: nothing, or zeros only.
    unexpected(&[]);
    unexpected(&[0]);
    unexpected(&[0; 40]);
    // A type that is none, before and after the known ones, and change_cipher_spec.
    for unknown in [1u8, 19, 24, 99, 255] {
        unexpected(&[1, 2, 3, unknown]);
        unexpected(&[unknown, 0, 0]);
    }
    // An octet of the top bit alone is not zero: it is the type, and not padding after
    // the octet before it.
    unexpected(&[9, 23, 0x80]);
    unexpected(&[9, 23, 0x80, 0, 0]);
    unexpected(&[1, 20]);
    unexpected(&[1, 20, 0, 0]);
    // A handshake or alert record with no content, padded or not.
    unexpected(&[22]);
    unexpected(&[22, 0, 0, 0]);
    unexpected(&[21]);
    unexpected(&[21, 0]);
    // With one octet of content each is a record.
    for inner in [&[9u8, 22][..], &[9, 21, 0, 0]] {
        let mut opener = opener(C_HS_KEY, C_HS_IV);
        let (_, content) = open(&mut opener, &crafted(C_HS_KEY, C_HS_IV, 0, inner)).unwrap();
        assert_eq!(content, [9]);
    }

    // The outer type of a protected record is application_data.
    for outer in [20u8, 21, 22] {
        let mut record = h(CLIENT_FINISHED_RECORD);
        record[0] = outer;
        let mut opener = opener(C_HS_KEY, C_HS_IV);
        let error = refused(&mut opener, &record);
        assert!(matches!(error, TLSError::UnexpectedMessage(_)), "{error:?}");
        assert_eq!(opener.records_opened(), 0);
    }
    let mut record = h(CLIENT_FINISHED_RECORD);
    record[0] = 0;
    assert!(matches!(
        opener(C_HS_KEY, C_HS_IV).open_inplace(&mut record),
        Err(TLSError::UnexpectedMessage(_))
    ));
    // The legacy version is ignored on reading, though it is authenticated.
    let mut record = h(SERVER_HELLO_RECORD);
    record[1..3].copy_from_slice(&[0x7F, 0x12]);
    assert_eq!(read_plaintext(&record).unwrap().1, h(SERVER_HELLO_PAYLOAD));
}

/// What is handed over must be one whole record.
#[test]
fn a_buffer_that_is_not_one_record_is_refused() {
    let record = h(CLIENT_FINISHED_RECORD);
    for wrong in
        [&record[..4], &record[..record.len() - 1], &[record.as_slice(), &[0]].concat(), &[]]
    {
        let mut copy = wrong.to_vec();
        let mut opener = opener(C_HS_KEY, C_HS_IV);
        assert!(matches!(opener.open_inplace(&mut copy), Err(TLSError::InvalidInput(_))));
        // Nothing was touched.
        assert_eq!(copy, wrong);
        assert!(matches!(read_plaintext(wrong), Err(TLSError::InvalidInput(_))));
    }
    // The caller's framing, not the peer's record: no alert is the peer's to have.
    assert_eq!(TLSError::InvalidInput("").alert(), None);
    assert!(!format!("{}", TLSError::InvalidInput("x")).is_empty());
}

/// The rules for records sent and received without protection (Sections 5 and 5.1).
#[test]
fn plaintext_records_keep_the_rules_of_their_type() {
    let mut out = [0u8; 64];
    // change_cipher_spec is the one octet 0x01.
    let n = write_plaintext_out(ContentType::ChangeCipherSpec, &[1], &mut out).unwrap();
    assert_eq!(out[..n], [20, 3, 3, 0, 1, 1]);
    assert_eq!(read_plaintext(&out[..n]), Ok((ContentType::ChangeCipherSpec, &[1u8][..])));
    for wrong in [&[20u8, 3, 3, 0, 1, 2][..], &[20, 3, 3, 0, 2, 1, 1], &[20, 3, 3, 0, 0]] {
        assert!(matches!(read_plaintext(wrong), Err(TLSError::UnexpectedMessage(_))));
    }
    let n = write_plaintext_out(ContentType::Alert, &[2, 40], &mut out).unwrap();
    assert_eq!(read_plaintext(&out[..n]), Ok((ContentType::Alert, &[2u8, 40][..])));

    // Application data is never in the clear, either way.
    assert!(matches!(
        write_plaintext_out(ContentType::ApplicationData, b"data", &mut out),
        Err(TLSError::InvalidForSending(_))
    ));
    assert!(matches!(read_plaintext(&[23, 3, 3, 0, 1, 0]), Err(TLSError::UnexpectedMessage(_))));
    // Nor is a handshake or alert record empty.
    for content_type in [ContentType::Handshake, ContentType::Alert, ContentType::ChangeCipherSpec]
    {
        assert!(matches!(
            write_plaintext_out(content_type, &[], &mut out),
            Err(TLSError::InvalidForSending(_))
        ));
    }
    assert!(matches!(
        write_initial_client_hello_out(&[], &mut out),
        Err(TLSError::InvalidForSending(_))
    ));
    for empty in [[22u8, 3, 3, 0, 0], [21, 3, 3, 0, 0]] {
        assert!(matches!(read_plaintext(&empty), Err(TLSError::UnexpectedMessage(_))));
    }
    // An unknown type.
    for unknown in [0u8, 19, 24, 255] {
        assert!(matches!(
            read_plaintext(&[unknown, 3, 3, 0, 1, 0]),
            Err(TLSError::UnexpectedMessage(_))
        ));
        assert_eq!(ContentType::from_u8(unknown).ok(), None);
    }
    for content_type in [
        ContentType::ChangeCipherSpec,
        ContentType::Alert,
        ContentType::Handshake,
        ContentType::ApplicationData,
    ] {
        assert_eq!(ContentType::from_u8(content_type.to_u8()), Ok(content_type));
    }

    // 2^14 octets are a fragment, one more is not.
    let fragment = vec![1u8; MAX_FRAGMENT_LEN + 1];
    let mut long = vec![0u8; HEADER_LEN + MAX_FRAGMENT_LEN + 1];
    let n = write_plaintext_out(ContentType::Handshake, &fragment[..MAX_FRAGMENT_LEN], &mut long)
        .unwrap();
    assert_eq!(n, HEADER_LEN + MAX_FRAGMENT_LEN);
    assert_eq!(read_plaintext(&long[..n]).unwrap().1, &fragment[..MAX_FRAGMENT_LEN]);
    assert!(matches!(
        write_plaintext_out(ContentType::Handshake, &fragment, &mut long),
        Err(TLSError::InvalidForSending(_))
    ));
    // The refusal cleared the buffer.
    assert!(long.iter().all(|byte| *byte == 0));
    long[..5].copy_from_slice(&[22, 3, 3, 0x40, 0x01]);
    assert_eq!(read_plaintext(&long), Err(TLSError::RecordOverflow));
}

/// A buffer too short is reported with the length that serves, and nothing is sent.
#[test]
fn a_short_output_names_the_length_needed() {
    let mut out = [0xFFu8; 40];
    assert_eq!(
        write_plaintext_out(ContentType::Handshake, &[1; 36], &mut out),
        Err(TLSError::OutputTooShort { required: 41 })
    );
    // An `_out` function leaves nothing stale behind an error.
    assert_eq!(out, [0u8; 40]);
    out = [0xFF; 40];
    assert!(write_plaintext_out(ContentType::ApplicationData, b"data", &mut out).is_err());
    assert_eq!(out, [0u8; 40]);
    let mut sealer = sealer(C_HS_KEY, C_HS_IV);
    let payload = h(CLIENT_FINISHED_PAYLOAD);
    out = [0xFF; 40];
    assert_eq!(
        sealer.seal_out(ContentType::Handshake, &payload, 0, &mut out),
        Err(TLSError::OutputTooShort { required: 58 })
    );
    assert_eq!(out, [0u8; 40]);
    assert_eq!(sealer.records_sealed(), 0);
    // A change_cipher_spec is never protected.
    let mut out = [0xFFu8; 64];
    assert!(matches!(
        sealer.seal_out(ContentType::ChangeCipherSpec, &[1], 0, &mut out),
        Err(TLSError::InvalidForSending(_))
    ));
    assert_eq!(out, [0u8; 64]);
    for content_type in [ContentType::Handshake, ContentType::Alert] {
        out = [0xFF; 64];
        assert!(matches!(
            sealer.seal_out(content_type, &[], 4, &mut out),
            Err(TLSError::InvalidForSending(_))
        ));
        assert_eq!(out, [0u8; 64]);
    }
    // The first record is still the trace's.
    let n = sealer.seal_out(ContentType::Handshake, &payload, 0, &mut out).unwrap();
    assert_eq!(out[..n], h(CLIENT_FINISHED_RECORD));
}

/// A traffic secret of a 128-bit key exchange over `H`, both sides' copy of it.
fn traffic_secret<H: HKDFParams>() -> TrafficSecret<H> {
    let mut shared =
        KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SharedSecret).unwrap();
    bouncycastle_core::hazmat::do_hazardous_operations(&mut shared, |shared| {
        shared.set_security_strength(SecurityStrength::_128bit)
    })
    .unwrap();
    EarlySecret::<H>::without_psk()
        .unwrap()
        .into_handshake_secret(&shared)
        .unwrap()
        .client_traffic_secret(&[0x17; 64][..H::OUTPUT_LEN])
        .unwrap()
}

/// Seals two records under `sealer` and opens them under `opener`.
fn ping<K, const KEY_LEN: usize>(mut sealer: RecordSealer<K>, mut opener: RecordOpener<K>)
where
    K: AEADInPlaceEncryptionKey<KEY_LEN, 12, 16> + AEADInPlaceDecryptionKey<KEY_LEN, 12, 16>,
{
    let mut first = [0u8; 64];
    let mut second = [0u8; 64];
    let n = sealer.seal_out(ContentType::ApplicationData, b"ping", 2, &mut first).unwrap();
    assert_eq!(sealer.seal_out(ContentType::ApplicationData, b"ping", 2, &mut second), Ok(n));
    // The sequence number makes two records of one plaintext differ.
    assert_ne!(first, second);
    assert_eq!(opener.open_inplace(&mut first[..n]), Ok((ContentType::ApplicationData, 4)));
    assert_eq!(first[HEADER_LEN..][..4], *b"ping");
    assert_eq!(opener.open_inplace(&mut second[..n]), Ok((ContentType::ApplicationData, 4)));
}

/// The two suites whose key is longer than a 128-bit key exchange is strong, keyed from
/// the schedule as a suite keys them: the traffic key goes to the cipher as it is typed,
/// the cipher takes it as a weaker key, and the key object reports the exchange's strength.
#[test]
fn records_are_protected_under_the_schedules_32_byte_keys() {
    // TLS_CHACHA20_POLY1305_SHA256.
    let secret = traffic_secret::<SHA256>();
    let material: KeyMaterial<32> = secret.key().unwrap();
    assert_eq!(material.security_strength(), SecurityStrength::_128bit);
    assert!(ChaCha20Poly1305Key::from_key_material(&material).is_err());
    let key = || ChaCha20Poly1305Key::from_key_material_allow_weak(&material).unwrap();
    assert_eq!(key().security_strength(), SecurityStrength::_128bit);
    let iv = secret.iv().unwrap();
    ping(RecordSealer::new(key(), &iv), RecordOpener::new(key(), &iv));

    // TLS_AES_256_GCM_SHA384.
    let secret = traffic_secret::<SHA384>();
    let material: KeyMaterial<32> = secret.key().unwrap();
    assert_eq!(material.security_strength(), SecurityStrength::_128bit);
    assert!(AES256Key::<GCM>::from_key_material(&material).is_err());
    let key = || AES256Key::<GCM>::from_key_material_allow_weak(&material).unwrap();
    assert_eq!(key().security_strength(), SecurityStrength::_128bit);
    let iv = secret.iv().unwrap();
    ping(RecordSealer::new(key(), &iv), RecordOpener::new(key(), &iv));
}

/*** RFC 8998's two AEADs ***/

const SM4_KEY: &str = "0123456789ABCDEFFEDCBA9876543210";
const SM4_IV: &str = "00001234567800000000ABCD";
const SM4_PLAINTEXT: &str = concat!(
    "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB",
    "CCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD",
    "EEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFF",
    "EEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA",
);
const SM4_AAD: &str = "FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2";
/// RFC 8998 Appendix A.1, "SM4-GCM Test Vectors": the CipherText, then the Authentication
/// Tag.
const SM4_GCM_VECTOR: [&str; 2] = [
    concat!(
        "17F399F08C67D5EE19D0DC9969C4BB7D",
        "5FD46FD3756489069157B282BB200735",
        "D82710CA5C22F0CCFA7CBF93D496AC15",
        "A56834CBCF98C397B4024A2691233B8D",
    ),
    "83DE3541E4C2B58177E065A9BF7B62EC",
];
/// RFC 8998 Appendix A.2, "SM4-CCM Test Vectors": the same of it.
const SM4_CCM_VECTOR: [&str; 2] = [
    concat!(
        "48AF93501FA62ADBCD414CCE6034D895",
        "DDA1BF8F132F042098661572E7483094",
        "FD12E518CE062C98ACEE28D95DF4416B",
        "ED31A2F04476C18BB40C84A74B97DC5B",
    ),
    "16842D4FA186F56AB33256971FA110F4",
];

/// The appendix's key, as a suite's key type `K`.
fn sm4_key<K: FromKeyMaterial<16>>() -> K {
    let mut material =
        KeyMaterial::<16>::from_bytes_as_type(&h(SM4_KEY), KeyType::SymmetricCipherKey).unwrap();
    material.set_security_strength(SecurityStrength::_128bit).unwrap();
    K::from_key_material(&material).unwrap()
}

/// A vector of RFC 8998 Appendix A under the key type a suite protects its records with,
/// through the two calls the record layer makes. The vectors' associated data is 20
/// octets, which no record's is, so they are not records; then a record the sealer made
/// is opened by the same call under the nonce and the additional data of RFC 9846
/// Sections 5.2 and 5.3, and the sealer's records open under the opener.
fn an_rfc8998_vector_and_a_record<K>(vector: [&str; 2])
where
    K: FromKeyMaterial<16>
        + AEADInPlaceEncryptionKey<16, 12, 16>
        + AEADInPlaceDecryptionKey<16, 12, 16>,
{
    let (iv, key) = (iv(SM4_IV), sm4_key::<K>());
    let mut text = h(SM4_PLAINTEXT);
    let (_, tag) = key.encrypt_detached_inplace_nonce(&iv, &h(SM4_AAD), &mut text).unwrap();
    assert_eq!((&text, tag.to_vec()), (&h(vector[0]), h(vector[1])));
    key.decrypt_detached_inplace(&iv, &h(SM4_AAD), &mut text, &tag).unwrap();
    assert_eq!(text, h(SM4_PLAINTEXT));

    // The third record of a key: its sequence number is 2.
    let mut sealer = RecordSealer::new(sm4_key::<K>(), &iv);
    let mut record = [0u8; 64];
    for _ in 0..2 {
        sealer.seal_out(ContentType::ApplicationData, b"earlier", 0, &mut record).unwrap();
    }
    let n = sealer.seal_out(ContentType::Handshake, b"an SM4 record", 3, &mut record).unwrap();
    assert_eq!(n, HEADER_LEN + 13 + 1 + 3 + TAG_LEN);
    assert_eq!(record[..HEADER_LEN], [23, 3, 3, 0, 33]);
    let (header, body) = record[..n].split_at_mut(HEADER_LEN);
    let (body, tag) = body.split_at_mut(17);
    let mut nonce = iv;
    nonce[11] ^= 2;
    key.decrypt_detached_inplace(&nonce, header, body, (&*tag).try_into().unwrap()).unwrap();
    assert_eq!(body, b"an SM4 record\x16\0\0\0");

    ping(RecordSealer::new(sm4_key::<K>(), &iv), RecordOpener::new(sm4_key::<K>(), &iv));
}

/// "AEAD_SM4_GCM and AEAD_SM4_CCM, which stand for SM4 cipher in Galois/Counter mode and
/// SM4 cipher [GBT.32907-2016] in Counter with CBC-MAC mode" (RFC 8998 Section 3.5): each
/// gives its vector of Appendix A, and protects records.
#[test]
fn the_sm4_suites_keys_give_rfc_8998s_vectors() {
    an_rfc8998_vector_and_a_record::<SM4Key<GCM>>(SM4_GCM_VECTOR);
    // "The nonce length n is 12. The tag length t is 16" (Section 3.5.2).
    an_rfc8998_vector_and_a_record::<SM4Key<CCM<12, 16>>>(SM4_CCM_VECTOR);
    assert_ne!(SM4_GCM_VECTOR, SM4_CCM_VECTOR);
}

/// The two suites keyed from the schedule over SM3: a 16-byte key at the strength of the
/// key exchange, which the cipher takes as it is.
#[test]
fn records_are_protected_under_the_schedules_sm4_keys() {
    fn keyed<K>()
    where
        K: FromKeyMaterial<16>
            + KeyStrength
            + AEADInPlaceEncryptionKey<16, 12, 16>
            + AEADInPlaceDecryptionKey<16, 12, 16>,
    {
        let secret = traffic_secret::<SM3>();
        let material: KeyMaterial<16> = secret.key().unwrap();
        assert_eq!(material.security_strength(), SecurityStrength::_128bit);
        let key = || K::from_key_material(&material).unwrap();
        assert_eq!(key().security_strength(), SecurityStrength::_128bit);
        let iv = secret.iv().unwrap();
        ping(RecordSealer::new(key(), &iv), RecordOpener::new(key(), &iv));
    }
    keyed::<SM4Key<GCM>>();
    keyed::<SM4Key<CCM<12, 16>>>();
}

/// Each refusal of a record names the alert the RFC gives it.
#[test]
fn the_record_errors_name_their_alerts() {
    assert_eq!(TLSError::BadRecordMAC.alert(), Some(AlertDescription::BadRecordMAC));
    assert_eq!(TLSError::RecordOverflow.alert(), Some(AlertDescription::RecordOverflow));
    assert_eq!(TLSError::UnexpectedMessage("").alert(), Some(AlertDescription::UnexpectedMessage));
    assert_eq!(TLSError::RecordProtection("").alert(), Some(AlertDescription::InternalError));
    assert_eq!(TLSError::SequenceExhausted.alert(), None);
    for error in [
        TLSError::BadRecordMAC,
        TLSError::RecordOverflow,
        TLSError::UnexpectedMessage("x"),
        TLSError::RecordProtection("x"),
        TLSError::SequenceExhausted,
    ] {
        assert!(!format!("{error}").is_empty());
    }
}
