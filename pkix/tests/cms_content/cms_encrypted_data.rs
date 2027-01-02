//! CMS encrypted-data (RFC 5652 Section 8) under a password: the round trip, bare and in a
//! `ContentInfo`, and the output buffers.
#![cfg(all(feature = "alloc", feature = "pbe"))]

use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, Config, SliceReader, decode_from_slice};
use bouncycastle_pkix::cms::oid::{ID_DATA, ID_ENCRYPTED_DATA};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, EncryptedData};
use bouncycastle_pkix::operator::pbe::{ID_PBES2, PBES2Decryptor, PBES2Encryptor};
use bouncycastle_pkix::operator::{Password, PasswordDecryptor};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"content that is encrypted under a password";

fn password(text: &[u8]) -> Password {
    Password::from_bytes(text).unwrap()
}

fn encryptor<'s>(pw: &Password, scratch: &'s mut [u8]) -> PBES2Encryptor<'s, SHA256, 32> {
    let mut rng = DefaultRNG::default();
    let iterations = 1000;
    PBES2Encryptor::new(pw, &[7; 16], iterations, &mut rng, scratch).unwrap()
}

#[test]
fn encrypted_data_round_trips() {
    let pw = password(b"correct horse battery staple");
    let mut scratch = [0u8; 128];
    let mut out = [0xAAu8; 512];
    let enc = encryptor(&pw, &mut scratch);
    let expected = EncryptedData::encrypted_len(&ID_DATA, CONTENT.len(), &enc, false).unwrap();
    let len = EncryptedData::encrypt_out(&ID_DATA, CONTENT, enc, &mut out).unwrap();
    assert_eq!(len, expected);
    assert!(out[len..].iter().all(|b| *b == 0));

    let mut reader = SliceReader::new(&out[..len], &Config::DER);
    let data = reader.read::<EncryptedData<'_>>().unwrap();
    reader.finish().unwrap();
    // "If unprotectedAttrs is absent, then version MUST be 0."
    assert_eq!(data.version, 0);
    assert!(data.unprotected_attrs.is_none());
    let info = &data.encrypted_content_info;
    assert_eq!(info.content_type, ID_DATA);
    assert_eq!(info.content_encryption_algorithm.algorithm, ID_PBES2);

    let mut plain = [0xAAu8; 128];
    let n = data.decrypt_out(&PBES2Decryptor::new(&pw), &mut plain).unwrap();
    assert_eq!(&plain[..n], CONTENT);

    // The parameters in BER, their length in the long form, are read as they are in DER.
    let Some(AlgorithmParameters::Unknown(parameters)) =
        &info.content_encryption_algorithm.parameters
    else {
        panic!("PBES2 parameters")
    };
    let der = parameters.raw();
    assert!(der[1] < 0x80);
    let ber = [&[der[0], 0x81][..], &der[1..]].concat();
    let algorithm = AlgorithmIdentifier {
        algorithm: ID_PBES2,
        parameters: Some(AlgorithmParameters::Unknown(
            decode_from_slice::<Any<'_>>(&ber, &Config::BER).unwrap(),
        )),
    };
    let ciphertext = info.encrypted_content.as_ref().unwrap().as_bytes();
    let mut again = [0u8; 128];
    let n = PBES2Decryptor::new(&pw).decrypt_out(&algorithm, ciphertext, &mut again).unwrap();
    assert_eq!(&again[..n], CONTENT);
    // Into buffers sized by the calls: the content alone, and messages of the same lengths.
    assert_eq!(data.decrypt(&PBES2Decryptor::new(&pw)).unwrap(), CONTENT);
    let wrong = password(b"other");
    assert!(data.decrypt(&PBES2Decryptor::new(&wrong)).map_or(true, |plain| plain != CONTENT));
    let mut scratch = [0u8; 128];
    let by_vec = EncryptedData::encrypt(&ID_DATA, CONTENT, encryptor(&pw, &mut scratch)).unwrap();
    assert_eq!(by_vec.len(), len);
    let mut reader = SliceReader::new(&by_vec, &Config::DER);
    let again = reader.read::<EncryptedData<'_>>().unwrap();
    reader.finish().unwrap();
    assert_eq!(again.decrypt(&PBES2Decryptor::new(&pw)).unwrap(), CONTENT);
    let mut scratch = [0u8; 128];
    let wrapped =
        EncryptedData::encrypt_content_info(&ID_DATA, CONTENT, encryptor(&pw, &mut scratch))
            .unwrap();
    let info = ContentInfo::from_ber(&wrapped, &mut []).unwrap();
    assert_eq!(info.encrypted_data().unwrap().decrypt(&PBES2Decryptor::new(&pw)).unwrap(), CONTENT);

    // Another password, and a limit below the count: nothing is left in the buffer.
    let mut plain = [0xAAu8; 128];
    let wrong = password(b"pW");
    if data.decrypt_out(&PBES2Decryptor::new(&wrong), &mut plain).is_err() {
        assert_eq!(plain, [0u8; 128]);
    }
    let mut plain = [0xAAu8; 128];
    let limited = PBES2Decryptor::new(&pw).with_max_iterations(999);
    assert!(matches!(
        data.decrypt_out(&limited, &mut plain),
        Err(CMSError::PKIX(PKIXError::NotAcceptedByPolicy))
    ));
    assert_eq!(plain, [0u8; 128]);
}

#[test]
fn encrypted_data_in_a_content_info() {
    let pw = password(b"correct horse battery staple");
    let mut scratch = [0u8; 128];
    let mut out = [0u8; 512];
    let enc = encryptor(&pw, &mut scratch);
    let expected = EncryptedData::encrypted_len(&ID_DATA, CONTENT.len(), &enc, true).unwrap();
    let len = EncryptedData::encrypt_content_info_out(&ID_DATA, CONTENT, enc, &mut out).unwrap();
    assert_eq!(len, expected);

    let info = ContentInfo::from_ber(&out[..len], &mut []).unwrap();
    assert_eq!(info.content_type, ID_ENCRYPTED_DATA);
    assert!(matches!(info.signed_data(), Err(CMSError::NotSignedData)));
    let data = info.encrypted_data().unwrap();
    let mut plain = [0u8; 128];
    let n = data.decrypt_out(&PBES2Decryptor::new(&pw), &mut plain).unwrap();
    assert_eq!(&plain[..n], CONTENT);

    // Content of another type is not encrypted-data.
    let mut scratch = [0u8; 128];
    let mut bare = [0u8; 512];
    let bare_len =
        EncryptedData::encrypt_out(&ID_DATA, CONTENT, encryptor(&pw, &mut scratch), &mut bare)
            .unwrap();
    assert!(ContentInfo::from_ber(&bare[..bare_len], &mut []).is_err());

    // A buffer one octet short, for either form, is left clear.
    for in_content_info in [false, true] {
        let mut scratch = [0u8; 128];
        let enc = encryptor(&pw, &mut scratch);
        let needed =
            EncryptedData::encrypted_len(&ID_DATA, CONTENT.len(), &enc, in_content_info).unwrap();
        let mut short = vec![0xAAu8; needed - 1];
        let result = if in_content_info {
            EncryptedData::encrypt_content_info_out(&ID_DATA, CONTENT, enc, &mut short)
        } else {
            EncryptedData::encrypt_out(&ID_DATA, CONTENT, enc, &mut short)
        };
        assert!(result.is_err());
        assert!(short.iter().all(|b| *b == 0));
    }
}

/// [`CONTENT`] under password "pw", as bc-java's `CMSEncryptedDataGenerator` writes it with
/// `JcePKCSPBEOutputEncryptorBuilder(id_aes256_CBC)` and the default it had before 1.88, 2048
/// iterations: PBKDF2 with no `prf`, which is HMAC with SHA-1.
const BC_JAVA_SHA1: &str = concat!(
    "3081ab06092a864886f70d010706a0819d30819a02010030819406092a864886f70d010701305506092a8648",
    "86f70d01050d3048302706092a864886f70d01050c301a0414fda2361010e4d58b6c45e69598cd261b0b9afb",
    "2302020800301d060960864801650304012a04108dec7f5cfaa36044095c400afa8a3d02803047bb1daac43b",
    "daed3409d05506278a5ac4c18672fd4e5b571bb0be1c0f7f8b322410d8fb5dc6c6efb8715faab32a5218",
);

#[test]
fn encrypted_data_under_hmac_with_sha1_decrypts() {
    let der: Vec<u8> = (0..BC_JAVA_SHA1.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&BC_JAVA_SHA1[i..i + 2], 16).unwrap())
        .collect();
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    let data = info.encrypted_data().unwrap();
    assert_eq!(data.decrypt(&PBES2Decryptor::new(&password(b"pw"))).unwrap(), CONTENT);
}
