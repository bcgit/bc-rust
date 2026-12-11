//! CMS encrypted-data (RFC 5652 Section 8) under a password: the round trip, bare and in a
//! `ContentInfo`, and the output buffers.
#![cfg(feature = "pbe")]

use core::num::NonZeroU32;

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PkixError;
use bouncycastle_pkix::asn1::{Config, SliceReader};
use bouncycastle_pkix::cms::oid::{ID_DATA, ID_ENCRYPTED_DATA};
use bouncycastle_pkix::cms::{CmsError, ContentInfo, EncryptedData};
use bouncycastle_pkix::operator::pbe::{ID_PBES2, PBES2Decryptor, PBES2Encryptor};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"content that is encrypted under a password";

fn password(text: &[u8]) -> KeyMaterial<32> {
    KeyMaterial::from_bytes_as_type(text, KeyType::MACKey).unwrap()
}

fn encryptor<'s>(pw: &KeyMaterial<32>, scratch: &'s mut [u8]) -> PBES2Encryptor<'s, SHA256, 32> {
    let mut rng = DefaultRNG::default();
    let iterations = NonZeroU32::new(1000).unwrap();
    PBES2Encryptor::new(pw, &[7; 16], iterations, &mut rng, scratch).unwrap()
}

#[test]
fn encrypted_data_round_trips() {
    let pw = password(b"pw");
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
        Err(CmsError::X509(PkixError::NotAcceptedByPolicy))
    ));
    assert_eq!(plain, [0u8; 128]);
}

#[test]
fn encrypted_data_in_a_content_info() {
    let pw = password(b"pw");
    let mut scratch = [0u8; 128];
    let mut out = [0u8; 512];
    let enc = encryptor(&pw, &mut scratch);
    let expected = EncryptedData::encrypted_len(&ID_DATA, CONTENT.len(), &enc, true).unwrap();
    let len = EncryptedData::encrypt_content_info_out(&ID_DATA, CONTENT, enc, &mut out).unwrap();
    assert_eq!(len, expected);

    let info = ContentInfo::from_ber(&out[..len], &mut []).unwrap();
    assert_eq!(info.content_type, ID_ENCRYPTED_DATA);
    assert!(matches!(info.signed_data(), Err(CmsError::NotSignedData)));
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
