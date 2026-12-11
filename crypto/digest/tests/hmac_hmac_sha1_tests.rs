//! HMAC-SHA1 known-answer tests: RFC 2202, "Test Cases for HMAC-MD5 and HMAC-SHA-1", the seven
//! cases of Sec 3, transcribed from the downloaded text.

#[path = "hmac_common/mod.rs"]
mod common;

use bouncycastle_core::direction::{Decrypting, Encrypting};
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{Algorithm, AlgorithmOID, HashAlgParams, MACGenerator};
use bouncycastle_digest::hmac::*;
use bouncycastle_digest::hmac::{HMACKey, HMACParams};
use bouncycastle_digest::sha1::SHA1;
use common::{arr, test_hmac};

fn key<const N: usize>(bytes: &[u8]) -> KeyMaterial<N> {
    KeyMaterial::<N>::from_bytes_as_type(bytes, KeyType::MACKey).expect("a MAC key")
}

/// One RFC 2202 case: `(key, data, digest)`; `key` and `data` as bytes.
struct Case {
    key: Vec<u8>,
    data: Vec<u8>,
    digest: &'static str,
}

/// RFC 2202 Sec 3 (HMAC-SHA-1); the keys of cases 1, 3 and 5 are 20 bytes.
fn rfc2202_cases() -> Vec<Case> {
    vec![
        Case {
            key: vec![0x0b; 20],
            data: b"Hi There".to_vec(),
            digest: "b617318655057264e28bc0b6fb378c8ef146be00",
        },
        Case {
            key: b"Jefe".to_vec(),
            data: b"what do ya want for nothing?".to_vec(),
            digest: "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        },
        Case {
            key: vec![0xaa; 20],
            data: vec![0xdd; 50],
            digest: "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
        },
        Case {
            key: hex::decode("0102030405060708090a0b0c0d0e0f10111213141516171819").unwrap(),
            data: vec![0xcd; 50],
            digest: "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
        },
        Case {
            key: vec![0x0c; 20],
            data: b"Test With Truncation".to_vec(),
            digest: "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04",
        },
        Case {
            key: vec![0xaa; 80],
            data: b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            digest: "aa4ae5e15272d00e95705637ce8a3b55ed402112",
        },
        Case {
            key: vec![0xaa; 80],
            data: b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
                .to_vec(),
            digest: "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
        },
    ]
}

/// Each case through the MAC framework's key suite (one-shots, workers, every bit flip refused)
/// and the construction suite, and streamed in pieces. The key is built with the weak form, since
/// RFC 2202's short keys carry no security strength.
#[test]
fn rfc2202_hmac_sha1() {
    let cases = rfc2202_cases();
    for (i, c) in cases.iter().enumerate() {
        let material = key::<80>(&c.key);
        let expected = arr::<20>(c.digest);
        test_hmac::<20, SHA1>(&material, &c.data, &expected);
        let hmac_key = HMACKey::<SHA1>::from_key_material_allow_weak(&material).unwrap();
        let mut m = hmac_key.create_generator();
        for chunk in c.data.chunks(5) {
            m.do_update(chunk);
        }
        assert_eq!(m.do_final(), expected, "test_case {} streamed", i + 1);
    }
    // test_case 5's digest-96: the first 12 bytes of the tag.
    let k = HMACKey::<SHA1>::from_key_material(&key::<80>(&cases[4].key)).unwrap();
    assert_eq!(k.mac(&cases[4].data)[..12], arr::<12>("4c1a03424b55e07fe7f27be1"));
}

#[test]
fn names_strengths_and_oids() {
    assert_eq!(HMAC_SHA1::<Encrypting>::ALG_NAME, HMAC_SHA1_NAME);
    assert_eq!(HMAC_SHA1_NAME, "HMAC-SHA1");
    // The strength is half the hash's output length in bits, 80, which below 112 is None.
    assert_eq!(HMAC_SHA1::<Encrypting>::MAX_SECURITY_STRENGTH, SecurityStrength::None);
    assert_eq!(HMAC_SHA1::<Decrypting>::MAX_SECURITY_STRENGTH, SecurityStrength::None);
    assert_eq!(
        <SHA1 as HMACParams>::HMAC_MAX_SECURITY_STRENGTH,
        SecurityStrength::from_bits(SHA1::OUTPUT_LEN * 8 / 2)
    );
    // RFC 8018 Appendix B.1.1: id-hmacWithSHA1 is { digestAlgorithm 7 }.
    assert_eq!(HMAC_SHA1::<Encrypting>::OID, &[1, 2, 840, 113549, 2, 7]);
    assert_eq!(
        HMAC_SHA1::<Encrypting>::OID_DER,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07]
    );
}
