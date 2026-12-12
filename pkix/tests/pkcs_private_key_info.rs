//! PKCS #8 `PrivateKeyInfo` (RFC 5958 Section 2) against the private keys of the TLS test
//! credentials, which OpenSSL wrote: each decodes, names its algorithm and encodes back to
//! the same bytes; then the version rule and the `Debug` output.

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, ErrorKind, Null};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, oid};

#[path = "x509_common/mod.rs"]
mod common;

fn key_der(name: &str) -> Option<Vec<u8>> {
    let pem = common::tls_credentials_pem(name)?;
    Some(common::pem_block(&pem, "PRIVATE KEY"))
}

#[test]
fn the_test_credentials_decode_and_encode_back() {
    let cases = [
        ("x509-ca-key-rsa.pem", oid::RSA_ENCRYPTION, true),
        ("x509-ca-key-ecdsa.pem", oid::ID_EC_PUBLIC_KEY, false),
        ("x509-ca-key-ml_dsa_65.pem", oid::ID_ML_DSA_65, false),
        ("x509-ca-key-ed25519.pem", bouncycastle_pkix::asn1::oid!("1.3.101.112"), false),
    ];
    for (name, algorithm, null_parameters) in cases {
        let Some(der) = key_der(name) else {
            eprintln!("bc-test-data not found, skipping {name}");
            continue;
        };
        let key = PrivateKeyInfo::from_der(&der).unwrap();
        assert_eq!(key.version, 0, "{name}");
        assert_eq!(key.private_key_algorithm.algorithm, algorithm, "{name}");
        if null_parameters {
            // RFC 3370 Section 3.2: with rsaEncryption the parameters "MUST contain NULL".
            let null = Some(AlgorithmParameters::Null(Null));
            assert_eq!(key.private_key_algorithm.parameters, null);
            // An RSAPrivateKey is a SEQUENCE.
            assert_eq!(key.private_key.as_bytes()[0], 0x30);
        }
        assert!(key.public_key.is_none() && key.attributes.is_none(), "{name}");
        let mut out = vec![0xFFu8; der.len() + 8];
        assert_eq!(key.encoded_len().unwrap(), der.len(), "{name}");
        let len = key.encode_out(&mut out).unwrap();
        assert_eq!(&out[..len], &der[..], "{name}");
    }
}

/// A key built from parts, with and without its public key.
#[test]
fn built_values_round_trip_and_the_version_follows_the_public_key() {
    let algorithm = AlgorithmIdentifier::new(oid::ID_ML_DSA_65);
    let secret = [0xA5u8; 32];
    let v1 = PrivateKeyInfo::new(algorithm.clone(), &secret);
    let mut out = [0u8; 128];
    let len = v1.encode_out(&mut out).unwrap();
    // SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING (32) }
    assert_eq!(&out[..5], &[0x30, 50, 0x02, 0x01, 0x00]);
    let back = PrivateKeyInfo::from_der(&out[..len]).unwrap();
    assert_eq!(back.private_key.as_bytes(), &secret);
    assert_eq!(back.private_key_algorithm, algorithm);

    let public = [0x5Au8; 8];
    let v2 = PrivateKeyInfo::new(algorithm, &secret)
        .with_public_key(BitString::new(0, &public).unwrap());
    assert_eq!(v2.version, 1);
    let mut out2 = [0u8; 128];
    let len2 = v2.encode_out(&mut out2).unwrap();
    // The public key is `[1] IMPLICIT BIT STRING`: tag 0x81, nine octets with the unused-bits one.
    assert_eq!(&out2[len2 - 11..len2 - 8], &[0x81, 9, 0]);
    let back = PrivateKeyInfo::from_der(&out2[..len2]).unwrap();
    assert_eq!(back.version, 1);
    assert_eq!(back.public_key.unwrap().data(), &public);

    // A public key under v1 is refused both ways, as is a version past v2.
    let mut wrong = v2.clone();
    wrong.version = 0;
    assert!(wrong.encode_out(&mut [0u8; 128]).is_err());
    let mut v1_with_public = out2[..len2].to_vec();
    v1_with_public[4] = 0;
    assert!(PrivateKeyInfo::from_der(&v1_with_public).is_err());
    let mut v3 = out[..len].to_vec();
    v3[4] = 2;
    assert!(PrivateKeyInfo::from_der(&v3).is_err());
    // v2 without a public key is accepted ("should").
    let mut v2_bare = out[..len].to_vec();
    v2_bare[4] = 1;
    assert_eq!(PrivateKeyInfo::from_der(&v2_bare).unwrap().version, 1);

    // Trailing bytes are refused, and a short buffer is left zeroed.
    let mut trailing = out[..len].to_vec();
    trailing.push(0);
    assert!(PrivateKeyInfo::from_der(&trailing).is_err());
    let mut short = [0xFFu8; 20];
    let error = v1.encode_out(&mut short).unwrap_err();
    let PKIXError::ASN1(error) = error else { panic!("{error:?}") };
    assert!(matches!(error.kind(), ErrorKind::InsufficientSize { .. }));
    assert_eq!(short, [0u8; 20]);
}

#[test]
fn debug_does_not_print_the_key() {
    let secret = [0xA5u8; 32];
    let key = PrivateKeyInfo::new(AlgorithmIdentifier::new(oid::ID_ML_DSA_65), &secret);
    let text = format!("{key:?}");
    assert!(text.contains("private_key_len: 32"), "{text}");
    assert!(!text.contains("165") && !text.to_lowercase().contains("a5"), "{text}");
}

/// A key with attributes: the `[0]` set is written between the key and the public key and
/// read back as CMS attributes.
#[test]
fn attributes_round_trip() {
    use bouncycastle_pkix::asn1::{Any, SetOf};
    use bouncycastle_pkix::cms::Attribute;

    // A UTF8String "label" as the one value of a private attribute type.
    let value = [0x0C, 0x05, b'l', b'a', b'b', b'e', b'l'];
    let values = [Any::from_der(&value).unwrap()];
    let attributes = [Attribute {
        attr_type: bouncycastle_pkix::asn1::oid!("1.3.6.1.4.1.99999.1"),
        attr_values: SetOf::from_slice(&values),
    }];
    let secret = [0x5Au8; 32];
    let key = PrivateKeyInfo::new(AlgorithmIdentifier::new(oid::ID_ML_DSA_65), &secret)
        .with_attributes(SetOf::from_slice(&attributes));
    let mut out = [0u8; 128];
    let len = key.encode_out(&mut out).unwrap();
    // The attributes follow the 32-octet key under the IMPLICIT [0] tag.
    let at = out.windows(34).position(|w| w[..2] == [0x04, 0x20] && w[2..] == secret).unwrap();
    assert_eq!(out[at + 34], 0xA0);

    let back = PrivateKeyInfo::from_der(&out[..len]).unwrap();
    assert_eq!(back.version, 0);
    let read: Vec<_> = back.attributes.as_ref().unwrap().iter().map(|a| a.unwrap()).collect();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].attr_type, attributes[0].attr_type);
    assert_eq!(read[0].single_value().unwrap().raw(), &value);
}
