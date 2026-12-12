//! RSA private keys (RFC 8017 Appendix A.1.2) read from `PrivateKeyInfo`: keys OpenSSL 3.0
//! made (`pkcs8_data`, `openssl genpkey -algorithm RSA` then `openssl pkcs8 -topk8 -nocrypt`, with the public key of each from
//! `openssl pkey -pubout`), and what is refused.
#![cfg(all(feature = "rsa", feature = "std"))]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::rsa::{
    RSA2048, RSA3072, RSAPrivateComponents, RSAPrivateKey, RSAPublicComponents, RSASSA_PKCS1_v1_5,
    RSASSA_PSS,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Config, Null, decode_from_slice};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::rsa_private_components_from_info;
use bouncycastle_pkix::x509::algorithms::rsa_public_components_from_spki;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, SubjectPublicKeyInfo, oid,
};

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/pkcs8_data/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn public<K: bouncycastle_modexp::rsa::RSASize>(name: &str) -> RSAPublicComponents<K> {
    let der = data(&format!("{name}-pub"));
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&der, &Config::DER).unwrap();
    rsa_public_components_from_spki(&spki).unwrap()
}

#[test]
fn openssl_keys_are_read_under_any_scheme() {
    let der = data("rsa-2048");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let expected = public::<RSA2048>("rsa-2048");
    let components: RSAPrivateComponents<RSA2048> =
        rsa_private_components_from_info(&info).unwrap();
    assert_eq!((components.n(), components.e()), (expected.n(), expected.e()));
    let pkcs1: RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA2048, SHA256>> = info.key().unwrap();
    assert_eq!(pkcs1.pub_key().unwrap(), expected.key());
    let pss: RSAPrivateKey<RSASSA_PSS<RSA2048, SHA256>> = info.key().unwrap();
    assert_eq!(pss.pub_key().unwrap(), expected.key());

    let der = data("rsa-3072");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let expected = public::<RSA3072>("rsa-3072");
    let key: RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA3072, SHA256>> = info.key().unwrap();
    assert_eq!(key.pub_key().unwrap(), expected.key());

    // The public key beside it, when it is the key's.
    let spki_der = data("rsa-3072-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let with_public = info.clone().with_public_key(spki.subject_public_key.clone());
    rsa_private_components_from_info::<RSA3072>(&with_public).unwrap();
}

/// The offset of the `n`th INTEGER's contents in an `RSAPrivateKey` with a four-octet
/// SEQUENCE header, and their length.
fn integer(key: &[u8], n: usize) -> (usize, usize) {
    let mut at = 4;
    for i in 0.. {
        assert_eq!(key[at], 0x02);
        let (header, len) = match key[at + 1] {
            short @ ..=0x7F => (2, usize::from(short)),
            0x81 => (3, usize::from(key[at + 2])),
            0x82 => (4, usize::from(key[at + 2]) << 8 | usize::from(key[at + 3])),
            other => panic!("{other:#x}"),
        };
        if i == n {
            return (at + header, len);
        }
        at += header + len;
    }
    unreachable!()
}

#[test]
fn what_is_refused() {
    let der = data("rsa-2048");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let read =
        |info: &PrivateKeyInfo<'_>| rsa_private_components_from_info::<RSA2048>(info).map(|_| ());
    let malformed = |result: Result<(), PKIXError>| {
        assert!(
            matches!(result, Err(PKIXError::Signature(SignatureError::DecodingError(_)))),
            "{result:?}"
        );
    };

    // A key of another size, and one that is not rsaEncryption with NULL parameters.
    malformed(rsa_private_components_from_info::<RSA3072>(&info).map(|_| ()));
    let larger = data("rsa-3072");
    malformed(read(&PrivateKeyInfo::from_der(&larger).unwrap()));
    let inner = info.private_key.as_bytes();
    for algorithm in [
        AlgorithmIdentifier::new(oid::RSA_ENCRYPTION),
        AlgorithmIdentifier {
            algorithm: oid::ID_RSASSA_PSS,
            parameters: Some(AlgorithmParameters::Null(Null)),
        },
        AlgorithmIdentifier::new(oid::ID_ML_DSA_44),
    ] {
        let other = PrivateKeyInfo::new(algorithm, inner);
        assert_eq!(read(&other), Err(PKIXError::AlgorithmMismatch));
    }

    // Each of the values that are read, with a bit changed: the modulus (1), the public
    // exponent (2), the primes (4, 5), the CRT exponents (6, 7) and the coefficient (8).
    let rsa = info.private_key_algorithm.clone();
    for n in [1, 2, 4, 5, 6, 7, 8] {
        let mut changed = inner.to_vec();
        let (at, len) = integer(&changed, n);
        changed[at + len - 1] ^= 0x04;
        malformed(read(&PrivateKeyInfo::new(rsa.clone(), &changed)));
    }
    // The private exponent (3) is not read: the key works by the CRT values.
    let mut changed = inner.to_vec();
    let (at, len) = integer(&changed, 3);
    changed[at + len - 1] ^= 0x04;
    read(&PrivateKeyInfo::new(rsa.clone(), &changed)).unwrap();
    // A multi-prime key's version.
    let mut changed = inner.to_vec();
    let (at, _) = integer(&changed, 0);
    changed[at] = 1;
    malformed(read(&PrivateKeyInfo::new(rsa.clone(), &changed)));
    // Version 0 with something after the coefficient, where otherPrimeInfos goes.
    let mut changed = inner.to_vec();
    changed.extend_from_slice(&[0x30, 0x00]);
    let len = u16::try_from(changed.len() - 4).unwrap();
    changed[2..4].copy_from_slice(&len.to_be_bytes());
    malformed(read(&PrivateKeyInfo::new(rsa.clone(), &changed)));
    // A negative modulus.
    let mut changed = inner.to_vec();
    let (at, _) = integer(&changed, 1);
    assert_eq!(changed[at], 0);
    changed[at] = 0x80;
    assert!(read(&PrivateKeyInfo::new(rsa.clone(), &changed)).is_err());
    // The RSAPrivateKey is read as BER: a length in more octets than it needs.
    let mut ber = vec![0x30, 0x83, 0x00];
    ber.extend_from_slice(&inner[2..]);
    read(&PrivateKeyInfo::new(rsa.clone(), &ber)).unwrap();
    // Not an RSAPrivateKey.
    assert!(matches!(
        read(&PrivateKeyInfo::new(rsa.clone(), &inner[..inner.len() - 1])),
        Err(PKIXError::ASN1(_))
    ));

    // A public key beside it that is another key's, or has unused bits.
    let other_spki = data("rsa-3072-pub");
    let other = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&other_spki, &Config::DER).unwrap();
    malformed(read(&info.clone().with_public_key(other.subject_public_key.clone())));
    let own_spki = data("rsa-2048-pub");
    let own = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&own_spki, &Config::DER).unwrap();
    let mut bits = own.subject_public_key.data().to_vec();
    read(&info.clone().with_public_key(BitString::new(0, &bits).unwrap())).unwrap();
    *bits.last_mut().unwrap() &= 0xFE;
    malformed(read(&info.clone().with_public_key(BitString::new(1, &bits).unwrap())));
    // One of the key's size with another modulus, and the key's modulus with another
    // exponent.
    let mut bits = own.subject_public_key.data().to_vec();
    bits[40] ^= 0x10;
    malformed(read(&info.clone().with_public_key(BitString::new(0, &bits).unwrap())));
    let mut bits = own.subject_public_key.data().to_vec();
    *bits.last_mut().unwrap() ^= 0x02;
    malformed(read(&info.clone().with_public_key(BitString::new(0, &bits).unwrap())));
}
