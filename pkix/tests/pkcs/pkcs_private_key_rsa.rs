//! RSA private keys (RFC 8017 Appendix A.1.2) read from `PrivateKeyInfo` and written as one:
//! keys OpenSSL 3.0 made (`pkcs8_data`, `openssl genpkey -algorithm RSA` then
//! `openssl pkcs8 -topk8 -nocrypt`, with the public key of each from `openssl pkey -pubout`),
//! which are written back as OpenSSL wrote them, and what is refused.
#![cfg(all(feature = "rsa", feature = "std"))]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hex;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::rsa::{
    RSA2048, RSA3072, RSA4096, RSA8192, RSAPrivateComponents, RSAPrivateKey, RSAPublicComponents,
    RSASSA_PKCS1_v1_5, RSASSA_PSS,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Config, ErrorKind, Null, decode_from_slice};
use bouncycastle_pkix::operator::AnyPrivateKey;
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::{ExportablePrivateKey, rsa_private_components_from_info};
use bouncycastle_pkix::x509::algorithms::rsa_public_components_from_spki;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, SubjectPublicKeyInfo, oid,
};
use bouncycastle_rng::DefaultRNG;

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
    // The private exponent (3), which the key does not keep, with a bit changed, and as
    // an integer longer than the modulus.
    let mut changed = inner.to_vec();
    let (at, len) = integer(&changed, 3);
    changed[at + len - 1] ^= 0x04;
    malformed(read(&PrivateKeyInfo::new(rsa.clone(), &changed)));
    assert_eq!((len, inner[at - 4]), (256, 0x02), "d of the modulus length, no leading zero");
    let mut longer = inner[..at - 4].to_vec();
    longer.extend_from_slice(&[0x02, 0x82, 0x01, 0x01, 0x01]);
    longer.extend_from_slice(&inner[at..]);
    let outer = u16::try_from(longer.len() - 4).unwrap();
    longer[2..4].copy_from_slice(&outer.to_be_bytes());
    malformed(read(&PrivateKeyInfo::new(rsa.clone(), &longer)));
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

/// What `key` writes, encoded.
fn written<K: ExportablePrivateKey>(key: &K) -> Vec<u8> {
    let mut scratch = vec![0xA5u8; K::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let info = key.to_private_key_info(&mut scratch).unwrap();
    let mut der = vec![0u8; info.encoded_len().unwrap()];
    info.encode_out(&mut der).unwrap();
    der
}

/// A key is written as OpenSSL wrote it, octet for octet: a two-prime `RSAPrivateKey` under
/// `rsaEncryption` with NULL parameters, its `d` the inverse of `e` modulo
/// `LCM(p - 1, q - 1)`, and no public key beside it. The scheme the key is held under does
/// not show.
#[test]
fn openssl_keys_are_written_as_openssl_wrote_them() {
    let der = data("rsa-2048");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let pkcs1: RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA2048, SHA256>> = info.key().unwrap();
    assert_eq!(written(&pkcs1), der);
    let pss: RSAPrivateKey<RSASSA_PSS<RSA2048, SHA256>> = info.key().unwrap();
    assert_eq!(written(&pss), der);

    let der = data("rsa-3072");
    let key: RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA3072, SHA256>> =
        PrivateKeyInfo::from_der(&der).unwrap().key().unwrap();
    assert_eq!(written(&key), der);

    let der = data("rsa-4096");
    let key: RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA4096, SHA256>> =
        PrivateKeyInfo::from_der(&der).unwrap().key().unwrap();
    assert_eq!(written(&key), der);

    // The largest size: an `RSAPrivateKey` of 4.6 kB.
    let der = data("rsa-8192");
    let key: RSAPrivateKey<RSASSA_PSS<RSA8192, SHA256>> =
        PrivateKeyInfo::from_der(&der).unwrap().key().unwrap();
    assert_eq!(written(&key), der);

    // A key whose private exponent is an octet shorter than its modulus (the eighteenth
    // key OpenSSL made, looking for one): read with the octet restored, written without.
    let der = data("rsa-2048-short-d");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    assert_eq!(integer(info.private_key.as_bytes(), 3).1, 255);
    let key: RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA2048, SHA256>> = info.key().unwrap();
    assert_eq!(written(&key), der);

    // What is written is read as any key.
    assert!(AnyPrivateKey::from_private_key_info(&info).is_ok());
    let again = written(&key);
    assert!(
        AnyPrivateKey::from_private_key_info(&PrivateKeyInfo::from_der(&again).unwrap()).is_ok()
    );
}

/// The primes of RFC 10073 Appendix E's RSA-2048 key, as `crypto/modexp`'s
/// `rsa_private_exponent_tests` has them, and the inverse of `e = 65537` modulo
/// `(p - 1) * (q - 1)`, which is another private exponent than the one modulo
/// `LCM(p - 1, q - 1)` and of its length.
const P_2048: &str = "faf1b076026d0e21d596faaa6880bdaae8e2278469b64a48445ace4ba96f3fd0b16f5b9108ea2e5dd7baf450cad9585f7a064339e49da189a02311bc20d9f1115d40e97d04660ddbea929b009a37afc1c7b23b37b6f6a3d8b1c8874810ac82170d95ac3709f20aa5f5c2ca3e83992944b1051db7833bbb3af18b4fe1b09ae3b1";
const Q_2048: &str = "d7b03e7019fc0874a13cd285a226549516d9f0127eb9feb6563bc1f458bb5dbe34472b706520aec9cfc46b0a9bf1fae58427c720425413f14439f3799649e1535232dcb3894bdc7325efc5a457a138fb923a5ce4101d7d1afa850b9fcad06afd8b9deafb30b624c08bd4c788bb005809cbc4cf8bf018c857cdee2f150e996cc3";
const D_PHI_2048: &str = "2e975e8938ef2c6873edbe213cfcb63e42839f9f53f1877b98658c069a81980e0dafc952c570c138fe293f7079063ed2c3c2da00f89a98a3ec161d309dd6feaa817a77fb3719bbc822723dd2769e92e3155d6e965e699ba85a0be057cdb385548cf61b992583d00fafecd978d866e471085812fae402991674c67a9852c2a703e99e5249fd23a35aaa49f80dc69011c76aa52a3dce9db281ce7a0d0c5a4ea0ef9105ef77f7eefe3d15ba445cc02df5e0c91ba58cc375248c2e97c3ac64dfb84dcd39f0f1bfca798abc7069d870520029c0ae4fe1b07c937c968d6dc1c74c39d655e0f74c543334078dec131f0d2e046444d76a802d585353bc8c2267f27c35c1";

/// A key whose `privateExponent` is the inverse modulo `(p - 1) * (q - 1)` is read, and is
/// written with the inverse modulo the LCM: not as it was read.
#[test]
fn another_private_exponent_of_the_key_is_read_and_not_written_back() {
    type Key = RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA2048, SHA256>>;
    let (p, q) = (hex::decode(P_2048).unwrap(), hex::decode(Q_2048).unwrap());
    let key = Key::from_be_primes(&p, &q, &65537u64.to_be_bytes()).unwrap();
    let least = written(&key);
    let info = PrivateKeyInfo::from_der(&least).unwrap();

    let mut inner = info.private_key.as_bytes().to_vec();
    let (at, len) = integer(&inner, 3);
    let d_phi = hex::decode(D_PHI_2048).unwrap();
    assert_eq!(len, d_phi.len());
    assert_ne!(inner[at..at + len], d_phi[..]);
    inner[at..at + len].copy_from_slice(&d_phi);
    let other = PrivateKeyInfo::new(info.private_key_algorithm.clone(), &inner);

    let read: Key = other.key().unwrap();
    assert_eq!(read, key);
    assert_eq!(written(&read), least);
}

#[test]
fn a_generated_key_is_written_and_read_back() {
    type Key = RSAPrivateKey<RSASSA_PSS<RSA2048, SHA256>>;
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let der = written(&sk);
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    assert_eq!(info.private_key_algorithm.algorithm, oid::RSA_ENCRYPTION);
    assert!(matches!(info.private_key_algorithm.parameters, Some(AlgorithmParameters::Null(_))));
    assert!(info.public_key.is_none());
    let read: Key = info.key().unwrap();
    assert_eq!(read, sk);
    assert_eq!(read.pub_key().unwrap(), pk);
    assert_eq!(written(&read), der);
}

#[test]
fn what_is_not_written() {
    type Key = RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA2048, SHA256>>;
    // The integers laid out (1168) and encoded, 37 octets of headers and the key's own
    // encoding (648).
    const SCRATCH: usize = <Key as ExportablePrivateKey>::PRIVATE_KEY_INFO_SCRATCH_LEN;
    assert_eq!(SCRATCH, 2 * 1168 + 37 + 648);
    let mut scratch = vec![0xA5u8; SCRATCH];

    // A key that was never filled.
    assert!(matches!(
        Key::zeroized().to_private_key_info(&mut scratch),
        Err(PKIXError::InvalidForCreation(_))
    ));
    assert_eq!(scratch, vec![0u8; SCRATCH]);

    // A scratch short of the working copies, and one that holds them and is short of the
    // RSAPrivateKey: either way what is asked for is the scratch the type names, and
    // nothing of the key is left in it.
    let der = data("rsa-2048");
    let key: Key = PrivateKeyInfo::from_der(&der).unwrap().key().unwrap();
    for short in [1000, 1816, 2500] {
        scratch.fill(0xA5);
        let Err(PKIXError::ASN1(error)) = key.to_private_key_info(&mut scratch[..short]) else {
            panic!("a short scratch")
        };
        assert_eq!(*error.kind(), ErrorKind::InsufficientSize { required: SCRATCH });
        assert_eq!(scratch[..short], vec![0u8; short]);
    }

    // What is written is all that is left in the scratch.
    scratch.fill(0xA5);
    let len = key.to_private_key_info(&mut scratch).unwrap().private_key.as_bytes().len();
    assert_eq!(scratch[len..], vec![0u8; SCRATCH - len]);
}
