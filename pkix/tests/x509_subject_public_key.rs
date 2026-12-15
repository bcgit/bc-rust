//! `SubjectPublicKeyInfo::public_key`: each key type is read from its own form and refuses
//! another algorithm's, another parameter set's or curve's, parameters that do not belong,
//! and a key not in whole octets.
#![cfg(all(feature = "ecdsa", feature = "mldsa", feature = "rsa"))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::{P256, P384};
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, SIG_LEN};
use bouncycastle_modexp::rsa::{
    Conventional, RSA2048, RSA3072, RSAPrivateKey, RSAPublicKey, RSASSA_PKCS1_v1_5, RSASSA_PSS,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Null};
use bouncycastle_pkix::x509::algorithms::{
    ec_subject_public_key_info, ml_dsa_subject_public_key_info, rsa_pss_subject_public_key_info,
    rsa_public_key_out, rsa_subject_public_key_info,
};
use bouncycastle_pkix::x509::{AlgorithmParameters, oid};
use bouncycastle_pqc::mldsa::{
    MLDSA44PublicKey, MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey, MLDSA65PublicKey,
    MLDSA87PublicKey,
};
use bouncycastle_rng::DefaultRNG;

#[test]
fn an_ml_dsa_key_is_read_under_its_own_identifier() {
    let (pk, _) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let encoded = pk.encode();
    let spki = ml_dsa_subject_public_key_info::<MLDSA65, MLDSA65_SIG_LEN>(&encoded).unwrap();
    let read: MLDSA65PublicKey = spki.public_key().unwrap();
    assert_eq!(read, pk);

    // Another parameter set is another algorithm, whatever the octets.
    assert_eq!(spki.public_key::<MLDSA44PublicKey>(), Err(PKIXError::AlgorithmMismatch));
    assert_eq!(spki.public_key::<MLDSA87PublicKey>(), Err(PKIXError::AlgorithmMismatch));
    assert_eq!(
        spki.public_key::<ECDSAPublicKey<P256, SHA256>>(),
        Err(PKIXError::AlgorithmMismatch)
    );
    // Parameters "MUST be absent".
    let mut with_null = spki.clone();
    with_null.algorithm.parameters = Some(AlgorithmParameters::Null(Null));
    assert_eq!(with_null.public_key::<MLDSA65PublicKey>(), Err(PKIXError::AlgorithmMismatch));
    // A key is whole octets, and all of them.
    let mut bits = spki.clone();
    bits.subject_public_key = BitString::new(1, &encoded[..encoded.len() - 1]).unwrap();
    assert!(matches!(bits.public_key::<MLDSA65PublicKey>(), Err(PKIXError::Signature(_))));
    let mut short = spki.clone();
    short.subject_public_key = BitString::new(0, &encoded[..encoded.len() - 1]).unwrap();
    assert!(short.public_key::<MLDSA65PublicKey>().is_err());
}

#[test]
fn an_ec_key_is_read_on_its_named_curve() {
    let (pk, _) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
    let point = pk.encode();
    let spki = ec_subject_public_key_info::<P256>(&point).unwrap();
    let read: ECDSAPublicKey<P256, SHA256> = spki.public_key().unwrap();
    assert_eq!(read, pk);
    // The hash is the caller's: the same point is a key for SHA-384 too.
    let other_hash: ECDSAPublicKey<P256, SHA384> = spki.public_key().unwrap();
    assert_eq!(other_hash.encode(), point);

    assert_eq!(
        spki.public_key::<ECDSAPublicKey<P384, SHA384>>(),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(spki.public_key::<MLDSA65PublicKey>(), Err(PKIXError::AlgorithmMismatch));
    // The curve must be named.
    let mut unnamed = spki.clone();
    unnamed.algorithm.parameters = None;
    assert_eq!(
        unnamed.public_key::<ECDSAPublicKey<P256, SHA256>>(),
        Err(PKIXError::AlgorithmMismatch)
    );
    // A point that is not on the curve is not a key.
    let mut off = point;
    off[64] ^= 1;
    let off = ec_subject_public_key_info::<P256>(&off).unwrap();
    assert!(off.public_key::<ECDSAPublicKey<P256, SHA256>>().is_err());
    let bits = {
        let mut bits = spki.clone();
        bits.subject_public_key = BitString::new(3, &point).unwrap();
        bits
    };
    assert!(matches!(
        bits.public_key::<ECDSAPublicKey<P256, SHA256>>(),
        Err(PKIXError::Signature(_))
    ));
}

#[test]
fn an_rsa_key_is_read_as_the_scheme_its_identifier_allows() {
    type Pkcs1 = RSA2048_PKCS1_v1_5_SHA256;
    type Pss = RSASSA_PSS<RSA2048, SHA256, Conventional>;
    let (pk, _) = RSAPrivateKey::<Pkcs1>::generate(&mut DefaultRNG::default()).unwrap();
    let mut der = [0u8; SIG_LEN + 20];
    let len = rsa_public_key_out(pk.components(), &mut der).unwrap();

    // rsaEncryption serves either scheme.
    let spki = rsa_subject_public_key_info(&der[..len]).unwrap();
    let read: RSAPublicKey<Pkcs1> = spki.public_key().unwrap();
    assert_eq!(read, pk);
    let pss: RSAPublicKey<Pss> = spki.public_key().unwrap();
    assert_eq!(pss.components(), pk.components());
    // Another size is not this key's.
    assert!(spki.public_key::<RSAPublicKey<RSASSA_PKCS1_v1_5<RSA3072, SHA256>>>().is_err());
    assert_eq!(spki.public_key::<MLDSA65PublicKey>(), Err(PKIXError::AlgorithmMismatch));

    // id-RSASSA-PSS limits the key to PSS under its parameters.
    let limited = rsa_pss_subject_public_key_info::<SHA256, Conventional>(&der[..len]).unwrap();
    assert_eq!(limited.algorithm.algorithm, oid::ID_RSASSA_PSS);
    let pss: RSAPublicKey<Pss> = limited.public_key().unwrap();
    assert_eq!(pss.components(), pk.components());
    assert_eq!(limited.public_key::<RSAPublicKey<Pkcs1>>(), Err(PKIXError::AlgorithmMismatch));
    assert_eq!(
        limited.public_key::<RSAPublicKey<RSASSA_PSS<RSA2048, SHA384, Conventional>>>(),
        Err(PKIXError::AlgorithmMismatch)
    );
}
