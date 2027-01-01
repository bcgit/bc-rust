//! `SubjectPublicKeyInfo::public_key`: each key type is read from its own form and refuses
//! another algorithm's, another parameter set's or curve's, parameters that do not belong,
//! and a key not in whole octets.
#![cfg(all(feature = "ecdsa", feature = "mldsa", feature = "rsa"))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::ECCDHPublicKey;
use bouncycastle_ec::ecdsa::{ECDSACurve, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, PointFormat, Secp256K1};
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, SIG_LEN};
use bouncycastle_modexp::rsa::{
    Conventional, RSA2048, RSA3072, RSAPrivateKey, RSAPublicKey, RSASSA_PKCS1_v1_5, RSASSA_PSS,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Null};
use bouncycastle_pkix::x509::algorithms::{
    NamedCurve, SubjectPublicKey, ec_subject_public_key_info, ml_dsa_subject_public_key_info,
    rsa_pss_subject_public_key_info, rsa_public_key_out, rsa_subject_public_key_info,
};
use bouncycastle_pkix::x509::{AlgorithmParameters, SubjectPublicKeyInfo, oid};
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

/// OpenSSL 3's `ec -pubout -conv_form compressed` and `uncompressed` of one key on `C`: each
/// is read as the same key, and the key is written as either by what it prefers.
fn an_ec_key_in_both_forms<C, const PK_LEN: usize>(curve: &str)
where
    C: NamedCurve + ECDSACurve + Curve<PkUncompressed = [u8; PK_LEN]>,
{
    let file = |form: &str| {
        let path = format!("{}/tests/spki_data/{curve}-{form}.der", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let (compressed_der, uncompressed_der) = (file("compressed"), file("uncompressed"));
    let written = |spki: &SubjectPublicKeyInfo<'_>| {
        let mut der = vec![0u8; spki.encoded_len().unwrap()];
        spki.encode_out(&mut der).unwrap();
        der
    };

    let from_compressed: ECDSAPublicKey<C, SHA256> =
        SubjectPublicKeyInfo::from_der(&compressed_der).unwrap().public_key().unwrap();
    let ecdsa: ECDSAPublicKey<C, SHA256> =
        SubjectPublicKeyInfo::from_der(&uncompressed_der).unwrap().public_key().unwrap();
    assert_eq!(from_compressed, ecdsa);
    let eccdh: ECCDHPublicKey<C> =
        SubjectPublicKeyInfo::from_der(&compressed_der).unwrap().public_key().unwrap();

    // Uncompressed until told otherwise, whichever form the key was read from.
    let mut scratch = [0xA5u8; PK_LEN];
    assert_eq!(written(&from_compressed.to_spki(&mut scratch).unwrap()), uncompressed_der);
    assert_eq!(written(&eccdh.to_spki(&mut scratch).unwrap()), uncompressed_der);

    let ecdsa = ecdsa.with_point_format(PointFormat::Compressed);
    let eccdh = eccdh.with_point_format(PointFormat::Compressed);
    assert_eq!(written(&ecdsa.to_spki(&mut scratch).unwrap()), compressed_der);
    assert_eq!(written(&eccdh.to_spki(&mut scratch).unwrap()), compressed_der);
    // In a scratch of the compressed point's length, and not in one an octet shorter.
    let len = C::PK_COMPRESSED_LEN;
    assert_eq!(written(&ecdsa.to_spki(&mut scratch[..len]).unwrap()), compressed_der);
    assert!(ecdsa.to_spki(&mut scratch[..len - 1]).is_err());
    assert!(eccdh.to_spki(&mut scratch[..len - 1]).is_err());

    let ecdsa = ecdsa.with_point_format(PointFormat::Uncompressed);
    assert_eq!(written(&ecdsa.to_spki(&mut scratch).unwrap()), uncompressed_der);
    assert!(ecdsa.to_spki(&mut scratch[..PK_LEN - 1]).is_err());
}

#[test]
fn an_ec_key_is_written_compressed_or_uncompressed_as_it_prefers() {
    an_ec_key_in_both_forms::<P256, 65>("p256");
    an_ec_key_in_both_forms::<P384, 97>("p384");
    an_ec_key_in_both_forms::<P521, 133>("p521");
}

/// A generated key on `C`, written compressed and read back, and its key identifier, which
/// is the written point's.
fn a_compressed_key_round_trips<C, const PK_LEN: usize>()
where
    C: NamedCurve + ECDSACurve + Curve<PkUncompressed = [u8; PK_LEN]>,
{
    let (pk, _) = ECDSAPrivateKey::<C, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
    let compressed = pk.with_point_format(PointFormat::Compressed);
    let (mut a, mut b) = ([0u8; PK_LEN], [0u8; PK_LEN]);
    let short = compressed.to_spki(&mut a).unwrap();
    let full = pk.to_spki(&mut b).unwrap();
    assert_eq!(short.subject_public_key.data(), compressed.encode_compressed().as_ref());
    assert_eq!(full.subject_public_key.data(), pk.encode().as_ref());
    assert_eq!(short.algorithm, full.algorithm);
    assert_eq!(short.public_key::<ECDSAPublicKey<C, SHA256>>().unwrap(), pk);
    assert_eq!(short.public_key::<ECCDHPublicKey<C>>().unwrap().encode(), pk.encode());
    assert_ne!(short.key_identifier(), full.key_identifier());
    // The vec-backed form writes what the key prefers as well.
    let mut grown = Vec::new();
    let spki = compressed.to_spki_vec_backed(&mut grown).unwrap();
    assert_eq!(spki.subject_public_key.data(), compressed.encode_compressed().as_ref());
}

#[test]
fn a_compressed_key_round_trips_on_every_named_curve() {
    a_compressed_key_round_trips::<P256, 65>();
    a_compressed_key_round_trips::<P384, 97>();
    a_compressed_key_round_trips::<P521, 133>();
    a_compressed_key_round_trips::<Secp256K1, 65>();
    a_compressed_key_round_trips::<Bp256r1, 65>();
    a_compressed_key_round_trips::<Bp384r1, 97>();
    a_compressed_key_round_trips::<Bp512r1, 129>();
}
