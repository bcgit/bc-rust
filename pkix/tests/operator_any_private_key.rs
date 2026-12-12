//! `AnyPrivateKey`: the key's type is read from the `PrivateKeyInfo` at run time, and its
//! signer under an algorithm named at run time signs what `AnyKeyVerifierProvider` verifies
//! under the public key OpenSSL gave for the key (`pkcs8_data`, `eddsa_data`).
#![cfg(all(
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "rsa",
    feature = "std"
))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_ec::ecdsa::ECDSA;
use bouncycastle_ec::ed448::Ed448;
use bouncycastle_ec::ed25519::Ed25519;
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_modexp::rsa::{
    Conventional, RSA2048, RSA3072, RSA4096, RSAPrivateKey, RSASSA_PKCS1_v1_5, RSASSA_PSS,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, ErrorKind, decode_from_slice};
use bouncycastle_pkix::operator::PrivateKeyHandle;
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, AnyPrivateKey, ContentSigner, ContentVerifier, ContentVerifierProvider,
    PKIXSignatureAlgorithm,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::x509::algorithms::ml_dsa_subject_public_key_info;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey,
    MLDSA87, MLDSA87_SIG_LEN, MLDSA87PrivateKey,
};
use bouncycastle_rng::DefaultRNG;

const MESSAGE: &[u8] = b"what the key's holder signs, given to the signer in two pieces";

fn data(dir: &str, name: &str) -> Vec<u8> {
    let path = format!("{}/tests/{dir}/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn id<A: PKIXSignatureAlgorithm<N>, const N: usize>() -> AlgorithmIdentifier<'static> {
    A::algorithm_identifier()
}

/// `key` signs under each of `algorithms`, the signature verifying under `spki` and not
/// over another message, and under none of `others`.
fn signs(
    key_der: &[u8],
    spki_der: &[u8],
    algorithms: &[AlgorithmIdentifier<'static>],
    others: &[AlgorithmIdentifier<'static>],
) {
    let key =
        AnyPrivateKey::from_private_key_info(&PrivateKeyInfo::from_der(key_der).unwrap()).unwrap();
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    // The key says what its public key's identifier says, and prints nothing of itself
    // but a type and an identifier.
    assert_eq!(key.algorithm(), spki.algorithm);
    let printed = format!("{key:?}");
    assert!(printed.contains("PrivateKey") && printed.len() < 200, "{printed}");
    let mut rng = DefaultRNG::default();
    let mut scratch = [0u8; 128];
    for algorithm in algorithms {
        let mut signer = key.signer(algorithm, &mut rng, &mut scratch).unwrap();
        assert_eq!(signer.algorithm_identifier(), *algorithm);
        let mut signature = vec![0u8; signer.max_signature_value_len()];
        signer.do_update(&MESSAGE[..10]);
        signer.do_update(&MESSAGE[10..]);
        let len = signer.do_final_out(&mut signature).unwrap();
        let signature = &signature[..len];

        let mut verifier = provider.verifier(algorithm, signature).unwrap();
        verifier.do_update(MESSAGE);
        verifier.do_verify_final().unwrap();
        let mut verifier = provider.verifier(algorithm, signature).unwrap();
        verifier.do_update(&MESSAGE[1..]);
        assert!(verifier.do_verify_final().is_err());

        // As a handle, the key signs the message whole into a buffer of the length it
        // names, and reports one octet fewer without writing to it.
        let handle: &dyn PrivateKeyHandle = &key;
        let max = handle.max_signature_len();
        assert!(len <= max);
        let mut whole = vec![0u8; max];
        let len = handle.sign_out(algorithm, &mut rng, MESSAGE, &mut whole).unwrap();
        let mut verifier = provider.verifier(algorithm, &whole[..len]).unwrap();
        verifier.do_update(MESSAGE);
        verifier.do_verify_final().unwrap();
        let mut short = vec![0xA5u8; max - 1];
        let refused = handle.sign_out(algorithm, &mut rng, MESSAGE, &mut short);
        assert!(
            matches!(&refused, Err(PKIXError::ASN1(e))
                if matches!(e.kind(), ErrorKind::InsufficientSize { required } if *required == max)),
            "{algorithm:?}: {refused:?}"
        );
        assert!(short.iter().all(|b| *b == 0xA5));
    }
    for algorithm in others {
        let handle: &dyn PrivateKeyHandle = &key;
        let refused = handle.sign_out(algorithm, &mut rng, MESSAGE, &mut [0u8; 8]);
        assert!(matches!(refused, Err(PKIXError::AlgorithmMismatch)), "{algorithm:?}");
        assert!(
            matches!(
                key.signer(algorithm, &mut rng, &mut scratch),
                Err(PKIXError::AlgorithmMismatch)
            ),
            "{algorithm:?}"
        );
    }
}

fn ec<C: bouncycastle_ec::ecdsa::ECDSACurve, const N: usize>(name: &str)
where
    ECDSA<C, SHA224>: PKIXSignatureAlgorithm<N>,
    ECDSA<C, SHA256>: PKIXSignatureAlgorithm<N>,
    ECDSA<C, SHA384>: PKIXSignatureAlgorithm<N>,
    ECDSA<C, SHA512>: PKIXSignatureAlgorithm<N>,
{
    signs(
        &data("pkcs8_data", name),
        &data("pkcs8_data", &format!("{name}-pub")),
        &[
            id::<ECDSA<C, SHA224>, N>(),
            id::<ECDSA<C, SHA256>, N>(),
            id::<ECDSA<C, SHA384>, N>(),
            id::<ECDSA<C, SHA512>, N>(),
        ],
        &[
            id::<Ed25519, 64>(),
            id::<MLDSA44, MLDSA44_SIG_LEN>(),
            rsa_ids::<RSA2048, 256>()[0].clone(),
        ],
    );
}

fn rsa_ids<K: bouncycastle_modexp::rsa::RSASize, const N: usize>()
-> [AlgorithmIdentifier<'static>; 8]
where
    RSASSA_PKCS1_v1_5<K, SHA224>: PKIXSignatureAlgorithm<N>,
    RSASSA_PKCS1_v1_5<K, SHA256>: PKIXSignatureAlgorithm<N>,
    RSASSA_PKCS1_v1_5<K, SHA384>: PKIXSignatureAlgorithm<N>,
    RSASSA_PKCS1_v1_5<K, SHA512>: PKIXSignatureAlgorithm<N>,
    RSASSA_PSS<K, SHA224, Conventional>: PKIXSignatureAlgorithm<N>,
    RSASSA_PSS<K, SHA256, Conventional>: PKIXSignatureAlgorithm<N>,
    RSASSA_PSS<K, SHA384, Conventional>: PKIXSignatureAlgorithm<N>,
    RSASSA_PSS<K, SHA512, Conventional>: PKIXSignatureAlgorithm<N>,
{
    [
        id::<RSASSA_PKCS1_v1_5<K, SHA224>, N>(),
        id::<RSASSA_PKCS1_v1_5<K, SHA256>, N>(),
        id::<RSASSA_PKCS1_v1_5<K, SHA384>, N>(),
        id::<RSASSA_PKCS1_v1_5<K, SHA512>, N>(),
        id::<RSASSA_PSS<K, SHA224, Conventional>, N>(),
        id::<RSASSA_PSS<K, SHA256, Conventional>, N>(),
        id::<RSASSA_PSS<K, SHA384, Conventional>, N>(),
        id::<RSASSA_PSS<K, SHA512, Conventional>, N>(),
    ]
}

#[test]
fn ec_keys_sign_ecdsa_with_each_hash() {
    ec::<P256, 64>("ec-p256");
    ec::<P384, 96>("ec-p384");
    ec::<P521, 132>("ec-p521");
    ec::<Secp256K1, 64>("ec-secp256k1");
    ec::<Bp256r1, 64>("ec-bp256r1");
    ec::<Bp384r1, 96>("ec-bp384r1");
    ec::<Bp512r1, 128>("ec-bp512r1");
}

#[test]
fn rsa_keys_sign_each_scheme_and_hash() {
    let others = [id::<ECDSA<P256, SHA256>, 64>(), id::<Ed448, 114>()];
    signs(
        &data("pkcs8_data", "rsa-2048"),
        &data("pkcs8_data", "rsa-2048-pub"),
        &rsa_ids::<RSA2048, 256>(),
        &others,
    );
    signs(
        &data("pkcs8_data", "rsa-3072"),
        &data("pkcs8_data", "rsa-3072-pub"),
        &rsa_ids::<RSA3072, 384>(),
        &others,
    );
    signs(
        &data("pkcs8_data", "rsa-4096"),
        &data("pkcs8_data", "rsa-4096-pub"),
        &rsa_ids::<RSA4096, 512>(),
        &others,
    );
}

#[test]
fn edwards_curve_keys_sign_with_the_message_in_the_scratch() {
    let (ed25519, ed448) = (id::<Ed25519, 64>(), id::<Ed448, 114>());
    signs(
        &data("eddsa_data", "ed25519"),
        &data("eddsa_data", "ed25519-pub"),
        core::slice::from_ref(&ed25519),
        &[ed448.clone(), id::<ECDSA<P256, SHA256>, 64>()],
    );
    signs(
        &data("eddsa_data", "ed448"),
        &data("eddsa_data", "ed448-pub"),
        core::slice::from_ref(&ed448),
        &[ed25519.clone(), id::<MLDSA87, MLDSA87_SIG_LEN>()],
    );

    // A scratch the message does not fit is reported by the final call; a key that
    // gathers nothing takes an empty one.
    let der = data("eddsa_data", "ed25519");
    let key =
        AnyPrivateKey::from_private_key_info(&PrivateKeyInfo::from_der(&der).unwrap()).unwrap();
    let mut rng = DefaultRNG::default();
    let mut short = [0u8; 8];
    let mut signer = key.signer(&ed25519, &mut rng, &mut short).unwrap();
    signer.do_update(MESSAGE);
    assert!(signer.do_final_out(&mut [0u8; 64]).is_err());

    let der = data("pkcs8_data", "ec-p256");
    let key =
        AnyPrivateKey::from_private_key_info(&PrivateKeyInfo::from_der(&der).unwrap()).unwrap();
    let mut signer = key.signer(&id::<ECDSA<P256, SHA256>, 64>(), &mut rng, &mut []).unwrap();
    signer.do_update(MESSAGE);
    signer.do_final_out(&mut [0u8; 80]).unwrap();
}

fn ml_dsa<K, A, const PK_LEN: usize, const N: usize>(name: &str)
where
    K: KeyPairGenerator + bouncycastle_pkix::pkcs::algorithms::PKCS8PrivateKey,
    K::PublicKey: PublicKey<PK_LEN>,
    K::Error: core::fmt::Debug,
    A: PKIXSignatureAlgorithm<N> + bouncycastle_pkix::operator::algorithms::MLDSAParameterSet<N>,
{
    let der = data("pkcs8_data", name);
    let typed: K = PrivateKeyInfo::from_der(&der).unwrap().key().unwrap();
    let public = typed.pub_key().unwrap().encode();
    let spki = ml_dsa_subject_public_key_info::<A, N>(&public).unwrap();
    let mut spki_der = vec![0u8; PK_LEN + 64];
    let len = bouncycastle_pkix::asn1::encode_to_slice(&spki, &mut spki_der).unwrap().len();
    signs(
        &der,
        &spki_der[..len],
        &[id::<A, N>()],
        &[id::<ECDSA<P256, SHA256>, 64>(), id::<Ed25519, 64>()],
    );
}

#[test]
fn ml_dsa_keys_sign_their_parameter_set() {
    for form in ["seed", "expanded", "both"] {
        ml_dsa::<MLDSA44PrivateKey, MLDSA44, 1312, MLDSA44_SIG_LEN>(&format!("ml-dsa-44-{form}"));
        ml_dsa::<MLDSA65PrivateKey, MLDSA65, 1952, MLDSA65_SIG_LEN>(&format!("ml-dsa-65-{form}"));
        ml_dsa::<MLDSA87PrivateKey, MLDSA87, 2592, MLDSA87_SIG_LEN>(&format!("ml-dsa-87-{form}"));
    }
    // A parameter set's key does not sign another's.
    let der = data("pkcs8_data", "ml-dsa-44-seed");
    let key =
        AnyPrivateKey::from_private_key_info(&PrivateKeyInfo::from_der(&der).unwrap()).unwrap();
    assert!(matches!(
        key.signer(&id::<MLDSA65, MLDSA65_SIG_LEN>(), &mut DefaultRNG::default(), &mut []),
        Err(PKIXError::AlgorithmMismatch)
    ));
}

#[test]
fn keys_that_do_not_sign_are_refused_when_read() {
    for name in ["x25519", "x448", "ml-kem-768-seed", "rsa-1024"] {
        let der = data("pkcs8_data", name);
        let info = PrivateKeyInfo::from_der(&der).unwrap();
        assert!(
            matches!(
                AnyPrivateKey::from_private_key_info(&info),
                Err(PKIXError::UnsupportedKeyAlgorithm)
            ),
            "{name}"
        );
    }
    // A key its own type refuses is refused as that type refuses it.
    let der = data("pkcs8_data", "ml-dsa-44-bad-both");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let typed = info.key::<MLDSA44PrivateKey>().map(|_| ());
    assert!(typed.is_err());
    assert_eq!(AnyPrivateKey::from_private_key_info(&info).map(|_| ()), typed);
}

#[test]
fn a_key_that_is_not_valid_is_refused_as_its_own_type_refuses_it() {
    // An EC key whose curve is not named by an object identifier is not one of those read.
    let der = data("pkcs8_data", "ec-p256");
    let mut info = PrivateKeyInfo::from_der(&der).unwrap();
    info.private_key_algorithm.parameters = None;
    assert_eq!(
        AnyPrivateKey::from_private_key_info(&info).map(|_| ()),
        Err(PKIXError::UnsupportedKeyAlgorithm)
    );

    // An RSA key is read at its modulus's size, and what is wrong with it is that size's
    // account: here the last octet of the coefficient, the key's last, is changed.
    let der = data("pkcs8_data", "rsa-2048");
    let info = PrivateKeyInfo::from_der(&der).unwrap();
    let mut inner = info.private_key.as_bytes().to_vec();
    *inner.last_mut().unwrap() ^= 0x04;
    let changed = PrivateKeyInfo::new(info.private_key_algorithm.clone(), &inner);
    let typed = changed.key::<RSAPrivateKey<RSASSA_PKCS1_v1_5<RSA2048, SHA256>>>().map(|_| ());
    assert!(matches!(typed, Err(PKIXError::Signature(_))), "{typed:?}");
    assert_eq!(AnyPrivateKey::from_private_key_info(&changed).map(|_| ()), typed);
}
