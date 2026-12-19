//! SM2 with SM3 in certificates, private keys, certification paths, requests, CRLs and CMS,
//! with the signer's identifier chosen: keys, chains and signatures OpenSSL 3.0 made
//! (`sm2_data`, by its `make.sh`) and bc-java made (`bc_java/Sm2Interop.java`), what is
//! written here, and what is refused. The algorithm's own known answers are
//! `bouncycastle-ec`'s.
//!
//! OpenSSL signs and verifies under the empty identifier unless it is given one, and
//! bc-java under `1234567812345678`: the fixtures are under the second except where their
//! name says otherwise.
#![cfg(all(feature = "sm2", feature = "std"))]

use std::process::Command;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::OneShotVerifyingKey;
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey, der};
use bouncycastle_ec::sm2::{SM2, SM2PrivateKey, SM2PublicKey, SM2SignerId};
use bouncycastle_ec::{P256, Secp256K1};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, Int, Null, OID, OctetString, SequenceOf, decode_from_slice};
use bouncycastle_pkix::certpath::{
    CertPath, CertPathBuilder, CertPathReason, CertPathValidator, PKIXBuilderParameters,
    PKIXParameters, TrustAnchor, X509CertSelector,
};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignedDataBuilder, SignerIdentifier};
use bouncycastle_pkix::operator::sm2::{
    DEFAULT_SIGNER_ID, MAX_SIGNER_ID_LEN, SM2PrivateKeyHandle, SM2VerifierProvider,
};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, AnyPrivateKey, ContentSigner, ContentVerifier, ContentVerifierProvider,
    Credential, KeySigner, KeyVerifierProvider, OnePassVerifier, OnePassVerifierProvider,
    PKIXSignatureAlgorithm, PrivateKeyHandle, StreamingPrivateKeyHandle, VerifierPolicy,
    oid as operator_oid,
};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder, PrivateKeyInfo};
use bouncycastle_pkix::x509::algorithms::{
    NamedCurve, SubjectPublicKey, sm2_subject_public_key_info,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, BasicConstraints, CRLBuilder, Certificate,
    CertificateBuilder, CertificateList, ExtensionsBuilder, KeyUsage, NameBuilder,
    RevokedCertificate, SubjectPublicKeyInfo, Time, Validity, oid,
};
use bouncycastle_rng::DefaultRNG;

/// RFC 8998 Section 3.2.1's identifier for a TLS 1.3 signature.
const TLS_ID: SM2SignerId<'static> = SM2SignerId(b"TLSv1.3+GM+Cipher+Suite");
/// The identifier `make.sh` had the CA sign `ee_other_id` under.
const OTHER_ID: &[u8] = b"issuer@example.com";

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/sm2_data/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn key(name: &str) -> SM2PrivateKey {
    PrivateKeyInfo::from_der(&data(name)).unwrap().key().unwrap()
}

fn year(year: u16) -> Time {
    Time::new(year, 1, 1, 0, 0, 0).unwrap()
}

fn sm2_with_sm3() -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier::new(oid::SM2_WITH_SM3)
}

fn ecdsa_with_sha256() -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA256)
}

/// Whether `provider` accepts `value` as `algorithm`'s signature over `message`.
fn verifies<P: ContentVerifierProvider>(
    provider: &P,
    algorithm: &AlgorithmIdentifier<'_>,
    message: &[u8],
    value: &[u8],
) -> Result<(), PKIXError> {
    let mut verifier = provider.verifier(algorithm, value)?;
    verifier.do_update(message);
    verifier.do_verify_final()
}

fn is_invalid(result: Result<(), PKIXError>) -> bool {
    matches!(result, Err(PKIXError::Signature(SignatureError::SignatureVerificationFailed)))
}

#[test]
fn the_identifiers() {
    assert_eq!(DEFAULT_SIGNER_ID.0, b"1234567812345678");
    assert_eq!(<SM2 as PKIXSignatureAlgorithm<64>>::algorithm_identifier(), sm2_with_sm3());
    assert_eq!(
        <SM2 as PKIXSignatureAlgorithm<64>>::digest_algorithm_identifier().unwrap().algorithm,
        operator_oid::ID_SM3
    );
    assert_eq!(<SM2 as PKIXSignatureAlgorithm<64>>::MAX_SIGNATURE_VALUE_LEN, 72);
}

#[test]
fn keys_openssl_and_bc_java_made_are_read_and_written() {
    // OpenSSL's ECPrivateKey leaves the curve to the PrivateKeyInfo; bc-java's names it.
    for (key_name, certificate_name) in [
        ("ee.p8.der", "ee.der"),
        ("root.p8.der", "root.der"),
        ("bcjava_key.p8.der", "bcjava_cert.der"),
    ] {
        let (key_der, certificate_der) = (data(key_name), data(certificate_name));
        let info = PrivateKeyInfo::from_der(&key_der).unwrap();
        let sk: SM2PrivateKey = info.key().unwrap();
        let certificate = Certificate::from_der(&certificate_der).unwrap();
        let pk: SM2PublicKey = certificate.public_key().unwrap();
        assert_eq!(sk.pub_key().unwrap(), pk, "{key_name}");

        let spki = &certificate.tbs().subject_public_key_info;
        let mut scratch = [0u8; SM2PublicKey::SPKI_SCRATCH_LEN];
        assert_eq!(&pk.to_spki(&mut scratch).unwrap(), spki);
        let mut point = [0u8; 65];
        pk.encode_out(&mut point);
        assert_eq!(&sm2_subject_public_key_info(&point).unwrap(), spki);

        let mut scratch = [0u8; SM2PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
        let written = sk.to_private_key_info(&mut scratch).unwrap();
        assert_eq!(written.private_key_algorithm, info.private_key_algorithm);
        let again: SM2PrivateKey = written.key().unwrap();
        assert_eq!(again.pub_key().unwrap(), pk);

        let any = AnyPrivateKey::from_private_key_info(&info).unwrap();
        assert_eq!(any.algorithm(), spki.algorithm);
        assert_eq!(any.algorithm(), SM2PrivateKeyHandle::new(&sk).algorithm());
        assert_eq!(any.max_signature_len(), 72);
        assert!(!format!("{any:?}").is_empty());
    }
    let mut short = [0u8; 100];
    assert!(matches!(key("ee.p8.der").to_private_key_info(&mut short), Err(PKIXError::ASN1(_))));
}

#[test]
fn certificates_openssl_and_bc_java_made_verify() {
    for name in ["root.der", "bcjava_cert.der"] {
        let der = data(name);
        let certificate = Certificate::from_der(&der).unwrap();
        assert_eq!(certificate.signature_algorithm, sm2_with_sm3());
        let pk: SM2PublicKey = certificate.public_key().unwrap();
        certificate.verify_signature(&SM2VerifierProvider::new(&pk)).unwrap();
        certificate.verify_signature(&KeyVerifierProvider::<SM2, _, 64>::new(&pk)).unwrap();
        certificate
            .verify_signature(&AnyKeyVerifierProvider::from_certificate(&certificate).unwrap())
            .unwrap();
        // Under another identifier it is not the issuer's signature.
        let other = SM2VerifierProvider::new(&pk).with_signer_id(TLS_ID).unwrap();
        assert!(is_invalid(certificate.verify_signature(&other)));

        let mut tampered = der.clone();
        let at = tampered.len() / 2;
        tampered[at] ^= 0x01;
        if let Ok(certificate) = Certificate::from_der(&tampered) {
            assert!(certificate.verify_signature(&SM2VerifierProvider::new(&pk)).is_err());
        }
    }
    let request_der = data("ee.csr.der");
    let request = CertificationRequest::from_der(&request_der).unwrap();
    let pk: SM2PublicKey = request.info().subject_pk_info.public_key().unwrap();
    request.verify_signature(&SM2VerifierProvider::new(&pk)).unwrap();
    request
        .verify_signature(
            &AnyKeyVerifierProvider::from_spki(&request.info().subject_pk_info).unwrap(),
        )
        .unwrap();
}

#[test]
fn signatures_openssl_and_bc_java_made_verify_under_their_identifier() {
    let pk = key("ee.p8.der").pub_key().unwrap();
    let ee_der = data("ee.der");
    let spki_der = Certificate::from_der(&ee_der).unwrap().tbs().subject_public_key_info.clone();
    let message = b"the message OpenSSL signed";
    let (default, tls) = (data("message.default.sig"), data("message.tls.sig"));
    let algorithm = sm2_with_sm3();

    let under_default = SM2VerifierProvider::new(&pk);
    let under_tls = SM2VerifierProvider::new(&pk).with_signer_id(TLS_ID).unwrap();
    verifies(&under_default, &algorithm, message, &default).unwrap();
    verifies(&under_tls, &algorithm, message, &tls).unwrap();
    assert!(is_invalid(verifies(&under_default, &algorithm, message, &tls)));
    assert!(is_invalid(verifies(&under_tls, &algorithm, message, &default)));
    assert!(is_invalid(verifies(&under_tls, &algorithm, b"another message", &tls)));

    // The value at the end, and the key named at run time with the identifier a policy's.
    let mut one_pass = under_tls.one_pass_verifier(&algorithm).unwrap();
    one_pass.do_update(message);
    one_pass.do_verify_final(&tls).unwrap();
    let any = AnyKeyVerifierProvider::from_spki(&spki_der).unwrap();
    verifies(&any, &algorithm, message, &default).unwrap();
    assert!(is_invalid(verifies(&any, &algorithm, message, &tls)));
    let any = any.with_policy(VerifierPolicy::new().sm2_signer_id(TLS_ID.0).unwrap()).unwrap();
    verifies(&any, &algorithm, message, &tls).unwrap();
    assert!(is_invalid(verifies(&any, &algorithm, message, &default)));
    let mut one_pass = any.one_pass_verifier(&algorithm).unwrap();
    one_pass.do_update(message);
    one_pass.do_verify_final(&tls).unwrap();

    // The value is the DER form of what the key verifies.
    let mut raw = [0u8; 64];
    assert_eq!(der::decode(&tls, &mut raw).unwrap(), 64);
    pk.verify(message, TLS_ID, &raw).unwrap();

    let bc_java = key("bcjava_key.p8.der").pub_key().unwrap();
    let signature = data("bcjava_message.sig");
    let message = b"the message bc-java signed";
    let under_tls = SM2VerifierProvider::new(&bc_java).with_signer_id(TLS_ID).unwrap();
    verifies(&under_tls, &algorithm, message, &signature).unwrap();
    assert!(is_invalid(verifies(
        &SM2VerifierProvider::new(&bc_java),
        &algorithm,
        message,
        &signature
    )));
}

#[test]
fn what_is_not_sm2_with_sm3_is_refused() {
    let pk = key("ee.p8.der").pub_key().unwrap();
    let provider = SM2VerifierProvider::new(&pk);
    let signature = data("message.default.sig");
    let message = b"the message OpenSSL signed";

    // Parameters, which both writers leave out, and other algorithms.
    let with_null = AlgorithmIdentifier {
        algorithm: oid::SM2_WITH_SM3,
        parameters: Some(AlgorithmParameters::Null(Null)),
    };
    for algorithm in
        [with_null, ecdsa_with_sha256(), AlgorithmIdentifier::new(operator_oid::ID_SM3)]
    {
        assert_eq!(
            verifies(&provider, &algorithm, message, &signature),
            Err(PKIXError::AlgorithmMismatch)
        );
        assert!(matches!(
            provider.one_pass_verifier(&algorithm),
            Err(PKIXError::AlgorithmMismatch)
        ));
        let sk = key("ee.p8.der");
        let handle = SM2PrivateKeyHandle::new(&sk);
        let mut out = [0u8; 72];
        assert_eq!(
            handle.sign_out(message, &algorithm, &mut DefaultRNG::default(), &mut out),
            Err(PKIXError::AlgorithmMismatch)
        );
        assert!(matches!(
            handle.signer(&algorithm, &mut DefaultRNG::default(), &mut []),
            Err(PKIXError::AlgorithmMismatch)
        ));
    }

    // A value that is not the DER SEQUENCE, the raw r || s among them.
    let mut raw = [0u8; 64];
    der::decode(&signature, &mut raw).unwrap();
    let mut trailing = signature.clone();
    trailing.push(0);
    for value in [&raw[..], &trailing, &signature[..signature.len() - 1], &[]] {
        assert!(verifies(&provider, &sm2_with_sm3(), message, value).is_err());
    }

    // The digest of the content is SM3 and no other.
    let mut digest = [0u8; bouncycastle_pkix::operator::MAX_DIGEST_LEN];
    let sm3 = AlgorithmIdentifier::new(operator_oid::ID_SM3);
    let sha256 = AlgorithmIdentifier::new(operator_oid::ID_SHA256);
    assert_eq!(provider.content_digest_out(&sm3, b"abc", &mut digest).unwrap(), 32);
    assert!(provider.content_digest_out(&sha256, b"abc", &mut digest).is_err());

    // An identifier longer than SM2 allows is refused where it is given, not truncated; the
    // longest one signs and verifies.
    let long = [0x31u8; MAX_SIGNER_ID_LEN + 1];
    let (longest, too_long) = (&long[..MAX_SIGNER_ID_LEN], &long[..]);
    let refused = |e: Option<PKIXError>| {
        matches!(e, Some(PKIXError::Signature(SignatureError::LengthError(_))))
    };
    let sk = key("ee.p8.der");
    assert!(refused(SM2VerifierProvider::new(&pk).with_signer_id(SM2SignerId(too_long)).err()));
    assert!(refused(SM2PrivateKeyHandle::new(&sk).with_signer_id(SM2SignerId(too_long)).err()));
    assert!(refused(VerifierPolicy::new().sm2_signer_id(too_long).err()));
    let handle = SM2PrivateKeyHandle::new(&sk).with_signer_id(SM2SignerId(longest)).unwrap();
    let mut value = [0u8; 72];
    let len =
        handle.sign_out(message, &sm2_with_sm3(), &mut DefaultRNG::default(), &mut value).unwrap();
    let provider = SM2VerifierProvider::new(&pk).with_signer_id(SM2SignerId(longest)).unwrap();
    verifies(&provider, &sm2_with_sm3(), message, &value[..len]).unwrap();
    let shorter = SM2SignerId(&longest[1..]);
    let provider = SM2VerifierProvider::new(&pk).with_signer_id(shorter).unwrap();
    assert!(is_invalid(verifies(&provider, &sm2_with_sm3(), message, &value[..len])));
    let mut scratch = [0u8; 65];
    let any = AnyKeyVerifierProvider::from_spki(&pk.to_spki(&mut scratch).unwrap()).unwrap();
    let any = any.with_policy(VerifierPolicy::new().sm2_signer_id(longest).unwrap()).unwrap();
    verifies(&any, &sm2_with_sm3(), message, &value[..len]).unwrap();
}

/// `spki` with its curve replaced by `curve`.
fn on_curve<'a>(spki: &SubjectPublicKeyInfo<'a>, curve: OID<'static>) -> SubjectPublicKeyInfo<'a> {
    let mut spki = spki.clone();
    spki.algorithm.parameters = Some(AlgorithmParameters::OID(curve));
    spki
}

#[test]
fn an_sm2_key_is_not_an_ecdsa_key_and_an_ecdsa_key_is_not_an_sm2_key() {
    let ee_der = data("ee.der");
    let p256_der = data("p256root.der");
    let sm2_spki = Certificate::from_der(&ee_der).unwrap().tbs().subject_public_key_info.clone();
    let p256_spki = Certificate::from_der(&p256_der).unwrap().tbs().subject_public_key_info.clone();

    // Neither key type reads the other's SubjectPublicKeyInfo.
    assert_eq!(
        ECDSAPublicKey::<P256, SHA256>::from_spki(&sm2_spki).err(),
        Some(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(SM2PublicKey::from_spki(&p256_spki).err(), Some(PKIXError::AlgorithmMismatch));
    // Nor is one curve's point a key under the other's name.
    assert!(SM2PublicKey::from_spki(&on_curve(&p256_spki, oid::SM2P256V1)).is_err());
    assert!(ECDSAPublicKey::<P256, SHA256>::from_spki(&on_curve(&sm2_spki, P256::OID)).is_err());
    assert!(AnyKeyVerifierProvider::from_spki(&on_curve(&p256_spki, oid::SM2P256V1)).is_err());
    assert!(AnyKeyVerifierProvider::from_spki(&on_curve(&sm2_spki, Secp256K1::OID)).is_err());

    // An SM2 key verifies no ECDSA signature and an ECDSA key no SM2 signature, whatever
    // the value is.
    let sm2 = AnyKeyVerifierProvider::from_spki(&sm2_spki).unwrap();
    let p256 = AnyKeyVerifierProvider::from_spki(&p256_spki).unwrap();
    let signature = data("message.default.sig");
    let message = b"the message OpenSSL signed";
    verifies(&sm2, &sm2_with_sm3(), message, &signature).unwrap();
    assert_eq!(
        verifies(&sm2, &ecdsa_with_sha256(), message, &signature),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(
        verifies(&p256, &sm2_with_sm3(), message, &signature),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert!(matches!(
        sm2.one_pass_verifier(&ecdsa_with_sha256()),
        Err(PKIXError::AlgorithmMismatch)
    ));
    assert!(matches!(p256.one_pass_verifier(&sm2_with_sm3()), Err(PKIXError::AlgorithmMismatch)));
    let mut digest = [0u8; bouncycastle_pkix::operator::MAX_DIGEST_LEN];
    let sm3 = AlgorithmIdentifier::new(operator_oid::ID_SM3);
    let sha256 = AlgorithmIdentifier::new(operator_oid::ID_SHA256);
    assert!(sm2.content_digest_out(&sm3, b"abc", &mut digest).is_ok());
    assert!(sm2.content_digest_out(&sha256, b"abc", &mut digest).is_err());
    assert!(p256.content_digest_out(&sm3, b"abc", &mut digest).is_err());

    // The private keys likewise.
    let sm2_info_der = data("ee.p8.der");
    let sm2_info = PrivateKeyInfo::from_der(&sm2_info_der).unwrap();
    assert!(sm2_info.key::<ECDSAPrivateKey<P256, SHA256>>().is_err());
    let mut rng = DefaultRNG::default();
    let (_, p256_sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut scratch = [0u8; 256];
    let p256_info = p256_sk.to_private_key_info(&mut scratch).unwrap();
    assert!(p256_info.key::<SM2PrivateKey>().is_err());

    let sm2_any = AnyPrivateKey::from_private_key_info(&sm2_info).unwrap();
    let p256_any = AnyPrivateKey::from_private_key_info(&p256_info).unwrap();
    let mut out = [0u8; 80];
    assert_eq!(
        sm2_any.sign_out(message, &ecdsa_with_sha256(), &mut rng, &mut out),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(
        p256_any.sign_out(message, &sm2_with_sm3(), &mut rng, &mut out),
        Err(PKIXError::AlgorithmMismatch)
    );
    let len = sm2_any.sign_out(message, &sm2_with_sm3(), &mut rng, &mut out).unwrap();
    verifies(&sm2, &sm2_with_sm3(), message, &out[..len]).unwrap();
}

#[test]
fn malformed_keys_are_refused() {
    let ee_der = data("ee.der");
    let spki = Certificate::from_der(&ee_der).unwrap().tbs().subject_public_key_info.clone();
    let pk: SM2PublicKey = spki.public_key().unwrap();
    let mut point = [0u8; 65];
    pk.encode_out(&mut point);

    // The compressed form is read, as OpenSSL writes it, and is the same key.
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02 | (point[64] & 1);
    compressed[1..].copy_from_slice(&point[1..33]);
    let openssl_made = data("ee_compressed.spki.der");
    let compressed_spki =
        decode_from_slice::<SubjectPublicKeyInfo<'_>>(&openssl_made, &Config::DER).unwrap();
    assert_eq!(compressed_spki, sm2_subject_public_key_info(&compressed).unwrap());
    assert_eq!(SM2PublicKey::from_spki(&compressed_spki).unwrap(), pk);
    AnyKeyVerifierProvider::from_spki(&compressed_spki).unwrap();
    // The hybrid form, the other parity's point as this key, and a compressed point with
    // the uncompressed form's tag are not.
    let mut hybrid = point;
    hybrid[0] = 0x06 | (point[64] & 1);
    assert!(SM2PublicKey::from_spki(&sm2_subject_public_key_info(&hybrid).unwrap()).is_err());
    let mut other_parity = compressed;
    other_parity[0] ^= 0x01;
    let other_parity = sm2_subject_public_key_info(&other_parity).unwrap();
    assert_ne!(SM2PublicKey::from_spki(&other_parity).ok(), Some(pk));
    let mut mistagged = compressed;
    mistagged[0] = 0x04;
    assert!(SM2PublicKey::from_spki(&sm2_subject_public_key_info(&mistagged).unwrap()).is_err());

    // A point off the curve, a short one, and parameters that are not the curve.
    let mut off = point;
    off[64] ^= 0x01;
    assert!(SM2PublicKey::from_spki(&sm2_subject_public_key_info(&off).unwrap()).is_err());
    assert!(SM2PublicKey::from_spki(&sm2_subject_public_key_info(&point[..64]).unwrap()).is_err());
    let mut absent = spki.clone();
    absent.algorithm.parameters = None;
    assert_eq!(SM2PublicKey::from_spki(&absent).err(), Some(PKIXError::AlgorithmMismatch));
    let mut null = spki.clone();
    null.algorithm.parameters = Some(AlgorithmParameters::Null(Null));
    assert_eq!(SM2PublicKey::from_spki(&null).err(), Some(PKIXError::AlgorithmMismatch));
    let mut not_ec = spki.clone();
    not_ec.algorithm.algorithm = oid::SM2_WITH_SM3;
    assert_eq!(SM2PublicKey::from_spki(&not_ec).err(), Some(PKIXError::AlgorithmMismatch));

    // A private key whose public key is another key's, in either place it is carried, and
    // one whose ECPrivateKey names another curve.
    let ee = data("ee.p8.der");
    let other = key("ca.p8.der").pub_key().unwrap();
    let mut other_point = [0u8; 65];
    other.encode_out(&mut other_point);
    let at = ee.windows(65).position(|window| window == point).unwrap();
    let mut wrong = ee.clone();
    wrong[at..at + 65].copy_from_slice(&other_point);
    assert!(matches!(
        PrivateKeyInfo::from_der(&wrong).unwrap().key::<SM2PrivateKey>(),
        Err(PKIXError::Signature(SignatureError::DecodingError(_)))
    ));
    assert!(
        AnyPrivateKey::from_private_key_info(&PrivateKeyInfo::from_der(&wrong).unwrap()).is_err()
    );

    // The public key may be compressed, and is still to be the private key's.
    assert_eq!(ee[at - 39..at - 37], [0x04, 0x20]);
    assert_eq!(ee[at - 5..at], [0xA1, 0x44, 0x03, 0x42, 0x00]);
    let with_public = |public: &[u8; 33]| {
        let mut info = vec![0x30, 0x67, 0x02, 0x01, 0x00];
        info.extend_from_slice(&ee[6..27]);
        info.extend_from_slice(&[0x04, 0x4D, 0x30, 0x4B, 0x02, 0x01, 0x01]);
        info.extend_from_slice(&ee[at - 39..at - 5]);
        info.extend_from_slice(&[0xA1, 0x24, 0x03, 0x22, 0x00]);
        info.extend_from_slice(public);
        info
    };
    let own = with_public(&compressed);
    let read: SM2PrivateKey = PrivateKeyInfo::from_der(&own).unwrap().key().unwrap();
    assert_eq!(read.pub_key().unwrap(), pk);
    let mut others = [0u8; 33];
    others[0] = 0x02 | (other_point[64] & 1);
    others[1..].copy_from_slice(&other_point[1..33]);
    let wrong = with_public(&others);
    assert!(matches!(
        PrivateKeyInfo::from_der(&wrong).unwrap().key::<SM2PrivateKey>(),
        Err(PKIXError::Signature(SignatureError::DecodingError(_)))
    ));
    let mut hybrid_public = ee.clone();
    hybrid_public[at] = 0x06 | (point[64] & 1);
    assert!(PrivateKeyInfo::from_der(&hybrid_public).unwrap().key::<SM2PrivateKey>().is_err());

    // The curve the PrivateKeyInfo names is to be SM2's, and the ECPrivateKey's version 1.
    let p256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    let mut on_p256 = ee.clone();
    assert_eq!(on_p256[17..19], [0x06, 0x08]);
    on_p256[17..27].copy_from_slice(&p256);
    assert!(PrivateKeyInfo::from_der(&on_p256).unwrap().key::<SM2PrivateKey>().is_err());
    let mut version = ee.clone();
    assert_eq!(version[31..34], [0x02, 0x01, 0x01]);
    version[33] = 0x02;
    assert!(PrivateKeyInfo::from_der(&version).unwrap().key::<SM2PrivateKey>().is_err());

    let bc_java = data("bcjava_key.p8.der");
    PrivateKeyInfo::from_der(&bc_java).unwrap().key::<SM2PrivateKey>().unwrap();
    let curve = [0x06, 0x08, 0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x82, 0x2D];
    // The second naming of the curve is the ECPrivateKey's own.
    let at = bc_java.windows(10).rposition(|window| window == curve).unwrap();
    assert_ne!(at, bc_java.windows(10).position(|window| window == curve).unwrap());
    let mut wrong = bc_java.clone();
    wrong[at + 9] = 0x2E;
    assert!(PrivateKeyInfo::from_der(&wrong).unwrap().key::<SM2PrivateKey>().is_err());

    // An unfilled key has no encoding.
    let mut scratch = [0u8; SM2PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    assert!(SM2PrivateKey::zeroized().to_private_key_info(&mut scratch).is_err());
}

#[test]
fn an_sm2_chain_validates_and_is_built() {
    let (root_der, ca_der, ee_der) = (data("root.der"), data("ca.der"), data("ee.der"));
    let root = Certificate::from_der(&root_der).unwrap();
    let certificates =
        [Certificate::from_der(&ee_der).unwrap(), Certificate::from_der(&ca_der).unwrap()];
    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let validator = CertPathValidator::new();

    let cert_path = CertPath::new(&certificates);
    let result = validator.validate(&cert_path, &params).unwrap();
    let pk: SM2PublicKey = result.public_key().public_key().unwrap();
    assert_eq!(pk, key("ee.p8.der").pub_key().unwrap());

    let pool = [certificates[1].clone(), root.clone(), certificates[0].clone()];
    let selector = X509CertSelector::new().with_subject(certificates[0].tbs().subject.clone());
    let builder_params =
        PKIXBuilderParameters::new(params.clone().with_certificates(&pool), selector);
    let built = CertPathBuilder::new().build_vec_backed(&builder_params).unwrap();
    assert_eq!(built.cert_path().len(), 2);

    // With revocation checked, against CRLs the two issuers sign here.
    let crls = [crl(&key("root.p8.der"), "SM2 Root", &[]), crl(&key("ca.p8.der"), "SM2 CA", &[])];
    let lists: Vec<_> = crls.iter().map(|der| CertificateList::from_der(der).unwrap()).collect();
    let pk: SM2PublicKey = certificates[1].public_key().unwrap();
    lists[1].verify_signature(&SM2VerifierProvider::new(&pk)).unwrap();
    let checked = PKIXParameters::new(&anchors, year(2027)).with_crls(&lists);
    validator.validate(&CertPath::new(&certificates), &checked).unwrap();
    let revoking = [crls[0].clone(), crl(&key("ca.p8.der"), "SM2 CA", &[3])];
    let lists: Vec<_> =
        revoking.iter().map(|der| CertificateList::from_der(der).unwrap()).collect();
    let checked = PKIXParameters::new(&anchors, year(2027)).with_crls(&lists);
    let e = validator.validate(&CertPath::new(&certificates), &checked).unwrap_err();
    assert!(matches!(e.reason(), CertPathReason::Revoked(_)), "{e}");
    // A CRL signed under another identifier is not the issuer's under the default.
    let other = [crls[0].clone(), crl_under(&key("ca.p8.der"), "SM2 CA", &[], TLS_ID)];
    let lists: Vec<_> = other.iter().map(|der| CertificateList::from_der(der).unwrap()).collect();
    let checked = PKIXParameters::new(&anchors, year(2027)).with_crls(&lists);
    assert!(validator.validate(&CertPath::new(&certificates), &checked).is_err());

    // A changed signature, a wrong identifier and a policy without the algorithm or the
    // curve each refuse the path, at the certificate concerned.
    let mut tampered = ee_der.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    let path = [Certificate::from_der(&tampered).unwrap(), certificates[1].clone()];
    let e = validator.validate(&CertPath::new(&path), &params).unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::InvalidSignature, Some(0)));

    let policy = VerifierPolicy::new().sm2_signer_id(TLS_ID.0).unwrap();
    let e = validator
        .validate(&CertPath::new(&certificates), &params.clone().with_verifier_policy(policy))
        .unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::InvalidSignature, Some(1)));

    let ecdsa_only = [oid::ECDSA_WITH_SHA256];
    let policy = VerifierPolicy::new().with_signatures(&ecdsa_only);
    let e = validator
        .validate(&CertPath::new(&certificates), &params.clone().with_verifier_policy(policy))
        .unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::AlgorithmConstrained, Some(1)));
    let p256_only = [P256::OID];
    let policy = VerifierPolicy::new().with_curves(&p256_only);
    let e = validator
        .validate(&CertPath::new(&certificates), &params.clone().with_verifier_policy(policy))
        .unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::AlgorithmConstrained, Some(1)));
    let sm2_only = [oid::SM2P256V1];
    let policy = VerifierPolicy::new().with_curves(&sm2_only);
    validator
        .validate(&CertPath::new(&certificates), &params.with_verifier_policy(policy))
        .unwrap();
}

#[test]
fn a_certificate_signed_under_another_identifier_validates_under_it_only() {
    let (root_der, ca_der, ee_der) = (data("root.der"), data("ca.der"), data("ee_other_id.der"));
    let root = Certificate::from_der(&root_der).unwrap();
    let ca = Certificate::from_der(&ca_der).unwrap();
    let ee = Certificate::from_der(&ee_der).unwrap();
    let validator = CertPathValidator::new();
    let other = VerifierPolicy::new().sm2_signer_id(OTHER_ID).unwrap();

    // Under the CA as the anchor, the one signature is the one under the other identifier.
    let anchors = [TrustAnchor::from_certificate(&ca)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let path = [ee.clone()];
    let e = validator.validate(&CertPath::new(&path), &params).unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::InvalidSignature, Some(0)));
    validator.validate(&CertPath::new(&path), &params.with_verifier_policy(other)).unwrap();

    // What OpenSSL signs when it is given no identifier is under the empty one.
    let empty_der = data("ee_empty_id.der");
    let path = [Certificate::from_der(&empty_der).unwrap()];
    let anchors = [TrustAnchor::from_certificate(&ca)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let e = validator.validate(&CertPath::new(&path), &params).unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::InvalidSignature, Some(0)));
    let empty = VerifierPolicy::new().sm2_signer_id(b"").unwrap();
    validator.validate(&CertPath::new(&path), &params.with_verifier_policy(empty)).unwrap();

    // A policy has one identifier: a path whose issuers signed under two validates under
    // neither.
    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let path = [ee, ca];
    let e = validator.validate(&CertPath::new(&path), &params).unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::InvalidSignature, Some(0)));
    let e =
        validator.validate(&CertPath::new(&path), &params.with_verifier_policy(other)).unwrap_err();
    assert_eq!((e.reason(), e.index()), (&CertPathReason::InvalidSignature, Some(1)));
}

#[test]
fn chains_of_sm2_and_ecdsa_certificates_validate() {
    let validator = CertPathValidator::new();
    // An SM2 CA key certified with ECDSA by a P-256 root, certifying an SM2 key with SM2.
    let (root_der, ca_der, ee_der) =
        (data("p256root.der"), data("ca_under_p256.der"), data("ee.der"));
    let root = Certificate::from_der(&root_der).unwrap();
    let path = [Certificate::from_der(&ee_der).unwrap(), Certificate::from_der(&ca_der).unwrap()];
    assert_eq!(path[1].signature_algorithm, ecdsa_with_sha256());
    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    validator.validate(&CertPath::new(&path), &params).unwrap();

    // A P-256 key certified with SM2 by the SM2 CA.
    let (root_der, ca_der, ee_der) =
        (data("root.der"), data("ca.der"), data("p256ee_under_sm2.der"));
    let root = Certificate::from_der(&root_der).unwrap();
    let path = [Certificate::from_der(&ee_der).unwrap(), Certificate::from_der(&ca_der).unwrap()];
    assert_eq!(path[0].signature_algorithm, sm2_with_sm3());
    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let cert_path = CertPath::new(&path);
    let result = validator.validate(&cert_path, &params).unwrap();
    result.public_key().public_key::<ECDSAPublicKey<P256, SHA256>>().unwrap();
}

fn crl(sk: &SM2PrivateKey, issuer: &str, revoked: &[u8]) -> Vec<u8> {
    crl_under(sk, issuer, revoked, DEFAULT_SIGNER_ID)
}

/// A CRL `sk` signs as `issuer` under `id`, current from 2026 to 2036, listing `revoked`.
fn crl_under(sk: &SM2PrivateKey, issuer: &str, revoked: &[u8], id: SM2SignerId<'_>) -> Vec<u8> {
    let mut scratch = Vec::new();
    let issuer = NameBuilder::new_vec_backed(&mut scratch).with_common_name(issuer).finish();
    let serials: Vec<[u8; 1]> = revoked.iter().map(|serial| [*serial]).collect();
    let entries: Vec<_> = serials
        .iter()
        .map(|serial| RevokedCertificate::new(Int::new(serial).unwrap(), year(2026)))
        .collect();
    let signer = SM2PrivateKeyHandle::new(sk)
        .with_signer_id(id)
        .unwrap()
        .key_signer(&mut DefaultRNG::default());
    CRLBuilder::new(issuer.unwrap(), year(2026))
        .with_next_update(year(2036))
        .with_revoked_certificates(SequenceOf::from_slice(&entries))
        .sign(signer.unwrap())
        .unwrap()
}

/// A certificate for `subject`'s key under `issuer`'s name, a CA's if the two are the same,
/// signed by `signer`.
fn certificate<S: ContentSigner>(
    issuer: &str,
    subject: &str,
    pk: &SM2PublicKey,
    signer: S,
) -> Vec<u8> {
    let (mut issuer_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
    let mut extensions_scratch = Vec::new();
    let mut spki_scratch = [0u8; SM2PublicKey::SPKI_SCRATCH_LEN];
    let issuer_name =
        NameBuilder::new_vec_backed(&mut issuer_scratch).with_common_name(issuer).finish();
    let subject_name =
        NameBuilder::new_vec_backed(&mut subject_scratch).with_common_name(subject).finish();
    let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch);
    let extensions = if issuer == subject {
        extensions
            .with_basic_constraints(true, BasicConstraints::ca())
            .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign)
    } else {
        extensions.with_key_usage(true, KeyUsage::digitalSignature)
    };
    CertificateBuilder::new(
        Int::new(&[1 + u8::from(issuer != subject)]).unwrap(),
        issuer_name.unwrap(),
        Validity::new(year(2026), year(2036)),
        subject_name.unwrap(),
        pk.to_spki(&mut spki_scratch).unwrap(),
    )
    .with_extensions(extensions.finish().unwrap())
    .sign(signer)
    .unwrap()
}

/// Whether `openssl verify` accepts `der` as issued by `issuer_der`, its signature checked
/// under `id`; `None`, with a note, when there is no `openssl` to run.
fn openssl_verifies(issuer_der: &[u8], der: &[u8], id: &[u8], tag: &str) -> Option<bool> {
    if !Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success()) {
        eprintln!("warning: no openssl program; skipping the cross-check of {tag}");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("bc-pkix-sm2-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = |name: &str, der: &[u8]| {
        let (der_path, pem_path) = (dir.join(format!("{name}.der")), dir.join(name));
        std::fs::write(&der_path, der).unwrap();
        let pem = Command::new("openssl")
            .args(["x509", "-inform", "DER", "-in"])
            .arg(&der_path)
            .arg("-out")
            .arg(&pem_path)
            .output()
            .unwrap();
        assert!(pem.status.success(), "{}", String::from_utf8_lossy(&pem.stderr));
        pem_path
    };
    let (issuer_path, path) = (pem("issuer.pem", issuer_der), pem("subject.pem", der));
    // 2027, as the paths validated here are.
    let verify = Command::new("openssl")
        .args(["verify", "-attime", "1800000000", "-vfyopt"])
        .arg(format!("distid:{}", std::str::from_utf8(id).unwrap()))
        .arg("-CAfile")
        .arg(&issuer_path)
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    Some(verify.status.success())
}

#[test]
fn certificates_made_here_verify_here_and_in_openssl() {
    let mut rng = DefaultRNG::default();
    let (ca_pk, ca_sk) = SM2PrivateKey::generate(&mut rng).unwrap();
    let (pk, _) = SM2PrivateKey::generate(&mut rng).unwrap();
    let root = certificate(
        "Root",
        "Root",
        &ca_pk,
        KeySigner::<SM2, _, 64>::new(&ca_sk, &mut rng).unwrap(),
    );
    let anchor = Certificate::from_der(&root).unwrap();
    anchor.verify_signature(&SM2VerifierProvider::new(&ca_pk)).unwrap();
    let anchors = [TrustAnchor::from_certificate(&anchor)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
    let validates = |der: &[u8], id: &[u8]| {
        let path = [Certificate::from_der(der).unwrap()];
        let policy = VerifierPolicy::new().sm2_signer_id(id).unwrap();
        let params = params.clone().with_verifier_policy(policy);
        CertPathValidator::new().validate(&CertPath::new(&path), &params).is_ok()
    };

    // Under the default identifier, by the key's signer and by the key named at run time.
    let by_key =
        certificate("Root", "EE", &pk, KeySigner::<SM2, _, 64>::new(&ca_sk, &mut rng).unwrap());
    let mut scratch = [0u8; SM2PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let info = ca_sk.to_private_key_info(&mut scratch).unwrap();
    let any = AnyPrivateKey::from_private_key_info(&info).unwrap();
    let signer = any.signer(&sm2_with_sm3(), &mut rng, &mut []).unwrap();
    let by_any = certificate("Root", "EE", &pk, signer);
    for der in [&by_key, &by_any] {
        assert_eq!(Certificate::from_der(der).unwrap().signature_algorithm, sm2_with_sm3());
        assert!(validates(der, DEFAULT_SIGNER_ID.0));
        assert!(!validates(der, OTHER_ID));
        assert!(!validates(der, b""));
        assert_ne!(openssl_verifies(&root, der, DEFAULT_SIGNER_ID.0, "default"), Some(false));
        assert_ne!(openssl_verifies(&root, der, OTHER_ID, "default-wrong"), Some(true));
    }

    // Under another, and under the empty one.
    for id in [OTHER_ID, b""] {
        let handle = SM2PrivateKeyHandle::new(&ca_sk).with_signer_id(SM2SignerId(id)).unwrap();
        let der = certificate("Root", "EE", &pk, handle.key_signer(&mut rng).unwrap());
        assert!(validates(&der, id));
        assert!(!validates(&der, DEFAULT_SIGNER_ID.0));
        assert_ne!(openssl_verifies(&root, &der, id, "other"), Some(false));
        assert_ne!(openssl_verifies(&root, &der, DEFAULT_SIGNER_ID.0, "other-wrong"), Some(true));
    }
}

#[test]
fn requests_and_signed_data_made_here_verify() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = SM2PrivateKey::generate(&mut rng).unwrap();
    let mut spki_scratch = [0u8; SM2PublicKey::SPKI_SCRATCH_LEN];
    let spki = pk.to_spki(&mut spki_scratch).unwrap();
    let any = AnyKeyVerifierProvider::from_spki(&spki).unwrap();

    let mut name_scratch = Vec::new();
    let name =
        NameBuilder::new_vec_backed(&mut name_scratch).with_common_name("SM2").finish().unwrap();
    let der = CertificationRequestBuilder::new(name, spki.clone())
        .sign(KeySigner::<SM2, _, 64>::new(&sk, &mut rng).unwrap())
        .unwrap();
    let request = CertificationRequest::from_der(&der).unwrap();
    request.verify_signature(&any).unwrap();
    request.verify_signature(&SM2VerifierProvider::new(&pk)).unwrap();
    assert!(is_invalid(
        request.verify_signature(&SM2VerifierProvider::new(&pk).with_signer_id(TLS_ID).unwrap())
    ));

    // Signed data: the digest is SM3 and the signature is over the attributes.
    let content = b"signed with SM2";
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x53; 20]));
    let mut scratch = [0u8; 1024];
    let mut signed = SignedDataBuilder::<1>::new_bounded(content, &mut scratch);
    signed.add_signer(&sid, KeySigner::<SM2, _, 64>::new(&sk, &mut rng).unwrap()).unwrap();
    let mut out = [0u8; 1024];
    let len = signed.finish_out(&mut out).unwrap();
    let message = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    let signer = message.signers().next().unwrap().unwrap();
    assert_eq!(signer.digest_algorithm.algorithm, operator_oid::ID_SM3);
    assert_eq!(signer.signature_algorithm, sm2_with_sm3());
    message.verify_signer(&signer, &any).unwrap();
    message.verify_signer(&signer, &SM2VerifierProvider::new(&pk)).unwrap();
    assert!(matches!(
        message
            .verify_signer(&signer, &SM2VerifierProvider::new(&pk).with_signer_id(TLS_ID).unwrap()),
        Err(CMSError::Signature(_))
    ));
    let mut bad = out[..len].to_vec();
    *bad.last_mut().unwrap() ^= 0x01;
    let message = ContentInfo::from_ber(&bad, &mut []).unwrap().signed_data().unwrap();
    let signer = message.signers().next().unwrap().unwrap();
    assert!(matches!(message.verify_signer(&signer, &any), Err(CMSError::Signature(_))));
}

#[test]
fn a_credential_signs_under_its_handles_identifier() {
    let sk = key("ee.p8.der");
    let pk = sk.pub_key().unwrap();
    let chain = [data("ee.der"), data("ca.der")].concat();
    let handle = SM2PrivateKeyHandle::new(&sk).with_signer_id(TLS_ID).unwrap();
    let credential = Credential::new(&handle, &chain);
    assert_eq!(credential.iter_der().count(), 2);
    let signing: &dyn PrivateKeyHandle = credential.key();
    assert_eq!(signing.max_signature_len(), 72);
    assert_eq!(signing.algorithm().parameters, Some(AlgorithmParameters::OID(oid::SM2P256V1)));
    assert!(!format!("{handle:?}").is_empty());

    let mut rng = DefaultRNG::default();
    let message = b"a CertificateVerify's content";
    let mut value = [0u8; 72];
    let len = signing.sign_out(message, &sm2_with_sm3(), &mut rng, &mut value).unwrap();
    let mut raw = [0u8; 64];
    der::decode(&value[..len], &mut raw).unwrap();
    pk.verify(message, TLS_ID, &raw).unwrap();
    assert!(pk.verify(message, DEFAULT_SIGNER_ID, &raw).is_err());
    let mut short = [0u8; 71];
    assert!(signing.sign_out(message, &sm2_with_sm3(), &mut rng, &mut short).is_err());

    // In pieces, and under the default identifier when none is given.
    let mut signer = handle.signer(&sm2_with_sm3(), &mut rng, &mut []).unwrap();
    assert_eq!(signer.algorithm_identifier(), sm2_with_sm3());
    signer.do_update(&message[..5]);
    signer.do_update(&message[5..]);
    let len = signer.do_final_out(&mut value).unwrap();
    let provider = SM2VerifierProvider::new(&pk);
    verifies(&provider.with_signer_id(TLS_ID).unwrap(), &sm2_with_sm3(), message, &value[..len])
        .unwrap();
    assert!(is_invalid(verifies(&provider, &sm2_with_sm3(), message, &value[..len])));

    let default = SM2PrivateKeyHandle::new(&sk);
    let len = default.sign_out(message, &sm2_with_sm3(), &mut rng, &mut value).unwrap();
    verifies(&provider, &sm2_with_sm3(), message, &value[..len]).unwrap();
    assert!(format!("{provider:?}").contains("SM2VerifierProvider"));
}

/// An SM2 key's own choice of signature algorithm is SM2 with SM3, held in its handle or
/// read as any private key, and a `HandleSigner` over either signs under it.
#[test]
fn an_sm2_key_signs_under_sm2_with_sm3_when_nothing_else_is_chosen() {
    use bouncycastle_pkix::operator::{HandleSigner, default_signature_algorithm};

    let sk = key("ee.p8.der");
    let handle = SM2PrivateKeyHandle::new(&sk);
    let any = AnyPrivateKey::from_private_key_info(
        &PrivateKeyInfo::from_der(&data("ee.p8.der")).unwrap(),
    )
    .unwrap();
    assert_eq!(default_signature_algorithm(&handle.algorithm()).unwrap(), sm2_with_sm3());
    let pk = sk.pub_key().unwrap();
    let provider = SM2VerifierProvider::new(&pk);
    let message = b"signed under the key's own choice";
    for key in [&handle as &dyn PrivateKeyHandle, &any] {
        let algorithm = key.signature_algorithm().unwrap();
        assert_eq!(algorithm, sm2_with_sm3());
        let (mut rng, mut scratch) = (DefaultRNG::default(), [0u8; 64]);
        let mut signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
        assert_eq!(signer.algorithm_identifier(), sm2_with_sm3());
        assert_eq!(signer.digest_algorithm_identifier().unwrap().algorithm, operator_oid::ID_SM3);
        signer.do_update(message);
        let mut value = [0u8; 72];
        let len = signer.do_final_out(&mut value).unwrap();
        verifies(&provider, &algorithm, message, &value[..len]).unwrap();
    }
}
