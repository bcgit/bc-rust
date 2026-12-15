//! RSASSA-PKCS1-v1_5 certificates: the RSA-2048 test CA of bc-test-data/tls/credentials and
//! two certificates it issued, all `sha256WithRSAEncryption`, verify with the key read from
//! the CA's subjectPublicKeyInfo, which encodes back to the bytes it was read from; a
//! certificate signed here verifies, here and under OpenSSL (when installed); and the
//! refusals of the identifier and key forms.
#![cfg(feature = "rsa")]

#[path = "x509_common/mod.rs"]
mod common;

use std::process::Command;

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_modexp::rsa::rsa_2048::{
    RSA2048_PKCS1_v1_5_SHA256, RSA2048_PKCS1_v1_5_SHA384, SIG_LEN,
};
use bouncycastle_modexp::rsa::{
    RSA2048, RSA3072, RSAPrivateKey, RSAPublicComponents, RSAPublicKey,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Int, Null, UTF8String};
use bouncycastle_pkix::operator::PKIXSignatureAlgorithm;
use bouncycastle_pkix::operator::{
    ContentVerifier, ContentVerifierProvider, DeterministicKeySigner, KeyVerifierProvider,
};
use bouncycastle_pkix::x509::algorithms::{
    rsa_public_components_from_spki, rsa_public_key_out, rsa_subject_public_key_info,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, AttributeTypeAndValue, AttributeValue,
    BasicConstraints, Certificate, Extensions, Name, SubjectPublicKeyInfo, TBSCertificate, Time,
    Validity, oid, sign_tbs_certificate_out,
};
use bouncycastle_rng::DefaultRNG;

type Sha256Rsa = RSA2048_PKCS1_v1_5_SHA256;

fn with_null(algorithm: bouncycastle_pkix::asn1::OID<'static>) -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Null(Null)) }
}

fn certificate_der(file: &str) -> Option<Vec<u8>> {
    Some(common::pem_block(&common::tls_credentials_pem(file)?, "CERTIFICATE"))
}

#[test]
fn the_test_ca_verifies_itself_and_what_it_issued() {
    let Some(ca_der) = certificate_der("x509-ca-rsa.pem") else { return };
    let ca = Certificate::from_der(&ca_der).unwrap();
    assert_eq!(ca.signature_algorithm, with_null(oid::SHA256_WITH_RSA_ENCRYPTION));
    let spki = &ca.tbs().subject_public_key_info;
    assert_eq!(spki.algorithm, with_null(oid::RSA_ENCRYPTION));

    let components = rsa_public_components_from_spki::<RSA2048>(spki).unwrap();
    assert_eq!(components.e(), 65537);
    // The key encodes back to the RSAPublicKey the certificate carries.
    let mut encoded = [0u8; SIG_LEN + 20];
    let len = rsa_public_key_out(&components, &mut encoded).unwrap();
    assert_eq!(&encoded[..len], spki.subject_public_key.data());
    assert_eq!(rsa_subject_public_key_info(&encoded[..len]).unwrap(), *spki);

    let pk: RSAPublicKey<Sha256Rsa> = components.key();
    let provider = KeyVerifierProvider::new(&pk);
    ca.verify_signature(&provider).unwrap();
    for file in ["x509-server-rsa-sign.pem", "x509-client-rsa.pem"] {
        let der = certificate_der(file).unwrap();
        let cert = Certificate::from_der(&der).unwrap();
        assert_eq!(cert.signature_value.data().len(), SIG_LEN, "{file}");
        cert.verify_signature(&provider).unwrap_or_else(|e| panic!("{file}: {e:?}"));

        // One bit of the signature, then one of the signed part.
        let mut bad = der.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        let cert = Certificate::from_der(&bad).unwrap();
        assert!(matches!(cert.verify_signature(&provider), Err(PKIXError::Signature(_))));
        let mut bad = der.clone();
        let at = bad.windows(cert.tbs_raw().len()).position(|w| w == cert.tbs_raw()).unwrap();
        bad[at + cert.tbs_raw().len() - 1] ^= 0x01;
        let cert = Certificate::from_der(&bad).unwrap();
        assert!(matches!(cert.verify_signature(&provider), Err(PKIXError::Signature(_))));
    }

    // A key of another hash does not serve the certificate's identifier, and the key is not
    // one of another size.
    let sha384: RSAPublicKey<RSA2048_PKCS1_v1_5_SHA384> = components.key();
    assert_eq!(
        ca.verify_signature(&KeyVerifierProvider::new(&sha384)),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert!(matches!(
        rsa_public_components_from_spki::<RSA3072>(spki),
        Err(PKIXError::Signature(_))
    ));
}

fn self_signed(sk: &RSAPrivateKey<Sha256Rsa>, pk: &RSAPublicKey<Sha256Rsa>) -> Vec<u8> {
    let mut pk_der = [0u8; SIG_LEN + 20];
    let pk_len = rsa_public_key_out(pk.components(), &mut pk_der).unwrap();
    let cn = [AttributeTypeAndValue {
        r#type: oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new("Example RSA Root CA")),
    }];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let mut bc_scratch = [0u8; 16];
    let extensions = [BasicConstraints::ca().to_extension(true, &mut bc_scratch).unwrap()];
    let mut ext_scratch = [0u8; 32];
    let tbs = TBSCertificate::new(
        Int::new(&[0x4A, 0x6F]).unwrap(),
        Sha256Rsa::algorithm_identifier(),
        name.clone(),
        Validity {
            not_before: Time::new(2026, 12, 10, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 12, 10, 0, 0, 0).unwrap(),
        },
        name,
        rsa_subject_public_key_info(&pk_der[..pk_len]).unwrap(),
    )
    .with_extensions(Extensions::from_slice(&extensions, &mut ext_scratch).unwrap());
    let mut der = vec![0u8; 2048];
    let len =
        sign_tbs_certificate_out(&tbs, DeterministicKeySigner::new(sk).unwrap(), &mut der).unwrap();
    der.truncate(len);
    der
}

#[test]
fn a_certificate_signed_here_verifies_and_openssl_agrees() {
    let (pk, sk) = RSAPrivateKey::<Sha256Rsa>::generate(&mut DefaultRNG::default()).unwrap();
    let der = self_signed(&sk, &pk);
    let cert = Certificate::from_der(&der).unwrap();
    // RFC 4055 Section 5: the identifier is written with NULL parameters.
    assert_eq!(cert.signature_algorithm, with_null(oid::SHA256_WITH_RSA_ENCRYPTION));
    assert_eq!(Sha256Rsa::MAX_SIGNATURE_VALUE_LEN, SIG_LEN);
    assert_eq!(cert.signature_value.data().len(), SIG_LEN);
    let read_back: RSAPublicKey<Sha256Rsa> =
        rsa_public_components_from_spki::<RSA2048>(&cert.tbs().subject_public_key_info)
            .unwrap()
            .into_key();
    assert_eq!(read_back, pk);
    cert.verify_signature(&KeyVerifierProvider::new(&read_back)).unwrap();

    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bc-x509-rsa-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let der_path = dir.join("self.der");
    let pem_path = dir.join("self.pem");
    std::fs::write(&der_path, &der).unwrap();
    let text = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-text", "-in"])
        .arg(&der_path)
        .arg("-out")
        .arg(&pem_path)
        .output()
        .unwrap();
    assert!(text.status.success(), "{}", String::from_utf8_lossy(&text.stderr));
    let text = std::fs::read_to_string(&pem_path).unwrap();
    assert!(text.contains("Signature Algorithm: sha256WithRSAEncryption"), "{text}");
    assert!(text.contains("Public Key Algorithm: rsaEncryption"), "{text}");
    let verify = Command::new("openssl")
        .args(["verify", "-check_ss_sig", "-CAfile"])
        .arg(&pem_path)
        .arg(&pem_path)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(verify.status.success(), "{}", String::from_utf8_lossy(&verify.stderr));
}

/// RFC 4055 Section 5: "Implementations MUST accept the parameters being absent as well as
/// present."
#[test]
fn a_verifier_accepts_null_or_absent_parameters_and_nothing_else() {
    let (pk, sk) = RSAPrivateKey::<Sha256Rsa>::generate(&mut DefaultRNG::default()).unwrap();
    let der = self_signed(&sk, &pk);
    let cert = Certificate::from_der(&der).unwrap();
    let provider = KeyVerifierProvider::new(&pk);
    for algorithm in [
        with_null(oid::SHA256_WITH_RSA_ENCRYPTION),
        AlgorithmIdentifier::new(oid::SHA256_WITH_RSA_ENCRYPTION),
    ] {
        let mut verifier = provider.verifier(&algorithm, cert.signature_value.data()).unwrap();
        verifier.do_update(cert.tbs_raw());
        verifier.do_verify_final().unwrap();
    }
    let refused = [
        with_null(oid::SHA384_WITH_RSA_ENCRYPTION),
        with_null(oid::RSA_ENCRYPTION),
        AlgorithmIdentifier {
            algorithm: oid::SHA256_WITH_RSA_ENCRYPTION,
            parameters: Some(AlgorithmParameters::OID(oid::SHA256_WITH_RSA_ENCRYPTION)),
        },
    ];
    for algorithm in refused {
        assert!(matches!(provider.verifier(&algorithm, &[]), Err(PKIXError::AlgorithmMismatch)));
    }
    // A value of another length is not a signature of the key.
    let short = &cert.signature_value.data()[1..];
    let mut verifier = provider.verifier(&cert.signature_algorithm, short).unwrap();
    verifier.do_update(cert.tbs_raw());
    assert!(matches!(verifier.do_verify_final(), Err(PKIXError::Signature(_))));
}

#[test]
fn the_public_key_encoding_is_minimal_der_at_every_exponent() {
    let (pk, _) = RSAPrivateKey::<Sha256Rsa>::generate(&mut DefaultRNG::default()).unwrap();
    let n = *pk.n();
    // 3 is one octet; 0x8001 has its top bit set and takes a leading zero, as the full
    // eight-octet exponent does.
    for (e, e_content) in [
        (3u64, vec![0x03]),
        (0x8001, vec![0x00, 0x80, 0x01]),
        (0x01_0001, vec![0x01, 0x00, 0x01]),
        (u64::MAX, [&[0x00][..], &[0xFF; 8]].concat()),
    ] {
        let key = RSAPublicComponents::<RSA2048>::new(&n, e).unwrap();
        let mut out = [0u8; SIG_LEN + 20];
        let len = rsa_public_key_out(&key, &mut out).unwrap();
        // SEQUENCE { INTEGER 00 || n, INTEGER e }, the modulus big-endian.
        let mut modulus = vec![0x00];
        modulus.extend(n.iter().rev().flat_map(|limb| limb.to_be_bytes()));
        let expected = common::seq(&[&common::tlv(0x02, &modulus), &common::tlv(0x02, &e_content)]);
        assert_eq!(&out[..len], &expected[..], "e = {e:#x}");

        let spki = rsa_subject_public_key_info(&out[..len]).unwrap();
        assert_eq!(rsa_public_components_from_spki::<RSA2048>(&spki).unwrap(), key);
        // One octet short is refused.
        let mut short = vec![0u8; len - 1];
        assert!(matches!(rsa_public_key_out(&key, &mut short), Err(PKIXError::ASN1(_))));
    }
}

#[test]
fn a_key_that_is_not_rsa_encryption_with_null_is_refused() {
    let (pk, _) = RSAPrivateKey::<Sha256Rsa>::generate(&mut DefaultRNG::default()).unwrap();
    let mut pk_der = [0u8; SIG_LEN + 20];
    let len = rsa_public_key_out(pk.components(), &mut pk_der).unwrap();
    let pk_der = &pk_der[..len];
    let good = rsa_subject_public_key_info(pk_der).unwrap();
    rsa_public_components_from_spki::<RSA2048>(&good).unwrap();

    let with = |algorithm| SubjectPublicKeyInfo { algorithm, ..good.clone() };
    for algorithm in [
        AlgorithmIdentifier::new(oid::RSA_ENCRYPTION),
        with_null(oid::SHA256_WITH_RSA_ENCRYPTION),
        with_null(oid::ID_EC_PUBLIC_KEY),
    ] {
        assert_eq!(
            rsa_public_components_from_spki::<RSA2048>(&with(algorithm)),
            Err(PKIXError::AlgorithmMismatch)
        );
    }

    // Unused bits, a truncated key, and a modulus read as negative for want of its zero.
    let mut padded = pk_der.to_vec();
    *padded.last_mut().unwrap() &= 0xFE;
    let unused = SubjectPublicKeyInfo {
        subject_public_key: BitString::new(1, &padded).unwrap(),
        ..good.clone()
    };
    assert!(matches!(
        rsa_public_components_from_spki::<RSA2048>(&unused),
        Err(PKIXError::Signature(_))
    ));
    let truncated = rsa_subject_public_key_info(&pk_der[..len - 1]).unwrap();
    assert!(matches!(
        rsa_public_components_from_spki::<RSA2048>(&truncated),
        Err(PKIXError::ASN1(_))
    ));
    let mut modulus = Vec::new();
    modulus.extend(pk.n().iter().rev().flat_map(|limb| limb.to_be_bytes()));
    let negative =
        common::seq(&[&common::tlv(0x02, &modulus), &common::tlv(0x02, &[0x01, 0x00, 0x01])]);
    let negative = rsa_subject_public_key_info(&negative).unwrap();
    assert!(matches!(
        rsa_public_components_from_spki::<RSA2048>(&negative),
        Err(PKIXError::ASN1(_))
    ));
}
