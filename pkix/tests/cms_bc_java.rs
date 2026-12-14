//! Interoperation with bc-java's `org.bouncycastle.cms` over signed-data with an
//! RSASSA-PSS signer, both ways, when `BC_JAVA_CLASSPATH` names its provider, util and
//! pkix jars and `java` (11 or later, which runs a source file) is on the path
//! (`tests/bc_java/CmsSignedInterop.java`).
#![cfg(all(feature = "ecdsa", feature = "rsa", feature = "std"))]

#[path = "cms_signer_common/mod.rs"]
mod common;

use std::process::{Command, Output};

use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::rsa_2048::RSA2048;
use bouncycastle_modexp::rsa::{MGF1, RSAPublicKey, RSASSA_PSS, RSASignatureAlgorithm};
use bouncycastle_pkix::asn1::encode_to_slice;
use bouncycastle_pkix::cms::{
    ContentInfo, SignedDataBuilder, SignerAttributes, SignerIdentifier, oid as cms_oid,
};
use bouncycastle_pkix::operator::{
    ContentVerifierProvider, KeySigner, KeyVerifierProvider, PKIXSignatureAlgorithm, WithDigest,
};
use bouncycastle_pkix::x509::algorithms::rsa_public_components_from_spki;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Certificate, Time};
use bouncycastle_rng::DefaultRNG;
use common::CONTENT;
use common::rsa::pss_key_and_certificate;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex(text: &str) -> Vec<u8> {
    bouncycastle_core::hex::decode(text.trim()).expect("hex")
}

/// `CmsSignedInterop.java` with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmsSignedInterop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

fn der(identifier: &AlgorithmIdentifier<'_>) -> Vec<u8> {
    let mut out = [0u8; 128];
    encode_to_slice(identifier, &mut out).unwrap().to_vec()
}

/// `SEQUENCE { digestAlgorithm, signatureAlgorithm [1] }` over two identifiers.
fn protection(digest: &AlgorithmIdentifier<'_>, signature: &AlgorithmIdentifier<'_>) -> Vec<u8> {
    let mut tagged = der(signature);
    tagged[0] = 0xA1;
    let contents = [der(digest), tagged].concat();
    assert!(contents.len() < 128);
    [&[0x30, contents.len() as u8][..], &contents].concat()
}

/// bc-java verifies an RSASSA-PSS signer made here, which checks the algorithm
/// protection attribute as it does, and reads back the signing time, the
/// signing-certificate hash and the protection attribute's value; attached and detached.
#[test]
fn an_rsa_pss_signer_made_here_verifies_with_bc_java() {
    let (_, sk, certificate_der) = pss_key_and_certificate();
    let certificate = Certificate::from_der(&certificate_der).unwrap();
    let certificates = [certificate.clone()];
    let sid = SignerIdentifier::from_certificate(&certificate);
    let attributes = SignerAttributes::new()
        .with_signing_time(Time::new(2026, 12, 14, 10, 30, 5).unwrap())
        .with_signing_certificate(&certificate);
    for detached in [false, true] {
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch)
            .with_certificates(&certificates);
        if detached {
            builder = builder.detached();
        }
        let signer = KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
        builder.add_signer_with_attributes(&sid, signer, &attributes).unwrap();
        let message = builder.finish().unwrap();

        let (certificate_hex, message_hex) = (to_hex(&certificate_der), to_hex(&message));
        let content_hex = to_hex(CONTENT);
        let mut args = vec!["verify", &certificate_hex, &message_hex];
        if detached {
            args.push(&content_hex);
        }
        let Some(output) = bc_java(&args) else { return };
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let text = String::from_utf8_lossy(&output.stdout);
        eprintln!("bc-java, detached {detached}:\n{text}");
        let lines: Vec<&str> = text.lines().collect();

        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        let expected = protection(&signer.digest_algorithm, &signer.signature_algorithm);
        // 2026-12-14T10:30:05Z.
        assert_eq!(
            lines,
            [
                "valid".to_string(),
                "signingTime=1797244205".to_string(),
                format!(
                    "signingCertificateV2={} issuerSerial=false",
                    to_hex(&SHA256::hash(&certificate_der))
                ),
                format!("algorithmProtection={}", to_hex(&expected)),
            ]
        );

        // bc-java is looking: other content is refused.
        if detached {
            let other = to_hex(b"other content");
            let output = bc_java(&["verify", &certificate_hex, &message_hex, &other]).unwrap();
            assert!(!output.status.success());
        }
    }
}

/// One message of bc-java's over its fixed content: the signer names
/// `expected_signature`, has the algorithm protection attribute with its two
/// identifiers, and verifies with `provider`.
fn check_bc_java_message<P: ContentVerifierProvider>(
    message: &[u8],
    detached: bool,
    provider: &P,
    expected_signature: &AlgorithmIdentifier<'_>,
) {
    let content = b"signed by bc-java";
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer.signature_algorithm, *expected_signature);
    // bc-java writes the attribute for every signer, with the two identifiers as the
    // `SignerInfo` has them.
    let attributes = signer.signed_attrs.as_ref().unwrap();
    let attribute = attributes.get(&cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION).unwrap().unwrap();
    let value = attribute.single_value().unwrap();
    eprintln!(
        "bc-java wrote digestAlgorithm {}, signatureAlgorithm {}, algorithmProtection {}",
        to_hex(&der(&signer.digest_algorithm)),
        to_hex(&der(&signer.signature_algorithm)),
        to_hex(value.raw())
    );
    assert_eq!(value.raw(), &protection(&signer.digest_algorithm, &signer.signature_algorithm)[..]);
    if detached {
        signed.verify_signer_detached(&signer, content, provider).unwrap();
        assert!(signed.verify_signer_detached(&signer, b"other content", provider).is_err());
    } else {
        assert_eq!(signed.content(), Some(&content[..]));
        signed.verify_signer(&signer, provider).unwrap();
    }
}

/// The key of `A` in the certificate that is the first line of `output`, and the message
/// that is the second.
fn key_and_message<A: RSASignatureAlgorithm<Size = RSA2048>>(
    output: &Output,
) -> (RSAPublicKey<A>, Vec<u8>) {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines = text.lines();
    let certificate_der = hex(lines.next().unwrap());
    let message = hex(lines.next().unwrap());
    let certificate = Certificate::from_der(&certificate_der).unwrap();
    let spki = &certificate.tbs().subject_public_key_info;
    (rsa_public_components_from_spki(spki).unwrap().into_key(), message)
}

/// RSASSA-PSS messages made by bc-java verify here, the check of its algorithm
/// protection attribute included: SHA-256 by the signature's name, SHA-512 with a salt of
/// 64 and SHA-384 with the default salt of 20 by parameter specification.
#[test]
fn rsa_pss_signers_made_by_bc_java_verify_here() {
    type Sha256 = RSASSA_PSS<RSA2048, SHA256>;
    type Sha512 = RSASSA_PSS<RSA2048, SHA512>;
    type Sha384Salt20 = RSASSA_PSS<RSA2048, SHA384, MGF1<SHA384, 20>>;

    let Some(output) = bc_java(&["make", "SHA-256", "32", "default", "attached"]) else { return };
    let (pk, message) = key_and_message::<Sha256>(&output);
    let provider = KeyVerifierProvider::new(&pk);
    check_bc_java_message(&message, false, &provider, &Sha256::algorithm_identifier());

    let output = bc_java(&["make", "SHA-512", "64", "spec", "detached"]).unwrap();
    let (pk, message) = key_and_message::<Sha512>(&output);
    let provider = KeyVerifierProvider::new(&pk);
    check_bc_java_message(&message, true, &provider, &Sha512::algorithm_identifier());

    let output = bc_java(&["make", "SHA-384", "20", "spec", "attached"]).unwrap();
    let (pk, message) = key_and_message::<Sha384Salt20>(&output);
    let provider = KeyVerifierProvider::new(&pk);
    check_bc_java_message(&message, false, &provider, &Sha384Salt20::algorithm_identifier());
    // A key of other parameters does not serve the signer.
    let other: RSAPublicKey<Sha256> = key_and_message::<Sha256>(&output).0;
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let provider = WithDigest::<SHA384, _>::new(KeyVerifierProvider::new(&other));
    assert!(signed.verify_signer(&signer, &provider).is_err());
}
