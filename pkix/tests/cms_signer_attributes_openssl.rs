//! OpenSSL's `cms` command over what a signer carries here: it verifies an RSASSA-PSS
//! signer's message with a signing time, the signing-certificate attribute and the
//! algorithm protection attribute, attached and detached; and its own RSASSA-PSS
//! message verifies here, with that attribute if its version writes one.
//! Skipped without `openssl` on the path.
#![cfg(all(feature = "ecdsa", feature = "rsa", feature = "std"))]

#[path = "cms_signer_common/mod.rs"]
mod common;
#[path = "tsp_common/mod.rs"]
mod tsp_common;

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_pkix::cms::{
    ContentInfo, SignedDataBuilder, SignerAttributes, SignerIdentifier, oid as cms_oid,
};
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::x509::algorithms::rsa_public_components_from_spki;
use bouncycastle_pkix::x509::{Certificate, Time};
use bouncycastle_rng::DefaultRNG;
use common::CONTENT;
use common::rsa::{PssPublicKey, pss_key_and_certificate};

/// `openssl` with `args` and `input`: whether it succeeded, its output and its errors.
fn openssl(args: &[&str], input: &[u8]) -> (bool, Vec<u8>, String) {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().unwrap();
    let _ = writer.join();
    (output.status.success(), output.stdout, String::from_utf8_lossy(&output.stderr).into_owned())
}

fn have_openssl() -> bool {
    let found = Command::new("openssl").arg("version").output().is_ok();
    if !found {
        eprintln!("openssl not found; skipping");
    }
    found
}

#[test]
fn openssl_verifies_an_rsa_pss_signer_with_attributes() {
    if !have_openssl() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("bc-pkix-cms-attributes-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let content_path = dir.join("content").to_str().unwrap().to_string();
    std::fs::write(&content_path, CONTENT).unwrap();

    let (_, sk, der) = pss_key_and_certificate();
    let certificate = Certificate::from_der(&der).unwrap();
    let certificates = [certificate.clone()];
    let sid = SignerIdentifier::from_certificate(&certificate);
    let attributes = SignerAttributes::new()
        .with_signing_time(Time::new(2026, 12, 14, 10, 30, 5).unwrap())
        .with_signing_certificate(&certificate);
    let message = |detached: bool| {
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch)
            .with_certificates(&certificates);
        if detached {
            builder = builder.detached();
        }
        let signer = KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
        builder.add_signer_with_attributes(&sid, signer, &attributes).unwrap();
        builder.finish().unwrap()
    };
    let verify = ["cms", "-verify", "-noverify", "-binary", "-inform", "DER"];

    let attached = message(false);
    let (ok, out, err) = openssl(&verify, &attached);
    assert!(ok, "{err}");
    assert_eq!(out, CONTENT);
    // OpenSSL shows the three attributes as it reads them (it has no name for the last).
    let (ok, text, err) =
        openssl(&["cms", "-cmsout", "-print", "-noout", "-inform", "DER"], &attached);
    assert!(ok, "{err}");
    let text = String::from_utf8_lossy(&text);
    for shown in ["signingTime", "id-smime-aa-signingCertificateV2", "(1.2.840.113549.1.9.52)"] {
        assert!(text.contains(shown), "{shown} in {text}");
    }
    assert!(text.contains("UTCTIME:Dec 14 10:30:05 2026 GMT"), "{text}");

    let detached = message(true);
    let mut args = verify.to_vec();
    args.extend_from_slice(&["-content", &content_path]);
    let (ok, out, err) = openssl(&args, &detached);
    assert!(ok, "{err}");
    assert_eq!(out, CONTENT);
    // OpenSSL is looking: other content is refused.
    let other_path = dir.join("other").to_str().unwrap().to_string();
    std::fs::write(&other_path, b"other content").unwrap();
    let mut args = verify.to_vec();
    args.extend_from_slice(&["-content", &other_path]);
    assert!(!openssl(&args, &detached).0);

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_openssl_rsa_pss_signer_verifies() {
    if !have_openssl() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("bc-pkix-cms-pss-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let (key, cert) = (path("key.pem"), path("cert.pem"));
    let request = [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", &key, "-out", &cert, "-subj",
        "/CN=pss", "-days", "2",
    ];
    let (ok, _, err) = openssl(&request, &[]);
    assert!(ok, "{err}");
    let (ok, cert_der, err) = openssl(&["x509", "-in", &cert, "-outform", "DER"], &[]);
    assert!(ok, "{err}");
    let certificate = Certificate::from_der(&cert_der).unwrap();
    let pk: PssPublicKey =
        rsa_public_components_from_spki(&certificate.tbs().subject_public_key_info)
            .unwrap()
            .into_key();
    let provider = KeyVerifierProvider::new(&pk);

    let sign = [
        "cms", "-sign", "-binary", "-outform", "DER", "-md", "sha256", "-signer", &cert, "-inkey",
        &key, "-keyopt", "rsa_padding_mode:pss", "-keyopt", "rsa_pss_saltlen:32",
    ];
    for detached in [false, true] {
        let mut args = sign.to_vec();
        if !detached {
            args.push("-nodetach");
        }
        let (ok, message, err) = openssl(&args, CONTENT);
        assert!(ok, "{err}");
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap();
        let signed = info.signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        let attributes = signer.signed_attrs.as_ref().unwrap();
        // OpenSSL 3.0 writes no algorithm protection attribute; a later one that does
        // has it checked by the verification below.
        let protected = attributes.get(&cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION).unwrap().is_some();
        eprintln!("openssl wrote the algorithm protection attribute: {protected}");
        if detached {
            signed.verify_signer_detached(&signer, CONTENT, &provider).unwrap();
        } else {
            signed.verify_signer(&signer, &provider).unwrap();
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A signer named by subject key identifier has its issuer and serial number in the
/// signing-certificate-v2 attribute (RFC 5035 Section 3), which OpenSSL checks against
/// the certificate it finds by that key identifier when asked to (`-cades`, which needs
/// the certificate validated): it verifies the message, and refuses one whose attribute has
/// the certificate's hash and another serial number.
#[test]
fn openssl_verifies_a_key_identifier_signer_with_issuer_and_serial() {
    use bouncycastle_core::traits::HashOneShot;
    use bouncycastle_digest::sha2::SHA256;
    use bouncycastle_pkix::asn1::{OctetString, encode_to_slice};
    use bouncycastle_pkix::cms::EncodedAttribute;
    use bouncycastle_pkix::tsp::SigningCertificateV2;
    use bouncycastle_pkix::tsp::oid::ID_AA_SIGNING_CERTIFICATE_V2;
    use bouncycastle_pkix::x509::{Extension, oid as x509_oid};
    use tsp_common::{seq, tlv};

    if !have_openssl() {
        return;
    }
    const KEY_ID: &[u8] = b"issuer-serial-key-id";
    let mut scratch = [0u8; 32];
    let key_id = OctetString::new(KEY_ID);
    let extension =
        Extension::from_value(x509_oid::ID_CE_SUBJECT_KEY_IDENTIFIER, false, &key_id, &mut scratch)
            .unwrap();
    let tsa = tsp_common::tsa_with_extensions(&[extension]);
    let certificate = Certificate::from_der(&tsa.certificate).unwrap();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(KEY_ID));
    let attributes = SignerAttributes::new().with_signing_certificate(&certificate);
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
    let signer = KeySigner::new(&tsa.sk, &mut DefaultRNG::default()).unwrap();
    builder.add_signer_with_attributes(&sid, signer, &attributes).unwrap();
    let message = builder.finish().unwrap();

    // What OpenSSL is given to check: an identifier that names the certificate.
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let read = signer.signed_attrs.as_ref().unwrap();
    let attribute = read.get(&ID_AA_SIGNING_CERTIFICATE_V2).unwrap().unwrap();
    let signing: SigningCertificateV2<'_> =
        attribute.single_value().unwrap().decode_as(&bouncycastle_pkix::asn1::Config::DER).unwrap();
    let id = signing.certs.iter().next().unwrap().unwrap();
    assert!(id.issuer_serial.as_ref().unwrap().names(&certificate));

    let dir = std::env::temp_dir().join(format!("bc-pkix-cms-ess-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("signer.der").to_str().unwrap().to_string();
    std::fs::write(&path, &tsa.certificate).unwrap();
    let pem = dir.join("signer.pem").to_str().unwrap().to_string();
    let (ok, _, err) = openssl(&["x509", "-inform", "DER", "-in", &path, "-out", &pem], &[]);
    assert!(ok, "{err}");
    // The certificate is self-signed, and is its own trust anchor.
    let verify = [
        "cms", "-verify", "-cades", "-binary", "-inform", "DER", "-certfile", &pem, "-CAfile",
        &pem, "-purpose", "any",
    ];
    let (ok, out, err) = openssl(&verify, &message);
    assert!(ok, "{err}");
    assert_eq!(out, CONTENT);

    // OpenSSL is looking: the same attribute by hand, the serial number 0x5107 as 0x5108.
    let mut name = [0u8; 128];
    let name = encode_to_slice(&certificate.tbs().issuer, &mut name).unwrap();
    let hash = tlv(0x04, &SHA256::hash(&tsa.certificate));
    let value = |serial: &[u8]| {
        let issuer_serial = seq(&[&seq(&[&tlv(0xA4, name)]), &tlv(0x02, serial)]);
        seq(&[&seq(&[&seq(&[&hash, &issuer_serial])])])
    };
    let message_with = |value: &[u8]| {
        let list = [EncodedAttribute::new(ID_AA_SIGNING_CERTIFICATE_V2, value)];
        let attributes = SignerAttributes::new().with_signed(&list);
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
        let signer = KeySigner::new(&tsa.sk, &mut DefaultRNG::default()).unwrap();
        builder.add_signer_with_attributes(&sid, signer, &attributes).unwrap();
        builder.finish().unwrap()
    };
    // By hand it is what the builder wrote.
    assert_eq!(attribute.single_value().unwrap().raw(), &value(&[0x51, 0x07])[..]);
    assert!(openssl(&verify, &message_with(&value(&[0x51, 0x07]))).0);
    let (ok, _, err) = openssl(&verify, &message_with(&value(&[0x51, 0x08])));
    assert!(!ok);
    assert!(err.contains("ESS") || err.contains("ess"), "{err}");

    std::fs::remove_dir_all(&dir).unwrap();
}
