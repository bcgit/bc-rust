//! OpenSSL's `cms` command over CMC's messages, both ways: Full PKI Requests signed by a
//! certified key and by the requested key, and Simple PKI Responses. The program is
//! `BC_OPENSSL` if set, else `openssl` on the path; without one the tests are skipped.
#![cfg(all(feature = "ecdsa", feature = "alloc"))]

use super::cmc_cms_common;
use super::scratch_common;

use std::process::Command;

use bouncycastle_pkix::cmc::{
    BodyPartID, CertificateSignedRequest, SelfSignedRequest, SimplePKIResponse, oid,
    sign_with_requested_key_vec_backed,
};
use bouncycastle_pkix::cms::{SignedDataBuilder, SignerAttributes};
use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::x509::Certificate;

use cmc_cms_common::{Key, by_key, by_name, der, pki_data, signed_data};
use scratch_common::ScratchDir;

/// `openssl` run in `dir`, which has to succeed; `None` without the program.
fn openssl(dir: &ScratchDir, args: &[&str]) -> Option<Vec<u8>> {
    let named = std::env::var("BC_OPENSSL").ok().filter(|program| !program.is_empty());
    let program = named.unwrap_or_else(|| "openssl".to_string());
    let Ok(output) = Command::new(program).args(args).current_dir(&**dir).output() else {
        eprintln!("openssl not found; skipping");
        return None;
    };
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    Some(output.stdout)
}

#[test]
fn openssl_verifies_requests_made_here() {
    let dir = ScratchDir::new("bc-pkix-cmc-verify");
    let client = Key::new();
    let certificate_der = client.certificate("client", 1);
    let certificate = Certificate::from_der(&certificate_der).unwrap();
    let content = pki_data(&[&client.pkcs10(Some(&client.identifier()))], &[]);
    std::fs::write(dir.join("cert.der"), &certificate_der).unwrap();
    if openssl(&dir, &["x509", "-inform", "DER", "-in", "cert.der", "-out", "cert.pem"]).is_none() {
        return;
    }

    let mut messages = Vec::new();
    for sid in [by_name(&certificate), by_key(&certificate)] {
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(&content, &mut scratch)
            .with_content_type(oid::ID_CCT_PKI_DATA);
        builder.add_signer(&sid, client.signer()).unwrap();
        messages.push(builder.finish().unwrap());
    }
    let (attributes, mut scratch) = (SignerAttributes::new(), Vec::new());
    let builder = sign_with_requested_key_vec_backed(
        &content,
        BodyPartID(1),
        client.signer(),
        &attributes,
        &mut scratch,
    );
    messages.push(builder.unwrap().finish().unwrap());
    for message in &messages {
        std::fs::write(dir.join("message.der"), message).unwrap();
        let verify = [
            "cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", "message.der",
            "-certfile", "cert.pem",
        ];
        assert_eq!(openssl(&dir, &verify).unwrap(), content);
        let print = ["cms", "-cmsout", "-print", "-noout", "-inform", "DER", "-in", "message.der"];
        let text = String::from_utf8_lossy(&openssl(&dir, &print).unwrap()).into_owned();
        assert!(text.contains("id-cct-PKIData (1.3.6.1.5.5.7.12.2)"), "{text}");
    }
}

/// Requests signed by OpenSSL, in DER and streamed in BER, by issuer and serial number and by
/// key identifier, the second with the key of the request in it.
#[test]
fn requests_signed_by_openssl_verify() {
    let dir = ScratchDir::new("bc-pkix-cmc-sign");
    let new_key = [
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "key.pem",
        "-subj",
        "/CN=client",
        "-addext",
        "subjectKeyIdentifier=hash",
        "-outform",
        "DER",
        "-out",
        "request.der",
    ];
    if openssl(&dir, &new_key).is_none() {
        return;
    }
    let certify = [
        "req",
        "-x509",
        "-key",
        "key.pem",
        "-subj",
        "/CN=client",
        "-addext",
        "subjectKeyIdentifier=hash",
        "-out",
        "cert.pem",
    ];
    openssl(&dir, &certify).unwrap();
    let certificate_der = openssl(&dir, &["x509", "-in", "cert.pem", "-outform", "DER"]).unwrap();
    let certificate = [Certificate::from_der(&certificate_der).unwrap()];
    let request = std::fs::read(dir.join("request.der")).unwrap();
    let content = pki_data(&[&request], &[]);
    std::fs::write(dir.join("content.der"), &content).unwrap();

    for (by_key, stream) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut sign = vec![
            "cms", "-sign", "-binary", "-nodetach", "-econtent_type", "1.3.6.1.5.5.7.12.2", "-in",
            "content.der", "-signer", "cert.pem", "-inkey", "key.pem", "-md", "sha256", "-outform",
            "DER",
        ];
        sign.extend(by_key.then_some("-keyid"));
        sign.extend(stream.then_some("-stream"));
        let message = openssl(&dir, &sign).unwrap();
        assert_eq!(message[1] == 0x80, stream);
        let mut scratch = Vec::new();
        let data = signed_data(&message, &mut scratch);
        let provider = AnyKeyVerifierProvider::from_spki;
        let verified = CertificateSignedRequest::verify(&data, &certificate, provider).unwrap();
        assert_eq!(verified.content(), content);
        let verified = SelfSignedRequest::verify(&data, provider);
        assert_eq!(verified.is_ok(), by_key, "{verified:?}");
    }
}

#[test]
fn simple_responses_both_ways() {
    let dir = ScratchDir::new("bc-pkix-cmc-certs-only");
    let ca = Key::new();
    let ders: Vec<_> = (1..=2).map(|n| ca.certificate(&format!("CA {n}"), n)).collect();
    let certificates: Vec<_> = ders.iter().map(|der| Certificate::from_der(der).unwrap()).collect();
    let message = SignedDataBuilder::new(&[], &mut [])
        .detached()
        .with_certificates(&certificates)
        .finish()
        .unwrap();
    std::fs::write(dir.join("response.der"), &message).unwrap();
    let print =
        ["pkcs7", "-inform", "DER", "-in", "response.der", "-print_certs", "-out", "all.pem"];
    if openssl(&dir, &print).is_none() {
        return;
    }
    let pem = std::fs::read_to_string(dir.join("all.pem")).unwrap();
    assert!(pem.find("CA 1").unwrap() < pem.find("CA 2").unwrap());

    let made = openssl(&dir, &["crl2pkcs7", "-nocrl", "-certfile", "all.pem", "-outform", "DER"]);
    let made = made.unwrap();
    let mut scratch = Vec::new();
    let read = SimplePKIResponse::from_signed_data(signed_data(&made, &mut scratch)).unwrap();
    let read: Vec<_> = read.unauthenticated_certificates().map(|c| der(&c.unwrap())).collect();
    assert_eq!(read, ders);
}
