//! Interoperation with bc-java over CMC's messages in CMS, both ways, when `BC_JAVA_CLASSPATH`
//! names its provider, util and pkix jars and `java` (11 or later, which runs a source file) is
//! on the path (`tests/bc_java/CmcMessagesInterop.java`).
#![cfg(all(feature = "pbe", feature = "ecdsa", feature = "alloc"))]

use super::cmc_cms_common;

use std::process::Command;

use bouncycastle_core::traits::RNG;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::asn1::UTF8String;
use bouncycastle_pkix::cmc::{
    BodyPartID, CertificateSignedRequest, CertificateSignedResponse, Identification,
    SelfSignedRequest, SharedSecret, SharedSecretRequest, SharedSecretResponse, SimplePKIResponse,
    oid, sign_with_requested_key_vec_backed,
};
use bouncycastle_pkix::cms::{
    AuthenticatedDataBuilder, ContentInfo, SignedDataBuilder, SignerAttributes,
};
use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::operator::mac::HMACOutputCalculator;
use bouncycastle_pkix::x509::Certificate;
use bouncycastle_rng::DefaultRNG;

use cmc_cms_common::{Key, by_key, by_name, der, pki_data, pki_response, signed_data};

const IDENTIFIER: &str = "client-17";
const SECRET: &str = "a shared secret of the client";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    bouncycastle_core::hex::decode(text).unwrap()
}

/// The lines `CmcMessagesInterop.java` prints with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<Vec<String>> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmcMessagesInterop.java");
    let output =
        Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8(output.stdout).unwrap().lines().map(str::to_string).collect())
}

#[test]
fn messages_made_by_bc_java_verify_here() {
    let Some(lines) = bc_java(&["make", IDENTIFIER, SECRET]) else { return };
    let message = |name: &str| {
        let line = lines.iter().find_map(|line| line.strip_prefix(&format!("{name} ")));
        from_hex(line.unwrap())
    };
    let certificate_der = message("certificate");
    let certificate = [Certificate::from_der(&certificate_der).unwrap()];
    let provider = AnyKeyVerifierProvider::from_spki;

    for name in ["by-key", "by-certificate"] {
        let (message, mut scratch) = (message(name), Vec::new());
        let data = signed_data(&message, &mut scratch);
        CertificateSignedRequest::verify(&data, &certificate, provider)
            .unwrap()
            .pki_data()
            .unwrap();
        let verified = SelfSignedRequest::verify(&data, provider);
        assert_eq!(verified.is_ok(), name == "by-key", "{verified:?}");
        if let Ok(verified) = verified {
            assert_eq!(verified.signing_request().body_part_id(), Ok(BodyPartID(2)));
        }
    }

    let (message_read, mut scratch) = (message("shared-secret"), Vec::new());
    let info = ContentInfo::from_ber_vec_backed(&message_read, &mut scratch).unwrap();
    let data = info.authenticated_data().unwrap();
    let claimed = SharedSecretRequest::unauthenticated_identification(&data).unwrap();
    assert_eq!(claimed, Some(Identification(UTF8String::new(IDENTIFIER))));
    let secret = SharedSecret::new(IDENTIFIER, SECRET.as_bytes()).unwrap();
    SharedSecretRequest::verify(&data, &secret).unwrap().pki_data().unwrap();

    let (message_read, mut scratch) = (message("response"), Vec::new());
    let data = signed_data(&message_read, &mut scratch);
    let verified = CertificateSignedResponse::verify(&data, &certificate, provider).unwrap();
    assert!(verified.pki_response().unwrap().control::<Identification>().unwrap().is_some());

    let (message_read, mut scratch) = (message("simple"), Vec::new());
    let simple = SimplePKIResponse::from_signed_data(signed_data(&message_read, &mut scratch));
    let simple = simple.unwrap();
    let read: Vec<_> = simple.unauthenticated_certificates().map(Result::unwrap).collect();
    assert_eq!(read, certificate);
}

#[test]
fn messages_made_here_verify_in_bc_java() {
    let client = Key::new();
    let certificate_der = client.certificate("client", 1);
    let certificate = [Certificate::from_der(&certificate_der).unwrap()];
    let request = pki_data(
        &[&client.pkcs10(Some(&client.identifier()))],
        &[&client.crmf(9, Some(&client.identifier()))],
    );
    let response = pki_response();
    let mut made: Vec<(&str, Vec<u8>, Vec<u8>)> = Vec::new();

    for (name, content, content_type) in [
        ("request", &request, oid::ID_CCT_PKI_DATA),
        ("response", &response, oid::ID_CCT_PKI_RESPONSE),
    ] {
        for sid in [by_name(&certificate[0]), by_key(&certificate[0])] {
            let mut scratch = Vec::new();
            let mut builder = SignedDataBuilder::new_vec_backed(content, &mut scratch)
                .with_content_type(content_type.clone())
                .with_certificates(&certificate);
            builder.add_signer(&sid, client.signer()).unwrap();
            made.push((name, builder.finish().unwrap(), content.clone()));
        }
    }
    for id in [1, 9] {
        let (attributes, mut scratch) = (SignerAttributes::new(), Vec::new());
        let builder = sign_with_requested_key_vec_backed(
            &request,
            BodyPartID(id),
            client.signer(),
            &attributes,
            &mut scratch,
        );
        made.push(("request", builder.unwrap().finish().unwrap(), request.clone()));
    }

    let secret = SharedSecret::new(IDENTIFIER, SECRET.as_bytes()).unwrap();
    let mut rng = DefaultRNG::default();
    for (content, content_type) in
        [(&request, oid::ID_CCT_PKI_DATA), (&response, oid::ID_CCT_PKI_RESPONSE)]
    {
        let (mut salt, mut parameters, mut scratch) = ([0u8; 16], [0u8; 64], Vec::new());
        rng.next_bytes_out(&mut salt).unwrap();
        let wrapper =
            secret.pwri_kek_key_wrapper::<SHA256, 32>(&salt, 10_000, &mut parameters).unwrap();
        let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
        let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator)
            .with_content_type(content_type);
        builder.add_password_recipient(&wrapper, &mut rng).unwrap();
        made.push(("shared-secret", builder.finish(content).unwrap(), content.clone()));
    }
    let info = ContentInfo::from_ber(&made.last().unwrap().1, &mut []).unwrap();
    SharedSecretResponse::verify(&info.authenticated_data().unwrap(), &secret).unwrap();

    let simple = SignedDataBuilder::new(&[], &mut [])
        .detached()
        .with_certificates(&certificate)
        .finish()
        .unwrap();
    made.push(("simple", simple, der(&certificate[0])));

    let certificate_hex = to_hex(&certificate_der);
    let encoded: Vec<_> = made.iter().map(|(name, message, _)| (*name, to_hex(message))).collect();
    let mut args = vec!["open", IDENTIFIER, SECRET, &certificate_hex];
    args.extend(encoded.iter().flat_map(|(name, message)| [*name, message.as_str()]));
    let Some(lines) = bc_java(&args) else { return };
    let contents: Vec<_> = made.iter().map(|(_, _, content)| to_hex(content)).collect();
    assert_eq!(lines, contents);
}
