//! Interoperation with bc-java's `org.bouncycastle.cert.crmf`, both ways, when
//! `BC_JAVA_CLASSPATH` names its provider, util and pkix jars and `java` (11 or later,
//! which runs a source file) is on the path (`tests/bc_java/CrmfInterop.java`).
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "alloc"))]

use std::process::{Command, Output};

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::crmf::{
    AuthInfo, CRMFError, CertReqMsg, CertReqMsgBuilder, CertTemplate, RegInfoBuilder,
};
use bouncycastle_pkix::operator::mac::{PasswordBasedMACCalculator, PasswordMACVerifierProvider};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner, Password};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{GeneralName, NameBuilder};
use bouncycastle_rng::DefaultRNG;

/// The password `CrmfInterop.java` makes its `publicKeyMAC` under: 13 octets, which verify
/// in every build.
const PASSWORD: &str = "shared secret";

/// The password of the `publicKeyMAC` made here: where `bouncycastle-digest` is built with its
/// `fips` feature, a calculator refuses one under 14 octets.
const OUR_PASSWORD: &str = "our shared secret";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// `CrmfInterop.java` with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CrmfInterop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

fn password() -> Password {
    Password::from_bytes(PASSWORD.as_bytes()).unwrap()
}

/// bc-java accepts the three signature proofs made here, and refuses one whose signature
/// has been changed.
#[test]
fn requests_made_here_verify_with_bc_java() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (mut spki, mut subject, mut sender) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    let public_key = pk.to_spki(&mut spki).unwrap();
    let subject = NameBuilder::new(&mut subject).with_common_name("example.org").finish().unwrap();
    let sender =
        NameBuilder::new(&mut sender).with_common_name("known requester").finish().unwrap();
    let id = Int::new(&[7]).unwrap();
    let mut out = [0u8; 1024];

    let full = CertTemplate::new().with_subject(subject).with_public_key(public_key.clone());
    let mut reg_info = [0u8; 64];
    let reg_info =
        RegInfoBuilder::new(&mut reg_info).with_utf8_pairs("version?1%").finish().unwrap();
    let with_subject = CertReqMsgBuilder::new(id.clone(), full.clone())
        .sign(KeySigner::new(&sk, &mut rng).unwrap())
        .unwrap();
    let with_reg_info = CertReqMsgBuilder::new(id.clone(), full)
        .with_reg_info(reg_info)
        .sign(KeySigner::new(&sk, &mut rng).unwrap())
        .unwrap();

    let no_subject = CertReqMsgBuilder::new(id, CertTemplate::new().with_public_key(public_key));
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    let len = no_subject
        .sign_as_sender_out(GeneralName::DirectoryName(sender), signer, &mut out)
        .unwrap();
    let with_sender = out[..len].to_vec();

    let password = Password::from_bytes(OUR_PASSWORD.as_bytes()).unwrap();
    let mut scratch = [0u8; 128];
    let mac =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[9; 16], 1000, &mut scratch).unwrap();
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    let len = no_subject.sign_with_public_key_mac_out(mac, signer, &mut out).unwrap();
    let with_mac = out[..len].to_vec();

    let verdict = |request: &[u8], password: Option<&str>| {
        let request = to_hex(request);
        let mut args = vec!["verify", request.as_str()];
        args.extend(password);
        let output = bc_java(&args)?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
    };
    let Some(first) = verdict(&with_subject, None) else { return };
    assert_eq!(first, "valid");
    assert_eq!(verdict(&with_reg_info, None).unwrap(), "valid");
    assert_eq!(verdict(&with_sender, None).unwrap(), "valid");
    assert_eq!(verdict(&with_mac, Some(OUR_PASSWORD)).unwrap(), "valid");
    assert_eq!(verdict(&with_mac, Some("another secret")).unwrap(), "invalid");

    // The last octet is the signature's.
    for request in [&with_subject, &with_sender] {
        let mut changed = request.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(verdict(&changed, None).unwrap(), "invalid");
    }
}

/// The three signature proofs bc-java makes verify here.
#[test]
fn requests_made_by_bc_java_verify_here() {
    let made = |form: &str| {
        let output = bc_java(&["make", form])?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        Some(from_hex(String::from_utf8_lossy(&output.stdout).trim()))
    };
    let Some(with_subject) = made("subject") else { return };
    let with_sender = made("sender").unwrap();
    let with_mac = made("mac").unwrap();
    let password = password();
    let mac_provider = PasswordMACVerifierProvider::new(&password);

    for der in [&with_subject, &with_sender, &with_mac] {
        let request = CertReqMsg::from_der(der).unwrap();
        assert_eq!(request.cert_request().cert_req_id, Int::new(&[7]).unwrap());
        let controls = request.cert_request().controls.as_ref().unwrap();
        assert_eq!(controls.reg_token().unwrap().unwrap().as_str(), "from bc-java");
        let public_key = request.cert_template().public_key.as_ref().unwrap();
        let provider = AnyKeyVerifierProvider::from_spki(public_key).unwrap();
        if der == &with_mac {
            request.verify_pop_signature_with_mac(&provider, &mac_provider).unwrap();
        } else {
            request.verify_pop_signature(&provider).unwrap();
        }
    }

    let request = CertReqMsg::from_der(&with_subject).unwrap();
    assert!(request.pop_signature().unwrap().poposk_input.is_none());
    let request = CertReqMsg::from_der(&with_sender).unwrap();
    let input = request.pop_signature().unwrap().poposk_input.as_ref().unwrap();
    assert!(matches!(input.value.0.auth_info, AuthInfo::Sender(GeneralName::DirectoryName(_))));

    let request = CertReqMsg::from_der(&with_mac).unwrap();
    let public_key = request.cert_template().public_key.as_ref().unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(public_key).unwrap();
    assert_eq!(request.verify_pop_signature(&provider), Err(CRMFError::PublicKeyMAC));
    let other = Password::from_bytes(b"another secret").unwrap();
    assert!(
        request
            .verify_pop_signature_with_mac(&provider, &PasswordMACVerifierProvider::new(&other))
            .is_err()
    );
}
