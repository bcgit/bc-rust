//! Interoperation with bc-java's `org.bouncycastle.cert.cmp`, both ways, when
//! `BC_JAVA_CLASSPATH` names its provider, util and pkix jars and `java` (11 or later,
//! which runs a source file) is on the path (`tests/bc_java/CmpInterop.java`).
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "alloc"))]

use std::process::{Command, Output};

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{Null, OctetString, encode_to_slice};
use bouncycastle_pkix::cmp::{PKIBody, PKIHeader, PKIMessage, PKIMessageBuilder, Pvno};
use bouncycastle_pkix::crmf::{CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate};
use bouncycastle_pkix::operator::mac::{
    PBMAC1Calculator, PasswordBasedMACCalculator, PasswordMACVerifierProvider,
};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner, Password};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{GeneralName, NameBuilder, SubjectPublicKeyInfo};
use bouncycastle_rng::DefaultRNG;

/// The password `CmpInterop.java` protects under.
const BC_JAVA_PASSWORD: &str = "shared secret";

/// The password of what is protected here: of 14 octets, which PBMAC1 needs where
/// `bouncycastle-digest` is built with its `fips` feature.
const PASSWORD: &str = "a shared secret";

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// `CmpInterop.java` with `args`, or `None` without a class path.
pub fn bc_java(args: &[&str]) -> Option<Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmpInterop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

fn password(text: &str) -> Password {
    Password::from_bytes(text.as_bytes()).unwrap()
}

fn general_name<'s>(scratch: &'s mut [u8], common_name: &str) -> GeneralName<'s> {
    GeneralName::DirectoryName(
        NameBuilder::new(scratch).with_common_name(common_name).finish().unwrap(),
    )
}

/// bc-java accepts an initialization request protected here by a signature, by
/// PasswordBasedMac and by PBMAC1, and refuses each with a bit of its protection changed.
#[test]
fn messages_protected_here_verify_with_bc_java() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (mut spki, mut subject, mut sender, mut recipient) =
        ([0u8; 128], [0u8; 64], [0u8; 64], [0u8; 64]);
    let public_key = pk.to_spki(&mut spki).unwrap();
    let subject = NameBuilder::new(&mut subject).with_common_name("example.org").finish().unwrap();
    let template = CertTemplate::new().with_subject(subject).with_public_key(public_key.clone());
    let request =
        CertReqMsgBuilder::new(bouncycastle_pkix::asn1::Int::new(&[0]).unwrap(), template)
            .sign(KeySigner::new(&sk, &mut rng).unwrap())
            .unwrap();
    let requests = [CertReqMsg::from_der(&request).unwrap()];
    let header = PKIHeader::new(
        Pvno::cmp2000,
        general_name(&mut sender, "bc-rust"),
        general_name(&mut recipient, "bc-java"),
    )
    .with_transaction_id(&[0x11; 16])
    .with_sender_nonce(&[0x22; 16]);
    let builder =
        PKIMessageBuilder::new(header, PKIBody::ir(CertReqMessages::from_slice(&requests)));

    let signed = builder.sign(KeySigner::new(&sk, &mut rng).unwrap()).unwrap();
    let password = password(PASSWORD);
    let mut scratch = [0u8; 128];
    let pbm =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[9; 16], 1000, &mut scratch).unwrap();
    let with_pbm = builder.protect_mac(pbm).unwrap();
    let mut scratch = [0u8; 128];
    let iterations = 1000;
    let pbmac1 =
        PBMAC1Calculator::<SHA256>::new(&password, &[9; 16], iterations, &mut scratch).unwrap();
    let with_pbmac1 = builder.protect_mac(pbmac1).unwrap();

    let mut encoded = [0u8; 128];
    let spki_hex = to_hex(encode_to_slice(&public_key, &mut encoded).unwrap());
    let verdict = |kind: &str, message: &[u8], key: &str| {
        let output = bc_java(&["verify", kind, &to_hex(message), key])?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
    };
    let Some(first) = verdict("sig", &signed, &spki_hex) else { return };
    assert_eq!(first, "valid");
    assert_eq!(verdict("pbm", &with_pbm, PASSWORD).unwrap(), "valid");
    assert_eq!(verdict("pbmac1", &with_pbmac1, PASSWORD).unwrap(), "valid");
    assert_eq!(verdict("pbm", &with_pbm, "another secret").unwrap(), "invalid");
    assert_eq!(verdict("pbmac1", &with_pbmac1, "another secret").unwrap(), "invalid");

    // The last octet is the protection's.
    for (kind, message, key) in [
        ("sig", &signed, spki_hex.as_str()),
        ("pbm", &with_pbm, PASSWORD),
        ("pbmac1", &with_pbmac1, PASSWORD),
    ] {
        let mut changed = message.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(verdict(kind, &changed, key).unwrap(), "invalid");
    }
}

/// The messages bc-java protects verify here, each by its own means only.
#[test]
fn messages_protected_by_bc_java_verify_here() {
    let made = |kind: &str| {
        let output = bc_java(&["make", kind])?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        Some(text.lines().map(|line| from_hex(line.trim())).collect::<Vec<_>>())
    };
    let Some(signed) = made("sig") else { return };
    let password = password(BC_JAVA_PASSWORD);
    let mac_provider = PasswordMACVerifierProvider::new(&password);
    let other = Password::from_bytes(b"another secret").unwrap();

    let public_key: SubjectPublicKeyInfo<'_> = bouncycastle_pkix::asn1::Any::from_der(&signed[0])
        .unwrap()
        .decode_as(&bouncycastle_pkix::asn1::Config::DER)
        .unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&public_key).unwrap();
    let message = PKIMessage::from_der(&signed[1]).unwrap();
    assert!(matches!(message.body(), PKIBody::pkiconf(Null)));
    assert_eq!(
        message.header().transaction_id,
        Some(OctetString::new(&from_hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")))
    );
    message.verify_signature(&provider).unwrap();
    assert!(message.verify_mac(&mac_provider).is_err());

    for kind in ["pbm", "pbmac1"] {
        let der = made(kind).unwrap().remove(0);
        let message = PKIMessage::from_der(&der).unwrap();
        message.verify_mac(&mac_provider).unwrap();
        assert!(message.verify_mac(&PasswordMACVerifierProvider::new(&other)).is_err());
        assert!(message.verify_signature(&provider).is_err());
    }
}
