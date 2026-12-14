//! `SubjectPublicKeyInfo::key_identifier` and its SHA-2 forms: RFC 5280 Section 4.2.1.2's
//! method (1) against the subject key identifiers OpenSSL and the PKITS suite's CA wrote, RFC
//! 7093 Section 2's against the hash taken in the test and against `openssl dgst`, and the
//! way round through the extensions.
#![cfg(all(
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "rsa",
    feature = "std"
))]

#[path = "x509_common/mod.rs"]
mod common;

use std::process::Command;

use bouncycastle_core::traits::{HashOneShot, KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_pkix::asn1::{BitString, Config, decode_from_slice};
use bouncycastle_pkix::x509::algorithms::ml_dsa_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AuthorityKeyIdentifier, Certificate, ExtensionsBuilder,
    SubjectPublicKeyInfo, oid,
};
use bouncycastle_pqc::mldsa::{MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey};
use bouncycastle_rng::DefaultRNG;

fn data(dir: &str, name: &str) -> Vec<u8> {
    let path = format!("{}/tests/{dir}/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Each form over `spki` is the leftmost 160 bits of its hash over the key's octets.
fn is_the_hash_of_the_key(spki: &SubjectPublicKeyInfo<'_>) {
    let key = spki.subject_public_key.data();
    assert_eq!(spki.key_identifier()[..], SHA1::hash(key)[..]);
    assert_eq!(spki.key_identifier_sha256()[..], SHA256::hash(key)[..20]);
    assert_eq!(spki.key_identifier_sha384()[..], SHA384::hash(key)[..20]);
    assert_eq!(spki.key_identifier_sha512()[..], SHA512::hash(key)[..20]);
}

#[test]
fn the_identifiers_are_hashes_of_the_keys_octets() {
    // An EC, an RSA and an Ed448 key as OpenSSL wrote them, and an ML-DSA key made here.
    for (dir, name) in [
        ("pkcs8_data", "ec-p256-pub"),
        ("pkcs8_data", "ec-p521-pub"),
        ("pkcs8_data", "rsa-2048-pub"),
        ("eddsa_data", "ed448-pub"),
    ] {
        let der = data(dir, name);
        is_the_hash_of_the_key(&decode_from_slice(&der, &Config::DER).unwrap());
    }
    let (pk, _) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let encoded = pk.encode();
    is_the_hash_of_the_key(
        &ml_dsa_subject_public_key_info::<MLDSA65, MLDSA65_SIG_LEN>(&encoded).unwrap(),
    );

    // OpenSSL's Ed25519 key: `openssl dgst` over the 32 octets of the key, cut to 20.
    let der = data("eddsa_data", "ed25519-pub");
    let spki: SubjectPublicKeyInfo<'_> = decode_from_slice(&der, &Config::DER).unwrap();
    assert_eq!(spki.subject_public_key.data().len(), 32);
    assert_eq!(spki.key_identifier()[..], hex("af8d3078d21e43612405a2309eda8d98ede20055"));
    assert_eq!(spki.key_identifier_sha256()[..], hex("bd4a0f06307416c55de3150b2981d02dbd9d9636"));
    assert_eq!(spki.key_identifier_sha384()[..], hex("1d87e56724d1c2814765cfba85ee19b144ff9454"));
    assert_eq!(spki.key_identifier_sha512()[..], hex("bba098a6d6ad31a1b5a98b524d11bf78f7308fa5"));

    // The identifier is of the key and not of its algorithm identifier, and of the octets
    // alone: the count of unused bits is not hashed.
    let other = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier::new(oid::ID_ED448),
        subject_public_key: spki.subject_public_key.clone(),
    };
    assert_eq!(other.key_identifier(), spki.key_identifier());
    let octets = [0xA5, 0x80];
    let (whole, short) = (BitString::new(0, &octets).unwrap(), BitString::new(7, &octets).unwrap());
    let with = |subject_public_key| SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier::new(oid::ID_ED448),
        subject_public_key,
    };
    assert_eq!(with(whole.clone()).key_identifier(), with(short.clone()).key_identifier());
    assert_eq!(with(whole).key_identifier_sha512(), with(short).key_identifier_sha512());
    assert_eq!(with(BitString::new(0, &[]).unwrap()).key_identifier()[..], SHA1::hash(&[])[..]);
}

/// The subject key identifier of `certificate`, and whether `key_identifier` gives it.
fn matches_its_certificate(der: &[u8]) -> Option<bool> {
    let certificate = Certificate::from_der(der).unwrap();
    let written = certificate.extensions()?.subject_key_identifier().unwrap()?;
    let made = certificate.tbs().subject_public_key_info.key_identifier();
    Some(written.as_bytes() == made)
}

#[test]
fn openssl_certificates_carry_the_sha1_identifier() {
    // The certificates OpenSSL issued for its Ed25519 and Ed448 keys.
    for name in ["ed25519-cert", "ed448-cert"] {
        assert_eq!(matches_its_certificate(&data("eddsa_data", name)), Some(true), "{name}");
    }
    // And one it issues now, with what its configuration writes by default.
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bc-key-identifier-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (key, certificate) = (dir.join("key.pem"), dir.join("self.der"));
    let made = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"])
        .args(["-subj", "/CN=key identifier", "-days", "1", "-outform", "DER", "-keyout"])
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let der = std::fs::read(&certificate).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(matches_its_certificate(&der), Some(true));
    // Self-signed, its authority key identifier is the same one.
    let certificate = Certificate::from_der(&der).unwrap();
    let authority = certificate.extensions().unwrap().authority_key_identifier().unwrap().unwrap();
    assert_eq!(
        authority.key_identifier.unwrap().as_bytes(),
        certificate.tbs().subject_public_key_info.key_identifier()
    );
}

#[test]
fn pkits_certificates_carry_the_sha1_identifier() {
    let Some(certs) = common::pkits_certs() else { return };
    let (mut with_identifier, mut matched) = (0, 0);
    for (_, der) in &certs {
        if let Some(matches) = matches_its_certificate(der) {
            with_identifier += 1;
            matched += usize::from(matches);
        }
    }
    assert_eq!((certs.len(), with_identifier, matched), (405, 405, 405));
}

#[test]
fn an_identifier_goes_into_the_extensions_and_comes_back() {
    let subject = data("pkcs8_data", "ec-p256-pub");
    let subject: SubjectPublicKeyInfo<'_> = decode_from_slice(&subject, &Config::DER).unwrap();
    let issuer = data("pkcs8_data", "rsa-2048-pub");
    let issuer: SubjectPublicKeyInfo<'_> = decode_from_slice(&issuer, &Config::DER).unwrap();
    let (subject_id, issuer_id) = (subject.key_identifier(), issuer.key_identifier_sha256());
    assert_ne!(subject_id, issuer.key_identifier());

    let mut scratch = [0u8; 128];
    let extensions = ExtensionsBuilder::new(&mut scratch)
        .with_subject_key_identifier(&subject_id)
        .with_authority_key_identifier(&AuthorityKeyIdentifier::from_key_identifier(&issuer_id))
        .finish()
        .unwrap();
    assert_eq!(extensions.subject_key_identifier().unwrap().unwrap().as_bytes(), subject_id);
    let authority = extensions.authority_key_identifier().unwrap().unwrap();
    assert_eq!(authority.key_identifier.unwrap().as_bytes(), issuer_id);
}
