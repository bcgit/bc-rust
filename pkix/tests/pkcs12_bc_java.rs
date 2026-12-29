//! Interoperation with bc-java's PKCS #12 key stores, both ways, when `BC_JAVA_CLASSPATH`
//! names its provider, util and pkix jars and `java` (11 or later, which runs a source
//! file) is on the path (`tests/bc_java/Pkcs12Interop.java`).
#![cfg(all(feature = "pbe", feature = "mldsa", feature = "alloc"))]

use std::process::{Command, Output};

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::operator::pbe::PBES2Encryptor;
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::pkcs12::{
    BagAttributes, BagValue, PFX, PFXBuilder, PKCS12_MAC, PKCS12_PBMAC1, PKCS12Error,
    PKCS12Password, SafeContents, SafeContentsBuilder, SafeContentsInfo,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_pqc::mldsa::{MLDSA65, MLDSA65PrivateKey, MLDSATrait};
use bouncycastle_rng::DefaultRNG;

const PASSWORD: &str = "pässwörd";

/// The password of a store made here: of 14 octets or more, which its encryptors and PBMAC1 need
/// where `bouncycastle-digest` is built with its `fips` feature.
const OUR_PASSWORD: &str = "pässwörd pässwörd";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// `Pkcs12Interop.java` with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/Pkcs12Interop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

/// A key store with an ML-DSA-65 key, as its seed and expanded key (RFC 9881 Section 6), and its
/// certificate.
fn ml_dsa_store(pbmac1: bool) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let seed = KeyMaterial::<32>::from_rng_as_type(&mut rng, 32, KeyType::Seed).unwrap();
    let (pk, sk) = MLDSA65::keygen_from_seed(&seed).unwrap();
    let (mut name_scratch, mut spki_scratch) = (Vec::new(), Vec::new());
    let name =
        NameBuilder::new_vec_backed(&mut name_scratch).with_common_name("signer").finish().unwrap();
    let certificate = CertificateBuilder::self_signed(
        Int::new(&[0x01]).unwrap(),
        name,
        Validity::new(
            Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        ),
        pk.to_spki_vec_backed(&mut spki_scratch).unwrap(),
    )
    .sign(KeySigner::new(&sk, &mut rng).unwrap())
    .unwrap();
    let mut private_key = vec![0u8; MLDSA65PrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let key = sk.to_private_key_info(&mut private_key).unwrap();

    let password = PKCS12Password::new(OUR_PASSWORD).unwrap();
    let attributes = BagAttributes::none().with_friendly_name("signer").with_local_key_id(&[7]);
    let (mut key_params, mut cert_params, mut mac_params) = ([0u8; 128], [0u8; 128], [0u8; 128]);
    let utf8 = password.as_utf8();
    let key_encryptor =
        PBES2Encryptor::<SHA256, 32>::new(utf8, &[1; 16], 1000, &mut rng, &mut key_params).unwrap();
    let cert_encryptor =
        PBES2Encryptor::<SHA512, 32>::new(utf8, &[2; 16], 1000, &mut rng, &mut cert_params)
            .unwrap();
    let (mut keys, mut certs, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    let keys = SafeContentsBuilder::new_vec_backed(&mut keys)
        .with_shrouded_key(&key, key_encryptor, &attributes)
        .finish()
        .unwrap();
    let certs = SafeContentsBuilder::new_vec_backed(&mut certs)
        .with_certificate(&certificate, &attributes)
        .finish()
        .unwrap();
    let pfx = PFXBuilder::new_vec_backed(&mut scratch)
        .with_safe_contents(keys)
        .with_encrypted_safe_contents(certs, cert_encryptor);
    if pbmac1 {
        let mac = PKCS12_PBMAC1::<SHA512>::new(&password, &[3; 16], 1000, &mut mac_params).unwrap();
        pfx.finish(mac).unwrap()
    } else {
        pfx.finish(PKCS12_MAC::<SHA256>::new(&password, &[3; 16], 1000).unwrap()).unwrap()
    }
}

/// bc-java loads a key store made here under either MAC, finds the key under its friendly
/// name, and signs with it what the certificate verifies; another password is refused.
#[test]
fn key_stores_made_here_load_in_bc_java() {
    for pbmac1 in [false, true] {
        let der = ml_dsa_store(pbmac1);
        let Some(output) = bc_java(&["read", &to_hex(&der), OUR_PASSWORD]) else { return };
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(stdout.trim(), "KEY signer ML-DSA-65");
        let refused = bc_java(&["read", &to_hex(&der), "other"]).unwrap();
        assert!(!refused.status.success(), "bc-java took a wrong password");
    }
}

/// Key stores bc-java wrote in DER open here: triple-DES with the SHA-1 MAC, AES with it,
/// and PBMAC1. The key and the certificate are the ones bc-java put in.
#[test]
fn key_stores_bc_java_made_open_here() {
    for store_type in ["PKCS12-3DES-3DES", "PKCS12-AES256-AES128", "PKCS12-PBMAC1"] {
        let Some(output) = bc_java(&["write", store_type, PASSWORD]) else { return };
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let mut lines = stdout.lines().map(from_hex);
        let (der, key, certificate) =
            (lines.next().unwrap(), lines.next().unwrap(), lines.next().unwrap());

        let password = PKCS12Password::new(PASSWORD).unwrap();
        let pfx = PFX::from_ber(&der, &mut []).unwrap();
        pfx.verify_mac(&password).unwrap_or_else(|e| panic!("{store_type}: {e:?}"));
        assert!(pfx.verify_mac(&PKCS12Password::new("other").unwrap()).is_err());
        let decryptor = password.decryptor();
        let (mut keys, mut certificates) = (Vec::new(), Vec::new());
        for info in pfx.authenticated_safe().unwrap().iter() {
            let mut opened = vec![0u8; der.len()];
            let safe = match info.unwrap() {
                SafeContentsInfo::Plain(safe) => safe,
                SafeContentsInfo::Encrypted(encrypted) => {
                    let len =
                        SafeContents::decrypt_out(&encrypted, &decryptor, &mut opened).unwrap();
                    SafeContents::from_ber(&opened[..len], &mut []).unwrap()
                }
                SafeContentsInfo::Other(info) => panic!("unexpected content {info:?}"),
            };
            for bag in safe.iter() {
                let bag = bag.unwrap();
                match bag.value().unwrap() {
                    BagValue::ShroudedKey(encrypted) => {
                        let mut out = vec![0u8; der.len()];
                        let len = encrypted.decrypt_out(&decryptor, &mut out).unwrap();
                        let name: String = bag
                            .friendly_name()
                            .unwrap()
                            .unwrap()
                            .chars()
                            .map(Result::unwrap)
                            .collect();
                        assert_eq!(name, "bc key");
                        keys.push(out[..len].to_vec());
                    }
                    BagValue::Cert(cert) => {
                        certificates.push(cert.x509_certificate_der().unwrap().to_vec());
                    }
                    other => panic!("unexpected bag {other:?}"),
                }
            }
        }
        assert_eq!(keys, [key], "{store_type}");
        assert_eq!(certificates, [certificate], "{store_type}");
    }
}

/// Key stores as bc-java writes them by default, in BER with indefinite lengths and
/// strings in segments, open here, and the key is found by its name.
#[test]
fn ber_key_stores_bc_java_made_open_here() {
    for store_type in ["PKCS12-3DES-3DES", "PKCS12-AES256-AES128", "PKCS12-PBMAC1"] {
        let Some(output) = bc_java(&["write", store_type, PASSWORD, "ber"]) else { return };
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let mut lines = stdout.lines().map(from_hex);
        let (ber, key, certificate) =
            (lines.next().unwrap(), lines.next().unwrap(), lines.next().unwrap());
        assert!(ber.windows(2).any(|w| w == [0x30, 0x80]), "{store_type}: not BER");

        let password = PKCS12Password::new(PASSWORD).unwrap();
        let mut scratch = Vec::new();
        let pfx = PFX::from_ber_vec_backed(&ber, &mut scratch).unwrap();
        pfx.verify_mac(&password).unwrap_or_else(|e| panic!("{store_type}: {e:?}"));
        assert!(pfx.verify_mac(&PKCS12Password::new("other").unwrap()).is_err());
        let decryptor = password.decryptor();

        let mut out = vec![0u8; 2 * ber.len()];
        let found = pfx.private_key_info_out("bc key", &decryptor, &mut out).unwrap();
        let expected = PrivateKeyInfo::from_der(&key).unwrap();
        assert_eq!(found.private_key.as_bytes(), expected.private_key.as_bytes(), "{store_type}");
        assert_eq!(found.private_key_algorithm, expected.private_key_algorithm);
        let missing = pfx.private_key_info_out("other", &decryptor, &mut out);
        assert!(matches!(missing, Err(PKCS12Error::KeyNotFound)));
        assert!(out.iter().all(|b| *b == 0), "nothing is left after an error");

        let mut certificates = Vec::new();
        for info in pfx.authenticated_safe().unwrap().iter() {
            let (mut opened, mut again) = (vec![0u8; ber.len()], vec![0u8; 2 * ber.len()]);
            let safe = match info.unwrap() {
                SafeContentsInfo::Plain(safe) => safe,
                SafeContentsInfo::Encrypted(encrypted) => {
                    let len =
                        SafeContents::decrypt_out(&encrypted, &decryptor, &mut opened).unwrap();
                    let mut grown = vec![0xA5u8; 3];
                    let by_vec =
                        SafeContents::from_ber_vec_backed(&opened[..len], &mut grown).unwrap();
                    let read = SafeContents::from_ber(&opened[..len], &mut again).unwrap();
                    assert_eq!(by_vec.iter().count(), read.iter().count());
                    read
                }
                SafeContentsInfo::Other(info) => panic!("unexpected content {info:?}"),
            };
            for bag in safe.iter() {
                if let BagValue::Cert(cert) = bag.unwrap().value().unwrap() {
                    certificates.push(cert.x509_certificate_der().unwrap().to_vec());
                }
            }
        }
        assert_eq!(certificates, [certificate], "{store_type}");
    }
}
