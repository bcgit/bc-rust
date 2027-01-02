//! PKCS #12: RFC 9879's test vectors, files OpenSSL wrote, the round trip through the
//! builders, and what a reader refuses.
#![cfg(all(feature = "alloc", feature = "pbe"))]

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, ErrorKind, decode_from_slice};
use bouncycastle_pkix::operator::PasswordDecryptor;
use bouncycastle_pkix::operator::mac::{DEFAULT_MAX_ITERATIONS, ID_PBMAC1, MACHash};
use bouncycastle_pkix::operator::oid::{ID_SHA1, ID_SHA3_512, ID_SHA256, ID_SHA512};
use bouncycastle_pkix::operator::pbe::{
    DEFAULT_SCRYPT_MEMORY_LIMIT, ID_PBES2, PBES2Encryptor, PBES2ScryptEncryptor,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs12::oid::ID_PBE_WITH_SHA_AND_3_KEY_TRIPLE_DES_CBC;
use bouncycastle_pkix::pkcs12::{
    BagAttributes, BagValue, DEFAULT_MAX_TOTAL_ITERATIONS, PFX, PFXBuilder, PKCS12_MAC,
    PKCS12_PBMAC1, PKCS12Decryptor, PKCS12Error, PKCS12Password, SafeContents, SafeContentsBuilder,
    SafeContentsInfo,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_rng::DefaultRNG;

/// `openssl pkcs8 -topk8 -nocrypt -outform DER` of the P-256 key in the OpenSSL files.
const KEY: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104209b2145b7a0fea90c21c03f7767e4d0df931d2c26b64a23fba95e3512cab7705ba144034200042f9e653e63b65eac28bc7c18d4a98c266e43582cbce865f021c01663572478bd3aec824489bc25baf72238a9fc94a825648a39c4d87e3491509bc7d4b0207c42";

/// Its self-signed certificate, `CN = t`.
const CERTIFICATE: &str = include_str!("../pkcs12_data/certificate.hex");

fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn operator(e: PKIXError) -> PKCS12Error {
    PKCS12Error::PKIX(e)
}

const MAC_FAILED: PKIXError =
    PKIXError::MAC(bouncycastle_core::errors::MACError::VerificationFailed);

/// What a file holds, with every encrypted part opened: the keys as `PrivateKeyInfo` DER
/// and the certificates as DER, each with its friendly name and local key identifier, and
/// the algorithms the parts were encrypted under.
#[derive(Default, Debug)]
struct Contents {
    keys: Vec<(Vec<u8>, Option<String>, Option<Vec<u8>>)>,
    certificates: Vec<(Vec<u8>, Option<String>, Option<Vec<u8>>)>,
    encryption: Vec<String>,
}

fn name_of(bag: &bouncycastle_pkix::pkcs12::SafeBag<'_>) -> Option<String> {
    bag.friendly_name().unwrap().map(|name| name.chars().map(Result::unwrap).collect())
}

fn read_bags(safe: &SafeContents<'_>, password: &PKCS12Password, contents: &mut Contents) {
    for bag in safe.iter() {
        let bag = bag.unwrap();
        let (name, id) = (name_of(&bag), bag.local_key_id().unwrap().map(<[u8]>::to_vec));
        match bag.value().unwrap() {
            BagValue::Key(key) => {
                let mut der = vec![0u8; key.encoded_len().unwrap()];
                key.encode_out(&mut der).unwrap();
                contents.keys.push((der, name, id));
            }
            BagValue::ShroudedKey(encrypted) => {
                contents.encryption.push(encrypted.encryption_algorithm.algorithm.to_string());
                let mut out = vec![0u8; encrypted.encrypted_data.as_bytes().len()];
                let len = encrypted.decrypt_out(&password.decryptor(), &mut out).unwrap();
                PrivateKeyInfo::from_der(&out[..len]).unwrap();
                contents.keys.push((out[..len].to_vec(), name, id));
            }
            BagValue::Cert(cert) => {
                cert.x509_certificate().unwrap();
                contents.certificates.push((
                    cert.x509_certificate_der().unwrap().to_vec(),
                    name,
                    id,
                ));
            }
            BagValue::SafeContents(nested) => read_bags(&nested, password, contents),
            other => panic!("unexpected bag {other:?}"),
        }
    }
}

fn read(der: &[u8], password: &str) -> Result<Contents, PKCS12Error> {
    let password = PKCS12Password::new(password)?;
    let pfx = PFX::from_ber(der, &mut [])?;
    pfx.verify_mac(&password)?;
    let mut contents = Contents::default();
    for info in pfx.authenticated_safe()?.iter() {
        match info? {
            SafeContentsInfo::Plain(safe) => read_bags(&safe, &password, &mut contents),
            SafeContentsInfo::Encrypted(encrypted) => {
                let info = &encrypted.encrypted_content_info;
                contents.encryption.push(info.content_encryption_algorithm.algorithm.to_string());
                let mut out = vec![0u8; info.encrypted_content.as_ref().unwrap().as_bytes().len()];
                let len = SafeContents::decrypt_out(&encrypted, &password.decryptor(), &mut out)?;
                assert_eq!(SafeContents::decrypt(&encrypted, &password.decryptor())?, out[..len]);
                read_bags(&SafeContents::from_ber(&out[..len], &mut [])?, &password, &mut contents);
                // Decrypted and read in one call, it has as many bags.
                let mut scratch = vec![0xA5u8; 3];
                let decryptor = password.decryptor();
                let read = SafeContents::decrypt_vec_backed(&encrypted, &decryptor, &mut scratch)?;
                let plain = SafeContents::from_ber(&out[..len], &mut [])?;
                assert_eq!(read.iter().count(), plain.iter().count());
                assert!(read.iter().count() > 0);
            }
            SafeContentsInfo::Other(info) => panic!("unexpected content {info:?}"),
        }
    }
    Ok(contents)
}

/// RFC 9879 Appendix A.1 to A.3, the valid files: PBMAC1 with SHA-256 for both, SHA-256
/// for the PRF with SHA-512 for the MAC, and SHA-512 for both. Each holds one key and one
/// certificate under PBES2.
#[test]
fn rfc9879_valid_vectors_verify_and_open() {
    let vectors: [&[u8]; 3] = [
        include_bytes!("../pkcs12_data/rfc9879_a1.p12"),
        include_bytes!("../pkcs12_data/rfc9879_a2.p12"),
        include_bytes!("../pkcs12_data/rfc9879_a3.p12"),
    ];
    for (i, der) in vectors.iter().enumerate() {
        let pfx = PFX::from_ber(der, &mut []).unwrap();
        assert_eq!(pfx.mac_data.as_ref().unwrap().mac.digest_algorithm.algorithm, ID_PBMAC1);
        let contents = read(der, "1234").unwrap_or_else(|e| panic!("A.{}: {e:?}", i + 1));
        assert_eq!((contents.keys.len(), contents.certificates.len()), (1, 1));
        assert_eq!(contents.encryption, [ID_PBES2.to_string(), ID_PBES2.to_string()]);
        assert_eq!(contents.keys[0].2, contents.certificates[0].2, "the local key identifier");
        assert_eq!(read(der, "1235").unwrap_err(), operator(MAC_FAILED));
    }
}

/// Appendix A.4 to A.6, the invalid ones: "Incorrect Iteration Count", "Incorrect Salt",
/// and "Missing Key Length", which Section 5 says "MUST NOT" be accepted.
#[test]
fn rfc9879_invalid_vectors_are_refused() {
    let a4 = include_bytes!("../pkcs12_data/rfc9879_a4.p12");
    let a5 = include_bytes!("../pkcs12_data/rfc9879_a5.p12");
    let a6 = include_bytes!("../pkcs12_data/rfc9879_a6.p12");
    assert_eq!(read(a4, "1234").unwrap_err(), operator(MAC_FAILED));
    assert_eq!(read(a5, "1234").unwrap_err(), operator(MAC_FAILED));
    assert_eq!(read(a6, "1234").unwrap_err(), operator(PKIXError::NotAcceptedByPolicy));
}

/// Files `openssl pkcs12 -export` (3.0.13) wrote over the key and certificate above, with
/// `-name "my key"` and password "pw": its defaults; `-macalg sha1`; `-keypbe
/// PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1`; and `-keypbe PBE-SHA1-3DES -certpbe
/// NONE -macalg sha512 -iter 3000`. The last two are OpenSSL 3.5.10's: `-macalg sha3-512`,
/// and that with `-pbmac1_pbkdf2 -pbmac1_pbkdf2_md sha3-512`.
#[test]
fn files_openssl_wrote_verify_and_open() {
    let triple_des = ID_PBE_WITH_SHA_AND_3_KEY_TRIPLE_DES_CBC.to_string();
    let pbes2 = ID_PBES2.to_string();
    let files: [(&[u8], _, Vec<String>); 6] = [
        (include_bytes!("../pkcs12_data/openssl_default.p12"), ID_SHA256, vec![pbes2.clone(); 2]),
        (include_bytes!("../pkcs12_data/openssl_sha1mac.p12"), ID_SHA1, vec![pbes2.clone(); 2]),
        (include_bytes!("../pkcs12_data/openssl_legacy.p12"), ID_SHA1, vec![triple_des.clone(); 2]),
        (include_bytes!("../pkcs12_data/openssl_mixed.p12"), ID_SHA512, vec![triple_des]),
        (
            include_bytes!("../pkcs12_data/openssl_sha3_512mac.p12"),
            ID_SHA3_512,
            vec![pbes2.clone(); 2],
        ),
        (include_bytes!("../pkcs12_data/openssl_pbmac1_sha3_512.p12"), ID_PBMAC1, vec![pbes2; 2]),
    ];
    for (der, mac, encryption) in files {
        let pfx = PFX::from_ber(der, &mut []).unwrap();
        assert_eq!(pfx.mac_data.as_ref().unwrap().mac.digest_algorithm.algorithm, mac);
        let contents = read(der, "pw").unwrap();
        assert_eq!(contents.encryption, encryption);
        let (key, name, id) = &contents.keys[0];
        assert_eq!(*key, hex(KEY));
        assert_eq!(name.as_deref(), Some("my key"));
        let (certificate, cert_name, cert_id) = &contents.certificates[0];
        assert_eq!(*certificate, hex(CERTIFICATE));
        assert_eq!(cert_name.as_deref(), Some("my key"));
        assert!(id.is_some() && id == cert_id);

        assert_eq!(read(der, "pW").unwrap_err(), operator(MAC_FAILED));
        assert_eq!(read(der, "").unwrap_err(), operator(MAC_FAILED));
        // A count above the reader's limit is refused before any work.
        let password = PKCS12Password::new("pw").unwrap();
        assert_eq!(
            pfx.verify_mac_with_max_iterations(&password, 2047).unwrap_err(),
            operator(PKIXError::NotAcceptedByPolicy)
        );
        // Every octet of the MAC'd content is covered.
        let mut changed = der.to_vec();
        changed[40] ^= 1;
        assert_eq!(read(&changed, "pw").unwrap_err(), operator(MAC_FAILED));
    }
}

/// A file bc-java's `PKCS12PfxPduBuilder` wrote over the key and certificate above with
/// `JcePKCSPBEOutputEncryptorBuilder(id_aes256_CBC)` and the default it had before 1.88,
/// password "pw": both parts are under PBKDF2 with no `prf`, which is HMAC with SHA-1.
#[test]
fn a_file_under_hmac_with_sha1_opens() {
    let der = include_bytes!("../pkcs12_data/bc_java_hmac_sha1_prf.p12");
    let contents = read(der, "pw").unwrap();
    assert_eq!(contents.encryption, vec![ID_PBES2.to_string(); 2]);
    assert_eq!(contents.keys[0].0, hex(KEY));
    assert_eq!(contents.certificates[0].0, hex(CERTIFICATE));
}

/// A file with the key in a shrouded bag and the certificate in an encrypted
/// `SafeContents`, under the MAC `mac` names.
fn build(password: &PKCS12Password, pbmac1: bool, vec_backed: bool) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let (key_der, certificate) = (hex(KEY), hex(CERTIFICATE));
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let attributes = BagAttributes::none().with_friendly_name("käy").with_local_key_id(&[1, 2, 3]);
    let utf8 = password.as_utf8();

    let (mut key_params, mut cert_params) = ([0u8; 128], [0u8; 128]);
    let key_encryptor =
        PBES2Encryptor::<SHA256, 32>::new(utf8, &[1; 16], 1000, &mut rng, &mut key_params).unwrap();
    let cert_encryptor =
        PBES2Encryptor::<SHA512, 32>::new(utf8, &[2; 16], 1000, &mut rng, &mut cert_params)
            .unwrap();

    let (mut keys_vec, mut certs_vec, mut pfx_vec) = (Vec::new(), Vec::new(), Vec::new());
    let (mut keys_buf, mut certs_buf, mut pfx_buf) = ([0u8; 600], [0u8; 600], [0u8; 1500]);
    let (keys, certs, pfx) = if vec_backed {
        (
            SafeContentsBuilder::new_vec_backed(&mut keys_vec),
            SafeContentsBuilder::new_vec_backed(&mut certs_vec),
            PFXBuilder::new_vec_backed(&mut pfx_vec),
        )
    } else {
        (
            SafeContentsBuilder::new(&mut keys_buf),
            SafeContentsBuilder::new(&mut certs_buf),
            PFXBuilder::new(&mut pfx_buf),
        )
    };
    let keys = keys.with_shrouded_key(&key, key_encryptor, &attributes).finish().unwrap();
    let certs = certs.with_certificate(&certificate, &attributes).finish().unwrap();
    let pfx = pfx.with_encrypted_safe_contents(certs, cert_encryptor).with_safe_contents(keys);
    let mut mac_params = [0u8; 128];
    if pbmac1 {
        let mac = PKCS12_PBMAC1::<SHA256>::new(password, &[3; 16], 1000, &mut mac_params).unwrap();
        pfx.finish(mac).unwrap()
    } else {
        pfx.finish(PKCS12_MAC::<SHA256>::new(password, &[3; 16], 1000).unwrap()).unwrap()
    }
}

/// An encryptor's parameter buffer is free again once a builder has taken the encryptor.
#[test]
fn one_parameter_buffer_serves_several_shrouded_keys() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    let key_der = hex(KEY);
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let names = ["first", "second"];

    let (mut contents, mut scratch) = (Vec::new(), Vec::new());
    let mut params = [0u8; 128];
    let mut keys = SafeContentsBuilder::new_vec_backed(&mut contents);
    for (salt, name) in (1u8..).zip(names) {
        let encryptor = PBES2Encryptor::<SHA256, 32>::new(
            password.as_utf8(),
            &[salt; 16],
            1000,
            &mut rng,
            &mut params,
        )
        .unwrap();
        keys = keys.with_shrouded_key(
            &key,
            encryptor,
            &BagAttributes::none().with_friendly_name(name),
        );
    }
    let der = PFXBuilder::new_vec_backed(&mut scratch)
        .with_safe_contents(keys.finish().unwrap())
        .finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], 1000).unwrap())
        .unwrap();

    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    pfx.verify_mac(&password).unwrap();
    let decryptor = password.decryptor();
    let mut out = vec![0u8; 2 * der.len()];
    for name in names {
        let found = pfx.private_key_info_out(name, &decryptor, &mut out).unwrap();
        assert_eq!(found.private_key.as_bytes(), key.private_key.as_bytes(), "{name}");
    }
}

/// Whether a key that protects is refused a password under 14 octets: `bouncycastle-digest`
/// built with its `fips` feature, which another crate of the build turns on and this one
/// cannot name, so the digest crate's rule is asked.
fn short_passwords_are_refused() -> bool {
    use bouncycastle_core::errors::{KDFError, KeyMaterialError};
    match bouncycastle_digest::pbkdf2::admit_password(13) {
        Ok(()) => false,
        Err(KDFError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))) => true,
        Err(other) => panic!("not the refusal of the password: {other:?}"),
    }
}

#[test]
fn what_the_builders_write_reads_back() {
    // A character outside the Basic Multilingual Plane goes through both password forms.
    for text in ["pw", "", "pässwörd \u{1F511}", "correct horse battery staple"] {
        // The builders' encryptors and MACs derive a key that protects, which a password
        // under 14 octets gives only where `bouncycastle-digest` is built without `fips`.
        if text.len() < 14 && short_passwords_are_refused() {
            continue;
        }
        let password = PKCS12Password::new(text).unwrap();
        for (pbmac1, vec_backed) in [(false, false), (false, true), (true, false), (true, true)] {
            let der = build(&password, pbmac1, vec_backed);
            let pfx = PFX::from_ber(&der, &mut []).unwrap();
            let mac = &pfx.mac_data.as_ref().unwrap().mac.digest_algorithm.algorithm;
            assert_eq!(*mac, if pbmac1 { ID_PBMAC1 } else { ID_SHA256 });
            let contents = read(&der, text).unwrap();
            assert_eq!(contents.keys, [(hex(KEY), Some("käy".into()), Some(vec![1, 2, 3]))]);
            assert_eq!(
                contents.certificates,
                [(hex(CERTIFICATE), Some("käy".into()), Some(vec![1, 2, 3]))]
            );
            assert_eq!(read(&der, "other").unwrap_err(), operator(MAC_FAILED));
        }
    }
}

fn openssl(args: &[&str], input: &[u8]) -> (bool, Vec<u8>) {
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
    (output.status.success(), output.stdout)
}

/// OpenSSL verifies the MAC of RFC 7292 on what the builders wrote and prints the key and
/// the certificate. (3.0 has no PBMAC1.) Skipped without `openssl` on the path.
#[test]
fn openssl_reads_what_the_builders_write() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping");
        return;
    }
    for text in ["pw", "pässwörd", "correct horse battery staple", "pässwörd pässwörd"] {
        // As in `what_the_builders_write_reads_back`.
        if text.len() < 14 && short_passwords_are_refused() {
            continue;
        }
        let der = build(&PKCS12Password::new(text).unwrap(), false, false);
        let pass = format!("pass:{text}");
        let (ok, out) = openssl(&["pkcs12", "-nodes", "-passin", &pass], &der);
        assert!(ok, "openssl refused the file");
        let out = String::from_utf8_lossy(&out);
        assert!(out.contains("BEGIN PRIVATE KEY") && out.contains("BEGIN CERTIFICATE"), "{out}");
        assert!(out.contains("localKeyID: 01 02 03"), "{out}");
        let (ok, _) = openssl(&["pkcs12", "-nodes", "-passin", "pass:wrong"], &der);
        assert!(!ok, "openssl took a wrong password");
    }
}

/// A file with one certificate, not encrypted, under the MAC of RFC 7292 over `H`.
fn under_mac<H: MACHash>(password: &PKCS12Password) -> Vec<u8> {
    let (mut safe, mut scratch) = (Vec::new(), Vec::new());
    let safe = SafeContentsBuilder::new_vec_backed(&mut safe)
        .with_certificate(&hex(CERTIFICATE), &BagAttributes::none())
        .finish()
        .unwrap();
    let mac = PKCS12_MAC::<H>::new(password, &[5; 20], 2000).unwrap();
    PFXBuilder::new_vec_backed(&mut scratch).with_safe_contents(safe).finish(mac).unwrap()
}

/// The MAC of RFC 7292 over each hash verifies here, and with OpenSSL when it is on
/// the path.
#[test]
fn the_mac_over_each_hash() {
    let have_openssl = Command::new("openssl").arg("version").output().is_ok();
    for text in ["pw", "correct horse battery staple"] {
        // As in `what_the_builders_write_reads_back`.
        if text.len() < 14 && short_passwords_are_refused() {
            continue;
        }
        let password = PKCS12Password::new(text).unwrap();
        let files = [
            under_mac::<SHA224>(&password),
            under_mac::<SHA256>(&password),
            under_mac::<SHA384>(&password),
            under_mac::<SHA512>(&password),
            under_mac::<SHA3_512>(&password),
        ];
        for (der, mac_len) in files.iter().zip([28, 32, 48, 64, 64]) {
            let pfx = PFX::from_ber(der, &mut []).unwrap();
            assert_eq!(pfx.mac_data.as_ref().unwrap().mac.digest.as_bytes().len(), mac_len);
            assert_eq!(read(der, text).unwrap().certificates.len(), 1);
            assert_eq!(read(der, "pW").unwrap_err(), operator(MAC_FAILED));
            if have_openssl {
                let pass = format!("pass:{text}");
                let (ok, out) = openssl(&["pkcs12", "-nokeys", "-passin", &pass], der);
                assert!(ok && String::from_utf8_lossy(&out).contains("BEGIN CERTIFICATE"));
            }
        }
    }
}

#[test]
fn the_other_bags_and_an_unprotected_file() {
    let (key_der, certificate) = (hex(KEY), hex(CERTIFICATE));
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let none = BagAttributes::none();
    let mut inner_buf = [0u8; 400];
    let inner = SafeContentsBuilder::new(&mut inner_buf).with_key(&key, &none).finish().unwrap();
    let mut outer_buf = [0u8; 1200];
    let name = BagAttributes::none().with_friendly_name("n");
    let outer = SafeContentsBuilder::new(&mut outer_buf)
        .with_safe_contents(inner, &none)
        .with_certificate(&certificate, &name)
        .with_secret(bouncycastle_pkix::cms::oid::ID_DATA, &[0x04, 0x02, 0xAB, 0xCD], &none)
        .finish()
        .unwrap();
    let mut scratch = [0u8; 1300];
    let mut out = [0u8; 1400];
    let len = PFXBuilder::new(&mut scratch)
        .with_safe_contents(outer)
        .finish_unprotected_out(&mut out)
        .unwrap();
    let pfx = PFX::from_ber(&out[..len], &mut []).unwrap();
    let password = PKCS12Password::new("pw").unwrap();
    assert_eq!(pfx.verify_mac(&password).unwrap_err(), PKCS12Error::NoMAC);

    let safe = pfx.authenticated_safe().unwrap();
    let mut infos = safe.iter();
    let Some(Ok(SafeContentsInfo::Plain(safe))) = infos.next() else { panic!("not plain") };
    assert!(infos.next().is_none());
    let bags: Vec<_> = safe.iter().map(Result::unwrap).collect();
    assert_eq!(bags.len(), 3);
    let BagValue::SafeContents(nested) = bags[0].value().unwrap() else { panic!("not nested") };
    let mut contents = Contents::default();
    read_bags(&nested, &password, &mut contents);
    assert_eq!(contents.keys, [(key_der, None, None)]);
    assert!(matches!(bags[1].value().unwrap(), BagValue::Cert(_)));
    assert_eq!(name_of(&bags[1]).as_deref(), Some("n"));
    assert_eq!(bags[1].local_key_id().unwrap(), None);
    let BagValue::Secret(secret) = bags[2].value().unwrap() else { panic!("not a secret") };
    assert_eq!(secret.secret_value.raw(), [0x04, 0x02, 0xAB, 0xCD]);
    assert!(!format!("{secret:?}").contains("171"), "the secret is not printed");
}

#[test]
fn what_cannot_be_written_or_read() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    assert_eq!(PKCS12Password::new(&"p".repeat(129)).unwrap_err(), PKCS12Error::PasswordTooLong);
    PKCS12Password::new(&"p".repeat(128)).unwrap();
    assert_eq!(format!("{password:?}"), "PKCS12Password");

    // The calculators' floors.
    for (salt, count) in [(&[1u8; 8][..], 99), (&[][..], 1000), (&[0u8; 257][..], 1000)] {
        assert!(matches!(
            PKCS12_MAC::<SHA256>::new(&password, salt, count),
            Err(PKCS12Error::InvalidForCreation(_))
        ));
    }
    let too_few = "fewer than MIN_ITERATIONS iterations";
    assert_eq!(
        PKCS12_MAC::<SHA256>::new(&password, &[1; 8], 0).err(),
        Some(PKCS12Error::InvalidForCreation(too_few))
    );
    let mut params = [0u8; 128];
    assert_eq!(
        PKCS12_PBMAC1::<SHA256>::new(&password, &[1; 8], 0, &mut params).err(),
        Some(PKCS12Error::PKIX(PKIXError::InvalidForCreation(too_few)))
    );
    assert!(PKCS12_PBMAC1::<SHA256>::new(&password, &[], 1000, &mut params).is_err());
    assert!(PKCS12_PBMAC1::<SHA256>::new(&password, &[1; 8], 99, &mut params).is_err());

    // A friendly name outside the plane, and an empty one.
    let certificate = hex(CERTIFICATE);
    for name in ["\u{1F511}", ""] {
        let mut scratch = [0u8; 600];
        let attributes = BagAttributes::none().with_friendly_name(name);
        assert!(matches!(
            SafeContentsBuilder::new(&mut scratch)
                .with_certificate(&certificate, &attributes)
                .finish(),
            Err(PKCS12Error::InvalidForCreation(_))
        ));
    }

    // Buffers that are too small, at every stage; nothing is left in the output.
    let none = BagAttributes::none();
    let mut small = [0u8; 100];
    let e = SafeContentsBuilder::new(&mut small).with_certificate(&certificate, &none).finish();
    assert!(
        matches!(e, Err(PKCS12Error::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { .. }))
    );
    let mut scratch = [0u8; 600];
    let safe = SafeContentsBuilder::new(&mut scratch)
        .with_certificate(&certificate, &none)
        .finish()
        .unwrap();
    let mut pfx_scratch = [0u8; 600];
    let mut out = [0xAAu8; 300];
    let mac = PKCS12_MAC::<SHA256>::new(&password, &[1; 8], 1000).unwrap();
    let e = PFXBuilder::new(&mut pfx_scratch).with_safe_contents(safe).finish_out(mac, &mut out);
    assert!(matches!(e, Err(PKCS12Error::ASN1(_))));
    assert_eq!(out, [0u8; 300]);

    // A version other than 3, and trailing octets.
    let der = build(&password, false, false);
    let mut other = der.clone();
    assert_eq!(other[4..7], [0x02, 0x01, 0x03]);
    other[6] = 4;
    assert_eq!(PFX::from_ber(&other, &mut []).unwrap_err(), PKCS12Error::UnsupportedVersion);
    let mut longer = der.clone();
    longer.push(0);
    assert!(matches!(PFX::from_ber(&longer, &mut []), Err(PKCS12Error::ASN1(_))));

    // A decryptor's limit, and its refusal of another algorithm, leave the output clear.
    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    for info in pfx.authenticated_safe().unwrap().iter() {
        if let SafeContentsInfo::Encrypted(encrypted) = info.unwrap() {
            let mut out = [0xAAu8; 1024];
            let decryptor = password.decryptor().with_max_iterations(999);
            assert_eq!(
                SafeContents::decrypt_out(&encrypted, &decryptor, &mut out).unwrap_err(),
                operator(PKIXError::NotAcceptedByPolicy)
            );
            assert_eq!(out, [0u8; 1024]);
            let wrong = PKCS12Password::new("pW").unwrap();
            let mut out = [0xAAu8; 1024];
            if SafeContents::decrypt_out(&encrypted, &wrong.decryptor(), &mut out).is_err() {
                assert_eq!(out, [0u8; 1024]);
            }
        }
    }
}

/// A file may have any number of parts encrypted under its password, and a reader opens a
/// part for each thing it looks for: a decryptor does so many iterations over all of them
/// and refuses the decryption that would pass it, under PBES2 and under triple-DES.
#[test]
fn a_decryptor_bounds_the_iterations_of_all_it_decrypts() {
    assert_eq!(DEFAULT_MAX_TOTAL_ITERATIONS, 64_000_000);
    let password = PKCS12Password::new("pw").unwrap();
    let files: [&[u8]; 2] = [
        include_bytes!("../pkcs12_data/openssl_default.p12"),
        include_bytes!("../pkcs12_data/openssl_legacy.p12"),
    ];
    for der in files {
        let pfx = PFX::from_ber(der, &mut []).unwrap();
        let encrypted = pfx
            .authenticated_safe()
            .unwrap()
            .iter()
            .find_map(|info| match info.unwrap() {
                SafeContentsInfo::Encrypted(encrypted) => Some(encrypted),
                _ => None,
            })
            .unwrap();
        // Each is of 2048 iterations.
        for (total, opened) in [(2 * 2048, 2), (2 * 2048 - 1, 1), (2047, 0)] {
            let decryptor = password.decryptor().with_max_total_iterations(total);
            let mut out = [0xAAu8; 2048];
            for _ in 0..opened {
                SafeContents::decrypt_out(&encrypted, &decryptor, &mut out).unwrap();
            }
            out.fill(0xAA);
            assert_eq!(
                SafeContents::decrypt_out(&encrypted, &decryptor, &mut out).unwrap_err(),
                operator(PKIXError::NotAcceptedByPolicy),
                "{total}"
            );
            assert_eq!(out, [0u8; 2048]);
        }
    }
}

/// A key shrouded under scrypt opens, here and with OpenSSL when it is on the path, and a
/// decryptor takes its work from the total as `(N / 2 + 5) * r * p` iterations and bounds its
/// memory.
#[test]
fn a_decryptor_counts_and_bounds_scrypt() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    let params = ScryptParams::new(10, 8, 1).unwrap();
    let work = (1024 / 2 + 5) * 8;
    let key_der = hex(KEY);
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let (mut key_params, mut safe, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    let encryptor = PBES2ScryptEncryptor::<32>::new_vec_backed(
        password.as_utf8(),
        &[1; 16],
        params,
        &mut rng,
        &mut key_params,
    )
    .unwrap();
    let safe = SafeContentsBuilder::new_vec_backed(&mut safe)
        .with_shrouded_key(&key, encryptor, &BagAttributes::none())
        .finish()
        .unwrap();
    let mac = PKCS12_MAC::<SHA256>::new(&password, &[3; 16], 1000).unwrap();
    let der =
        PFXBuilder::new_vec_backed(&mut scratch).with_safe_contents(safe).finish(mac).unwrap();

    let contents = read(&der, "correct horse battery staple").unwrap();
    assert_eq!(contents.encryption, [ID_PBES2.to_string()]);
    assert_eq!(contents.keys[0].0, key_der);
    if Command::new("openssl").arg("version").output().is_ok() {
        let (ok, out) =
            openssl(&["pkcs12", "-nodes", "-passin", "pass:correct horse battery staple"], &der);
        assert!(ok && String::from_utf8_lossy(&out).contains("BEGIN PRIVATE KEY"));
    }

    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    let safe = pfx.authenticated_safe().unwrap().iter().next().unwrap().unwrap();
    let SafeContentsInfo::Plain(safe) = safe else { panic!() };
    let bag = safe.iter().next().unwrap().unwrap();
    let BagValue::ShroudedKey(encrypted) = bag.value().unwrap() else { panic!() };
    let policy = Err(PKIXError::NotAcceptedByPolicy);
    let mut out = [0xAAu8; 256];

    let decryptor = password.decryptor().with_max_total_iterations(2 * work + work - 1);
    for _ in 0..2 {
        let len = encrypted.decrypt_out(&decryptor, &mut out).unwrap();
        assert_eq!(out[..len], key_der);
    }
    assert_eq!(encrypted.decrypt_out(&decryptor, &mut out), policy);
    assert_eq!(out, [0u8; 256]);

    let decryptor = password.decryptor().with_max_iterations(work as u32);
    assert!(encrypted.decrypt_out(&decryptor, &mut out).is_ok());
    let decryptor = password.decryptor().with_max_iterations(work as u32 - 1);
    assert_eq!(encrypted.decrypt_out(&decryptor, &mut out), policy);

    // The limit is on the N blocks: 128 * r * N octets.
    let decryptor = password.decryptor().with_scrypt_memory_limit(128 * 8 * 1024);
    assert!(encrypted.decrypt_out(&decryptor, &mut out).is_ok());
    let decryptor = password.decryptor().with_scrypt_memory_limit(128 * 8 * 1024 - 1);
    assert_eq!(encrypted.decrypt_out(&decryptor, &mut out), policy);
    assert_eq!(out, [0u8; 256]);
}

/// scrypt at a small `N` is counted by `r * p`: a key shrouded at `N = 2` takes six
/// iterations for each from the total, and one a decryptor at its defaults would have
/// to spend more than three million on, in 67 MB, is refused.
#[test]
fn a_decryptor_counts_scrypt_at_a_small_n() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    let params = ScryptParams::new(1, 1, 256).unwrap();
    let work = 6 * 256;
    let key_der = hex(KEY);
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let (mut key_params, mut safe, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    let encryptor = PBES2ScryptEncryptor::<32>::new_vec_backed(
        password.as_utf8(),
        &[1; 16],
        params,
        &mut rng,
        &mut key_params,
    )
    .unwrap();
    let safe = SafeContentsBuilder::new_vec_backed(&mut safe)
        .with_shrouded_key(&key, encryptor, &BagAttributes::none())
        .finish()
        .unwrap();
    let mac = PKCS12_MAC::<SHA256>::new(&password, &[3; 16], 1000).unwrap();
    let mut der =
        PFXBuilder::new_vec_backed(&mut scratch).with_safe_contents(safe).finish(mac).unwrap();

    let shrouded = |der: &[u8], decryptor: &PKCS12Decryptor<'_>, out: &mut [u8]| {
        let pfx = PFX::from_ber(der, &mut []).unwrap();
        let safe = pfx.authenticated_safe().unwrap().iter().next().unwrap().unwrap();
        let SafeContentsInfo::Plain(safe) = safe else { panic!() };
        let bag = safe.iter().next().unwrap().unwrap();
        let BagValue::ShroudedKey(encrypted) = bag.value().unwrap() else { panic!() };
        encrypted.decrypt_out(decryptor, out)
    };
    let policy = Err(PKIXError::NotAcceptedByPolicy);
    let mut out = [0xAAu8; 256];

    let decryptor = password.decryptor().with_max_total_iterations(2 * work - 1);
    let len = shrouded(&der, &decryptor, &mut out).unwrap();
    assert_eq!(out[..len], key_der);
    assert_eq!(shrouded(&der, &decryptor, &mut out), policy);
    assert_eq!(out, [0u8; 256]);
    let decryptor = password.decryptor().with_max_iterations(work as u32 - 1);
    assert_eq!(shrouded(&der, &decryptor, &mut out), policy);

    // The same structure with r = 16 and p = 32767 in place of 1 and 256: N, r and p are
    // INTEGERs of the same lengths, so nothing else in the file changes.
    let written = [0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x02, 0x02, 0x01, 0x00];
    let at = der.windows(written.len()).position(|w| w == written).unwrap();
    der[at..at + written.len()]
        .copy_from_slice(&[0x02, 0x01, 0x02, 0x02, 0x01, 0x10, 0x02, 0x02, 0x7F, 0xFF]);
    const { assert!(128 * 16 * (2 + 32767 + 1) < DEFAULT_SCRYPT_MEMORY_LIMIT) };
    const { assert!(6 * 16 * 32767 > DEFAULT_MAX_ITERATIONS as usize) };
    assert_eq!(shrouded(&der, &password.decryptor(), &mut out), policy);
    assert_eq!(out, [0u8; 256]);
}

/// Keys shrouded in CCM and under the key wrap with padding open, and under another
/// password are refused as what does not decrypt.
#[test]
fn keys_shrouded_in_ccm_and_under_the_key_wrap_open() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    let key_der = hex(KEY);
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let (mut ccm_params, mut kwp_params, mut safe, mut scratch) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let utf8 = password.as_utf8();
    let ccm = PBES2Encryptor::<SHA512, 32>::new_ccm_vec_backed(
        utf8, &[1; 16], 1000, &mut rng, &mut ccm_params,
    )
    .unwrap();
    let kwp =
        PBES2Encryptor::<SHA3_512, 32>::new_kwp_vec_backed(utf8, &[2; 16], 1000, &mut kwp_params)
            .unwrap();
    let safe = SafeContentsBuilder::new_vec_backed(&mut safe)
        .with_shrouded_key(&key, ccm, &BagAttributes::none())
        .with_shrouded_key(&key, kwp, &BagAttributes::none())
        .finish()
        .unwrap();
    let mac = PKCS12_MAC::<SHA256>::new(&password, &[3; 16], 1000).unwrap();
    let der =
        PFXBuilder::new_vec_backed(&mut scratch).with_safe_contents(safe).finish(mac).unwrap();

    let contents = read(&der, "correct horse battery staple").unwrap();
    assert_eq!(contents.encryption, [ID_PBES2.to_string(), ID_PBES2.to_string()]);
    assert_eq!(contents.keys.len(), 2);
    assert!(contents.keys.iter().all(|(key, _, _)| *key == key_der));

    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    let safe = pfx.authenticated_safe().unwrap().iter().next().unwrap().unwrap();
    let SafeContentsInfo::Plain(safe) = safe else { panic!() };
    let wrong = PKCS12Password::new("pW").unwrap();
    for bag in safe.iter() {
        let BagValue::ShroudedKey(encrypted) = bag.unwrap().value().unwrap() else { panic!() };
        let mut out = [0xAAu8; 256];
        assert_eq!(
            encrypted.decrypt_out(&wrong.decryptor(), &mut out),
            Err(PKIXError::Cipher(
                bouncycastle_core::errors::SymmetricCipherError::DecryptionFailed
            ))
        );
        assert_eq!(out, [0u8; 256]);
    }
}

/// The first value in `der` with every constructed value in it in the indefinite form.
fn indefinite(der: &[u8]) -> Vec<u8> {
    let (header, contents) = match der[1] {
        short if short < 0x80 => (2, usize::from(short)),
        long => {
            let octets = usize::from(long & 0x7F);
            (2 + octets, der[2..2 + octets].iter().fold(0, |len, o| len << 8 | usize::from(*o)))
        }
    };
    if der[0] & 0x20 == 0 {
        return der[..header + contents].to_vec();
    }
    let mut out = vec![der[0], 0x80];
    let mut inner = &der[header..header + contents];
    while !inner.is_empty() {
        out.extend(indefinite(inner));
        inner = &inner[one_len(inner)..];
    }
    out.extend([0, 0]);
    out
}

/// The length of the first value in `der`.
fn one_len(der: &[u8]) -> usize {
    match der[1] {
        short if short < 0x80 => 2 + usize::from(short),
        long => {
            let octets = usize::from(long & 0x7F);
            2 + octets + der[2..2 + octets].iter().fold(0, |len, o| len << 8 | usize::from(*o))
        }
    }
}

/// A PKCS #12 file may be BER (RFC 7292 Section 4), and its MAC's parameters are read so:
/// PBES2 parameters that are not DER open what they encrypt as the same ones in DER do.
#[test]
fn pbes2_parameters_that_are_not_der_are_read() {
    let password = PKCS12Password::new("pw").unwrap();
    let der = include_bytes!("../pkcs12_data/openssl_default.p12");
    let pfx = PFX::from_ber(der, &mut []).unwrap();
    let encrypted = pfx
        .authenticated_safe()
        .unwrap()
        .iter()
        .find_map(|info| match info.unwrap() {
            SafeContentsInfo::Encrypted(encrypted) => Some(encrypted),
            _ => None,
        })
        .unwrap();
    let info = &encrypted.encrypted_content_info;
    let ciphertext = info.encrypted_content.as_ref().unwrap().as_bytes();
    let algorithm = &info.content_encryption_algorithm;
    let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else { panic!() };
    let ber = indefinite(parameters.raw());
    assert_ne!(ber, parameters.raw());
    let in_ber = AlgorithmIdentifier {
        algorithm: algorithm.algorithm.clone(),
        parameters: Some(AlgorithmParameters::Unknown(
            decode_from_slice(&ber, &Config::BER).unwrap(),
        )),
    };
    let decryptor = password.decryptor();
    let (mut expected, mut out) = ([0u8; 2048], [0u8; 2048]);
    let len = decryptor.decrypt_out(algorithm, ciphertext, &mut expected).unwrap();
    assert_eq!(decryptor.decrypt_out(&in_ber, ciphertext, &mut out), Ok(len));
    assert_eq!(out, expected);
    // The salt as a constructed string of one segment, which only the DER form reads:
    // PBES2-params { { id-PBKDF2, { salt, ... } }, ... }, every length here in one octet.
    let der = parameters.raw();
    assert_eq!((der[2], der[4], der[5], der[15], der[17]), (0x30, 0x06, 9, 0x30, 0x04));
    assert!(der[1] < 0x7E);
    let mut constructed = der.to_vec();
    constructed.splice(17..17, [0x24, der[18] + 2]);
    for length in [1, 3, 16] {
        constructed[length] += 2;
    }
    let with_segments = AlgorithmIdentifier {
        algorithm: algorithm.algorithm.clone(),
        parameters: Some(AlgorithmParameters::Unknown(
            decode_from_slice(&constructed, &Config::BER).unwrap(),
        )),
    };
    out.fill(0xAA);
    assert_eq!(decryptor.decrypt_out(&with_segments, ciphertext, &mut out), Ok(len));
    assert_eq!(out, expected);
    // The iterations are counted, and the limit on them holds, as for DER.
    let limited = password.decryptor().with_max_iterations(2047);
    assert_eq!(
        limited.decrypt_out(&in_ber, ciphertext, &mut out),
        Err(PKIXError::NotAcceptedByPolicy)
    );
    assert_eq!(out, [0u8; 2048]);
}

/// The builder writes a bag's two attributes in DER's order whichever is the shorter, and
/// the reader takes them in either order, as files from writers that do not sort have them.
#[test]
fn bag_attributes_are_written_sorted_and_read_in_any_order() {
    let certificate = hex(CERTIFICATE);
    // The attribute encodings are 19 and 18 octets, then 19 and 20: the shorter sorts first.
    for (id, first_len) in [(&[7u8][..], 18usize), (&[7u8, 8, 9][..], 19)] {
        let attributes = BagAttributes::none().with_friendly_name("n").with_local_key_id(id);
        let mut scratch = [0u8; 600];
        let safe = SafeContentsBuilder::new(&mut scratch)
            .with_certificate(&certificate, &attributes)
            .finish()
            .unwrap();
        let both = 19 + 18 + id.len() - 1;
        let tail = &safe[safe.len() - both..];
        assert_eq!(tail[0], 0x30);
        assert_eq!(usize::from(tail[1]) + 2, first_len, "the first attribute is the shorter");

        let mut unsorted = safe.to_vec();
        let at = unsorted.len() - both;
        unsorted[at..].rotate_left(first_len);
        for der in [safe, &unsorted[..]] {
            let bags: Vec<_> = SafeContents::from_ber(der, &mut []).unwrap().iter().collect();
            let bag = bags[0].as_ref().unwrap();
            assert_eq!(name_of(bag).as_deref(), Some("n"));
            assert_eq!(bag.local_key_id().unwrap(), Some(id));
        }
    }
}

/// Printing what was read shows no content: a `SafeContents` that is not encrypted may hold
/// a private key.
#[test]
fn debug_prints_no_key() {
    let key_der = hex(KEY);
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let mut scratch = [0u8; 400];
    let safe = SafeContentsBuilder::new(&mut scratch)
        .with_key(&key, &BagAttributes::none())
        .finish()
        .unwrap();
    let (mut pfx_scratch, mut out) = ([0u8; 500], [0u8; 600]);
    let len = PFXBuilder::new(&mut pfx_scratch)
        .with_safe_contents(safe)
        .finish_unprotected_out(&mut out)
        .unwrap();
    let pfx = PFX::from_ber(&out[..len], &mut []).unwrap();
    let auth_safe = pfx.authenticated_safe().unwrap();
    let info = auth_safe.iter().next().unwrap().unwrap();
    let SafeContentsInfo::Plain(contents) = &info else { panic!("not plain") };
    let bag = contents.iter().next().unwrap().unwrap();
    let printed = [
        format!("{pfx:?}"),
        format!("{auth_safe:?}"),
        format!("{info:?}"),
        format!("{contents:?}"),
        format!("{bag:?}"),
        format!("{:?}", bag.value().unwrap()),
    ];
    for text in printed {
        // The key's first octets, 9b 21 45 b7, as hex or as a list of numbers.
        let lower = text.to_lowercase();
        assert!(!lower.contains("9b2145") && !lower.contains("9b, 21"), "{text}");
        assert!(!text.contains("155, 33, 69"), "{text}");
        assert!(text.len() < 600, "{text}");
    }
}

/// A `SafeContents` of one bag, encoded from its parts.
fn safe_of(bag: &bouncycastle_pkix::pkcs12::SafeBag<'_>) -> Vec<u8> {
    use bouncycastle_pkix::asn1::{SequenceOf, encode_to_slice};
    let mut out = vec![0u8; 2048];
    let len = encode_to_slice(&SequenceOf::from_slice(core::slice::from_ref(bag)), &mut out)
        .unwrap()
        .len();
    out.truncate(len);
    out
}

#[test]
fn bags_of_other_types_and_attributes_of_other_counts() {
    use bouncycastle_pkix::asn1::{Any, SetOf, encode_to_slice};
    use bouncycastle_pkix::cms::Attribute;
    use bouncycastle_pkix::cms::oid::ID_DATA;
    use bouncycastle_pkix::pkcs12::oid::{ID_CERT_BAG, ID_FRIENDLY_NAME};
    use bouncycastle_pkix::pkcs12::{CertBag, SafeBag};

    // A certificate of a type other than x509Certificate, under a friendlyName with two
    // values.
    let octets = Any::from_der(&[0x04, 0x01, 0xAA]).unwrap();
    let cert_bag = CertBag { cert_id: ID_DATA, cert_value: octets.clone() };
    let mut cert_bag_der = [0u8; 64];
    let cert_bag_der = encode_to_slice(&cert_bag, &mut cert_bag_der).unwrap();
    let names = [
        Any::from_der(&[0x1e, 0x02, 0x00, 0x61]).unwrap(),
        Any::from_der(&[0x1e, 0x02, 0x00, 0x62]).unwrap(),
    ];
    let two = [Attribute { attr_type: ID_FRIENDLY_NAME, attr_values: SetOf::from_slice(&names) }];
    let bag = SafeBag {
        bag_id: ID_CERT_BAG,
        bag_value: Any::from_der(cert_bag_der).unwrap(),
        bag_attributes: Some(SetOf::from_slice(&two)),
    };
    let der = safe_of(&bag);
    let read = SafeContents::from_ber(&der, &mut []).unwrap().iter().next().unwrap().unwrap();
    assert_eq!(read.friendly_name().unwrap_err(), PKCS12Error::AttributeValueCount);
    assert_eq!(read.local_key_id().unwrap(), None);
    let BagValue::Cert(cert) = read.value().unwrap() else { panic!("not a certBag") };
    assert_eq!(cert.x509_certificate_der().unwrap_err(), PKCS12Error::TypeMismatch);
    assert_eq!(cert.x509_certificate().unwrap_err(), PKCS12Error::TypeMismatch);

    // A bag of a type not known here is handed over as encoded.
    let bag = SafeBag { bag_id: ID_DATA, bag_value: octets, bag_attributes: None };
    let der = safe_of(&bag);
    let read = SafeContents::from_ber(&der, &mut []).unwrap().iter().next().unwrap().unwrap();
    assert!(matches!(read.value().unwrap(), BagValue::Other(value) if value.raw() == [4, 1, 0xAA]));
    assert_eq!(read.friendly_name().unwrap(), None);
}

#[test]
fn crl_bags_keys_already_encrypted_and_the_other_integrity_mode() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    // The shrouded key of a file made here goes into another as it is.
    let der = build(&password, false, false);
    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    let mut moved = Vec::new();
    for info in pfx.authenticated_safe().unwrap().iter() {
        let SafeContentsInfo::Plain(safe) = info.unwrap() else { continue };
        for bag in safe.iter() {
            let BagValue::ShroudedKey(encrypted) = bag.unwrap().value().unwrap() else { continue };
            // Not a CRL, but a `crlBag` holds whatever octets it is given.
            let mut scratch = [0u8; 600];
            let safe = SafeContentsBuilder::new(&mut scratch)
                .with_encrypted_key(&encrypted, &BagAttributes::none())
                .with_crl(&[0x30, 0x00], &BagAttributes::none())
                .finish()
                .unwrap();
            moved = safe.to_vec();
        }
    }
    let bags: Vec<_> =
        SafeContents::from_ber(&moved, &mut []).unwrap().iter().map(Result::unwrap).collect();
    let BagValue::ShroudedKey(encrypted) = bags[0].value().unwrap() else { panic!("not a key") };
    let mut out = [0u8; 256];
    let len = encrypted.decrypt_out(&password.decryptor(), &mut out).unwrap();
    assert_eq!(out[..len], hex(KEY));
    let BagValue::CRL(crl) = bags[1].value().unwrap() else { panic!("not a crlBag") };
    assert_eq!(crl.x509_crl_der().unwrap(), [0x30, 0x00]);
    assert!(matches!(crl.x509_crl(), Err(PKCS12Error::ASN1(_))));

    // `authSafe` of type signed-data is public-key integrity mode.
    let mut signed = der.clone();
    assert_eq!(signed[11..22], [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
    signed[21] = 0x02;
    let pfx = PFX::from_ber(&signed, &mut []).unwrap();
    assert_eq!(pfx.verify_mac(&password).unwrap_err(), PKCS12Error::NotPasswordIntegrity);
    assert_eq!(pfx.authenticated_safe().unwrap_err(), PKCS12Error::NotPasswordIntegrity);
}

/// A secret bag whose type is a long identifier fits a `Vec` scratch.
#[test]
fn a_secret_with_a_long_type_identifier() {
    let mut arcs = vec![1u128, 2];
    arcs.extend((0..60).map(|i| 1000 + i));
    let mut oid_der = [0u8; 256];
    let oid = bouncycastle_pkix::asn1::OID::from_arcs(&arcs, &mut oid_der).unwrap();
    let mut scratch = Vec::new();
    let safe = SafeContentsBuilder::new_vec_backed(&mut scratch)
        .with_secret(oid.clone(), &[0x04, 0x02, 0xAB, 0xCD], &BagAttributes::none())
        .finish()
        .unwrap();
    let bag = SafeContents::from_ber(safe, &mut []).unwrap().iter().next().unwrap().unwrap();
    let BagValue::Secret(secret) = bag.value().unwrap() else { panic!("not a secret") };
    assert_eq!(secret.secret_type_id, oid);
}

/// A key is found by its friendly name: shrouded in a plain `SafeContents`, shrouded in an
/// encrypted one, and in a key bag; a certificate of the same name is passed over.
#[test]
fn a_key_is_found_by_its_friendly_name() {
    let mut rng = DefaultRNG::default();
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let (key_der, certificate) = (hex(KEY), hex(CERTIFICATE));
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let named = |name| BagAttributes::none().with_friendly_name(name);
    let mut params = [[0u8; 128]; 3];
    let [a, b, c] = &mut params;
    let mut encryptor = |salt: u8, params| {
        PBES2Encryptor::<SHA256, 32>::new(password.as_utf8(), &[salt; 16], 1000, &mut rng, params)
            .unwrap()
    };
    let (in_plain, in_encrypted, safe) = (encryptor(1, a), encryptor(2, b), encryptor(3, c));

    let (mut first, mut second, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    let first = SafeContentsBuilder::new_vec_backed(&mut first)
        .with_certificate(&certificate, &named("käy"))
        .with_shrouded_key(&key, in_plain, &named("käy"))
        .with_key(&key, &named("bare"))
        .with_key(&key, &BagAttributes::none())
        .finish()
        .unwrap();
    let second = SafeContentsBuilder::new_vec_backed(&mut second)
        .with_shrouded_key(&key, in_encrypted, &named("inner"))
        .finish()
        .unwrap();
    let der = PFXBuilder::new_vec_backed(&mut scratch)
        .with_safe_contents(first)
        .with_encrypted_safe_contents(second, safe)
        .finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], 1000).unwrap())
        .unwrap();

    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    pfx.verify_mac(&password).unwrap();
    let decryptor = password.decryptor();
    let mut out = vec![0xA5u8; 2 * der.len()];
    for name in ["käy", "bare", "inner"] {
        let found = pfx.private_key_info_out(name, &decryptor, &mut out).unwrap();
        assert_eq!(found.private_key.as_bytes(), key.private_key.as_bytes(), "{name}");
        let len = found.encoded_len().unwrap();
        // The key is all that is left in `out`: the `SafeContents` it was in is cleared.
        let start = out.iter().position(|b| *b != 0).unwrap();
        assert_eq!(out[start..start + len], key_der[..], "{name}");
        assert!(out[start + len..].iter().all(|b| *b == 0), "{name}");

        // Into a `Vec` made the length the file needs.
        let mut grown = vec![0xA5u8; 7];
        let by_vec = pfx.private_key_info_vec_backed(name, &decryptor, &mut grown).unwrap();
        assert_eq!(by_vec.private_key.as_bytes(), key.private_key.as_bytes(), "{name}");
        assert_eq!(grown.len(), pfx.private_key_info_out_len());
    }
    assert_eq!(
        pfx.private_key_info_out_len(),
        bouncycastle_pkix::asn1::definite_len(der.len()) + 2 * der.len()
    );
    let mut grown = vec![0xA5u8; 7];
    let missing = pfx.private_key_info_vec_backed("kay", &decryptor, &mut grown);
    assert!(matches!(missing, Err(PKCS12Error::KeyNotFound)));
    assert!(grown.iter().all(|b| *b == 0), "nothing is left after an error");
    for name in ["kay", "käy ", "", "INNER"] {
        let missing = pfx.private_key_info_out(name, &decryptor, &mut out);
        assert!(matches!(missing, Err(PKCS12Error::KeyNotFound)), "{name:?}");
        assert!(out.iter().all(|b| *b == 0), "nothing is left after an error");
    }
    // A wrong password, and an output with no room for the key.
    let wrong = PKCS12Password::new("other").unwrap();
    assert!(pfx.private_key_info_out("käy", &wrong.decryptor(), &mut out).is_err());
    assert!(out.iter().all(|b| *b == 0));
    assert!(pfx.private_key_info_out("bare", &decryptor, &mut out[..16]).is_err());
    assert!(pfx.private_key_info_out("inner", &decryptor, &mut out[..16]).is_err());
}

/// A key store bc-java wrote as it does by default, in BER with indefinite lengths and its
/// strings in segments (`Pkcs12Interop.java write PKCS12-AES256-AES128 pässwörd ber`): it
/// needs the scratch, and with it reads as the DER ones do.
#[test]
fn a_ber_file_is_read_through_the_scratch() {
    let ber = hex(include_str!("../pkcs12_data/bc_java_ber.hex"));
    let key_der = hex(include_str!("../pkcs12_data/bc_java_ber_key.hex"));
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let password = PKCS12Password::new("pässwörd").unwrap();

    let Err(PKCS12Error::ASN1(e)) = PFX::from_ber(&ber, &mut []) else { panic!("no scratch") };
    assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. }), "{e:?}");

    let mut scratch = vec![0u8; PFX::ber_scratch_len(ber.len())];
    let pfx = PFX::from_ber(&ber, &mut scratch).unwrap();
    pfx.verify_mac(&password).unwrap();
    assert!(pfx.verify_mac(&PKCS12Password::new("other").unwrap()).is_err());
    let mut out = vec![0u8; 2 * ber.len()];
    let found = pfx.private_key_info_out("bc key", &password.decryptor(), &mut out).unwrap();
    assert_eq!(found.private_key.as_bytes(), key.private_key.as_bytes());

    let mut vec = Vec::new();
    let pfx = PFX::from_ber_vec_backed(&ber, &mut vec).unwrap();
    pfx.verify_mac(&password).unwrap();
    assert_eq!(pfx.authenticated_safe().unwrap().iter().count(), 2);

    // A file cut short, and one with an octet after it.
    let mut scratch = vec![0u8; PFX::ber_scratch_len(ber.len() + 1)];
    assert!(PFX::from_ber(&ber[..ber.len() - 1], &mut scratch).is_err());
    let longer = [&ber[..], &[0]].concat();
    assert!(PFX::from_ber(&longer, &mut scratch).is_err());
}

/// With the encrypted `SafeContents` first, as OpenSSL orders a file, what it opened to is
/// not left in `out` beside a key found after it; and a name beyond the Basic Multilingual
/// Plane, written as UTF-16 as Java writes one, is matched and does not stop a search.
#[test]
fn a_key_after_an_encrypted_safe_is_left_alone_in_the_output() {
    use bouncycastle_pkix::asn1::{Any, SetOf, encode_to_slice};
    use bouncycastle_pkix::cms::Attribute;
    use bouncycastle_pkix::pkcs12::SafeBag;
    use bouncycastle_pkix::pkcs12::oid::{ID_FRIENDLY_NAME, ID_KEY_BAG};

    let mut rng = DefaultRNG::default();
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let (key_der, certificate) = (hex(KEY), hex(CERTIFICATE));
    let key = PrivateKeyInfo::from_der(&key_der).unwrap();
    let named = |name| BagAttributes::none().with_friendly_name(name);
    let mut params = [0u8; 128];
    let encryptor = PBES2Encryptor::<SHA256, 32>::new(
        password.as_utf8(),
        &[1; 16],
        1000,
        &mut rng,
        &mut params,
    )
    .unwrap();

    // A key bag named U+1F600, as the UTF-16 pair D83D DE00.
    let name = [0x1e, 0x04, 0xD8, 0x3D, 0xDE, 0x00];
    let values = [Any::from_der(&name).unwrap()];
    let attributes =
        [Attribute { attr_type: ID_FRIENDLY_NAME, attr_values: SetOf::from_slice(&values) }];
    let bag = SafeBag {
        bag_id: ID_KEY_BAG,
        bag_value: Any::from_der(&key_der).unwrap(),
        bag_attributes: Some(SetOf::from_slice(&attributes)),
    };
    let mut bag_der = vec![0u8; 512];
    let len = encode_to_slice(&bag, &mut bag_der).unwrap().len();
    bag_der.truncate(len);

    let (mut first, mut second, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    let first = SafeContentsBuilder::new_vec_backed(&mut first)
        .with_certificate(&certificate, &named("cert"))
        .with_key(&key, &named("hidden"))
        .finish()
        .unwrap();
    let second = SafeContentsBuilder::new_vec_backed(&mut second)
        .with_key(&key, &named("bare"))
        .finish()
        .unwrap();
    // The second `SafeContents` with the emoji-named bag put before its one bag.
    let mut joined = vec![0x30, 0x82, 0, 0];
    joined.extend_from_slice(&bag_der);
    joined.extend_from_slice(&second[3..]);
    assert_eq!(second[..2], [0x30, 0x81]);
    let body = u16::try_from(joined.len() - 4).unwrap();
    joined[2..4].copy_from_slice(&body.to_be_bytes());
    let der = PFXBuilder::new_vec_backed(&mut scratch)
        .with_encrypted_safe_contents(first, encryptor)
        .with_safe_contents(&joined)
        .finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], 1000).unwrap())
        .unwrap();

    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    pfx.verify_mac(&password).unwrap();
    let decryptor = password.decryptor();
    let mut out = vec![0xA5u8; 3 * der.len()];
    for name in ["bare", "\u{1F600}", "hidden"] {
        let found = pfx.private_key_info_out(name, &decryptor, &mut out).unwrap();
        assert_eq!(found.private_key.as_bytes(), key.private_key.as_bytes(), "{name}");
        let start = out.iter().position(|b| *b != 0).unwrap();
        assert_eq!(out[start..start + key_der.len()], key_der[..], "{name}");
        assert!(out[start + key_der.len()..].iter().all(|b| *b == 0), "{name}");
    }
}

/// A builder takes the contents of a file that was read, the encrypted ones as they are,
/// and what is added goes after them under a new MAC.
#[test]
fn a_file_is_built_from_one_that_was_read() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let der = build(&password, true, false);
    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    pfx.verify_mac(&password).unwrap();

    let certificate = hex(CERTIFICATE);
    let mut added = [0u8; 600];
    let attributes = BagAttributes::none().with_friendly_name("added");
    let added = SafeContentsBuilder::new(&mut added)
        .with_certificate(&certificate, &attributes)
        .finish()
        .unwrap();
    let mac = || PKCS12_MAC::<SHA512>::new(&password, &[9; 16], 1000).unwrap();
    let mut scratch = Vec::new();
    let rebuilt = PFXBuilder::new_vec_backed(&mut scratch).with_pfx(&pfx).with_safe_contents(added);
    let rebuilt = rebuilt.finish(mac()).unwrap();

    let contents = read(&rebuilt, "correct horse battery staple").unwrap();
    assert_eq!(contents.keys, [(hex(KEY), Some("käy".into()), Some(vec![1, 2, 3]))]);
    assert_eq!(
        contents.certificates,
        [
            (certificate.clone(), Some("käy".into()), Some(vec![1, 2, 3])),
            (certificate.clone(), Some("added".into()), None)
        ]
    );
    let read_back = PFX::from_ber(&rebuilt, &mut []).unwrap();
    assert_eq!(read_back.mac_data.as_ref().unwrap().mac.digest_algorithm.algorithm, ID_SHA512);

    // A fixed scratch too small is reported by the build, and so is a file in the other
    // integrity mode, whose content is not data.
    let mut small = [0u8; 64];
    let refused = PFXBuilder::new(&mut small).with_pfx(&pfx).finish(mac());
    assert!(matches!(refused, Err(PKCS12Error::ASN1(_))), "{refused:?}");

    // A file BER wrote, with strings in segments, comes out with every length definite
    // and holds what it held.
    let ber = hex(include_str!("../pkcs12_data/bc_java_ber.hex"));
    let password = PKCS12Password::new("pässwörd").unwrap();
    let mut read_scratch = Vec::new();
    let pfx = PFX::from_ber_vec_backed(&ber, &mut read_scratch).unwrap();
    let mut scratch = Vec::new();
    // The new MAC is under a password of its own, of 14 octets or more, which a calculator
    // takes in every build; the bags stay encrypted under the file's.
    let mac_password = PKCS12Password::new("pässwörd pässwörd").unwrap();
    let mac = PKCS12_MAC::<SHA256>::new(&mac_password, &[9; 16], 1000).unwrap();
    let rebuilt = PFXBuilder::new_vec_backed(&mut scratch).with_pfx(&pfx).finish(mac).unwrap();
    let again = PFX::from_ber(&rebuilt, &mut []).unwrap();
    again.verify_mac(&mac_password).unwrap();
    assert_eq!(again.verify_mac(&password).unwrap_err(), operator(MAC_FAILED));
    assert_eq!(again.authenticated_safe().unwrap().iter().count(), 2);
    let key_der = hex(include_str!("../pkcs12_data/bc_java_ber_key.hex"));
    let key = PrivateKeyInfo::from_der(&key_der);
    let mut out = vec![0u8; 3 * rebuilt.len()];
    let found = again.private_key_info_out("bc key", &password.decryptor(), &mut out).unwrap();
    assert_eq!(found.private_key.as_bytes(), key.unwrap().private_key.as_bytes());
}

/// A key in an encrypted `SafeContents` that has a string in segments is found in a buffer
/// of the length `private_key_info_out_len` gives, whatever the key's size.
#[test]
fn a_large_key_beside_a_string_in_segments_is_found_in_the_stated_length() {
    fn len(n: usize) -> Vec<u8> {
        if n < 128 { vec![n as u8] } else { vec![0x82, (n >> 8) as u8, n as u8] }
    }
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    for key_len in [100usize, 700, 2400, 4900] {
        // PrivateKeyInfo { 0, rsaEncryption, OCTET STRING of key_len octets }.
        let mut body = hex("020100300d06092a864886f70d0101010500");
        body.push(0x04);
        body.extend(len(key_len));
        body.extend(std::iter::repeat_n(0x5A, key_len));
        let key_der = [&[0x30][..], &len(body.len()), &body].concat();
        let key = PrivateKeyInfo::from_der(&key_der).unwrap();

        let mut oid_der = [0u8; 32];
        let oid = bouncycastle_pkix::asn1::OID::from_arcs(&[1, 2, 3, 4], &mut oid_der).unwrap();
        let secret = [0x04u8, 0x06, 0x04, 0x04, 0xAB, 0xCD, 0xEF, 0x01];
        let mut safe_scratch = Vec::new();
        let safe = SafeContentsBuilder::new_vec_backed(&mut safe_scratch)
            .with_key(&key, &BagAttributes::none().with_friendly_name("k"))
            .with_secret(oid, &secret, &BagAttributes::none())
            .finish()
            .unwrap();
        // The secret's OCTET STRING becomes a constructed one of one segment.
        let mut safe = safe.to_vec();
        let at = safe.windows(secret.len()).position(|w| w == secret).unwrap();
        safe[at] = 0x24;

        let mut params = [0u8; 160];
        let encryptor = PBES2Encryptor::<SHA256, 32>::new(
            password.as_utf8(),
            &[3; 16],
            1000,
            &mut rng,
            &mut params,
        )
        .unwrap();
        let mut scratch = Vec::new();
        let file = PFXBuilder::new_vec_backed(&mut scratch)
            .with_encrypted_safe_contents(&safe, encryptor)
            .finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], 1000).unwrap())
            .unwrap();

        let mut parsed = Vec::new();
        let pfx = PFX::from_ber_vec_backed(&file, &mut parsed).unwrap();
        let decryptor = password.decryptor();
        let mut out = vec![0xA5u8; pfx.private_key_info_out_len()];
        let found = pfx.private_key_info_out("k", &decryptor, &mut out).unwrap();
        assert_eq!(found.private_key.as_bytes().len(), key_len);
        // The chain's Vec is zeroized before it is lengthened, as the key's is.
        let mut vec = vec![0xA5u8; 16];
        let found = pfx.private_key_info_vec_backed("k", &decryptor, &mut vec).unwrap();
        assert_eq!(found.private_key.as_bytes().len(), key_len);
        let names = pfx.key_friendly_names(&decryptor, &mut out).unwrap();
        assert_eq!(names, ["k"]);
        // The same contents, decrypted and read in one call, the string written whole.
        let safes = pfx.authenticated_safe().unwrap();
        let Some(Ok(SafeContentsInfo::Encrypted(encrypted))) = safes.iter().next() else {
            panic!("not encrypted")
        };
        let mut scratch = Vec::new();
        let read = SafeContents::decrypt_vec_backed(&encrypted, &decryptor, &mut scratch).unwrap();
        assert_eq!(read.iter().filter(Result::is_ok).count(), 2);
        let other = PKCS12Password::new("other").unwrap();
        let wrong = other.decryptor();
        let mut scratch = vec![0xA5u8; 9];
        assert!(SafeContents::decrypt_vec_backed(&encrypted, &wrong, &mut scratch).is_err());
        assert!(scratch.iter().all(|b| *b == 0));
    }

    // Content that decrypts and is not a `SafeContents` is not left where it was decrypted.
    let not_bags = [&[0x31u8, 0x40][..], &[0x5A; 0x40]].concat();
    let mut params = [0u8; 160];
    let encryptor = PBES2Encryptor::<SHA256, 32>::new(
        password.as_utf8(),
        &[3; 16],
        1000,
        &mut rng,
        &mut params,
    )
    .unwrap();
    let mut scratch = Vec::new();
    let file = PFXBuilder::new_vec_backed(&mut scratch)
        .with_encrypted_safe_contents(&not_bags, encryptor)
        .finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], 1000).unwrap())
        .unwrap();
    let mut parsed = Vec::new();
    let pfx = PFX::from_ber_vec_backed(&file, &mut parsed).unwrap();
    let safes = pfx.authenticated_safe().unwrap();
    let Some(Ok(SafeContentsInfo::Encrypted(encrypted))) = safes.iter().next() else {
        panic!("not encrypted")
    };
    let decryptor = password.decryptor();
    let mut out = vec![0u8; 256];
    let len = SafeContents::decrypt_out(&encrypted, &decryptor, &mut out).unwrap();
    assert_eq!(out[..len], not_bags);
    {
        let mut scratch = vec![0xA5u8; 9];
        assert!(SafeContents::decrypt_vec_backed(&encrypted, &decryptor, &mut scratch).is_err());
        assert!(!scratch.is_empty() && scratch.iter().all(|b| *b == 0));
    }
}
