//! Interoperation with OpenSSL over an `EncryptedPrivateKeyInfo` under PBES2 with scrypt,
//! with PBKDF2 under HMAC with SHA3-512 and with AES as the key wrap with padding. The
//! OpenSSL program is `BC_OPENSSL` if set, else `openssl` on the path; without one the
//! tests are skipped, and so is what needs 3.5 (HMAC with SHA3-512 as a PRF) under an
//! older one.
//!
//! Not checked, because OpenSSL does not do it: AES in CCM, which `openssl pkcs8` neither
//! writes nor reads ("AEAD ciphers not supported"), and reading the key wrap with padding
//! as OpenSSL writes it, with four octets of parameters that are not a BER value, where
//! RFC 5649 Section 5 has the parameters absent. OpenSSL reads it as it is written here.
#![cfg(all(feature = "pbe", feature = "alloc"))]

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::operator::aes::{AESAlgorithm, AESKeyLen};
use bouncycastle_pkix::operator::pbe::{PBES2Decryptor, PBES2Encryptor, PBES2ScryptEncryptor};
use bouncycastle_pkix::operator::{Password, PasswordEncryptor};
use bouncycastle_pkix::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use bouncycastle_rng::DefaultRNG;

/// `openssl pkcs8 -topk8 -nocrypt -outform DER` of a P-256 key.
const PLAIN: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104209b2145b7a0fea90c21c03f7767e4d0df931d2c26b64a23fba95e3512cab7705ba144034200042f9e653e63b65eac28bc7c18d4a98c266e43582cbce865f021c01663572478bd3aec824489bc25baf72238a9fc94a825648a39c4d87e3491509bc7d4b0207c42";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// The OpenSSL program: `BC_OPENSSL` if set and not empty, else `openssl` on the path.
fn program() -> String {
    let named = std::env::var("BC_OPENSSL").ok().filter(|program| !program.is_empty());
    named.unwrap_or_else(|| "openssl".to_string())
}

/// The program's version, as (major, minor), or `None` with a message where there is none
/// to run.
fn version() -> Option<(u32, u32)> {
    let Ok(output) = Command::new(program()).arg("version").output() else {
        eprintln!("openssl not found; skipping");
        return None;
    };
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let version = text.strip_prefix("OpenSSL ").and_then(|rest| {
        let mut numbers = rest.split('.').map(|n| n.parse::<u32>().ok());
        Some((numbers.next()??, numbers.next()??))
    });
    if version.is_none() {
        eprintln!("{:?} is not an OpenSSL version; skipping", text.trim_end());
    }
    version
}

fn openssl(args: &[&str], input: &[u8]) -> (bool, Vec<u8>) {
    let mut child = Command::new(program())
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

/// OpenSSL decrypts `encryptor`'s `EncryptedPrivateKeyInfo` of the key to the key, and
/// refuses it under another password.
fn openssl_opens<'s>(encryptor: impl PasswordEncryptor<'s>, what: &str) {
    let plain = hex(PLAIN);
    let key = PrivateKeyInfo::from_der(&plain).unwrap();
    let mut out = [0u8; 512];
    let len = key.encrypt_out(encryptor, &mut out).unwrap();
    let read = ["pkcs8", "-topk8", "-nocrypt", "-inform", "DER", "-outform", "DER", "-passin"];
    let (ok, opened) =
        openssl(&[&read[..], &["pass:correct horse battery staple"]].concat(), &out[..len]);
    assert!(ok, "openssl refused {what}");
    assert_eq!(opened, plain, "{what}");
    let (ok, _) =
        openssl(&[&read[..], &["pass:correct horse battery stable"]].concat(), &out[..len]);
    assert!(!ok, "openssl took a wrong password for {what}");
}

fn openssl_opens_at<const N: usize>(sha3: bool)
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    let pw = Password::new("correct horse battery staple").unwrap();
    let mut rng = DefaultRNG::default();
    let (salt, mut scratch) = ([7u8; 16], Vec::new());
    let (rng, scratch) = (&mut rng, &mut scratch);
    let scrypt = ScryptParams::new(10, 8, 2).unwrap();

    type Scrypt<'s, const N: usize> = PBES2ScryptEncryptor<'s, N>;
    let cbc = Scrypt::<N>::new_vec_backed(&pw, &salt, scrypt, rng, scratch).unwrap();
    openssl_opens(cbc, &format!("scrypt and AES-{} in CBC", N * 8));
    let kwp = Scrypt::<N>::new_kwp_vec_backed(&pw, &salt, scrypt, scratch).unwrap();
    openssl_opens(kwp, &format!("scrypt and the AES-{} key wrap with padding", N * 8));
    let kwp = PBES2Encryptor::<SHA256, N>::new_kwp_vec_backed(&pw, &salt, 2048, scratch).unwrap();
    openssl_opens(kwp, &format!("SHA-256 and the AES-{} key wrap with padding", N * 8));
    let kwp = PBES2Encryptor::<SHA512, N>::new_kwp_vec_backed(&pw, &salt, 2048, scratch).unwrap();
    openssl_opens(kwp, &format!("SHA-512 and the AES-{} key wrap with padding", N * 8));
    if sha3 {
        type Sha3<'s, const N: usize> = PBES2Encryptor<'s, SHA3_512, N>;
        let cbc = Sha3::<N>::new_vec_backed(&pw, &salt, 2048, rng, scratch).unwrap();
        openssl_opens(cbc, &format!("SHA3-512 and AES-{} in CBC", N * 8));
        let kwp = Sha3::<N>::new_kwp_vec_backed(&pw, &salt, 2048, scratch).unwrap();
        openssl_opens(kwp, &format!("SHA3-512 and the AES-{} key wrap with padding", N * 8));
    }
}

/// OpenSSL decrypts what is encrypted here under scrypt, under HMAC with SHA3-512 (3.5) and
/// as the key wrap with padding, at each AES key length.
#[test]
fn openssl_decrypts_keys_encrypted_here() {
    let Some(version) = version() else { return };
    let sha3 = version >= (3, 5);
    if !sha3 {
        eprintln!("OpenSSL {version:?} has no HMAC with SHA3-512 as a PRF; skipping that part");
    }
    openssl_opens_at::<16>(sha3);
    openssl_opens_at::<24>(sha3);
    openssl_opens_at::<32>(sha3);
}

/// What OpenSSL encrypts under scrypt, and under PBKDF2 with HMAC over SHA-1 and SHA3-512
/// (3.5), decrypts here.
#[test]
fn keys_openssl_encrypts_decrypt() {
    let Some(version) = version() else { return };
    let plain = hex(PLAIN);
    let pw = Password::new("pw").unwrap();
    let write = ["pkcs8", "-topk8", "-inform", "DER", "-outform", "DER", "-passout", "pass:pw"];
    let scrypt = ["-scrypt", "-scrypt_N", "2048", "-scrypt_r", "4", "-scrypt_p", "3"];
    let mut cases = vec![
        [&scrypt[..], &["-v2", "aes-128-cbc"]].concat(),
        [&scrypt[..], &["-v2", "aes-192-cbc"]].concat(),
        [&scrypt[..], &["-v2", "aes-256-cbc"]].concat(),
        // The default, which OpenSSL leaves out.
        vec!["-v2", "aes-128-cbc", "-v2prf", "hmacWithSHA1"],
        vec!["-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA1"],
    ];
    if version >= (3, 5) {
        cases.push(vec!["-v2", "aes-256-cbc", "-v2prf", "hmac-sha3-512"]);
    } else {
        eprintln!("OpenSSL {version:?} has no HMAC with SHA3-512 as a PRF; skipping that part");
    }
    for case in cases {
        let (ok, der) = openssl(&[&write[..], &case[..]].concat(), &plain);
        assert!(ok, "openssl did not encrypt with {case:?}");
        let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
        let mut out = [0u8; 256];
        let len = encrypted
            .decrypt_out(&PBES2Decryptor::new(&pw), &mut out)
            .unwrap_or_else(|e| panic!("{case:?}: {e:?}"));
        assert_eq!(out[..len], plain, "{case:?}");
    }
}
