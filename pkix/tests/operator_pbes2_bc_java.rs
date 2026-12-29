//! Interoperation with bc-java over an `EncryptedPrivateKeyInfo` under PBES2 with AES-256 in
//! CCM and as the key wrap with padding, both ways, when `BC_JAVA_CLASSPATH` names its
//! provider and util jars and `java` (11 or later, which runs a source file) is on the path
//! (`tests/bc_java/Pbes2Interop.java`).
#![cfg(all(feature = "pbe", feature = "alloc"))]

use std::process::Command;

use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_digest::sha2::SHA512;
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::operator::pbe::{PBES2Decryptor, PBES2Encryptor, PBES2ScryptEncryptor};
use bouncycastle_pkix::operator::{Password, PasswordEncryptor};
use bouncycastle_pkix::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use bouncycastle_rng::DefaultRNG;

const PASSWORD: &str = "pässwörd";

/// The password of what is encrypted here: of 14 octets or more, which an encryptor needs where
/// `bouncycastle-digest` is built with its `fips` feature.
const OUR_PASSWORD: &str = "pässwörd pässwörd";

/// `openssl pkcs8 -topk8 -nocrypt -outform DER` of a P-256 key.
const PLAIN: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104209b2145b7a0fea90c21c03f7767e4d0df931d2c26b64a23fba95e3512cab7705ba144034200042f9e653e63b65eac28bc7c18d4a98c266e43582cbce865f021c01663572478bd3aec824489bc25baf72238a9fc94a825648a39c4d87e3491509bc7d4b0207c42";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// What `Pbes2Interop.java` prints for `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<String> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/Pbes2Interop.java");
    let output =
        Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8(output.stdout).unwrap().trim().to_string())
}

const CIPHERS: [&str; 2] = ["ccm", "kwp"];
const KDFS: [&str; 3] = ["sha512", "sha3-512", "scrypt"];

/// What bc-java encrypts under each cipher and key derivation decrypts here, and not under
/// another password.
#[test]
fn keys_bc_java_encrypts_decrypt() {
    let password = Password::new(PASSWORD).unwrap();
    let wrong = Password::new("password").unwrap();
    for cipher in CIPHERS {
        for kdf in KDFS {
            let Some(made) = bc_java(&["make", cipher, kdf, PASSWORD, PLAIN]) else { return };
            let der = from_hex(&made);
            let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
            let mut out = [0u8; 256];
            let len = encrypted
                .decrypt_out(&PBES2Decryptor::new(&password), &mut out)
                .unwrap_or_else(|e| panic!("{cipher} {kdf}: {e:?}"));
            assert_eq!(to_hex(&out[..len]), PLAIN, "{cipher} {kdf}");
            assert!(encrypted.decrypt_out(&PBES2Decryptor::new(&wrong), &mut out).is_err());
        }
    }
}

/// The key under `encryptor`, as hex.
fn encrypted_by<'s>(encryptor: impl PasswordEncryptor<'s>) -> String {
    let plain = from_hex(PLAIN);
    let key = PrivateKeyInfo::from_der(&plain).unwrap();
    let mut out = [0u8; 512];
    let len = key.encrypt_out(encryptor, &mut out).unwrap();
    to_hex(&out[..len])
}

/// What is encrypted here under each cipher and key derivation bc-java decrypts, and not
/// under another password.
#[test]
fn bc_java_decrypts_keys_encrypted_here() {
    let password = Password::new(OUR_PASSWORD).unwrap();
    let mut rng = DefaultRNG::default();
    let salt = [7u8; 16];
    let scrypt = ScryptParams::new(10, 8, 2).unwrap();
    for cipher in CIPHERS {
        for kdf in KDFS {
            let mut scratch = Vec::new();
            let (pw, rng, scratch) = (&password, &mut rng, &mut scratch);
            let made = match (cipher, kdf) {
                ("ccm", "sha512") => encrypted_by(
                    PBES2Encryptor::<SHA512, 32>::new_ccm_vec_backed(pw, &salt, 2048, rng, scratch)
                        .unwrap(),
                ),
                ("ccm", "sha3-512") => encrypted_by(
                    PBES2Encryptor::<SHA3_512, 32>::new_ccm_vec_backed(
                        pw, &salt, 2048, rng, scratch,
                    )
                    .unwrap(),
                ),
                ("ccm", _) => encrypted_by(
                    PBES2ScryptEncryptor::<32>::new_ccm_vec_backed(pw, &salt, scrypt, rng, scratch)
                        .unwrap(),
                ),
                (_, "sha512") => encrypted_by(
                    PBES2Encryptor::<SHA512, 32>::new_kwp_vec_backed(pw, &salt, 2048, scratch)
                        .unwrap(),
                ),
                (_, "sha3-512") => encrypted_by(
                    PBES2Encryptor::<SHA3_512, 32>::new_kwp_vec_backed(pw, &salt, 2048, scratch)
                        .unwrap(),
                ),
                _ => encrypted_by(
                    PBES2ScryptEncryptor::<32>::new_kwp_vec_backed(pw, &salt, scrypt, scratch)
                        .unwrap(),
                ),
            };
            let Some(opened) = bc_java(&["open", OUR_PASSWORD, &made]) else { return };
            assert_eq!(opened, PLAIN, "{cipher} {kdf}");
            assert_eq!(bc_java(&["open", "password", &made]).unwrap(), "failed");
        }
    }
}
