//! What the approved-mode `bc-rust-fips` refuses and the full `bc-rust` still offers: HMAC and
//! KMAC under a key of less than 112 bits, `rng --seed-file`, a caller's IV for AES-GCM
//! encryption and GMAC generation, a caller's nonce for Ascon-AEAD128 encryption, and PBKDF2
//! and scrypt under a salt of less than 128 bits, for a key of less than 112, or under a
//! password of less than 14 bytes.
//! `cli-fips/tests/fips_cli_tests.rs` checks the refusals.

mod common;
use bouncycastle::symmetric::aes::hazmat::AES128Internal;
use common::{KEY16, library_gcm_decrypt, run_ok, unhex};

/// RFC 4231 Section 4.3, Test Case 2, HMAC-SHA-256, under its 4-byte key; and KMAC and KMACXOF
/// under a 1-byte key.
#[test]
fn short_mac_keys_are_taken() {
    let (key, data) = ("4a656665", b"what do ya want for nothing?");
    let mac = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    assert_eq!(run_ok(&["hmac-sha256", "--key", key, "-x"], data), format!("{mac}\n").as_bytes());
    run_ok(&["hmac-sha256", "--key", key, "--verify", mac], data);
    let tag = run_ok(&["kmac128", "32", "--key", "4a", "-x"], b"abc");
    run_ok(
        &["kmac128", "32", "--key", "4a", "--verify", String::from_utf8(tag).unwrap().trim_end()],
        b"abc",
    );
    run_ok(&["kmacxof256", "16", "--key", "4a", "-x"], b"abc");
}

/// The same seed file gives the same stream.
#[test]
fn rng_takes_a_seed_file() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("full-cli-rng-seed");
    std::fs::create_dir_all(&dir).unwrap();
    let seed = dir.join("seed48.bin");
    std::fs::write(&seed, [7u8; 48]).unwrap();
    let args = ["rng", "--len", "16", "--seed-file", seed.to_str().unwrap(), "-x"];
    assert_eq!(run_ok(&args, b""), run_ok(&args, b""));
}

/// `encrypt --iv` and GMAC generation with `--iv` use the caller's IV and write none: the output
/// is `ciphertext || tag`, which the library decrypts under that IV, and the bare tag.
#[test]
fn gcm_and_gmac_take_a_caller_iv_to_encrypt() {
    let iv = "000102030405060708090a0b";
    let ct =
        run_ok(&["aes128-gcm", "-d", "encrypt", "--key", KEY16, "--iv", iv], b"attack at dawn");
    assert_eq!(ct.len(), 14 + 16, "ciphertext || tag, and no IV");
    let pt = library_gcm_decrypt::<AES128Internal, 16>(KEY16, &unhex(iv), b"", &ct);
    assert_eq!(pt, b"attack at dawn");

    let tag = run_ok(&["aes128-gmac", "--key", KEY16, "--iv", iv, "-x"], b"msg");
    assert_eq!(tag.len(), 33, "the 16-byte tag in hex, and no nonce");
    let tag = String::from_utf8(tag).unwrap();
    run_ok(&["aes128-gmac", "--key", KEY16, "--iv", iv, "--verify", tag.trim_end()], b"msg");
}

/// `encrypt --nonce` uses the caller's nonce and writes none: the output is `ciphertext || tag`,
/// which `decrypt --nonce` takes back.
#[test]
fn ascon_aead128_takes_a_caller_nonce_to_encrypt() {
    let nonce = "101112131415161718191a1b1c1d1e1f";
    let ct = run_ok(
        &["ascon-aead128", "-d", "encrypt", "--key", KEY16, "--nonce", nonce],
        b"attack at dawn",
    );
    assert_eq!(ct.len(), 14 + 16, "ciphertext || tag, and no nonce");
    let pt = run_ok(&["ascon-aead128", "-d", "decrypt", "--key", KEY16, "--nonce", nonce], &ct);
    assert_eq!(pt, b"attack at dawn");
}

/// `pbkdf2` and `scrypt` take a password of under 14 bytes and a 4-byte salt and give a 13-byte
/// key: RFC 7914 Section 11's first PBKDF2-HMAC-SHA-256 vector (P="passwd", S="salt", c=1) and Section 12's second scrypt vector
/// (P="password", S="NaCl", N=1024, r=8, p=16), each whole and as its first 13 bytes.
#[test]
fn pbkdf2_and_scrypt_take_a_short_salt_and_give_a_short_key() {
    let pbkdf2 = ["pbkdf2", "--prf", "hmac-sha256", "--salt", "73616c74", "-c", "1", "-x"];
    let dk = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
              49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";
    let scrypt = ["scrypt", "-n", "10", "-r", "8", "-p", "16", "--salt", "4e61436c", "-x"];
    let scrypt_dk = "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162\
                     2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640";
    for (command, password, dk) in [(&pbkdf2[..], "passwd", dk), (&scrypt, "password", scrypt_dk)] {
        for len in [64, 13] {
            let out =
                run_ok(&[command, &["--len", &len.to_string()]].concat(), password.as_bytes());
            assert_eq!(out, &dk.as_bytes()[..2 * len], "{}", command[0]);
        }
    }
}
