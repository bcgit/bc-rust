//! What the approved-mode `bc-rust-fips` refuses and the full `bc-rust` still offers: HMAC and
//! KMAC under a key of less than 112 bits, `rng --seed-file`, a caller's IV for AES-GCM
//! encryption and GMAC generation, and a caller's nonce for Ascon-AEAD128 encryption.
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
