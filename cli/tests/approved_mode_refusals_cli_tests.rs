//! What the approved-mode `bc-rust-fips` refuses and the full `bc-rust` still offers: HMAC and
//! KMAC under a key of less than 112 bits, `rng --seed-file`, a caller's IV for AES-GCM
//! encryption and GMAC generation, a caller's nonce for Ascon-AEAD128 encryption, and PBKDF2
//! and scrypt under a salt of less than 128 bits or for a key of less than 112, and, unless the
//! library is built with its `fips` feature, under a password of less than 14 bytes.
//! `cli-fips/tests/fips_cli_tests.rs` checks the refusals.

mod common;
use bouncycastle::symmetric::aes::hazmat::AES128Internal;
use common::{KEY16, library_gcm_decrypt, run_err, run_ok, tohex, unhex};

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

/// Whether the library refuses a password under 14 bytes: `bouncycastle-digest` built with its
/// `fips` feature, which `--features fips` turns on, and so does any other crate of the same
/// build (a workspace run), whatever this crate's features. So PBKDF2 itself is asked: the test
/// program and `bc-rust` are linked with the same one.
fn the_library_refuses_a_short_password() -> bool {
    use bouncycastle::core::errors::{KDFError, KeyMaterialError};
    use bouncycastle::core::key_material::{KeyMaterial, KeyType};
    use bouncycastle::digest::pbkdf2::PBKDF2_HMAC_SHA256;
    let short = KeyMaterial::<13>::from_bytes_as_type(&[b'p'; 13], KeyType::Unknown).unwrap();
    let mut dk = KeyMaterial::<32>::new();
    let one = std::num::NonZeroU32::MIN;
    match PBKDF2_HMAC_SHA256::derive_key_out(&short, &[7; 16], one, 32, &mut dk) {
        Ok(32) => false,
        Err(KDFError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))) => true,
        other => panic!("neither a key nor the refusal of the password: {other:?}"),
    }
}

/// In either build `pbkdf2` gives ACVP's answer under a password of 14 bytes or more:
/// bc-test-data's `PBKDF-1.0-live`, tcId 20, over HMAC-SHA2-256.
#[test]
fn pbkdf2_gives_the_acvp_answer_under_a_password_of_14_bytes_or_more() {
    use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data_json};

    const TC_ID: u64 = 20;
    let set = "crypto/acvp/trimmed-samples/PBKDF-1.0-live";
    // A `tcId` is one case of the whole set; the answers' groups do not name their HMAC.
    let case = |doc: &Value| {
        let groups = doc["testGroups"].as_array().unwrap().iter();
        let mut found = groups.flat_map(|group| {
            let tests = group["tests"].as_array().unwrap().iter();
            tests.filter(|t| t["tcId"] == TC_ID).map(move |t| (group.clone(), t.clone()))
        });
        let case = found.next().expect("no tcId 20");
        assert!(found.next().is_none(), "two cases with tcId 20");
        case
    };
    let (group, test) = case(&bc_test_data_json(set, "prompt.json"));
    assert_eq!(group["hmacAlg"], "SHA2-256");
    let (password, salt) = (test["password"].as_str().unwrap(), test["salt"].as_str().unwrap());
    assert!(password.len() >= 14);
    let count = test["iterationCount"].as_u64().unwrap().to_string();
    let bits = test["keyLen"].as_u64().unwrap();
    assert_eq!(bits % 8, 0);
    let len = (bits / 8).to_string();
    let args =
        ["pbkdf2", "--prf", "hmac-sha256", "--salt", salt, "-c", &count, "--len", &len, "-x"];
    let derived = String::from_utf8(run_ok(&args, password.as_bytes())).unwrap();
    let (_, answer) = case(&bc_test_data_json(set, "expectedResults.json"));
    assert_eq!(unhex(derived.trim_end()), unhex(answer["derivedKey"].as_str().unwrap()));
}

/// `pbkdf2` and `scrypt` take a 4-byte salt and give a 13-byte key, and without the library's
/// `fips` feature take a password of under 14 bytes: RFC 7914 Section 11's first
/// PBKDF2-HMAC-SHA-256 vector (P="passwd", S="salt", c=1) and Section 12's second scrypt vector
/// (P="password", S="NaCl", N=1024, r=8, p=16), each whole and as its first 13 bytes. With the
/// feature the library refuses those passwords, and the short salt and key are taken under
/// one of 14 bytes, the key being the library's own.
#[test]
fn pbkdf2_and_scrypt_take_a_short_salt_and_give_a_short_key() {
    use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
    use bouncycastle::digest::pbkdf2::PBKDF2_HMAC_SHA256;
    use bouncycastle::digest::scrypt::{Scrypt, ScryptParams};

    let pbkdf2 = ["pbkdf2", "--prf", "hmac-sha256", "--salt", "73616c74", "-c", "1", "-x"];
    let dk = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
              49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";
    let scrypt = ["scrypt", "-n", "10", "-r", "8", "-p", "16", "--salt", "4e61436c", "-x"];
    let scrypt_dk = "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162\
                     2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640";
    let refused = the_library_refuses_a_short_password();
    for (command, password, dk) in [(&pbkdf2[..], "passwd", dk), (&scrypt, "password", scrypt_dk)] {
        for len in [64, 13] {
            let len_arg = len.to_string();
            let args = [command, &["--len", &len_arg]].concat();
            if refused {
                let said = run_err(&args, password.as_bytes());
                assert!(said.contains("a password of at least 112 bits (14 bytes)"), "{said}");
            } else {
                assert_eq!(run_ok(&args, password.as_bytes()), &dk.as_bytes()[..2 * len]);
            }
        }
    }

    // A password of 14 bytes, in either build.
    const PASSWORD_14: &[u8] = b"a password: 14";
    let password = KeyMaterial::<14>::from_bytes_as_type(PASSWORD_14, KeyType::Unknown).unwrap();
    let mut key = KeyMaterial::<13>::new();
    let one = std::num::NonZeroU32::MIN;
    PBKDF2_HMAC_SHA256::derive_key_out(&password, b"salt", one, 13, &mut key).unwrap();
    let out = run_ok(&[&pbkdf2[..], &["--len", "13"]].concat(), PASSWORD_14);
    assert_eq!(out, tohex(key.ref_to_bytes()).as_bytes());
    Scrypt::new(ScryptParams::new(10, 8, 16).unwrap())
        .derive_key_out(&password, b"NaCl", 13, &mut key)
        .unwrap();
    let out = run_ok(&[&scrypt[..], &["--len", "13"]].concat(), PASSWORD_14);
    assert_eq!(out, tohex(key.ref_to_bytes()).as_bytes());
}
