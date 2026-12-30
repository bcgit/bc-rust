//! The `rng` command's `--mechanism`, `--hash` and `--cipher`: each of the seven DRBGs,
//! instantiated from a seed file, writes the stream the library's DRBG of that type gives from
//! the same seed. CI does
//! not run `test_rng.sh`, which covers the lengths, the hex rendering and the streaming contract.

mod common;
use bouncycastle::core::key_material::{KeyMaterial, KeyType};
use bouncycastle::core::security_strength::SecurityStrength;
use bouncycastle::core::traits::RNG;
use bouncycastle::rng::hazmat::NewUninitialized;
use bouncycastle::rng::{
    CTRDRBG_AES128, CTRDRBG_AES192, CTRDRBG_AES256, HMACDRBG_SHA256, HMACDRBG_SHA512,
    HashDRBG_SHA256, HashDRBG_SHA512, SP800_90A_DRBG,
};
use common::{run, run_ok};

/// The seed file: 48 bytes, which with no nonce carry 3/2 of a 256-bit instance's strength.
const SEED: [u8; 48] = [0x5a; 48];
/// More than one of the command's 1024-byte requests, and not a whole number of them.
const LEN: usize = 1500;

/// What the command writes for `LEN` bytes: the DRBG instantiated from the seed file alone,
/// asked for 1024 bytes at a time.
fn library_stream<D: NewUninitialized + SP800_90A_DRBG + RNG>(
    strength: SecurityStrength,
) -> Vec<u8> {
    let seed = KeyMaterial::<48>::from_bytes_as_type(&SEED, KeyType::Seed).unwrap();
    let mut drbg = D::new_uninitialized();
    drbg.instantiate(false, seed, &KeyMaterial::<0>::new(), &[], strength).unwrap();
    let mut stream = vec![0u8; 2048];
    for chunk in stream.chunks_mut(1024) {
        assert_eq!(drbg.next_bytes_out(chunk), Ok(1024));
    }
    stream.truncate(LEN);
    stream
}

fn seed_file(test: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    std::fs::create_dir_all(&dir).unwrap();
    let seed = dir.join("seed48.bin");
    std::fs::write(&seed, SEED).unwrap();
    seed.to_str().unwrap().to_string()
}

#[test]
fn each_mechanism_gives_its_drbg_s_stream() {
    let seed = seed_file("rng-mechanisms");
    let s128 = SecurityStrength::_128bit;
    let s192 = SecurityStrength::_192bit;
    let s256 = SecurityStrength::_256bit;
    let streams = [
        ("hash", "--hash", "sha256", library_stream::<HashDRBG_SHA256>(s128)),
        ("hash", "--hash", "sha512", library_stream::<HashDRBG_SHA512>(s256)),
        ("hmac", "--hash", "sha256", library_stream::<HMACDRBG_SHA256>(s128)),
        ("hmac", "--hash", "sha512", library_stream::<HMACDRBG_SHA512>(s256)),
        ("ctr", "--cipher", "aes128", library_stream::<CTRDRBG_AES128>(s128)),
        ("ctr", "--cipher", "aes192", library_stream::<CTRDRBG_AES192>(s192)),
        ("ctr", "--cipher", "aes256", library_stream::<CTRDRBG_AES256>(s256)),
    ];
    for (mechanism, option, value, stream) in &streams {
        let args =
            ["rng", "--len", "1500", "--mechanism", mechanism, option, value, "--seed-file", &seed];
        assert_eq!(run_ok(&args, b""), *stream, "rng --mechanism {mechanism} {option} {value}");
    }
    for (i, (_, _, _, a)) in streams.iter().enumerate() {
        for (_, _, _, b) in &streams[i + 1..] {
            assert_ne!(a, b);
        }
    }
    // The defaults are Hash_DRBG, SHA-512 and, for CTR_DRBG, AES-256.
    assert_eq!(run_ok(&["rng", "--len", "1500", "--seed-file", &seed], b""), streams[1].3);
    for (mechanism, stream) in [("hmac", &streams[3].3), ("ctr", &streams[6].3)] {
        assert_eq!(
            run_ok(&["rng", "--len", "1500", "--mechanism", mechanism, "--seed-file", &seed], b""),
            *stream
        );
    }
}

/// Seeded from the operating system, each mechanism writes the length asked for, and two runs
/// differ.
#[test]
fn each_mechanism_is_seeded_from_the_operating_system() {
    let hashes = [("--hash", "sha256"), ("--hash", "sha512")];
    let ciphers = [("--cipher", "aes128"), ("--cipher", "aes192"), ("--cipher", "aes256")];
    for (mechanism, choices) in
        [("hash", &hashes[..]), ("hmac", &hashes[..]), ("ctr", &ciphers[..])]
    {
        for (option, value) in choices {
            let args = ["rng", "--len", "32", "--mechanism", mechanism, option, value];
            let (a, b) = (run_ok(&args, b""), run_ok(&args, b""));
            assert_eq!(a.len(), 32);
            assert_ne!(a, b, "rng --mechanism {mechanism} {option} {value}");
        }
    }
}

#[test]
fn an_unknown_mechanism_is_refused() {
    let out = run(&["rng", "--len", "1", "--mechanism", "dual-ec"], b"");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid value 'dual-ec' for '--mechanism"), "{stderr}");
}

/// `--hash` is Hash_DRBG's and HMAC_DRBG's and `--cipher` CTR_DRBG's: either with the other's
/// mechanism is refused, the default mechanism included, and nothing is written.
#[test]
fn a_hash_for_ctr_drbg_or_a_cipher_for_the_others_is_refused() {
    for args in [
        &["rng", "--len", "16", "--mechanism", "ctr", "--hash", "sha256"][..],
        &["rng", "--len", "16", "--mechanism", "hash", "--cipher", "aes128"],
        &["rng", "--len", "16", "--mechanism", "hmac", "--cipher", "aes256"],
        &["rng", "--len", "16", "--cipher", "aes256"],
    ] {
        let out = run(args, b"");
        assert!(!out.status.success(), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("--mechanism"), "{args:?}: {stderr}");
    }
}

/// With no nonce, a seed file under 3/2 of the instance's strength is refused: 24 bytes seed the
/// 128-bit HMAC_DRBG and CTR_DRBG and 23 do not, and 36 the 192-bit CTR_DRBG and 35 do not.
#[test]
fn a_short_seed_file_is_refused() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rng-short-seed");
    std::fs::create_dir_all(&dir).unwrap();
    for (mechanism, option, value, least) in [
        ("hmac", "--hash", "sha256", 24),
        ("ctr", "--cipher", "aes128", 24),
        ("ctr", "--cipher", "aes192", 36),
    ] {
        for (len, taken) in [(least, true), (least - 1, false)] {
            let seed = dir.join(format!("seed{len}.bin"));
            std::fs::write(&seed, &SEED[..len]).unwrap();
            let args = ["rng", "--len", "16", "--mechanism", mechanism, option, value];
            let out = run(&[&args[..], &["--seed-file", seed.to_str().unwrap()]].concat(), b"");
            assert_eq!(out.status.success(), taken, "{mechanism} {value}: a seed file of {len}");
            assert_eq!(out.stdout.len(), if taken { 16 } else { 0 });
        }
    }
}
