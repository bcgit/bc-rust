//! The `rng` command's `--mechanism` and `--hash`: each of the four DRBGs, instantiated from a
//! seed file, writes the stream the library's DRBG of that type gives from the same seed. CI does
//! not run `test_rng.sh`, which covers the lengths, the hex rendering and the streaming contract.

mod common;
use bouncycastle::core::key_material::{KeyMaterial, KeyType};
use bouncycastle::core::security_strength::SecurityStrength;
use bouncycastle::core::traits::RNG;
use bouncycastle::rng::hazmat::NewUninitialized;
use bouncycastle::rng::{
    HMACDRBG_SHA256, HMACDRBG_SHA512, HashDRBG_SHA256, HashDRBG_SHA512, SP800_90A_DRBG,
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
fn each_mechanism_and_hash_gives_its_drbg_s_stream() {
    let seed = seed_file("rng-mechanisms");
    let s128 = SecurityStrength::_128bit;
    let s256 = SecurityStrength::_256bit;
    let streams = [
        ("hash", "sha256", library_stream::<HashDRBG_SHA256>(s128)),
        ("hash", "sha512", library_stream::<HashDRBG_SHA512>(s256)),
        ("hmac", "sha256", library_stream::<HMACDRBG_SHA256>(s128)),
        ("hmac", "sha512", library_stream::<HMACDRBG_SHA512>(s256)),
    ];
    for (mechanism, hash, stream) in &streams {
        let args = [
            "rng", "--len", "1500", "--mechanism", mechanism, "--hash", hash, "--seed-file", &seed,
        ];
        assert_eq!(run_ok(&args, b""), *stream, "rng --mechanism {mechanism} --hash {hash}");
    }
    for (i, (_, _, a)) in streams.iter().enumerate() {
        for (_, _, b) in &streams[i + 1..] {
            assert_ne!(a, b);
        }
    }
    // The defaults are Hash_DRBG and SHA-512.
    assert_eq!(run_ok(&["rng", "--len", "1500", "--seed-file", &seed], b""), streams[1].2);
    assert_eq!(
        run_ok(&["rng", "--len", "1500", "--mechanism", "hmac", "--seed-file", &seed], b""),
        streams[3].2
    );
}

/// Seeded from the operating system, each mechanism writes the length asked for, and two runs
/// differ.
#[test]
fn each_mechanism_is_seeded_from_the_operating_system() {
    for mechanism in ["hash", "hmac"] {
        for hash in ["sha256", "sha512"] {
            let args = ["rng", "--len", "32", "--mechanism", mechanism, "--hash", hash];
            let (a, b) = (run_ok(&args, b""), run_ok(&args, b""));
            assert_eq!(a.len(), 32);
            assert_ne!(a, b, "rng --mechanism {mechanism} --hash {hash}");
        }
    }
}

#[test]
fn an_unknown_mechanism_is_refused() {
    let out = run(&["rng", "--len", "1", "--mechanism", "ctr"], b"");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid value 'ctr' for '--mechanism"), "{stderr}");
}

/// With no nonce, a seed file under 3/2 of the instance's strength is refused: 24 bytes seed the
/// 128-bit HMAC_DRBG and 23 do not.
#[test]
fn hmac_drbg_refuses_a_short_seed_file() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rng-short-seed");
    std::fs::create_dir_all(&dir).unwrap();
    for (len, taken) in [(24, true), (23, false)] {
        let seed = dir.join(format!("seed{len}.bin"));
        std::fs::write(&seed, &SEED[..len]).unwrap();
        let args = ["rng", "--len", "16", "--mechanism", "hmac", "--hash", "sha256", "--seed-file"];
        let out = run(&[&args[..], &[seed.to_str().unwrap()]].concat(), b"");
        assert_eq!(out.status.success(), taken, "a seed file of {len} bytes");
        assert_eq!(out.stdout.len(), if taken { 16 } else { 0 });
    }
}
