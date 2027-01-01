//! What this crate's build records of itself: the key, the toolchain record, the FIPS cfgs and
//! target features in it. The table and the module HMAC
//! against the sources of this checkout, the build script's code and the independent script are
//! tested in crypto/fips-tests/tests/module_table_tests.rs, which can use the build script's
//! code without making this crate's tests depend on it (and so on `std`).

use bouncycastle_fips::{MODULE_HMAC_KEY, toolchain};

#[test]
fn the_key_is_the_published_string() {
    assert_eq!(MODULE_HMAC_KEY, b"Legion of the Bouncy Castle FIPS Rust API");
}

#[test]
fn the_toolchain_record() {
    let t = toolchain();
    assert!(t.rustc.starts_with("rustc "), "{}", t.rustc);
    assert!(!t.host.is_empty() && !t.target.is_empty());
    assert!(["0", "1", "2", "3", "s", "z"].contains(&t.opt_level), "{}", t.opt_level);
    assert!(["debug", "release"].contains(&t.profile), "{}", t.profile);
    let mut expected = Vec::new();
    for (feature, on) in [
        ("alloc", cfg!(feature = "alloc")),
        ("approved-only", cfg!(feature = "approved-only")),
        ("asm", cfg!(feature = "asm")),
        ("default", cfg!(feature = "default")),
        ("std", cfg!(feature = "std")),
    ] {
        if on {
            expected.push(feature);
        }
    }
    assert_eq!(t.features, expected.as_slice());
}

/// The two FIPS cfgs in the record are those this crate was compiled with, and the rustflags
/// show the flag behind each one that is on (they come only from rustflags).
#[test]
fn the_fips_cfgs_and_the_rustflags_in_the_record() {
    let t = toolchain();
    assert_eq!(t.fips_integrity, cfg!(bouncycastle_fips_integrity));
    assert_eq!(t.fips_validated, cfg!(bouncycastle_fips_validated));
    for (name, on) in [
        ("bouncycastle_fips_integrity", t.fips_integrity),
        ("bouncycastle_fips_validated", t.fips_validated),
    ] {
        let given = t.rustflags.windows(2).any(|w| w == ["--cfg", name])
            || t.rustflags.iter().any(|f| *f == format!("--cfg={name}"));
        assert_eq!(given, on, "{name}: {:?}", t.rustflags);
    }
    // The fault-induction cfg: the algorithms this crate was compiled to corrupt, none here
    // unless the tests are run under it.
    let mut corrupted: Vec<&str> = Vec::new();
    for (name, on) in [
        ("sha256", cfg!(bouncycastle_fips_corrupt_kat = "sha256")),
        ("sha512", cfg!(bouncycastle_fips_corrupt_kat = "sha512")),
        ("aes", cfg!(bouncycastle_fips_corrupt_kat = "aes")),
        ("pbkdf2", cfg!(bouncycastle_fips_corrupt_kat = "pbkdf2")),
        ("kbkdf", cfg!(bouncycastle_fips_corrupt_kat = "kbkdf")),
        ("hash_drbg", cfg!(bouncycastle_fips_corrupt_kat = "hash_drbg")),
        ("hmac_drbg", cfg!(bouncycastle_fips_corrupt_kat = "hmac_drbg")),
        ("ctr_drbg", cfg!(bouncycastle_fips_corrupt_kat = "ctr_drbg")),
        ("ecdsa", cfg!(bouncycastle_fips_corrupt_kat = "ecdsa")),
        ("ed25519", cfg!(bouncycastle_fips_corrupt_kat = "ed25519")),
        ("ed448", cfg!(bouncycastle_fips_corrupt_kat = "ed448")),
        ("rsa", cfg!(bouncycastle_fips_corrupt_kat = "rsa")),
        ("slhdsa", cfg!(bouncycastle_fips_corrupt_kat = "slhdsa")),
        ("lms", cfg!(bouncycastle_fips_corrupt_kat = "lms")),
        ("mlkem", cfg!(bouncycastle_fips_corrupt_kat = "mlkem")),
        ("mlkem_lowmemory", cfg!(bouncycastle_fips_corrupt_kat = "mlkem_lowmemory")),
        ("mldsa", cfg!(bouncycastle_fips_corrupt_kat = "mldsa")),
        ("mldsa_lowmemory", cfg!(bouncycastle_fips_corrupt_kat = "mldsa_lowmemory")),
    ] {
        if on {
            corrupted.push(name);
        }
    }
    let mut recorded = t.fips_corrupt_kat.to_vec();
    corrupted.sort();
    recorded.sort();
    assert_eq!(recorded, corrupted);
}

/// The target features are the ones this crate was compiled with, sorted.
#[test]
fn the_target_features_in_the_record() {
    let t = toolchain();
    assert!(t.target_features.is_sorted(), "{:?}", t.target_features);
    // Baseline features of the common targets, which no flag can turn off without breaking the
    // ABI.
    if cfg!(target_arch = "x86_64") {
        assert!(t.target_features.contains(&"sse2"), "{:?}", t.target_features);
    }
    if cfg!(target_arch = "aarch64") {
        assert!(t.target_features.contains(&"neon"), "{:?}", t.target_features);
    }
    assert_eq!(t.target_features.contains(&"avx2"), cfg!(target_feature = "avx2"));
    assert_eq!(t.target_features.contains(&"aes"), cfg!(target_feature = "aes"));
}

/// Without `--cfg bouncycastle_fips_validated`, power-on compares the module HMAC with nothing.
/// `validated_build_tests` has the build that does.
#[cfg(not(bouncycastle_fips_validated))]
#[test]
fn power_on_has_no_module_integrity_check() {
    use bouncycastle_fips::{
        SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests, self_test_status,
    };
    power_on_self_tests().expect("self-tests pass");
    assert_eq!(self_test_status(SelfTestedAlgorithm::ModuleIntegrity), SelfTestStatus::NotRun);
}
