//! The AES engine cap (`aes::set_engine_cap`, `aes::engine_name` and the `BC_AES_ENGINE`
//! environment variable): each cap on this machine, that it is set once and fixed by the first
//! use, the errors, and that a value of the variable the build cannot honour refuses every AES
//! key. The cap is the process's, so each case runs in a process of its own: the one test here
//! starts this binary again once per case, and the child, told its case by `ENGINE_CAP_CASE`,
//! runs it and prints the engine it ended on.

#![cfg(feature = "std")]

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::aes::{
    AES128Key, AES256Key, EngineCap, EngineCapError, engine_name, engine_refusal, set_engine_cap,
};
use bouncycastle_symmetric::modes::{CTR, GCM};
use std::process::Command;

const CASE: &str = "ENGINE_CAP_CASE";
const VARIABLE: &str = "BC_AES_ENGINE";

/// Each cap with the name the variable gives it, the architecture it is for (`None`: any) and
/// how many tiers of that architecture's engine it allows.
const CAPS: [(EngineCap, &str, Option<&str>, usize); 6] = [
    (EngineCap::Portable, "portable", None, 0),
    (EngineCap::X86AesNi, "x86-aesni", Some("x86_64"), 1),
    (EngineCap::X86Vaes, "x86-vaes", Some("x86_64"), 2),
    (EngineCap::X86Avx512, "x86-avx512", Some("x86_64"), 3),
    (EngineCap::Arm64Aes, "arm64-aes", Some("aarch64"), 1),
    (EngineCap::Full, "full", None, usize::MAX),
];

/// The engines in the order of their tiers: a cap of `n` tiers allows the first `n` after
/// `portable`.
const ENGINES: [&str; 4] = if cfg!(target_arch = "aarch64") {
    ["portable", "arm64-aes", "", ""]
} else {
    ["portable", "x86-aesni", "x86-vaes", "x86-avx512"]
};

/// Whether the build declares the CPU's AES instructions, so that its engine is fixed when it
/// is compiled and no cap may go below it.
const DECLARED: bool = cfg!(any(
    all(target_arch = "aarch64", target_feature = "aes"),
    all(
        target_arch = "x86_64",
        target_feature = "aes",
        target_feature = "pclmulqdq",
        target_feature = "sse4.1"
    )
));

fn cap_named(name: &str) -> (EngineCap, Option<&'static str>, usize) {
    let (cap, _, arch, tiers) =
        CAPS.into_iter().find(|(_, n, _, _)| *n == name).unwrap_or_else(|| panic!("no cap {name}"));
    (cap, arch, tiers)
}

/// A cap other than `cap`, which this build accepts whatever it declares.
fn another(cap: EngineCap) -> EngineCap {
    if cap != EngineCap::Full {
        EngineCap::Full
    } else if cfg!(target_arch = "aarch64") {
        EngineCap::Arm64Aes
    } else if cfg!(target_arch = "x86_64") {
        EngineCap::X86Avx512
    } else {
        EngineCap::Portable
    }
}

/// An AES-128-GCM key of the default engine, or why there is none.
fn gcm_key() -> Result<AES128Key<GCM>, SymmetricCipherError> {
    let bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
    let material = KeyMaterial::<16>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a valid key");
    AES128Key::<GCM>::from_key_material(&material)
}

/// AES works on whatever engine the process is on: FIPS 197 Appendix C.1's key and plaintext
/// through GCM's keystream would need a vector per mode, so this checks the one property every
/// engine shares, that a key made twice gives the same ciphertext and tag.
fn assert_aes_works() {
    let seal = || {
        let mut ct = [0u8; 40];
        let (_, tag) = gcm_key()
            .expect("an AES key")
            .encrypt_detached_nonce_out(&[7; 12], b"aad", &[0x5a; 40], &mut ct)
            .expect("encryption");
        (ct, tag)
    };
    assert_eq!(seal(), seal());
}

/// GCM over another cipher than AES, whose GHASH follows the cap: it works where AES is
/// refused, on the portable multiplier.
fn assert_gcm_over_sm4_works() {
    use bouncycastle_symmetric::sm4::SM4Key;
    let bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
    let material = KeyMaterial::<16>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a valid key");
    let key = SM4Key::<GCM>::from_key_material(&material).expect("an SM4 key");
    let (mut ct, mut pt) = ([0u8; 300], [0u8; 300]);
    let (_, tag) =
        key.encrypt_detached_nonce_out(&[7; 12], &[1; 300], &[0x5a; 300], &mut ct).expect("GCM");
    key.decrypt_detached_out(&[7; 12], &[1; 300], &ct, &tag, &mut pt).expect("its tag");
    assert_eq!(pt, [0x5a; 300]);
}

/// Asserts that the process makes no AES key, whichever constructor is asked.
fn assert_no_aes_key() {
    // The constructor names the cause, with the `fips` feature too: the gate asks the engine
    // before the self-test, which cannot pass here. Once the module is in the error state,
    // that is what every key is refused for.
    let refused = |result: Result<(), SymmetricCipherError>, what: &str| {
        #[cfg(feature = "fips")]
        if bouncycastle_core::fips::error_state().is_some() {
            let failed = bouncycastle_core::fips::SelfTestStatus::Failed;
            assert_eq!(result, Err(SymmetricCipherError::SelfTestNotPassed(failed)), "{what}");
            return;
        }
        assert_eq!(result, Err(SymmetricCipherError::EngineUnavailable), "{what}");
    };
    refused(gcm_key().map(drop), "AES128Key<GCM>");
    let bytes: [u8; 32] = core::array::from_fn(|i| i as u8);
    let material = KeyMaterial::<32>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a valid key");
    refused(AES256Key::<CTR>::from_key_material(&material).map(drop), "AES256Key<CTR>");
    refused(
        AES256Key::<CTR>::from_key_material_allow_weak(&material).map(drop),
        "AES256Key<CTR>, weak",
    );
    refused(AES128Internal::new_from_raw_key(&[0; 16]).map(drop), "a raw-key schedule");
    // The reason is the one that applies to the variable's value.
    let why = engine_refusal().expect("the process says why");
    let value = std::env::var(VARIABLE).expect("the variable is set");
    let reason = match CAPS.into_iter().find(|(_, name, _, _)| *name == value) {
        None => "holds no engine's name",
        Some((_, _, Some(arch), _)) if arch != std::env::consts::ARCH => "of another architecture",
        Some(_) => "below the CPU instructions this build declares",
    };
    assert!(why.contains(VARIABLE) && why.contains(reason), "{value:?}: {why}");
    let reasons = ["holds no", "another architecture", "below the CPU"];
    assert_eq!(reasons.iter().filter(|r| why.contains(*r)).count(), 1, "{why}");

    #[cfg(feature = "fips")]
    {
        use bouncycastle_core::fips::SelfTestError;
        use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
        use bouncycastle_symmetric::aes::{self_test, self_test_status};
        // The refusals above ran no self-test and failed nothing; the self-test, run, fails.
        if self_test_status() == SelfTestStatus::NotRun {
            assert_eq!(error_state(), None);
            assert_eq!(
                self_test(),
                Err(SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::AES))
            );
        }
        assert!(self_test().is_err());
        assert_eq!(self_test_status(), SelfTestStatus::Failed);
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
        refused(gcm_key().map(drop), "AES128Key<GCM>, in the error state");
    }
}

/// `set:<cap>`: the cap set before anything else.
fn set_first(name: &str) {
    let (cap, arch, tiers) = cap_named(name);
    if arch.is_some_and(|arch| arch != std::env::consts::ARCH) {
        // Refused, and nothing is fixed by the refusal: another cap can still be set.
        assert_eq!(set_engine_cap(cap), Err(EngineCapError::OtherArchitecture));
        assert_eq!(set_engine_cap(EngineCap::Full), Ok(()));
        return;
    }
    if DECLARED && tiers == 0 {
        assert_eq!(set_engine_cap(cap), Err(EngineCapError::BelowDeclared));
        assert_eq!(set_engine_cap(EngineCap::Full), Ok(()));
        assert_ne!(engine_name(), "portable");
        return;
    }
    assert_eq!(set_engine_cap(cap), Ok(()));
    // The same cap again changes nothing; another is refused, before the engine is chosen and
    // after.
    assert_eq!(set_engine_cap(cap), Ok(()));
    assert_eq!(set_engine_cap(another(cap)), Err(EngineCapError::AlreadyFixed));
    let name = engine_name();
    assert_aes_works();
    assert_eq!(set_engine_cap(cap), Ok(()));
    assert_eq!(set_engine_cap(another(cap)), Err(EngineCapError::AlreadyFixed));
    assert_eq!(engine_name(), name);
}

/// `first-use:<how>`: nothing sets a cap, and the first use of the engine fixes it at `Full`
/// (the parent takes the variable away).
fn first_use(how: &str) {
    match how {
        "name" => drop(engine_name()),
        "key" => assert_aes_works(),
        "raw-key" => drop(AES128Internal::new_from_raw_key(&[0; 16]).expect("a schedule")),
        other => panic!("no first use named {other}"),
    }
    // The build's own refusal comes before the question of what is fixed.
    let late = if DECLARED { EngineCapError::BelowDeclared } else { EngineCapError::AlreadyFixed };
    assert_eq!(set_engine_cap(EngineCap::Portable), Err(late));
    assert_eq!(set_engine_cap(EngineCap::Full), Ok(()));
    assert_aes_works();
}

/// `environment:<value>`: the parent set the variable to a cap's name, and nothing sets a cap.
fn from_the_environment(name: &str) {
    let (cap, _, _) = cap_named(name);
    let engine = engine_name();
    assert_aes_works();
    // The variable fixed the cap as a call would have.
    assert_eq!(set_engine_cap(cap), Ok(()));
    assert_eq!(set_engine_cap(another(cap)), Err(EngineCapError::AlreadyFixed));
    assert_eq!(engine_name(), engine);
}

/// `refused`: the parent set the variable to a value the build cannot honour.
fn refused_by_the_environment() {
    // Whichever comes first, the name or a key, finds the variable.
    if std::env::var_os("ENGINE_CAP_KEY_FIRST").is_some() {
        assert_no_aes_key();
    }
    assert_eq!(engine_name(), "unavailable");
    // Before the module is in the error state, where the `fips` feature's self-test puts it.
    #[cfg(feature = "fips")]
    let stopped = bouncycastle_core::fips::error_state().is_some();
    #[cfg(not(feature = "fips"))]
    let stopped = false;
    if !stopped {
        assert_gcm_over_sm4_works();
    }
    assert_no_aes_key();
    // The process stays refused: no cap can be set over it.
    assert_eq!(set_engine_cap(EngineCap::Full), Err(EngineCapError::AlreadyFixed));
    assert_eq!(engine_name(), "unavailable");
    assert_no_aes_key();
}

/// `call-first`: a cap set by a call is the process's whatever the variable holds, here a
/// value that would refuse AES.
fn a_call_precedes_the_environment() {
    let cap = if DECLARED { EngineCap::Full } else { EngineCap::Portable };
    assert_eq!(set_engine_cap(cap), Ok(()));
    assert_ne!(engine_name(), "unavailable");
    assert_eq!(engine_refusal(), None);
    assert_eq!(engine_name() == "portable", !DECLARED);
    assert_aes_works();
}

/// The child's half: the case `ENGINE_CAP_CASE` names, and nothing when it is not set.
#[test]
fn the_case_named_by_the_environment() {
    let Ok(case) = std::env::var(CASE) else { return };
    match case.split_once(':') {
        Some(("set", name)) => set_first(name),
        Some(("first-use", how)) => first_use(how),
        Some(("environment", name)) => from_the_environment(name),
        None if case == "refused" => refused_by_the_environment(),
        None if case == "call-first" => a_call_precedes_the_environment(),
        _ => panic!("no case named {case}"),
    }
    // On a line of its own, after the harness's `test ... ` prefix.
    println!("\nengine={}", engine_name());
}

/// Runs `case` in a child with the variable set to `variable`, or absent, and returns the
/// engine the child ended on.
fn run(case: &str, variable: Option<&str>, key_first: bool) -> String {
    let this_binary = std::env::current_exe().expect("the test binary's path");
    let mut child = Command::new(this_binary);
    child
        .args(["--exact", "the_case_named_by_the_environment", "--test-threads", "1"])
        .arg("--nocapture")
        .env(CASE, case)
        .env_remove(VARIABLE)
        .env_remove("ENGINE_CAP_KEY_FIRST");
    if let Some(value) = variable {
        child.env(VARIABLE, value);
    }
    if key_first {
        child.env("ENGINE_CAP_KEY_FIRST", "1");
    }
    let child = child.output().expect("the test binary runs");
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("1 passed"),
        "{case} with {VARIABLE}={variable:?}: {stdout}{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let engine = stdout.lines().find_map(|line| line.strip_prefix("engine="));
    engine.unwrap_or_else(|| panic!("{case}: no engine in {stdout}")).to_string()
}

#[test]
fn the_cap_is_set_once_and_lowers_the_engine() {
    if std::env::var(CASE).is_ok() {
        return;
    }

    // With no cap and no variable the process is on everything the CPU has, however the engine
    // is first used.
    let full = run("first-use:name", None, false);
    assert_eq!(run("first-use:key", None, false), full);
    assert_eq!(run("first-use:raw-key", None, false), full);
    let widest = ENGINES.iter().position(|e| *e == full).unwrap_or_else(|| panic!("{full}?"));
    // What std detects bounds it.
    #[cfg(target_arch = "x86_64")]
    {
        let aesni = std::is_x86_feature_detected!("aes")
            && std::is_x86_feature_detected!("pclmulqdq")
            && std::is_x86_feature_detected!("sse4.1");
        let vaes =
            aesni && std::is_x86_feature_detected!("vaes") && std::is_x86_feature_detected!("avx2");
        let hardware = cfg!(all(feature = "asm", not(target_env = "sgx"))) && aesni;
        assert_eq!(widest >= 1, hardware, "{full}");
        assert!(widest < 2 || vaes, "{full}");
        assert!(widest < 3 || std::is_x86_feature_detected!("avx512f"), "{full}");
    }
    #[cfg(target_arch = "aarch64")]
    {
        // Where the build has the hardware engine, and it can ask this operating system or
        // need not, the process is on it exactly when the CPU has the instructions.
        let built = cfg!(all(
            feature = "asm",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ));
        let detected = std::arch::is_aarch64_feature_detected!("neon")
            && std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull");
        assert_eq!(widest >= 1, built && detected, "{full}");
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    assert_eq!(widest, 0);

    for (_, name, arch, tiers) in CAPS {
        let ours = arch.is_none_or(|arch| arch == std::env::consts::ARCH);
        let below_declared = DECLARED && tiers == 0;
        // A cap only lowers: the engine is the narrower of the cap's and the CPU's.
        let expected = if ours && !below_declared { ENGINES[tiers.min(widest)] } else { &full };

        // Set by a call. One of another architecture, or below what the build declares, is an
        // error, and the child goes on at `Full`.
        assert_eq!(run(&format!("set:{name}"), None, false), expected, "set {name}");
        // The call is what counts, whatever the variable holds.
        assert_eq!(run(&format!("set:{name}"), Some("portable"), false), expected, "set {name}");

        // Given by the variable, where the same two are not ignored: no AES key is made.
        if ours && !below_declared {
            let engine = run(&format!("environment:{name}"), Some(name), false);
            assert_eq!(engine, expected, "{VARIABLE}={name}");
        } else {
            assert_eq!(run("refused", Some(name), false), "unavailable", "{VARIABLE}={name}");
            assert_eq!(run("refused", Some(name), true), "unavailable", "{VARIABLE}={name}");
        }
    }

    // A value that is no cap's name, spelt as the variable is not, or empty.
    for value in ["bitsliced", "Portable", "FULL", "x86-aesni ", "", "x86_aesni", "1"] {
        assert_eq!(run("refused", Some(value), false), "unavailable", "{VARIABLE}={value:?}");
        assert_eq!(run("refused", Some(value), true), "unavailable", "{VARIABLE}={value:?}");
    }

    let engine = run("call-first", Some("bitsliced"), false);
    assert_eq!(engine == "portable", !DECLARED, "{engine}");
}
