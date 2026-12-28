//! The module's own detector against the standard library's, on whatever machine runs the tests,
//! and its cache under repeated and concurrent calls. The library uses no std; a test may.

#![cfg(all(target_arch = "x86_64", not(target_env = "sgx")))]

use crate::asm::Aes;
use std::arch::is_x86_feature_detected;
use std::vec::Vec;

#[test]
fn aes_detect_matches_std() {
    let std_says = is_x86_feature_detected!("aes")
        && is_x86_feature_detected!("pclmulqdq")
        && is_x86_feature_detected!("sse4.1")
        && is_x86_feature_detected!("ssse3")
        && is_x86_feature_detected!("sse3")
        && is_x86_feature_detected!("sse2");
    assert_eq!(Aes::detect().is_some(), std_says);
}

/// The tier the proof records is the widest that std's detection, which checks `XCR0` as this
/// crate does, says the CPU and the operating system allow, and that the build has
/// (`cfg(bouncycastle_asm_wide)`, Rust 1.89 and later). A detector that fell back to a narrower
/// tier would pass every kernel test, since each tier computes the same results; this is the test
/// that would fail.
#[test]
fn the_detected_tier_matches_std() {
    let Some(cx) = Aes::detect() else { return };
    let vaes = is_x86_feature_detected!("sse4.2")
        && is_x86_feature_detected!("avx")
        && is_x86_feature_detected!("avx2")
        && is_x86_feature_detected!("vaes");
    let avx512 = vaes
        && is_x86_feature_detected!("fma")
        && is_x86_feature_detected!("f16c")
        && is_x86_feature_detected!("vpclmulqdq")
        && is_x86_feature_detected!("avx512f")
        && is_x86_feature_detected!("avx512bw")
        && is_x86_feature_detected!("avx512vl");
    let want = if cfg!(not(bouncycastle_asm_wide)) {
        "sse"
    } else if avx512 {
        "avx512"
    } else if vaes {
        "vaes"
    } else {
        "sse"
    };
    std::println!("detected tier: {} (std: vaes={vaes}, avx512={avx512})", cx.tier_name());
    assert_eq!(cx.tier_name(), want);
}

#[test]
fn a_thousand_calls_agree() {
    let first = Aes::detect().is_some();
    for _ in 0..1000 {
        assert_eq!(Aes::detect().is_some(), first);
    }
}

#[test]
fn eight_threads_agree() {
    let answers: Vec<bool> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8).map(|_| s.spawn(|| Aes::detect().is_some())).collect();
        handles.into_iter().map(|h| h.join().expect("a detecting thread")).collect()
    });
    assert!(answers.iter().all(|&a| a == answers[0]), "{answers:?}");
    assert_eq!(answers[0], Aes::detect().is_some());
}
