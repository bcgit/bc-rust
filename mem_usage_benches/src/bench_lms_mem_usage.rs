//! The purpose of this binary is to perform a single run of the primitive under test so that
//! the stack it uses can be measured with valgrind massif, as [`mem_usage_benches::measure`]
//! describes: a figure is the peak of a run less the peak of a run with the argument `baseline`.
//! Make sure you build in release mode!
//!
//! ```text
//! cargo build --release -p mem_usage_benches --bin bench_lms_mem_usage
//! valgrind --tool=massif --heap=no --stacks=yes --peak-inaccuracy=0.0 -- target/release/bench_lms_mem_usage <bench>
//! valgrind --tool=massif --heap=no --stacks=yes --peak-inaccuracy=0.0 -- target/release/bench_lms_mem_usage <bench> baseline
//! ```
//!
//! The library makes no LMS signature, so what is verified is a signature of the right shape
//! and no meaning, built outside the measured call: verification runs every step it runs for a
//! good one and fails at the comparison with the root, which each bench asserts. At two
//! levels of HSS it is the signed public key that fails so, where a verifier is made: that
//! verification, under the caller's frames, is what `hss2` and `hss2-streaming` measure, and
//! the message's own is never begun.
//!
//! The bench is the first argument: `sizes`, `nothing`, or an operation (`lms`, `hss`,
//! `hss-streaming`, `hss2`, `hss2-streaming`) followed by a hash function (`sha256`,
//! `sha256-192`, `shake256`, `shake256-192`). The key and the signature a bench verifies are
//! the caller's, and not in the figure.

#![allow(dead_code)]

use bouncycastle::core::errors::SignatureError;
use bouncycastle::core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
use bouncycastle::core::traits::SignatureFirstVerifier;
use bouncycastle::pqc::lms::{
    HSS_MAX_PK_LEN, HSSPublicKey, HSSVerifier, LMOTSParameters, LMS_MAX_PK_LEN, LMS_MAX_SIG_LEN,
    LMSParameters, LMSPublicKey, LMSVerifier,
};
use mem_usage_benches::measure::measure;

const MSG: &[u8] = b"The quick brown fox jumped over the lazy dog";

const FAILED: Result<(), SignatureError> = Err(SignatureError::SignatureVerificationFailed);

/// This exists so I can use /usr/bin/time to measure the base memory footprint of the harness.
fn bench_do_nothing() {
    eprintln!("DoNothing");

    print!("{}", 1 + 1);
}

/// This prints the in-memory size of the keys and the streaming verifiers.
fn print_struct_sizes() {
    println!(
        "LMSPublicKey {}, HSSPublicKey {}, LMSVerifier {}, HSSVerifier {}",
        size_of::<LMSPublicKey>(),
        size_of::<HSSPublicKey>(),
        size_of::<LMSVerifier>(),
        size_of::<HSSVerifier>()
    );
}

/// An encoded LMS public key of the two parameter sets, and a signature of its length with
/// their typecodes: leaf 5, and bytes that count up for I, the root, C, y and the path. Not
/// inlined, so that its frames are gone before the measured call.
#[inline(never)]
fn key_and_signature(
    lms_type: u32,
    lmots_type: u32,
    pk: &mut [u8; LMS_MAX_PK_LEN],
    sig: &mut [u8; LMS_MAX_SIG_LEN],
) -> (usize, usize) {
    let lms = LMSParameters::from_typecode(lms_type).unwrap();
    let lmots = LMOTSParameters::from_typecode(lmots_type).unwrap();
    for (i, byte) in pk.iter_mut().enumerate() {
        *byte = i as u8;
    }
    pk[..4].copy_from_slice(&lms_type.to_be_bytes());
    pk[4..8].copy_from_slice(&lmots_type.to_be_bytes());
    let pk_len = lms.pk_len();
    let sig_len = LMSPublicKey::from_bytes(&pk[..pk_len]).unwrap().sig_len();

    for (i, byte) in sig.iter_mut().enumerate() {
        *byte = (i * 7) as u8;
    }
    sig[..4].copy_from_slice(&5u32.to_be_bytes());
    sig[4..8].copy_from_slice(&lmots_type.to_be_bytes());
    let lms_type_at = 4 + lmots.sig_len();
    sig[lms_type_at..lms_type_at + 4].copy_from_slice(&lms_type.to_be_bytes());
    (pk_len, sig_len)
}

/// The tallest tree of a hash function over its narrowest Winternitz width, w of 1, which has
/// the most chains: the deepest verification of that function.
fn typecodes(hash: &str) -> (u32, u32) {
    match hash {
        "sha256" => (0x09, 0x01),
        "sha256-192" => (0x0E, 0x05),
        "shake256" => (0x13, 0x09),
        "shake256-192" => (0x18, 0x0D),
        other => panic!("unknown hash function: {other}"),
    }
}

/// Verification of an LMS signature.
fn bench_lms_verify(hash: &str) {
    eprintln!("LMS/{hash}/Verify");

    let (lms_type, lmots_type) = typecodes(hash);
    let (mut pk, mut sig) = ([0u8; LMS_MAX_PK_LEN], [0u8; LMS_MAX_SIG_LEN]);
    let (pk_len, sig_len) = key_and_signature(lms_type, lmots_type, &mut pk, &mut sig);
    let pk = LMSPublicKey::from_bytes(&pk[..pk_len]).unwrap();
    measure(|| {
        assert_eq!(pk.verify(MSG, (), &sig[..sig_len]), FAILED);
        print!("ok");
    });
}

/// The longest HSS signature of two levels.
const HSS2_MAX_SIG_LEN: usize = 4 + 2 * LMS_MAX_SIG_LEN + LMS_MAX_PK_LEN;

/// An HSS public key of `levels` levels, one or two, and its signature, from
/// [`key_and_signature`]'s: at two, the same LMS key and signature at both levels.
#[inline(never)]
fn hss_key_and_signature(
    hash: &str,
    levels: u32,
    pk: &mut [u8; HSS_MAX_PK_LEN],
    sig: &mut [u8; HSS2_MAX_SIG_LEN],
) -> (usize, usize) {
    let (lms_type, lmots_type) = typecodes(hash);
    let (mut lms_pk, mut lms_sig) = ([0u8; LMS_MAX_PK_LEN], [0u8; LMS_MAX_SIG_LEN]);
    let (pk_len, sig_len) = key_and_signature(lms_type, lmots_type, &mut lms_pk, &mut lms_sig);
    pk[..4].copy_from_slice(&levels.to_be_bytes());
    pk[4..].copy_from_slice(&lms_pk);
    sig[..4].copy_from_slice(&(levels - 1).to_be_bytes());
    let mut len = 4;
    if levels == 2 {
        sig[len..len + sig_len].copy_from_slice(&lms_sig[..sig_len]);
        len += sig_len;
        sig[len..len + pk_len].copy_from_slice(&lms_pk[..pk_len]);
        len += pk_len;
    }
    sig[len..len + sig_len].copy_from_slice(&lms_sig[..sig_len]);
    (4 + pk_len, len + sig_len)
}

/// Verification of an HSS signature of `levels` levels.
fn bench_hss_verify(hash: &str, levels: u32) {
    eprintln!("HSS/{hash}/L={levels}/Verify");

    let (mut pk, mut sig) = ([0u8; HSS_MAX_PK_LEN], [0u8; HSS2_MAX_SIG_LEN]);
    let (pk_len, sig_len) = hss_key_and_signature(hash, levels, &mut pk, &mut sig);
    let pk = HSSPublicKey::from_bytes(&pk[..pk_len]).unwrap();
    measure(|| {
        assert_eq!(pk.verify(MSG, (), &sig[..sig_len]), FAILED);
        print!("ok");
    });
}

/// The same through the streaming verifier, which is in the figure.
fn bench_hss_verify_streaming(hash: &str) {
    eprintln!("HSS/{hash}/L=1/Verify (streaming)");

    let (mut pk, mut sig) = ([0u8; HSS_MAX_PK_LEN], [0u8; HSS2_MAX_SIG_LEN]);
    let (pk_len, sig_len) = hss_key_and_signature(hash, 1, &mut pk, &mut sig);
    let pk = HSSPublicKey::from_bytes(&pk[..pk_len]).unwrap();
    measure(|| {
        let mut verifier = pk.create_verifier_for(&sig[..sig_len], ()).unwrap();
        verifier.do_update(MSG);
        assert_eq!(verifier.do_verify_final(), FAILED);
        print!("ok");
    });
}

/// The making of a streaming verifier at two levels, where the signed public key is verified
/// and fails.
fn bench_hss2_create_verifier(hash: &str) {
    eprintln!("HSS/{hash}/L=2/Create verifier");

    let (mut pk, mut sig) = ([0u8; HSS_MAX_PK_LEN], [0u8; HSS2_MAX_SIG_LEN]);
    let (pk_len, sig_len) = hss_key_and_signature(hash, 2, &mut pk, &mut sig);
    let pk = HSSPublicKey::from_bytes(&pk[..pk_len]).unwrap();
    measure(|| {
        assert_eq!(pk.create_verifier_for(&sig[..sig_len], ()).err(), FAILED.err());
        print!("ok");
    });
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).filter(|arg| arg != "baseline").collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["sizes"] => print_struct_sizes(),
        ["nothing"] => bench_do_nothing(),
        ["lms", hash] => bench_lms_verify(hash),
        ["hss", hash] => bench_hss_verify(hash, 1),
        ["hss-streaming", hash] => bench_hss_verify_streaming(hash),
        ["hss2", hash] => bench_hss_verify(hash, 2),
        ["hss2-streaming", hash] => bench_hss2_create_verifier(hash),
        _ => panic!(
            "usage: sizes | nothing | (lms | hss | hss-streaming | hss2 | hss2-streaming) <hash function>"
        ),
    }
}
