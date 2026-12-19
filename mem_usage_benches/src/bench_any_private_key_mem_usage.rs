//! The purpose of this binary is to perform a single run of `pkix`'s `AnyPrivateKey` so that
//! its peak memory usage can be measured with:
//!
//! ```text
//! valgrind --tool=massif --heap=no --stacks=yes -- target/release/bench_any_private_key_mem_usage > /dev/null
//!
//! ms_print massif.out.*
//! ```
//!
//! Make sure you build in release mode!
//!
//! Note: print!() forces the compiler not to optimize away the actual code. The name of the bench
//! goes to stderr so that the junk on stdout can be piped to /dev/null.
//!
//! Main is at the bottom, controls which bench is actually run.
//!
//! The keys are the `PrivateKeyInfo` files of `pkix`'s tests, in static storage, so no key
//! generation runs. A load row is the constructor called from a frame that holds its result:
//! by value that frame holds the key, boxed it holds a pointer, and neither the heap nor the
//! static place of the `_out` rows is counted.
//! A sign row is one signature through `PrivateKeyHandle::sign_out` with the key in a `Box`,
//! the signature buffer (`SIG_BUF_LEN` bytes) in the bench's frame and an RNG that only
//! copies its seed out. Loading some keys takes more stack than signing with them, and
//! massif reports one peak for the run, so the signature is made below `PAD_LEN` bytes of
//! unused stack, deeper than any load reaches: a sign row's figure is its peak less that of
//! `bench_sign_floor`, the same with nothing signed.

#![allow(dead_code)]
#![allow(unused_imports)]

use bouncycastle::core::hazmat::FixedSeedRNG;
use bouncycastle::digest::sha2::SHA256;
use bouncycastle::modexp::rsa::{RSA2048, RSA4096, RSASSA_PKCS1_v1_5};
use bouncycastle_pkix::operator::{AnyPrivateKey, PKIXSignatureAlgorithm, PrivateKeyHandle};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::x509::AlgorithmIdentifier;
use std::hint::black_box;

static P256: &[u8] = include_bytes!("../../pkix/tests/pkcs8_data/ec-p256.der");
static ED25519: &[u8] = include_bytes!("../../pkix/tests/eddsa_data/ed25519.der");
static MLDSA65: &[u8] = include_bytes!("../../pkix/tests/pkcs8_data/ml-dsa-65-both.der");
static RSA2048_KEY: &[u8] = include_bytes!("../../pkix/tests/pkcs8_data/rsa-2048.der");
static RSA4096_KEY: &[u8] = include_bytes!("../../pkix/tests/pkcs8_data/rsa-4096.der");

const MSG: &[u8] = b"peak stack usage of one signature by a key whose type was read at run time";

/// What the RNG hands out, over and over.
const SEED: [u8; 32] = [0x5A; 32];

/// Room for an ML-DSA-65 signature, the longest signed here.
const SIG_BUF_LEN: usize = 3400;

/// Unused stack above a signature, more than loading any key takes.
const PAD_LEN: usize = 512 * 1024;

/// Runs the operation under test in its own frame. See `bench_ed25519_mem_usage`.
#[inline(never)]
fn measure(f: impl FnOnce()) {
    f()
}

/// [`measure`] below [`PAD_LEN`] bytes of stack. Never inlined, so that the padding is not in
/// the frame the key was loaded from.
#[inline(never)]
fn measure_below_padding(f: impl FnOnce()) {
    let padding = [0u8; PAD_LEN];
    black_box(&padding);
    measure(f);
    black_box(&padding);
}

/// This exists so I can use /usr/bin/time to measure the base memory footprint of the harness.
fn bench_do_nothing() {
    eprintln!("DoNothing");

    print!("{}", 1 + 1);
}

/// This prints the in-memory size of the key.
fn print_struct_sizes() {
    println!("size_of<AnyPrivateKey>: {} bytes", core::mem::size_of::<AnyPrivateKey>());
}

/// The by-value constructor, its result held in the measured frame.
fn load(name: &str, der: &'static [u8]) {
    eprintln!("AnyPrivateKey/{name}/from_private_key_info");

    let info = PrivateKeyInfo::from_der(der).unwrap();
    measure(|| {
        let key = AnyPrivateKey::from_private_key_info(&info).unwrap();
        print!("{}", black_box(&key).max_signature_len());
    });
}

/// The boxed constructor: the measured frame holds a pointer.
fn load_boxed(name: &str, der: &'static [u8]) {
    eprintln!("AnyPrivateKey/{name}/from_private_key_info_boxed");

    let info = PrivateKeyInfo::from_der(der).unwrap();
    measure(|| {
        let key = AnyPrivateKey::from_private_key_info_boxed(&info).unwrap();
        print!("{}", black_box(&*key).max_signature_len());
    });
}

/// The constructor into a place the caller holds, here static storage, so that the place is
/// not counted: on the stack it is `size_of::<AnyPrivateKey>()` more, wherever it is put.
fn load_out(name: &str, der: &'static [u8]) {
    static PLACE: std::sync::Mutex<Option<AnyPrivateKey>> = std::sync::Mutex::new(None);
    eprintln!("AnyPrivateKey/{name}/from_private_key_info_out");

    let info = PrivateKeyInfo::from_der(der).unwrap();
    let mut place = PLACE.lock().unwrap();
    measure(|| {
        let key = AnyPrivateKey::from_private_key_info_out(&info, &mut place).unwrap();
        print!("{}", black_box(&*key).max_signature_len());
    });
}

/// The key in a `Box`. `#[inline(never)]` so that what loading used is popped before the
/// operation runs.
#[inline(never)]
fn boxed(der: &[u8]) -> Box<AnyPrivateKey> {
    let info = PrivateKeyInfo::from_der(der).unwrap();
    AnyPrivateKey::from_private_key_info_boxed(&info).unwrap()
}

/// One signature through the handle, under `algorithm` or the key's default.
fn sign(name: &str, der: &[u8], algorithm: Option<AlgorithmIdentifier<'static>>) {
    eprintln!("AnyPrivateKey/{name}/sign_out");

    let key = boxed(der);
    let handle: &dyn PrivateKeyHandle = &*key;
    let algorithm = algorithm.unwrap_or_else(|| handle.signature_algorithm().unwrap());
    let mut signature = [0u8; SIG_BUF_LEN];
    measure_below_padding(|| {
        let len =
            handle.sign_out(MSG, &algorithm, &mut FixedSeedRNG::new(SEED), &mut signature).unwrap();
        print!("{:x?}", &signature[..len]);
    });
}

/// What a sign row's peak is less: a key loaded, and nothing signed below the padding.
fn bench_sign_floor() {
    eprintln!("AnyPrivateKey/sign_out floor");

    let key = boxed(P256);
    let handle: &dyn PrivateKeyHandle = &*key;
    let signature = [0u8; SIG_BUF_LEN];
    measure_below_padding(|| {
        print!("{}{:x?}", handle.max_signature_len(), &signature[..1]);
    });
}

fn bench_p256_load() {
    load("P-256", P256)
}

fn bench_ed25519_load() {
    load("Ed25519", ED25519)
}

fn bench_mldsa65_load() {
    load("ML-DSA-65", MLDSA65)
}

fn bench_rsa2048_load() {
    load("RSA-2048", RSA2048_KEY)
}

fn bench_rsa4096_load() {
    load("RSA-4096", RSA4096_KEY)
}

fn bench_p256_load_boxed() {
    load_boxed("P-256", P256)
}

fn bench_ed25519_load_boxed() {
    load_boxed("Ed25519", ED25519)
}

fn bench_mldsa65_load_boxed() {
    load_boxed("ML-DSA-65", MLDSA65)
}

fn bench_rsa2048_load_boxed() {
    load_boxed("RSA-2048", RSA2048_KEY)
}

fn bench_rsa4096_load_boxed() {
    load_boxed("RSA-4096", RSA4096_KEY)
}

fn bench_p256_load_out() {
    load_out("P-256", P256)
}

fn bench_ed25519_load_out() {
    load_out("Ed25519", ED25519)
}

fn bench_mldsa65_load_out() {
    load_out("ML-DSA-65", MLDSA65)
}

fn bench_rsa2048_load_out() {
    load_out("RSA-2048", RSA2048_KEY)
}

fn bench_rsa4096_load_out() {
    load_out("RSA-4096", RSA4096_KEY)
}

/// ECDSA with SHA-256.
fn bench_p256_sign() {
    sign("P-256", P256, None)
}

fn bench_ed25519_sign() {
    sign("Ed25519", ED25519, None)
}

fn bench_mldsa65_sign() {
    sign("ML-DSA-65", MLDSA65, None)
}

/// RSASSA-PSS with SHA-256, the key's default.
fn bench_rsa2048_sign_pss() {
    sign("RSA-2048/PSS", RSA2048_KEY, None)
}

fn bench_rsa4096_sign_pss() {
    sign("RSA-4096/PSS", RSA4096_KEY, None)
}

/// RSASSA-PKCS1-v1_5 with SHA-256.
fn bench_rsa2048_sign_pkcs1() {
    let algorithm =
        <RSASSA_PKCS1_v1_5<RSA2048, SHA256> as PKIXSignatureAlgorithm<256>>::algorithm_identifier();
    sign("RSA-2048/PKCS1", RSA2048_KEY, Some(algorithm))
}

fn bench_rsa4096_sign_pkcs1() {
    let algorithm =
        <RSASSA_PKCS1_v1_5<RSA4096, SHA256> as PKIXSignatureAlgorithm<512>>::algorithm_identifier();
    sign("RSA-4096/PKCS1", RSA4096_KEY, Some(algorithm))
}

fn main() {
    print_struct_sizes()
    // bench_do_nothing()
    // bench_p256_load()
    // bench_ed25519_load()
    // bench_mldsa65_load()
    // bench_rsa2048_load()
    // bench_rsa4096_load()
    // bench_p256_load_boxed()
    // bench_ed25519_load_boxed()
    // bench_mldsa65_load_boxed()
    // bench_rsa2048_load_boxed()
    // bench_rsa4096_load_boxed()
    // bench_p256_load_out()
    // bench_ed25519_load_out()
    // bench_mldsa65_load_out()
    // bench_rsa2048_load_out()
    // bench_rsa4096_load_out()
    // bench_sign_floor()
    // bench_p256_sign()
    // bench_ed25519_sign()
    // bench_mldsa65_sign()
    // bench_rsa2048_sign_pss()
    // bench_rsa4096_sign_pss()
    // bench_rsa2048_sign_pkcs1()
    // bench_rsa4096_sign_pkcs1()
}
