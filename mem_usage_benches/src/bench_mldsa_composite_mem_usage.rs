//! The purpose of this binary is to perform a single run of the primitive under test so that
//! its peak memory usage can be measured with:
//!
//! ```text
//! valgrind --tool=massif --heap=no --stacks=yes -- target/release/bench_mldsa_composite_mem_usage > /dev/null
//!
//! ms_print massif.out.*
//! ```
//!
//! or, shoved all into one line:
//!
//! ```text
//! clear; clear; valgrind --tool=massif --heap=no --stacks=yes -- target/release/bench_mldsa_composite_mem_usage > /dev/null; ms_print massif.out.*; rm massif.out.*
//! ```
//!
//! Make sure you build in release mode!
//!
//! The code is using print!() to force the compiler not to optimize away the actual code.
//! It is printing important outputs for benchmarking to stderr so that the rest can be mapped to /dev/null
//! (this is because /usr/bin/time prints useful outputs to stderr as well)
//!
//! Each of the 18 Composite ML-DSA algorithms of RFC 10073 has a key generation, a sign and a
//! verify bench. Sign and verify use the algorithm's private key from RFC 10073 Appendix E,
//! decoded in a frame of its own that is popped before the operation runs, and the signature
//! buffer is the algorithm's `SIG_MAX_LEN` bytes on the stack, as a caller of
//! `sign_variable_length_out` provides. Signing streamed or over a digest the caller made runs
//! the same components and is not benched apart.
//!
//! Main is at the bottom, controls which this was actually run.

#![allow(dead_code)]
#![allow(unused_imports)]

use bouncycastle::core::base64;
use bouncycastle::core::signature_key::{OneShotVerifyingKey, VariableLengthOneShotSigningKey};
use bouncycastle::core::traits::KeyPairGenerator;
use bouncycastle::hybrid::mldsa_composite::*;
use bouncycastle::rng::DefaultRNG;

/// Runs the operation under test in its own stack frame, with the key already loaded by the
/// caller.
///
/// `#[inline(never)]` matters here too: the bench functions inline the whole operation, so
/// without this boundary the operation's frame would be allocated on entry to the bench and the
/// key-load helper's frame would stack on top of it, reporting their sum instead of their max.
/// The closure returns nothing, so no result is copied back across the boundary.
#[inline(never)]
fn measure(f: impl FnOnce()) {
    f()
}

const MSG: &[u8] = b"peak stack usage of Composite ML-DSA, held constant across the algorithms";

/// Room for the decoding of the longest of the private keys' texts below.
const SK_BUF_LEN: usize = base64::decode_out_len(SK_MLDSA65_RSA4096_PSS_SHA512.len());

/// This prints the encoded lengths and the in-memory sizes of each algorithm's keys, signer and
/// verifier, the source of the table in `bouncycastle_hybrid::mldsa_composite`'s `# Memory Usage`
/// section.
fn print_struct_sizes() {
    print_sizes::<MLDSA44_RSA2048_PSS_SHA256>();
    print_sizes::<MLDSA44_RSA2048_PKCS15_SHA256>();
    print_sizes::<MLDSA44_Ed25519_SHA512>();
    print_sizes::<MLDSA44_ECDSA_P256_SHA256>();
    print_sizes::<MLDSA65_RSA3072_PSS_SHA512>();
    print_sizes::<MLDSA65_RSA3072_PKCS15_SHA512>();
    print_sizes::<MLDSA65_RSA4096_PSS_SHA512>();
    print_sizes::<MLDSA65_RSA4096_PKCS15_SHA512>();
    print_sizes::<MLDSA65_ECDSA_P256_SHA512>();
    print_sizes::<MLDSA65_ECDSA_P384_SHA512>();
    print_sizes::<MLDSA65_ECDSA_brainpoolP256r1_SHA512>();
    print_sizes::<MLDSA65_Ed25519_SHA512>();
    print_sizes::<MLDSA87_ECDSA_P384_SHA512>();
    print_sizes::<MLDSA87_ECDSA_brainpoolP384r1_SHA512>();
    print_sizes::<MLDSA87_Ed448_SHAKE256>();
    print_sizes::<MLDSA87_RSA3072_PSS_SHA512>();
    print_sizes::<MLDSA87_RSA4096_PSS_SHA512>();
    print_sizes::<MLDSA87_ECDSA_P521_SHA512>();
}

fn print_sizes<A: CompositeMLDSA>() {
    use core::mem::size_of;

    println!("\n{}", A::ALG_NAME);
    println!("public key encoding: {} bytes", A::PK_LEN);
    println!("private key encoding: {} bytes", A::SK_LEN);
    println!("signature: at most {} bytes", A::SIG_MAX_LEN);
    println!("size_of<CompositeMLDSAPublicKey>: {} bytes", size_of::<CompositeMLDSAPublicKey<A>>());
    println!(
        "size_of<CompositeMLDSAPrivateKey>: {} bytes",
        size_of::<CompositeMLDSAPrivateKey<A>>()
    );
    println!(
        "size_of<CompositeMLDSASigner>: {} bytes",
        size_of::<CompositeMLDSASigner<'static, A>>()
    );
    println!(
        "size_of<CompositeMLDSAVerifier>: {} bytes",
        size_of::<CompositeMLDSAVerifier<'static, A>>()
    );
}

/// This exists that /usr/bin/time can be used to measure the base memory footprint of the cargo bench harness
fn bench_do_nothing() {
    eprintln!("DoNothing");

    print!("{}", 1 + 1);
}

/// Loads a private key for a sign or verify bench.
///
/// `#[inline(never)]` matters: the key's text, its decoding and the temporaries of
/// `from_bytes_out` then live in this frame, which is popped before the measured operation runs,
/// so the bench's peak is max(key load, operation) rather than their sum.
#[inline(never)]
fn load_sk<A: CompositeMLDSA>(sk_b64: &str) -> CompositeMLDSAPrivateKey<A> {
    let mut bytes = [0u8; SK_BUF_LEN];
    let len = base64::decode_out(sk_b64, &mut bytes).unwrap();
    let mut sk = CompositeMLDSAPrivateKey::<A>::zeroized();
    CompositeMLDSAPrivateKey::<A>::from_bytes_out(&bytes[..len], &mut sk).unwrap();
    sk
}

/// The public key of a private key for a verify bench, derived in a frame of its own; see
/// [`load_sk`].
#[inline(never)]
fn load_pk<A: CompositeMLDSA>(sk_b64: &str) -> CompositeMLDSAPublicKey<A> {
    load_sk::<A>(sk_b64).pub_key().unwrap()
}

/// The signature a verify bench checks, made in a frame of its own; see [`load_sk`].
#[inline(never)]
fn make_signature<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    sk_b64: &str,
    sig: &mut [u8; SIG_LEN],
) -> usize {
    let sk = load_sk::<A>(sk_b64);
    sk.sign_variable_length_out(MSG, &[], &mut DefaultRNG::default(), sig).unwrap()
}

fn keygen_bench<A: CompositeMLDSA>() {
    eprintln!("{}/KeyGen", A::ALG_NAME);

    let mut rng = DefaultRNG::default();
    // The key goes to storage the caller holds, which `generate_out` writes into.
    let mut sk = CompositeMLDSAPrivateKey::<A>::zeroized();
    measure(|| CompositeMLDSAPrivateKey::generate_out(&mut rng, &mut sk).unwrap());
    println!("{sk:?}");
}

fn sign_bench<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(sk_b64: &str) {
    eprintln!("{}/Sign", A::ALG_NAME);

    let sk = load_sk::<A>(sk_b64);
    let mut rng = DefaultRNG::default();
    measure(|| {
        let mut sig = [0u8; SIG_LEN];
        let len = sk.sign_variable_length_out(MSG, &[], &mut rng, &mut sig).unwrap();
        print!("{:x?}", &sig[..len]);
    });
}

fn verify_bench<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(sk_b64: &str) {
    eprintln!("{}/Verify", A::ALG_NAME);

    let pk = load_pk::<A>(sk_b64);
    let mut sig = [0u8; SIG_LEN];
    let len = make_signature::<A, SIG_LEN>(sk_b64, &mut sig);
    measure(|| {
        if pk.verify(MSG, &[], &sig[..len]).is_ok() {
            eprintln!("Verification succeeded!");
        } else {
            panic!("Verification failed! -- figure that out");
        }
    });
}

fn bench_mldsa44_rsa2048_pss_sha256_keygen() {
    keygen_bench::<MLDSA44_RSA2048_PSS_SHA256>();
}

fn bench_mldsa44_rsa2048_pss_sha256_sign() {
    sign_bench::<MLDSA44_RSA2048_PSS_SHA256, { MLDSA44_RSA2048_PSS_SHA256::SIG_MAX_LEN }>(
        SK_MLDSA44_RSA2048_PSS_SHA256,
    );
}

fn bench_mldsa44_rsa2048_pss_sha256_verify() {
    verify_bench::<MLDSA44_RSA2048_PSS_SHA256, { MLDSA44_RSA2048_PSS_SHA256::SIG_MAX_LEN }>(
        SK_MLDSA44_RSA2048_PSS_SHA256,
    );
}

fn bench_mldsa44_rsa2048_pkcs15_sha256_keygen() {
    keygen_bench::<MLDSA44_RSA2048_PKCS15_SHA256>();
}

fn bench_mldsa44_rsa2048_pkcs15_sha256_sign() {
    sign_bench::<MLDSA44_RSA2048_PKCS15_SHA256, { MLDSA44_RSA2048_PKCS15_SHA256::SIG_MAX_LEN }>(
        SK_MLDSA44_RSA2048_PKCS15_SHA256,
    );
}

fn bench_mldsa44_rsa2048_pkcs15_sha256_verify() {
    verify_bench::<MLDSA44_RSA2048_PKCS15_SHA256, { MLDSA44_RSA2048_PKCS15_SHA256::SIG_MAX_LEN }>(
        SK_MLDSA44_RSA2048_PKCS15_SHA256,
    );
}

fn bench_mldsa44_ed25519_sha512_keygen() {
    keygen_bench::<MLDSA44_Ed25519_SHA512>();
}

fn bench_mldsa44_ed25519_sha512_sign() {
    sign_bench::<MLDSA44_Ed25519_SHA512, { MLDSA44_Ed25519_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA44_ED25519_SHA512,
    );
}

fn bench_mldsa44_ed25519_sha512_verify() {
    verify_bench::<MLDSA44_Ed25519_SHA512, { MLDSA44_Ed25519_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA44_ED25519_SHA512,
    );
}

fn bench_mldsa44_ecdsa_p256_sha256_keygen() {
    keygen_bench::<MLDSA44_ECDSA_P256_SHA256>();
}

fn bench_mldsa44_ecdsa_p256_sha256_sign() {
    sign_bench::<MLDSA44_ECDSA_P256_SHA256, { MLDSA44_ECDSA_P256_SHA256::SIG_MAX_LEN }>(
        SK_MLDSA44_ECDSA_P256_SHA256,
    );
}

fn bench_mldsa44_ecdsa_p256_sha256_verify() {
    verify_bench::<MLDSA44_ECDSA_P256_SHA256, { MLDSA44_ECDSA_P256_SHA256::SIG_MAX_LEN }>(
        SK_MLDSA44_ECDSA_P256_SHA256,
    );
}

fn bench_mldsa65_rsa3072_pss_sha512_keygen() {
    keygen_bench::<MLDSA65_RSA3072_PSS_SHA512>();
}

fn bench_mldsa65_rsa3072_pss_sha512_sign() {
    sign_bench::<MLDSA65_RSA3072_PSS_SHA512, { MLDSA65_RSA3072_PSS_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_RSA3072_PSS_SHA512,
    );
}

fn bench_mldsa65_rsa3072_pss_sha512_verify() {
    verify_bench::<MLDSA65_RSA3072_PSS_SHA512, { MLDSA65_RSA3072_PSS_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_RSA3072_PSS_SHA512,
    );
}

fn bench_mldsa65_rsa3072_pkcs15_sha512_keygen() {
    keygen_bench::<MLDSA65_RSA3072_PKCS15_SHA512>();
}

fn bench_mldsa65_rsa3072_pkcs15_sha512_sign() {
    sign_bench::<MLDSA65_RSA3072_PKCS15_SHA512, { MLDSA65_RSA3072_PKCS15_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_RSA3072_PKCS15_SHA512,
    );
}

fn bench_mldsa65_rsa3072_pkcs15_sha512_verify() {
    verify_bench::<MLDSA65_RSA3072_PKCS15_SHA512, { MLDSA65_RSA3072_PKCS15_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_RSA3072_PKCS15_SHA512,
    );
}

fn bench_mldsa65_rsa4096_pss_sha512_keygen() {
    keygen_bench::<MLDSA65_RSA4096_PSS_SHA512>();
}

fn bench_mldsa65_rsa4096_pss_sha512_sign() {
    sign_bench::<MLDSA65_RSA4096_PSS_SHA512, { MLDSA65_RSA4096_PSS_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_RSA4096_PSS_SHA512,
    );
}

fn bench_mldsa65_rsa4096_pss_sha512_verify() {
    verify_bench::<MLDSA65_RSA4096_PSS_SHA512, { MLDSA65_RSA4096_PSS_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_RSA4096_PSS_SHA512,
    );
}

fn bench_mldsa65_rsa4096_pkcs15_sha512_keygen() {
    keygen_bench::<MLDSA65_RSA4096_PKCS15_SHA512>();
}

fn bench_mldsa65_rsa4096_pkcs15_sha512_sign() {
    sign_bench::<MLDSA65_RSA4096_PKCS15_SHA512, { MLDSA65_RSA4096_PKCS15_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_RSA4096_PKCS15_SHA512,
    );
}

fn bench_mldsa65_rsa4096_pkcs15_sha512_verify() {
    verify_bench::<MLDSA65_RSA4096_PKCS15_SHA512, { MLDSA65_RSA4096_PKCS15_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_RSA4096_PKCS15_SHA512,
    );
}

fn bench_mldsa65_ecdsa_p256_sha512_keygen() {
    keygen_bench::<MLDSA65_ECDSA_P256_SHA512>();
}

fn bench_mldsa65_ecdsa_p256_sha512_sign() {
    sign_bench::<MLDSA65_ECDSA_P256_SHA512, { MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_ECDSA_P256_SHA512,
    );
}

fn bench_mldsa65_ecdsa_p256_sha512_verify() {
    verify_bench::<MLDSA65_ECDSA_P256_SHA512, { MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_ECDSA_P256_SHA512,
    );
}

fn bench_mldsa65_ecdsa_p384_sha512_keygen() {
    keygen_bench::<MLDSA65_ECDSA_P384_SHA512>();
}

fn bench_mldsa65_ecdsa_p384_sha512_sign() {
    sign_bench::<MLDSA65_ECDSA_P384_SHA512, { MLDSA65_ECDSA_P384_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_ECDSA_P384_SHA512,
    );
}

fn bench_mldsa65_ecdsa_p384_sha512_verify() {
    verify_bench::<MLDSA65_ECDSA_P384_SHA512, { MLDSA65_ECDSA_P384_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_ECDSA_P384_SHA512,
    );
}

fn bench_mldsa65_ecdsa_brainpoolp256r1_sha512_keygen() {
    keygen_bench::<MLDSA65_ECDSA_brainpoolP256r1_SHA512>();
}

fn bench_mldsa65_ecdsa_brainpoolp256r1_sha512_sign() {
    sign_bench::<
        MLDSA65_ECDSA_brainpoolP256r1_SHA512,
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SIG_MAX_LEN },
    >(SK_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512);
}

fn bench_mldsa65_ecdsa_brainpoolp256r1_sha512_verify() {
    verify_bench::<
        MLDSA65_ECDSA_brainpoolP256r1_SHA512,
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SIG_MAX_LEN },
    >(SK_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512);
}

fn bench_mldsa65_ed25519_sha512_keygen() {
    keygen_bench::<MLDSA65_Ed25519_SHA512>();
}

fn bench_mldsa65_ed25519_sha512_sign() {
    sign_bench::<MLDSA65_Ed25519_SHA512, { MLDSA65_Ed25519_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_ED25519_SHA512,
    );
}

fn bench_mldsa65_ed25519_sha512_verify() {
    verify_bench::<MLDSA65_Ed25519_SHA512, { MLDSA65_Ed25519_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA65_ED25519_SHA512,
    );
}

fn bench_mldsa87_ecdsa_p384_sha512_keygen() {
    keygen_bench::<MLDSA87_ECDSA_P384_SHA512>();
}

fn bench_mldsa87_ecdsa_p384_sha512_sign() {
    sign_bench::<MLDSA87_ECDSA_P384_SHA512, { MLDSA87_ECDSA_P384_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA87_ECDSA_P384_SHA512,
    );
}

fn bench_mldsa87_ecdsa_p384_sha512_verify() {
    verify_bench::<MLDSA87_ECDSA_P384_SHA512, { MLDSA87_ECDSA_P384_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA87_ECDSA_P384_SHA512,
    );
}

fn bench_mldsa87_ecdsa_brainpoolp384r1_sha512_keygen() {
    keygen_bench::<MLDSA87_ECDSA_brainpoolP384r1_SHA512>();
}

fn bench_mldsa87_ecdsa_brainpoolp384r1_sha512_sign() {
    sign_bench::<
        MLDSA87_ECDSA_brainpoolP384r1_SHA512,
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SIG_MAX_LEN },
    >(SK_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512);
}

fn bench_mldsa87_ecdsa_brainpoolp384r1_sha512_verify() {
    verify_bench::<
        MLDSA87_ECDSA_brainpoolP384r1_SHA512,
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SIG_MAX_LEN },
    >(SK_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512);
}

fn bench_mldsa87_ed448_shake256_keygen() {
    keygen_bench::<MLDSA87_Ed448_SHAKE256>();
}

fn bench_mldsa87_ed448_shake256_sign() {
    sign_bench::<MLDSA87_Ed448_SHAKE256, { MLDSA87_Ed448_SHAKE256::SIG_MAX_LEN }>(
        SK_MLDSA87_ED448_SHAKE256,
    );
}

fn bench_mldsa87_ed448_shake256_verify() {
    verify_bench::<MLDSA87_Ed448_SHAKE256, { MLDSA87_Ed448_SHAKE256::SIG_MAX_LEN }>(
        SK_MLDSA87_ED448_SHAKE256,
    );
}

fn bench_mldsa87_rsa3072_pss_sha512_keygen() {
    keygen_bench::<MLDSA87_RSA3072_PSS_SHA512>();
}

fn bench_mldsa87_rsa3072_pss_sha512_sign() {
    sign_bench::<MLDSA87_RSA3072_PSS_SHA512, { MLDSA87_RSA3072_PSS_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA87_RSA3072_PSS_SHA512,
    );
}

fn bench_mldsa87_rsa3072_pss_sha512_verify() {
    verify_bench::<MLDSA87_RSA3072_PSS_SHA512, { MLDSA87_RSA3072_PSS_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA87_RSA3072_PSS_SHA512,
    );
}

fn bench_mldsa87_rsa4096_pss_sha512_keygen() {
    keygen_bench::<MLDSA87_RSA4096_PSS_SHA512>();
}

fn bench_mldsa87_rsa4096_pss_sha512_sign() {
    sign_bench::<MLDSA87_RSA4096_PSS_SHA512, { MLDSA87_RSA4096_PSS_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA87_RSA4096_PSS_SHA512,
    );
}

fn bench_mldsa87_rsa4096_pss_sha512_verify() {
    verify_bench::<MLDSA87_RSA4096_PSS_SHA512, { MLDSA87_RSA4096_PSS_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA87_RSA4096_PSS_SHA512,
    );
}

fn bench_mldsa87_ecdsa_p521_sha512_keygen() {
    keygen_bench::<MLDSA87_ECDSA_P521_SHA512>();
}

fn bench_mldsa87_ecdsa_p521_sha512_sign() {
    sign_bench::<MLDSA87_ECDSA_P521_SHA512, { MLDSA87_ECDSA_P521_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA87_ECDSA_P521_SHA512,
    );
}

fn bench_mldsa87_ecdsa_p521_sha512_verify() {
    verify_bench::<MLDSA87_ECDSA_P521_SHA512, { MLDSA87_ECDSA_P521_SHA512::SIG_MAX_LEN }>(
        SK_MLDSA87_ECDSA_P521_SHA512,
    );
}

// The private keys of RFC 10073 Appendix E in the keys' own encodings, base64: the seed, then
// an RSA key's `p || q || dP || dQ || qInv || e` or an ECDSA key's scalar, read out of the
// RFC's serializations; EdDSA keys are the same in both.

const SK_MLDSA44_RSA2048_PSS_SHA256: &str = concat!(
    "NPkBm9FU2TX1CaijKEhnsJ9yRbP+Ov+1E+fjPqvkix3yB3Qpnf0nbj4atEUx3yihn7peoOE5HCSoxvH+a4t5r8xo",
    "kmqpqMBMP4L7b8EoN4FuXGaR2EhEBsvHp6m0LzygeGiO4dyx+cay+Eq8WVbZUsylUMfzu0cPmjAEf40rdckHElNO",
    "I8VeSw4qqzDl+JIn34wG7RM4tez/It/0bFnKj+CaSwawoveCoB0wRgFkipoATDEUiI01BKlV83Yw5mvIegr0W94N",
    "/TyhPyXg1xcZcOTHwKg1AgHvcWCZYOPcMkrKmMznlbSE1KlHCNywUnwLL91XaGxlhsBJXuvh9RKgyOKEVullWYcq",
    "mNnF8Zfxr3yl9JDK7SSOkOQj7upUkY55efCNcyZZVJNzkMrAjgbsFro+EM0njDmEstBBPjj69Z0/9HPIb6BI+mGJ",
    "YZsFi3ijqnG9b7+zcSqnYvkzREgEWKkxrMNZCQZaOPNl3A1691WDK8tOYps5iz/Y73tAKeRXG0v9UsIs/3v7MD4+",
    "Da+2G4bCqv6pD4qBVG5CvYgVmTvGOkb3O5RJYIdR25Ydio/tRU/5jUbLYbyge1RpvtTO0dwsqOgfvjb/eMzT8HHF",
    "WFXUBRxbGJWSAbMN77Ccym20psRfLBFrhkRutlvy8seJ5RG0h32JFb3tHZRiGUYDz9YcXXKbgTCX5BeNNG96i/s2",
    "xv1ngUH1HsJwJ+qn9EWW+WtFoRE2yIw8q3FprXxykCPSnjt/n5na2cLOBQoEA1EUfETcc5w31BOCaRT9BcqjHvI5",
    "SWD4HeajKFszFcbi295p2FdYJpTXLVurYPRFzZ1oklMjSpIhsc+mBAIgV0zzlN0nlu2ftgLbIRKEa1gPg7y3okif",
    "isYv2PTiLvg7a89bAAAAAAABAAE=",
);

const SK_MLDSA44_RSA2048_PKCS15_SHA256: &str = concat!(
    "eFObttIdBg+c1tQAupqdt60bgeNRlZHihfeiQnmPgjT68bB2Am0OIdWW+qpogL2q6OInhGm2SkhEWs5LqW8/0LFv",
    "W5EI6i5d17r0UMrZWF96BkM55J2hiaAjEbwg2fERXUDpfQRmDdvqkpsAmjevwceyOze29qPYsciHSBCsghcNlaw3",
    "CfIKpfXCyj6DmSlEsQUdt4M7uzrxi0/hsJrjsdewPnAZ/Ah0oTzShaImVJUW2fASfrn+tlY7wfRYu12+NEcrcGUg",
    "rsnPxGsKm/H65YQnxyBCVBPxRDnzeZZJ4VNSMtyziUvccyXvxaRXoTj7kjpc5BAdfRr6hQufytBq/Yud6vswtiTA",
    "i9THiLsAWAnLxM+L8BjIV83uLxUOmWzDz7DzLGiLm/Oy1Hd4TG+pCugeLTixSXcnYrOJJCQCeF2gTRsK6cbwQykG",
    "iajIiqRSuSqvvx2QvR6r0/qcqs/WblmxHM4kstZrmjRmZ1Q8HJIUVlYeoaZ2KyXRYu3pJu2waMTkuNTZZ6i9w88h",
    "eEduWXTtWBAHZItsmHeF0LQbLbG9OmG9Bf8JCBHBg8078jb4yiCQMBnAYkhkJW9HSWWwm8PPwLuN7XuLkN15L8ib",
    "JoygQinAEpEjIePCl+pPQSgPaqk22ciVpqXbXZ3fTgYjMQscawynWse8mJeLGDjeW09wYy6aDCVw3wCOwDQkI+wZ",
    "RA26LMKLa5ElGVdzOOi/83vgzZ099bE/8pi7JNyLQ80ETXfpwf+E/FaOUKMR/pUmTGlYWS1O2NzdD0CFjRTjWdkE",
    "beKgVD2fOZjT3LzW15OuDFwh7hv1zVQegjWCR52EFgG55MxYY4igXUMCFh2ljrCLzXHnvRBZ9JModSESDxQFv93N",
    "d6XumhWXz9Rm3i86AAAAAAABAAE=",
);

const SK_MLDSA44_ED25519_SHA512: &str =
    "AdjfWRUtikTjmiXmd17xigBEsg5YwsQ0asN8J9FSF2xb6mwkVGF7+0hHnrixO3EamBFrc/fsrDD68d2bT6F9aA==";

const SK_MLDSA44_ECDSA_P256_SHA256: &str =
    "xzZ5w/4wfHqh6i+9R+QBQ0AFstNaWic0z2QeoqnL3sW5TnYJpxdquvvUo0+rrkKwkeRNnkbmf8pWbCoYimPGXw==";

const SK_MLDSA65_RSA3072_PSS_SHA512: &str = concat!(
    "AcTWT0vAo5VtHTBmm4VVjVwZfJGR1Q3PwR5VIkkuAnHgGesuM16zh28tb/9ozeZpjoYhy4HmeOjYse+ExyqPPE8r",
    "Ar/S9Hmd/J2yUoBWGANeHk/YjKOwLDFXMcSizm8njYncAfq0yPAv3M+qyAh2MKPdvA0fCywJ/2R0ZfBXIPszVCY0",
    "VFTp4vBZqg9rRJSmabQEFtlzx1eQfIp1Lh/sfoocenBEi9uUBdZT9b4u9GlhCEaEFHerWBqrd4b+RObADQdKC3nu",
    "Es41scRZmu03FGEupwxnBwMWqQ6I+lZ2ncnRDrvnovus3EsG82WJpSJum6mc/rEu0OtEoipc18yyitGUiH22z87O",
    "pMYFM7DObJmanGN7W22W/W0pQ2yyRJTK0evo6xDChk4QRtVXTnYm/TgzdZ1NR6ODDZTnwuBcGYEEHMWMYCpXcFiH",
    "/xEbtca67V7Rue/jkT7J2XNPNepVbgC/WPSm58bO4Vm7vHU8jk0ZlTxppwYyf6IKBC1YXVq7CHA0ayGrgRHQzjwn",
    "ostSPbSeIgo9Qfx2kHTw6K26UuMKSuZ0TsOwty2yBozSgXJtsrASaUhkD3WSTknT7VnVDk4MianJxJS5XtrXT9a5",
    "HY06C2Zbacoy0zTI7m47lAOi62tDgYvENd5iNGANVfadhwpfqr1niZnSM7qnZe8t8UPYTasbiCwGOfgUBi2DHbk+",
    "E2jDL1F5cdRhvHaXfzDUKdOqDy2M2GeTWtlHLeg4O92DKWAjvNTqN7ex3GGE2CFI/NAy5GgLOS3jZXDBNM5kUzlL",
    "bTyylq3bopQaUnUaKZFf+Mmebx3mn0L6L+afJ+YErQVSg0HH4jT/TwrvkEnydPP9oiNEN2YTS2V0oeQ6/3QMnFq3",
    "GKPYuwLP/Jn7xKwh5/jK9o69Hnbb1gi+idCH2ZthVE8gWRDhauy+8KGa5kJqJuMxrDwD5BlgZWHvPKW8zpfG4/sS",
    "l20hsOfUp0WqblN9hFLcBG8qLh3Jp5ySbilK403WmsynhhxXSM+gT0sFrbwE9GGCoEATgXnwIDYCzT0Lk0jsEkza",
    "CTsGFWsbrE1Puz8E79MpPr2NT8e49EbXitrabn3HNegMvmG+G8z2XM1vQExIyOQ/eFdI78aJ0O10kuG/0U+py/Gy",
    "pmjPAUrGQIf+x9x/WgGZliRyfwclWrCwy2CYexRz3UWBTpK62w0oAI5Z5zkGMFLPFoEvfePP+LwbpWHYM3TBgUDP",
    "iSMuoPQBy8xQL/0nu5F22VSL6hUpFdnIVRD83K1KEDfjUzi4yXOn+/VZomAg0n0guHuWsqImbbdRkW3C3UxSz0P4",
    "pXwAAAAAAAEAAQ==",
);

const SK_MLDSA65_RSA3072_PKCS15_SHA512: &str = concat!(
    "tl5boR63qVroiNFG4igrv+L2HBwHE+NlJFLlgQbUF2O+83tl79dQjQUhMnvYehp856KtNrXoYX9GH26+/DouU7IU",
    "rDwHXHZupBHEQRMerDG4rQ3niPsy5oxtPZqpmsy6z0FdUjcYVuCQbIS7+EwWKlkVu+2BwHFkxrS+g2TqB544deZB",
    "+I6wUlba9r9ptGWcmiKEusCoZW0JTB595kRihxG+OiKoIRw3joYO0CBNPWjY5qlOUQZa/gGXsW6dDSu7MCliIwwg",
    "WOtADicH4Y1DwIwwto9KjvP/xNcDp61v9mW+rDqhnzSuGzgXNlMdURczVrEiJ57g7RDiKZJuTRanZEtiMGNBWjxa",
    "e1gJiQ9IZFWPvw5SimUyzQUXb3tucBPnLBa8wWKr70KmDLsvEawzIQkfoS2Me2asX2nfC7rjWYwxmpkqmzYJDTZU",
    "C2jzJLpcXP4gCydrd3vMEK9W+3C+745aWpIXUTDTFBGTZk/XcWvQ91fTqWhfULw/CH8sMLfNrYOlfUh+mPbURfcf",
    "CUBmzYh93vGg7CytTmpPcdlZPcW584hOu6LVeY7uRihepoHW8wfzYF0DYLa9xexmJmBOLwkzooqOrJdUpYf7s1d4",
    "Pj3pVvU8baQabHOCCkTsN6h5n01LIL4wgKINYvBb0K/fwfug87KV8Z87gVoQUQpb8XE+EGpcAj6KLJUShMngmWF+",
    "gIdu9CKbmrH1JOBowG4F+PzpX9nSGvRMkgmwsTNTpKLO3skvUC49PDC21X4fiOz2TC9wtyqe8Zied2nA/gBAY2ji",
    "I1YlSFMK11h/4bE/YBVXeUgEsbdHULFw5LlIr9UG9nSZCLg41El0mEHXXIJSFQ8IYs6GQtGBaSjAZyKdwXoHUk1N",
    "zLQUlD4LvFdSGRToby+XNNkBq+hVqW2OcHshkbxPyG/PDSXTWoqFiyoX9xL8BsLR6xblHCyabgmd0nG0wezL4pIZ",
    "GV2wBs+KBhx5XAlgpkBzdgoCLCjMCJoEasJdwbuHHScG41EZUdqV+Vu5firxFwLVIXPLerWehW4IO66soEUV4IO2",
    "lkzrWX2vFUmRIqiBKOz+ZrA2PJRfibF1rYLoMrOmHrWB1iaLYMBrCXY19Eh/3m3v/54V4XIaiwHGyYI/LAT2VNeF",
    "pu37DHdHadNap222obrvjc4RfyEOY4GpJ7uEaXJarsBWXLtmDVL/lJ84OW+fGD3AxCEah8NIP6DhZSfI1hrTWGEi",
    "ak6EkmoDYnvvSsftg9itYMKtqHUMCgzit3FGcS9z32Dj3UW+O5dzPo762pS+hikc2AU704nhq9s3sEWvWeJ8B6ed",
    "m2AAAAAAAAEAAQ==",
);

const SK_MLDSA65_RSA4096_PSS_SHA512: &str = concat!(
    "xHlakAlFaKe5fPk9bSwPIpJI7eSVnvzitdQcfD+dK+z2Hc/3IQ8+b2sRdogJYJW/AAehpuqtOgw8SMnD/mBsZH4F",
    "2XzXgrk5VITU0ZJ1ux8EmkCTrXOycv6e8UOY8x/gD4KQWKHtQU6Avm/fyD0e+HQ62SgqpKuy3AiEJ+n4vK556VFR",
    "wiozwNBz8aZdvUyu1CGNQDj6k21IGod9FmiHkKV0w8Ijn6MV2pxfkeyNXhuMOuabTx40olmrgB8vxpcCv0lqs/mO",
    "fI0g3F3QCo+U3xqtCoMkdhRPcx0V8t3sqWQNVXFX6aDJ/J3mRJNMqqGGZfQTkg4SOrMCQqAHeKVfX0KhXBRfLGez",
    "EfpgJvSfwoeBvgDOVjFh+heQAz5rg4FxylJ+6B9qj981Af+54J4u4niqeaNVyO6WqTka06X9qD1aS7cQSW8KxK/v",
    "NlwbFzIMCoJi1b5LY4NmSF+cmiz1ewuoDqGZXptxVQ2YZTfRXzuuRhgAibVginFfsLvt7WPdSVDRRUn1x2wfXG45",
    "kp2r2KBcJjaRBh2wZHiC+ZzGH42ee8gdFkmEL9gkx08BTY2spBxGAT0xoCfSaspIUGjWk6kYW9EsKiCDLkiwKBSu",
    "c1A3YSruWBHJ+Ei/Wm51025zA7Wvj5MS+OpuPhGcCZd+gxPxDMk7JVoM3HIyFaCl24juImpSXRNup+oNuK/kKAf5",
    "IG0O4XTgmqV8e05w7lqYP+rNLmcbBywNqBwU9Vvc5YA/SwiR8jopsxqgZr2xpdRDW2fBQjVo5cUoOUHAXvYq+0Cs",
    "2QcK5+JLi1ef3VnCOZrNsUZ9CJ8NOxPgm2Ln6kftyRWLr6JfT99nxEgwvCst91cfnRFfKFwPi8/Rr2KnAs2YXBoi",
    "Nzn4BL5RcQmJo1gSS4fGayUJW9GxqpYS5ZdJPQbf+roZFTwp11qi9R3jXJamYCiIY4HomcvL8URVjv38i7qi2NKk",
    "RGQ38nvKJKdwQ5/k8ClrHpcVhp70tYLjFw7dnao+IWaK0dVKMtpt43fFrg+7hUP3XUed0zyAbcktEZJZ7vLrkFlk",
    "+63NKnPwFkFcdPiToQ+0cZ8qq69Iy2DHk7br4U1phkaJTJRK1hcl0+u4oA6sUDdOjMu3Pr4OiotgHheGb/DJqBmM",
    "x0ysVBFWSoxhK04IIubWpGDZGHnwmDhaxcsxIxbcDVVaUXc4PaO5Rlpr3JGZsXpfZeufabhHRXj26Ya6kcSzFTNd",
    "WFxdvP0Iufk43x2uM4sTHbKNu0mCsXz4Qfu0oZ4RuSD0xgQQ9HwyMVOKaNMpyoPdvR2/io/UMqc6zd5LPQtdCw+D",
    "MH0U2+k/pklMQO1iJe/1niptQias3iTOO+mWsATdR02kFl4kkgvThvbRey8MEC0mcgZR4CSluSCO60MIol8PPY1H",
    "HHmhh8YjHwtoOBPcumZrixU5XZPPsNF3nsWQNwD+ML2uG8MWSMQeE+YsYv1PRUzPyMbV6ju3nR/k0lJlfd/gppAh",
    "jXm+MqDV1E6aUNrPLbGcIStCZgc6fCCmjDwFZ+zkQClSHjPE6KHRgif3hNgZJFZZcNGmFSn0R+UXMEsI3tJTaWLp",
    "4VLDog2BCXuQ0KIVeNwvdr8hAzR23EmQQ58VdXBxVXkvPSCaroZWuzBbHqeJXnpJ9XD8YgmzPHdHRxPOe/9KrHHV",
    "45w2/0IZWozaKNGKU44lJgH63y83PeZ20BZW16E+dDyghOsc25QwvtUcNoAwZsmeCdhtmTnyCcyMBAAAAAAAAQAB",
);

const SK_MLDSA65_RSA4096_PKCS15_SHA512: &str = concat!(
    "/GvgYQOsPEtmOPS9dakZ3wH3Cig+xnSaTuvNo0xBsQ3dbJOSimwi/cdAhKmQzVZvZ5LQWShAcmhJskZ1cWJxObm2",
    "kbcj/NojzSefpAMaWBw/r/+x7TWzQf1roVUvZ4db9azDcFzWlwWTWpUoI0nZrYG/yGY510VlSYKi//q9qq0Wn13m",
    "74ADzfVtrs5DYj30gJEKxw5hIKRP1zgsoaxWj/Nv670LQ/Ol70gDE8ZHNgisOUVQC1vXdbmUFsksDTmbPV+PZXK8",
    "rUkWQlqKkWgW957u/qvwYHXQHPeMI7siFfixkemBu5EZaX9DY1iaCXePNLjG4shC8zQSm/SZAGcvcQqoE1LCFWhk",
    "iK93sNWcfxIScaMhtYbhaHEqqlW0eO7P0d6amA4rzCvyOPV30tpc8ct3K28iiU4UeiHsjs/ezCqTg2LLZgPaW+Hu",
    "D+1hCeO+0/2JM7g2i2RbDRAbHhHI/w5JUJInCevic+yoNa62SqGxbzsfwKBs1QodFY/O3W6DXgqX2q18wCK9Dnh0",
    "duO1wUsNImE3mk2rTK2f8cBnkh4vyxnmwiDEhH3OZvPlbgGCiHzwtQC2xiT8/wzUzrF1fkbQHmq2I0nZ1vovLVJx",
    "K7nAGpReLJzQiVO06BCtU/C+ahZh2akmzY1DykHmxjIRgWxib5n9a/C7B1QZ8q4jg5VYoweOmte0fbFkZidDQ+Wp",
    "Pue3Xv/tGjuJdrqaIVYdbToWpuxVxiKz4xbo9rcXN2rIiDqCeU3W9ccHrvZWhZXgp/jeZ2ZYij3EL3XxCCNcJCUN",
    "Hg5mhaT+VeZrj7Z8+YTFgcpP6vsc6YiLxf+eqlwh6Z0PjMn10K3OyCfM8dHaOchqjK7t++6DlLRunIwO9OP06pgi",
    "OoJ+lryfYIxM6bJX12xwMssGy5+nk4PDJ0w9P6824xkpsbFnoATaqXIWEhvI0Q4EdkJLT5Y4WBpsJRuJYLegNik8",
    "lQvA3ax1Hz3E99ZVyiWPuHQrOgjKwk6+1w/JrAP5MMJnnSyYn2WYNnm6tSn8z8Q864McXLQQvylsKKiQCVTpk3YE",
    "+VNRFmTfKP9HqujH/C7grjEtWkXs7zzGJWEwp+b3VH6RpnwN2NaQigmN2HL1B2PN9L1DGyEEK43C/tWXn9SgjUi6",
    "kUFxZ0loMAzBQuep76+JPsvCaUM/ATCCd4JEWYRQy/9amZ1e6JpbxupMduofAr3k7yV2ZBRxSZvWnbRLMTLKIJB6",
    "EeZMc5qGlPXEXUQ+qmeNqMQ0aLeWvHPGm9POnlr3Df6uBtPEp5HykSZZrqKBUzZBF+IluGztprTyLyrXeopQpUFL",
    "ZO7hc3s+xRDHKPJ5Yz/XdsmblNOYoNF1xuNXgVTLFsRx7tIx+iasofS055sNd2L1ELxXCvIHswXY63Pp45c2wx2R",
    "QGeujxZED7MhpRQp0x1oj5um2I/Em2oEmT3JqCJ8qasPjjre7fBEcUMKFoKcsPrnN2z9LzBaLI6KW89FrRk93irI",
    "8FqE8aXSNTllZU2aNHGM5A+S9V51zqTb8KHOcxSDcUHRy1THwtiqZTPjMy1aP+GwzpTo730d7IQl2Nd/Fo8O2b5y",
    "MhGVnfWlHWknvvqJP7RFd/FbkWwk5LK3NoynWE1r456LvFaDGySXU/HK1ZSVLt4eZk7YGePlT7J6xAAFwKI8dY/I",
    "FvUCGUUMQHlRfC21v5D1AFqHNJ8FjaeT6VTXagqOaWUW048iXGE/+heV6GkUOrvqxviLB63lUFOwzAAAAAAAAQAB",
);

const SK_MLDSA65_ECDSA_P256_SHA512: &str =
    "bsdcWusLmyFNumCKr944e8i+AxpGXddgx9fH69Yo49qYQ5e8xDnAYO9RCcznC5bdc1oz0O5ToXq5l6nM5GrKqw==";

const SK_MLDSA65_ECDSA_P384_SHA512: &str = concat!(
    "GBzZVGrgCtjNd7FtNzoxmzXVEcHki9NScm7fSsJokqAeCKBE3y6yCKNnBlGr1ejTC7lp5q5iB+RNMoaY8V+iibPg",
    "UkGnCaTmhFUcHx7Ku0c=",
);

const SK_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512: &str =
    "IQp1j8gIDkGwD9GlIF6cLzcN9dKeIsr2xb4KW/c4JUeOcLr9U3tIxwhVR4mlZWo4fu8cxZIQpAtNTNqH7D2aeg==";

const SK_MLDSA65_ED25519_SHA512: &str =
    "I6V4IFKJVV5l3fVnYBy0cV+1k6d5ao9x1mjDvKh22Tdg6XQfX7imizxJC5Pkqg5dgiBu87jiJC4bz0cp8uFGqg==";

const SK_MLDSA87_ECDSA_P384_SHA512: &str = concat!(
    "yCBUZVCkA6UiJYJdYS8gXsRQEnbPGZbvvVQWeWE9UoNIKYWhaPrxmv8oIY+H9b3JDCK/T9JrQcioqFh0DRLk23gq",
    "D4WNxkaNQk0rdpLG0Y8=",
);

const SK_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512: &str = concat!(
    "LM7G+JMPMv0YNysC87onvWaSAygI0q8Ji+V5DMxYGW4ExwIEoYqwh68s+95i+b7V/9jhkR6MdNwRESbSppdGof8z",
    "hiZ1Qjpjvr9qkG6ZEi0=",
);

const SK_MLDSA87_ED448_SHAKE256: &str = concat!(
    "cvodaRlkcpyalK+R9rqUSD95CNbLedGQ/ls9u5sVo9fJE1xKda+msIkoZg7WZIASEGW1KfueHwKx/i6G3jiIndch",
    "xOl12t7AiIaMupaEgZtneMHfuPKlFgY=",
);

const SK_MLDSA87_RSA3072_PSS_SHA512: &str = concat!(
    "FirLQx496w1zaUZUD4Q9/7sUv5V9W8kFXeLzqBLaDJf2IROUjvVHPLrE3XEho9sVvN/pPCY+uIVTBaRAfA9U20Zu",
    "6jwtP47jt5N5N++9toKWMAwi8hyGLPuCXNbvaxF7HxUihg89InCyAuXis+p38QdzDPZBM1UQwpq3DqaaTiBe9/vO",
    "NiWeh+voxDJOFxEt3fgrw4bz1uYIfe7TKg+qJ9i5SMo+ilnu5D+3VUtFuFgwspBh+sqcM1JO7deDQd6icyRixIug",
    "OTaTlJA/gknHBzH3oEctPrcs+TCU6C6vIc/sddqj0z18zHE+PVlsivJp9cY2Lxx/Q+ykEHlT2ng2HuutW9JLzfeb",
    "YCzwHOJDoSzjVt3pks59dL4TdCT9Z4hWSPx8Cn3vSvIL0XMN6kLmsdLTX+LbGaxVkUt6gaWKN7PVYWbexfkWBFYJ",
    "KILngJQBI8HxpOH9INHefDTJIAtKw+WBdBXqjhK1vfYwhTDUDVK1O1h+OwTwXdBfrHXBz6EWahpINGpmwuSoOXFZ",
    "gdXVD4Idmx4EbxqpwNcCGhyXYB9/U0cc0AOlEY6Q7vlqbKiWiznOH1atlakq9L0uur73p+O81yHASqPxu3Ln/37f",
    "Rn4xkbOFlHgbFUQbAUoTWvEVH1RAotdZSerAu+0OpQJDgAXZh7gQrKxx2ipNTp/zLT1jw6eY2rwFUc1BgdWAPkCd",
    "2Llccm7qz536gKM+zACEhs5/s18kkU/K3Hr1rYMeEypULtuwRBvySD5pJHMbrMSuhyAolAKjJVXNbMpegFkIQ/me",
    "X2TSzCHYeySds6sK4FMjQRL+9+Cj+assl2L8vt6Tk7QgofeCtfLTJy2fpePkVcnXh+gbqzKudLFefz/wy1fw8SOW",
    "zm+A3uXz6o4VRdla2/jg2YObKLZbsrePrIya7oo7P4GIHxTFkSsKscenitSCDMqUjjmr4aueI+8YauAmJ1mkGGwl",
    "HD6OCECqd9+XHwvZuCAIX3REqnTJGSKFixL4uEdiUpRS7fnCOek4oycmO119xGrUtVv4BNB0gtoJsQ06MsVP7eyw",
    "wHKN+qymmQuZmcNREjjc9qlClBBOaWyX46uOVlMBCEY3cZW9PomGTke5KXRlZRtqN+QgxR9Q/nb2uiWzbiloEZoq",
    "W9peznolGZlQ5hSkT7g7DAaUebsYPmkXP6ylEBGSbiXVAvF1QvHrvu8IqG6xqjDbcY2PV31E4Inzfls/C+Q9erqv",
    "Ju9bbrMjdoIVVl9ypu9/TdhUlkfj+/kU9M1ywjPp3k2cxysdEaQ2pZDVVlqIw4AwOrOSZWYE0CfRR2JLnsIukiY1",
    "ynwAAAAAAAEAAQ==",
);

const SK_MLDSA87_RSA4096_PSS_SHA512: &str = concat!(
    "eDEzgPNAsY0aF9WFeTNbZGBwEgb080murcMulf360v7387ss0qHKLJ5k+j/z2IrhNm8ovrR/TZ+5Z+72/3X+YL1+",
    "YpmhuaWvOuU9x3W8kfXzNed6AwqiB1fZbNw2nebHiuz9Z15ytphUNMCFyzU+f25yG7FGH9zqzOmkrfZQG7TwaSYr",
    "QLF1J2y8Ytd2CpNbMfBJ7ZwFQ0t3X7tduBcxl+TedVS5MCjvWp+ZJcowRt8KMbE4KJhHA9ps5ePqTWSiHWlln/zk",
    "h+4T1U3BqwHksMT64eQTG4v0oh+VlsmjFvwnjiDv2CjPiwP6YsIssVrl577iS30GcwNmgzNFitbunBU43PtN1LQt",
    "VVQ5PJbxcekic9q/NpqqB/VgYbuA4D77uNKxmP4et7F7b6OVoW1kgVyypl3flEyqtUGhAntg9M3NwwBkMKN5BR/K",
    "ZMn8Uv/6TLpyKN8Z0YAT5EjSe8C1aUcNOAbNVs6gsUtYdfuZkvhN7ohbCCeqgVg//HsRAzs2p9QFyVL+iheLFLE3",
    "nTtmXTjReaN0JJ/yCPmGvids7RHhOIJwq7SSc8zuWZbkY96LlOfOnl0e2F//rtwpCHiKrmug5SEO4DOTLdjRIZHt",
    "hjmDxM2rneQdPfztnosRAM1RY/V/Vryx4HjsJ1AHmne5ZYT8LcR8R0sciMd72FAzI7/HMrKxZMYki7Lxdu6PXpLm",
    "dQkDcazyHyXAG4SzxyweF40mlttBXRD2rYTWYSmzj/v9PPJ4/c+qpM6rOAIsE0OoVrdn8gV65bMHWBD/Ryr9/IFj",
    "ok53BMqQW5ZOvl3pLcNSdu8atU2gXL8y+JYxxDG74WfcE+LTqLORy0AQODQKUcq6URw2S89hjikAK5/rDU/Q8fVj",
    "6nmkgYWHXeZQMgPtcECjkoOJwwPfFxPby2oILlhjSXuqwGVM8D8l78UmIa+YBrPvi8udBg8MUqN5ci554ujfRzMJ",
    "b3boBAroOAk7wHfUFTP0XecoQC99oQRIQnK2ppe0WYweVUU6Uym3i/txpzMjuXvpJljYRoX+0/7G1ezi/xfzQcCh",
    "nzIq8M7A2Zl5YOWBtGI4ATcveh8qhM0cp+QrnjrXCgKSRyeWmbBzFTWsevVRfApecyJYTs6HM9UNzuRqMxqhm5t0",
    "sN6Kp2R8X00vHkh8WfbueKz/ztxsyOVlYedm06YGjA55odjqZljenz+tl/PSfOO6EyiS+g+f6VCosc/0vZYWjskO",
    "2JWQm81tbzzPhycnJc7ix1X2wJCqmhH3rvAy6djg3XWVOpTZN5XS5IMAet6NnXa6tTtoix0egnPSnZ0WuKTVGj9w",
    "Z2asXu3h6MpowQFWUBiuOTJomY2EASYdLBbxPRD4XrM3JxuLEA+wPvCBTmOF1+YQFimDcwfv/8SC8CfZ6qymgTLB",
    "B+VV1hg6ENUscmKB8IQnUgmFkCqvFws+8nV5GvnVuaSTiMje/BdUZBjtdLP/xnExcMoJhzQFBkFX2DkD+ms3/JDP",
    "wsxk7VTdW+wM86NeoqyfSFe4BE8CrTzwuBSoWNIT2HCS3yFvgaUrxyyhOM2/gkzxQhhI000C6mV1aM0T6JtqPj0s",
    "x+voTUClra4cd01fxqssmT3fQmxYhgCrFiwLMfVSRZrLBUGYw9qM+apdk8mAOokBswZC5gzBsD0E0CrI9n/CJE2n",
    "DQCg1lYNxoKt1Qt3RjBKUPPMcNV7WeQRdLSVYAiZ2DEL1Aei8dlQkr85gI3pa13Ooz62HxDcP2Ss1QAAAAAAAQAB",
);

const SK_MLDSA87_ECDSA_P521_SHA512: &str = concat!(
    "i6WXRYb3bZgYjyZTAkTzGOG3RxqlKx7H5mvjE4sASjAA9X+QLJqUkWlJYVOZJHuKeRMXCTXk5x18Y0MdE5b0ZZxt",
    "Ljk86nrBf1dZw9vjbe6KEWTbjzj92VMnex0OkJcaAWA=",
);

fn main() {
    print_struct_sizes()
    // bench_do_nothing()
    // bench_mldsa44_rsa2048_pss_sha256_keygen()
    // bench_mldsa44_rsa2048_pss_sha256_sign()
    // bench_mldsa44_rsa2048_pss_sha256_verify()
    // bench_mldsa44_rsa2048_pkcs15_sha256_keygen()
    // bench_mldsa44_rsa2048_pkcs15_sha256_sign()
    // bench_mldsa44_rsa2048_pkcs15_sha256_verify()
    // bench_mldsa44_ed25519_sha512_keygen()
    // bench_mldsa44_ed25519_sha512_sign()
    // bench_mldsa44_ed25519_sha512_verify()
    // bench_mldsa44_ecdsa_p256_sha256_keygen()
    // bench_mldsa44_ecdsa_p256_sha256_sign()
    // bench_mldsa44_ecdsa_p256_sha256_verify()
    // bench_mldsa65_rsa3072_pss_sha512_keygen()
    // bench_mldsa65_rsa3072_pss_sha512_sign()
    // bench_mldsa65_rsa3072_pss_sha512_verify()
    // bench_mldsa65_rsa3072_pkcs15_sha512_keygen()
    // bench_mldsa65_rsa3072_pkcs15_sha512_sign()
    // bench_mldsa65_rsa3072_pkcs15_sha512_verify()
    // bench_mldsa65_rsa4096_pss_sha512_keygen()
    // bench_mldsa65_rsa4096_pss_sha512_sign()
    // bench_mldsa65_rsa4096_pss_sha512_verify()
    // bench_mldsa65_rsa4096_pkcs15_sha512_keygen()
    // bench_mldsa65_rsa4096_pkcs15_sha512_sign()
    // bench_mldsa65_rsa4096_pkcs15_sha512_verify()
    // bench_mldsa65_ecdsa_p256_sha512_keygen()
    // bench_mldsa65_ecdsa_p256_sha512_sign()
    // bench_mldsa65_ecdsa_p256_sha512_verify()
    // bench_mldsa65_ecdsa_p384_sha512_keygen()
    // bench_mldsa65_ecdsa_p384_sha512_sign()
    // bench_mldsa65_ecdsa_p384_sha512_verify()
    // bench_mldsa65_ecdsa_brainpoolp256r1_sha512_keygen()
    // bench_mldsa65_ecdsa_brainpoolp256r1_sha512_sign()
    // bench_mldsa65_ecdsa_brainpoolp256r1_sha512_verify()
    // bench_mldsa65_ed25519_sha512_keygen()
    // bench_mldsa65_ed25519_sha512_sign()
    // bench_mldsa65_ed25519_sha512_verify()
    // bench_mldsa87_ecdsa_p384_sha512_keygen()
    // bench_mldsa87_ecdsa_p384_sha512_sign()
    // bench_mldsa87_ecdsa_p384_sha512_verify()
    // bench_mldsa87_ecdsa_brainpoolp384r1_sha512_keygen()
    // bench_mldsa87_ecdsa_brainpoolp384r1_sha512_sign()
    // bench_mldsa87_ecdsa_brainpoolp384r1_sha512_verify()
    // bench_mldsa87_ed448_shake256_keygen()
    // bench_mldsa87_ed448_shake256_sign()
    // bench_mldsa87_ed448_shake256_verify()
    // bench_mldsa87_rsa3072_pss_sha512_keygen()
    // bench_mldsa87_rsa3072_pss_sha512_sign()
    // bench_mldsa87_rsa3072_pss_sha512_verify()
    // bench_mldsa87_rsa4096_pss_sha512_keygen()
    // bench_mldsa87_rsa4096_pss_sha512_sign()
    // bench_mldsa87_rsa4096_pss_sha512_verify()
    // bench_mldsa87_ecdsa_p521_sha512_keygen()
    // bench_mldsa87_ecdsa_p521_sha512_sign()
    // bench_mldsa87_ecdsa_p521_sha512_verify()
}
