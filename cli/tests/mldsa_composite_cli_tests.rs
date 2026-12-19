//! Tests for the `mldsa-composite` subcommand, driving the built `bc-rust` binary as a subprocess
//! with the harness in `common`: each of the 18 algorithm names is wired to its own algorithm,
//! keys, contexts and signatures pass through the files and stdin as the help says, and what the
//! command computes is what `bouncycastle::hybrid::mldsa_composite` computes.
//!
//! Each algorithm's test checks its pre-hash against the library's and, with RFC 10073 Appendix
//! E's vectors, that the command verifies the vector's signatures, refuses them under the wrong
//! context and under every other algorithm's name, derives the vector's public key from its
//! private key, and signs with that key what the library verifies. The command's keys are the
//! library's own encodings, so the vectors' keys, which are RFC 10073 Section 4's serializations,
//! are read through `bouncycastle_pkix`'s RFC 10073 readers first. The vectors' signatures are
//! hedged, so no signature is compared byte for byte. Key generation is run for every algorithm
//! but the RSA-3072 and RSA-4096 ones, whose debug-build key generation takes tens of seconds:
//! the RSA-2048 ones run the same code, and the vectors' larger RSA keys go through every other
//! action.
//!
//! The vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data),
//! `pqc/crypto/composite/rfc10073_testvectors.json`. A test whose data is not found fails.

mod common;
use bouncycastle::core::base64;
use bouncycastle::core::signature_key::OneShotVerifyingKey;
use bouncycastle::core::traits::{PrivateKey, PublicKey};
use bouncycastle::hybrid::mldsa_composite::*;
use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data_json};
use bouncycastle_pkix::operator::algorithms::CompositeMLDSAAlgorithm;
use bouncycastle_pkix::pkcs::algorithms::mldsa_composite_private_key_from;
use bouncycastle_pkix::x509::algorithms::mldsa_composite_public_key_from;
use common::{listed_in_help, pseudo_random, run, run_err, run_ok, tohex, unhex};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The command's names for the algorithms: RFC 10073 Section 6's, without the `id-`, in lower
/// case.
const NAMES: [&str; 18] = [
    "mldsa44-rsa2048-pss-sha256",
    "mldsa44-rsa2048-pkcs15-sha256",
    "mldsa44-ed25519-sha512",
    "mldsa44-ecdsa-p256-sha256",
    "mldsa65-rsa3072-pss-sha512",
    "mldsa65-rsa3072-pkcs15-sha512",
    "mldsa65-rsa4096-pss-sha512",
    "mldsa65-rsa4096-pkcs15-sha512",
    "mldsa65-ecdsa-p256-sha512",
    "mldsa65-ecdsa-p384-sha512",
    "mldsa65-ecdsa-brainpoolp256r1-sha512",
    "mldsa65-ed25519-sha512",
    "mldsa87-ecdsa-p384-sha512",
    "mldsa87-ecdsa-brainpoolp384r1-sha512",
    "mldsa87-ed448-shake256",
    "mldsa87-rsa3072-pss-sha512",
    "mldsa87-rsa4096-pss-sha512",
    "mldsa87-ecdsa-p521-sha512",
];

const MSG: &[u8] = b"a message for Composite ML-DSA";

/// A fresh scratch file path holding `bytes`.
fn temp_file(name: &str, bytes: &[u8]) -> String {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path: PathBuf = std::env::temp_dir()
        .join(format!("bc-rust-mldsa-composite-{}-{n}-{name}", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    path.to_string_lossy().into_owned()
}

/// RFC 10073 Appendix E's vectors.
fn vectors() -> Value {
    bc_test_data_json("pqc/crypto/composite", "rfc10073_testvectors.json")
}

fn b64(value: &Value, field: &str) -> Vec<u8> {
    let text = value[field].as_str().unwrap_or_else(|| panic!("no {field}"));
    base64::decode(text).unwrap_or_else(|e| panic!("{field}: {e:?}"))
}

fn name_of<A: CompositeMLDSA>() -> String {
    let name = A::ALG_NAME.to_lowercase();
    assert!(NAMES.contains(&name.as_str()), "{name} is not one of the command's names");
    name
}

fn is_valid(stdout: &[u8]) -> bool {
    String::from_utf8_lossy(stdout).trim() == "Signature is valid."
}

/// `verify` under `name` over `msg`, with the context in `ctxfile` if there is one.
fn verify(name: &str, pkfile: &str, sigfile: &str, ctxfile: Option<&str>, msg: &[u8]) -> bool {
    let mut args =
        vec!["mldsa-composite", name, "verify", "--pkfile", pkfile, "--sigfile", sigfile];
    if let Some(ctxfile) = ctxfile {
        args.extend(["--ctxfile", ctxfile]);
    }
    let out = run(&args, msg);
    let valid = out.status.success() && is_valid(&out.stdout);
    if !valid {
        assert!(!out.status.success(), "{args:?}: a refusal must fail");
    }
    valid
}

/// The command for `A` is wired to `A`: its pre-hash is `A`'s, and it reads, verifies and makes
/// `A`'s keys and signatures, the keys being the vector file's in the library's encodings.
fn wired_to<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_MAX_LEN: usize>()
where
    A: CompositeMLDSAAlgorithm
        + CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_MAX_LEN>,
{
    let name = name_of::<A>();

    // Several of the command's 1 KiB reads.
    let long = pseudo_random(5000, 3);
    let mut ph = [0u8; 64];
    let len = CompositeMLDSAPreHasher::<A>::hash_out(&long, &mut ph).unwrap();
    assert_eq!(run_ok(&["mldsa-composite", &name, "prehash"], &long), &ph[..len], "{name}");
    let hex = run_ok(&["mldsa-composite", &name, "prehash", "-x"], &long);
    assert_eq!(String::from_utf8(hex).unwrap(), tohex(&ph[..len]), "{name}");

    let vectors = vectors();
    let tc_id = format!("id-{}", A::ALG_NAME);
    let tests = vectors["tests"].as_array().expect("a tests array");
    let case = tests.iter().find(|case| case["tcId"] == tc_id.as_str());
    let case = case.unwrap_or_else(|| panic!("no vector for {tc_id}"));
    let (m, ctx) = (b64(&vectors, "m"), b64(&vectors, "ctx"));
    let pk = mldsa_composite_public_key_from::<A, PK_LEN>(&b64(case, "pk"))
        .unwrap_or_else(|e| panic!("{name}: the vector's public key: {e:?}"))
        .encode();
    let sk = mldsa_composite_private_key_from::<A, SK_LEN>(&b64(case, "sk"))
        .unwrap_or_else(|e| panic!("{name}: the vector's private key: {e:?}"))
        .encode();
    let pkfile = temp_file("pk", &pk);
    let skfile = temp_file("sk", &sk);
    let ctxfile = temp_file("ctx", &ctx);
    let sigfile = temp_file("s", &b64(case, "s"));
    let ctx_sigfile = temp_file("sWithContext", &b64(case, "sWithContext"));

    assert!(verify(&name, &pkfile, &sigfile, None, &m), "{name}: s");
    assert!(verify(&name, &pkfile, &ctx_sigfile, Some(&ctxfile), &m), "{name}: sWithContext");
    assert!(!verify(&name, &pkfile, &sigfile, Some(&ctxfile), &m), "{name}: s under ctx");
    assert!(!verify(&name, &pkfile, &ctx_sigfile, None, &m), "{name}: sWithContext without ctx");
    // Every label differs, and M' carries it, so no other algorithm accepts the signature, even
    // one whose keys and signatures have the same form.
    for other in NAMES.iter().filter(|other| **other != name) {
        assert!(!verify(other, &pkfile, &sigfile, None, &m), "{other} accepted {name}'s s");
    }

    assert_eq!(run_ok(&["mldsa-composite", &name, "pk-from-sk"], &sk), pk, "{name}");
    let args = ["mldsa-composite", &name, "pk-from-sk", "--skfile", &skfile];
    assert_eq!(run_ok(&args, b""), pk, "{name}: --skfile");

    let library_pk = CompositeMLDSAPublicKey::<A>::from_bytes(&pk).unwrap();
    let sig = run_ok(&["mldsa-composite", &name, "sign", "--skfile", &skfile], &m);
    library_pk.verify(&m, b"", &sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert!(library_pk.verify(&m, &ctx, &sig).is_err(), "{name}");
    let args = ["mldsa-composite", &name, "sign", "--skfile", &skfile, "--ctxfile", &ctxfile];
    let sig = run_ok(&args, &m);
    library_pk.verify(&m, &ctx, &sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
}

/// A key the command generates is one the library reads, with the public key the library
/// derives, and what the command signs with it under a context, over a message of several
/// reads, verifies through the command and the library.
fn round_trips<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_MAX_LEN: usize>()
where
    A: CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_MAX_LEN>,
{
    let name = name_of::<A>();
    let sk = run_ok(&["mldsa-composite", &name, "keygen"], b"");
    let library_sk = CompositeMLDSAPrivateKey::<A>::from_bytes(&sk)
        .unwrap_or_else(|e| panic!("{name}: the generated key does not decode: {}", e.0));
    let pk = run_ok(&["mldsa-composite", &name, "pk-from-sk"], &sk);
    assert_eq!(pk, library_sk.pub_key().unwrap().encode(), "{name}");

    let msg = pseudo_random(3000, 7);
    let ctx = b"an application context";
    let (skfile, pkfile, ctxfile) =
        (temp_file("sk", &sk), temp_file("pk", &pk), temp_file("ctx", ctx));
    let args = ["mldsa-composite", &name, "sign", "--skfile", &skfile, "--ctxfile", &ctxfile];
    let sig = run_ok(&args, &msg);
    assert!(sig.len() <= A::SIG_MAX_LEN, "{name}");
    let library_pk = CompositeMLDSAPublicKey::<A>::from_bytes(&pk).unwrap();
    library_pk.verify(&msg, ctx, &sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let sigfile = temp_file("sig", &sig);
    assert!(verify(&name, &pkfile, &sigfile, Some(&ctxfile), &msg), "{name}");
    assert!(!verify(&name, &pkfile, &sigfile, None, &msg), "{name}: without the context");
}

#[test]
fn mldsa44_rsa2048_pss_sha256() {
    wired_to::<
        MLDSA44_RSA2048_PSS_SHA256,
        { MLDSA44_RSA2048_PSS_SHA256::PK_LEN },
        { MLDSA44_RSA2048_PSS_SHA256::SK_LEN },
        { MLDSA44_RSA2048_PSS_SHA256::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA44_RSA2048_PSS_SHA256,
        { MLDSA44_RSA2048_PSS_SHA256::PK_LEN },
        { MLDSA44_RSA2048_PSS_SHA256::SK_LEN },
        { MLDSA44_RSA2048_PSS_SHA256::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa44_rsa2048_pkcs15_sha256() {
    wired_to::<
        MLDSA44_RSA2048_PKCS15_SHA256,
        { MLDSA44_RSA2048_PKCS15_SHA256::PK_LEN },
        { MLDSA44_RSA2048_PKCS15_SHA256::SK_LEN },
        { MLDSA44_RSA2048_PKCS15_SHA256::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA44_RSA2048_PKCS15_SHA256,
        { MLDSA44_RSA2048_PKCS15_SHA256::PK_LEN },
        { MLDSA44_RSA2048_PKCS15_SHA256::SK_LEN },
        { MLDSA44_RSA2048_PKCS15_SHA256::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa44_ed25519_sha512() {
    wired_to::<
        MLDSA44_Ed25519_SHA512,
        { MLDSA44_Ed25519_SHA512::PK_LEN },
        { MLDSA44_Ed25519_SHA512::SK_LEN },
        { MLDSA44_Ed25519_SHA512::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA44_Ed25519_SHA512,
        { MLDSA44_Ed25519_SHA512::PK_LEN },
        { MLDSA44_Ed25519_SHA512::SK_LEN },
        { MLDSA44_Ed25519_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa44_ecdsa_p256_sha256() {
    wired_to::<
        MLDSA44_ECDSA_P256_SHA256,
        { MLDSA44_ECDSA_P256_SHA256::PK_LEN },
        { MLDSA44_ECDSA_P256_SHA256::SK_LEN },
        { MLDSA44_ECDSA_P256_SHA256::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA44_ECDSA_P256_SHA256,
        { MLDSA44_ECDSA_P256_SHA256::PK_LEN },
        { MLDSA44_ECDSA_P256_SHA256::SK_LEN },
        { MLDSA44_ECDSA_P256_SHA256::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_rsa3072_pss_sha512() {
    wired_to::<
        MLDSA65_RSA3072_PSS_SHA512,
        { MLDSA65_RSA3072_PSS_SHA512::PK_LEN },
        { MLDSA65_RSA3072_PSS_SHA512::SK_LEN },
        { MLDSA65_RSA3072_PSS_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_rsa3072_pkcs15_sha512() {
    wired_to::<
        MLDSA65_RSA3072_PKCS15_SHA512,
        { MLDSA65_RSA3072_PKCS15_SHA512::PK_LEN },
        { MLDSA65_RSA3072_PKCS15_SHA512::SK_LEN },
        { MLDSA65_RSA3072_PKCS15_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_rsa4096_pss_sha512() {
    wired_to::<
        MLDSA65_RSA4096_PSS_SHA512,
        { MLDSA65_RSA4096_PSS_SHA512::PK_LEN },
        { MLDSA65_RSA4096_PSS_SHA512::SK_LEN },
        { MLDSA65_RSA4096_PSS_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_rsa4096_pkcs15_sha512() {
    wired_to::<
        MLDSA65_RSA4096_PKCS15_SHA512,
        { MLDSA65_RSA4096_PKCS15_SHA512::PK_LEN },
        { MLDSA65_RSA4096_PKCS15_SHA512::SK_LEN },
        { MLDSA65_RSA4096_PKCS15_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_ecdsa_p256_sha512() {
    wired_to::<
        MLDSA65_ECDSA_P256_SHA512,
        { MLDSA65_ECDSA_P256_SHA512::PK_LEN },
        { MLDSA65_ECDSA_P256_SHA512::SK_LEN },
        { MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA65_ECDSA_P256_SHA512,
        { MLDSA65_ECDSA_P256_SHA512::PK_LEN },
        { MLDSA65_ECDSA_P256_SHA512::SK_LEN },
        { MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_ecdsa_p384_sha512() {
    wired_to::<
        MLDSA65_ECDSA_P384_SHA512,
        { MLDSA65_ECDSA_P384_SHA512::PK_LEN },
        { MLDSA65_ECDSA_P384_SHA512::SK_LEN },
        { MLDSA65_ECDSA_P384_SHA512::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA65_ECDSA_P384_SHA512,
        { MLDSA65_ECDSA_P384_SHA512::PK_LEN },
        { MLDSA65_ECDSA_P384_SHA512::SK_LEN },
        { MLDSA65_ECDSA_P384_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_ecdsa_brainpoolp256r1_sha512() {
    wired_to::<
        MLDSA65_ECDSA_brainpoolP256r1_SHA512,
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::PK_LEN },
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SK_LEN },
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA65_ECDSA_brainpoolP256r1_SHA512,
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::PK_LEN },
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SK_LEN },
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa65_ed25519_sha512() {
    wired_to::<
        MLDSA65_Ed25519_SHA512,
        { MLDSA65_Ed25519_SHA512::PK_LEN },
        { MLDSA65_Ed25519_SHA512::SK_LEN },
        { MLDSA65_Ed25519_SHA512::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA65_Ed25519_SHA512,
        { MLDSA65_Ed25519_SHA512::PK_LEN },
        { MLDSA65_Ed25519_SHA512::SK_LEN },
        { MLDSA65_Ed25519_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_ecdsa_p384_sha512() {
    wired_to::<
        MLDSA87_ECDSA_P384_SHA512,
        { MLDSA87_ECDSA_P384_SHA512::PK_LEN },
        { MLDSA87_ECDSA_P384_SHA512::SK_LEN },
        { MLDSA87_ECDSA_P384_SHA512::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA87_ECDSA_P384_SHA512,
        { MLDSA87_ECDSA_P384_SHA512::PK_LEN },
        { MLDSA87_ECDSA_P384_SHA512::SK_LEN },
        { MLDSA87_ECDSA_P384_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_ecdsa_brainpoolp384r1_sha512() {
    wired_to::<
        MLDSA87_ECDSA_brainpoolP384r1_SHA512,
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::PK_LEN },
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SK_LEN },
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA87_ECDSA_brainpoolP384r1_SHA512,
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::PK_LEN },
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SK_LEN },
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_ed448_shake256() {
    wired_to::<
        MLDSA87_Ed448_SHAKE256,
        { MLDSA87_Ed448_SHAKE256::PK_LEN },
        { MLDSA87_Ed448_SHAKE256::SK_LEN },
        { MLDSA87_Ed448_SHAKE256::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA87_Ed448_SHAKE256,
        { MLDSA87_Ed448_SHAKE256::PK_LEN },
        { MLDSA87_Ed448_SHAKE256::SK_LEN },
        { MLDSA87_Ed448_SHAKE256::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_rsa3072_pss_sha512() {
    wired_to::<
        MLDSA87_RSA3072_PSS_SHA512,
        { MLDSA87_RSA3072_PSS_SHA512::PK_LEN },
        { MLDSA87_RSA3072_PSS_SHA512::SK_LEN },
        { MLDSA87_RSA3072_PSS_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_rsa4096_pss_sha512() {
    wired_to::<
        MLDSA87_RSA4096_PSS_SHA512,
        { MLDSA87_RSA4096_PSS_SHA512::PK_LEN },
        { MLDSA87_RSA4096_PSS_SHA512::SK_LEN },
        { MLDSA87_RSA4096_PSS_SHA512::SIG_MAX_LEN },
    >();
}

#[test]
fn mldsa87_ecdsa_p521_sha512() {
    wired_to::<
        MLDSA87_ECDSA_P521_SHA512,
        { MLDSA87_ECDSA_P521_SHA512::PK_LEN },
        { MLDSA87_ECDSA_P521_SHA512::SK_LEN },
        { MLDSA87_ECDSA_P521_SHA512::SIG_MAX_LEN },
    >();
    round_trips::<
        MLDSA87_ECDSA_P521_SHA512,
        { MLDSA87_ECDSA_P521_SHA512::PK_LEN },
        { MLDSA87_ECDSA_P521_SHA512::SK_LEN },
        { MLDSA87_ECDSA_P521_SHA512::SIG_MAX_LEN },
    >();
}

/// `-x` writes hex, and `--hex-input` reads a hex private key from stdin or a file and hex
/// public keys and signatures; the message on stdin stays raw.
#[test]
fn hex_output_and_input() {
    let name = "mldsa44-ed25519-sha512";
    let sk_hex = run_ok(&["mldsa-composite", name, "keygen", "-x"], b"");
    let sk = unhex(std::str::from_utf8(&sk_hex).unwrap());
    let pk = run_ok(&["mldsa-composite", name, "pk-from-sk"], &sk);
    let pk_hex = run_ok(&["--hex-input", "mldsa-composite", name, "pk-from-sk", "-x"], &sk_hex);
    assert_eq!(String::from_utf8(pk_hex).unwrap(), tohex(&pk));

    let skfile = temp_file("sk.hex", &sk_hex);
    let args = ["--hex-input", "mldsa-composite", name, "sign", "--skfile", &skfile, "-x"];
    let sig_hex = run_ok(&args, MSG);
    let sig = unhex(std::str::from_utf8(&sig_hex).unwrap());
    let library_pk = CompositeMLDSAPublicKey::<MLDSA44_Ed25519_SHA512>::from_bytes(&pk).unwrap();
    library_pk.verify(MSG, b"", &sig).unwrap();

    let (pkfile, sigfile) =
        (temp_file("pk.hex", tohex(&pk).as_bytes()), temp_file("sig.hex", &sig_hex));
    let args = [
        "--hex-input", "mldsa-composite", name, "verify", "--pkfile", &pkfile, "--sigfile",
        &sigfile,
    ];
    assert!(is_valid(&run_ok(&args, MSG)));
}

/// The refusal comes before anything is read: none of the files named here exists.
#[test]
fn a_flag_an_action_does_not_read_is_refused() {
    for (action, flag) in [
        ("keygen", "--ctxfile"),
        ("keygen", "--skfile"),
        ("keygen", "--pkfile"),
        ("keygen", "--sigfile"),
        ("pk-from-sk", "--ctxfile"),
        ("pk-from-sk", "--pkfile"),
        ("pk-from-sk", "--sigfile"),
        ("sign", "--pkfile"),
        ("sign", "--sigfile"),
        ("verify", "--skfile"),
        ("prehash", "--ctxfile"),
        ("prehash", "--skfile"),
        ("prehash", "--pkfile"),
        ("prehash", "--sigfile"),
    ] {
        let err =
            run_err(&["mldsa-composite", "mldsa44-ed25519-sha512", action, flag, "none"], b"");
        assert!(err.contains(&format!("Error: {flag} applies to ")), "{action} {flag}: {err}");
    }
}

#[test]
fn a_missing_file_is_refused() {
    let name = "mldsa44-ed25519-sha512";
    let err = run_err(&["mldsa-composite", name, "sign"], MSG);
    assert!(err.contains("Error: no skfile provided."), "{err}");
    let err = run_err(&["mldsa-composite", name, "verify", "--sigfile", "none"], MSG);
    assert!(err.contains("Error: no pkfile provided."), "{err}");
    let sk = run_ok(&["mldsa-composite", name, "keygen"], b"");
    let pkfile = temp_file("pk", &run_ok(&["mldsa-composite", name, "pk-from-sk"], &sk));
    let err = run_err(&["mldsa-composite", name, "verify", "--pkfile", &pkfile], MSG);
    assert!(err.contains("Error: no sigfile provided."), "{err}");
}

/// A context of 255 bytes is the longest (RFC 10073 Section 3.2: "If len(ctx) > 255: return
/// error"); a key that does not decode as the algorithm's is refused before anything is signed
/// or verified; and a signature does not verify over another message, nor cut short or extended.
#[test]
fn bad_contexts_keys_and_signatures_are_refused() {
    let name = "mldsa44-ed25519-sha512";
    let sk = run_ok(&["mldsa-composite", name, "keygen"], b"");
    let pk = run_ok(&["mldsa-composite", name, "pk-from-sk"], &sk);
    let (skfile, pkfile) = (temp_file("sk", &sk), temp_file("pk", &pk));

    let longest = temp_file("ctx255", &[0x5a; 255]);
    let too_long = temp_file("ctx256", &[0x5a; 256]);
    let sig =
        run_ok(&["mldsa-composite", name, "sign", "--skfile", &skfile, "--ctxfile", &longest], MSG);
    let sigfile = temp_file("sig", &sig);
    assert!(verify(name, &pkfile, &sigfile, Some(&longest), MSG));
    let err = run_err(
        &["mldsa-composite", name, "sign", "--skfile", &skfile, "--ctxfile", &too_long],
        MSG,
    );
    assert!(err.contains("Error: signing failed"), "{err}");
    let args = [
        "mldsa-composite", name, "verify", "--pkfile", &pkfile, "--sigfile", &sigfile, "--ctxfile",
        &too_long,
    ];
    let err = run_err(&args, MSG);
    assert!(err.contains("Error: couldn't start verifying"), "{err}");

    assert!(!verify(name, &pkfile, &sigfile, Some(&longest), b"another message"));
    let short = temp_file("short", &sig[..sig.len() - 1]);
    assert!(!verify(name, &pkfile, &short, Some(&longest), MSG));
    let long = temp_file("long", &[&sig[..], &[0]].concat());
    assert!(!verify(name, &pkfile, &long, Some(&longest), MSG));
    let err = run_err(
        &[
            "mldsa-composite", name, "verify", "--pkfile", &pkfile, "--sigfile", &short,
            "--ctxfile", &longest,
        ],
        MSG,
    );
    assert!(err.contains("Error: the signature is invalid."), "{err}");

    let err = run_err(&["mldsa-composite", name, "pk-from-sk"], &sk[..sk.len() - 1]);
    assert!(
        err.contains("couldn't parse the input as a MLDSA44-Ed25519-SHA512 private key"),
        "{err}"
    );
    // Of another length than an MLDSA44-Ed25519-SHA512 key: the encodings carry no algorithm, so
    // a key of the same length, such as MLDSA44-ECDSA-P256-SHA256's, can decode as another's.
    let err = run_err(
        &["mldsa-composite", "mldsa65-ecdsa-p384-sha512", "sign", "--skfile", &skfile],
        MSG,
    );
    assert!(
        err.contains("couldn't parse the input as a MLDSA65-ECDSA-P384-SHA512 private key"),
        "{err}"
    );
    let short_pk = temp_file("shortpk", &pk[..pk.len() - 1]);
    let err = run_err(
        &["mldsa-composite", name, "verify", "--pkfile", &short_pk, "--sigfile", &sigfile],
        MSG,
    );
    assert!(
        err.contains("couldn't parse the input as a MLDSA44-Ed25519-SHA512 public key"),
        "{err}"
    );
}

#[test]
fn listed_in_the_help() {
    listed_in_help(&["mldsa-composite"]);
}
