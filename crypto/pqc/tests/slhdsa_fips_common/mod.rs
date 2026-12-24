//! Helpers shared by the `slhdsa_fips_*` test binaries, each of which is one process-global
//! scenario: every gated SLH-DSA and HashSLH-DSA service, asked for and either refused or run.

#![allow(dead_code)]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicPreHashSigningKey, DeterministicSigningKey,
    OneShotSigningKey, OneShotVerifyingKey, PreHashSigningKey, PreHashVerifyingKey,
    SignatureFirstVerifyingKey, SigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{
    HashOneShot, KeyPairGenerator, PrivateKey, PublicKey, SignatureFirstVerifier, SignatureSigner,
    SignatureVerifier,
};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pqc::slhdsa::hazmat::{InternalSigningKey, InternalVerifyingKey};
use bouncycastle_pqc::slhdsa::{
    SLHDSA_SHA2_128f, SLHDSA_SHA2_128f_SIG_LEN, SLHDSA_SHA2_128fParams, SLHDSA_SHA2_128fPrivateKey,
    SLHDSA_SHA2_128fPublicKey, SLHDSA_SHAKE_128f, SLHDSATrait,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The signature length of the keys here.
pub const SIG_LEN: usize = SLHDSA_SHA2_128f_SIG_LEN;
/// A signature.
pub type Sig = [u8; SIG_LEN];
/// The pre-hash the HashSLH-DSA services here run under.
pub type H = SHA256;

/// An SLH-DSA-SHA2-128f private key: `sk` of the ACVP sample `SLH-DSA-sigGen.txt`, `vsId` 2622824,
/// `tgId` 1, `tcId` 6 (bc-test-data, `pqc/crypto/slhdsa`). Its last 32 bytes are the public key.
const SK: &str = "9067748731CAFF7C769B9356BB4D2CCCAEF6429BB4517674611F9B8020C6778D\
                  808F565A8DECB9BEDAB6F3248E9C93A21D4E6F9A8CF7C203A6A9ECFB431E35C9";

/// The private key, decoded: no gate covers decoding.
pub fn sk() -> SLHDSA_SHA2_128fPrivateKey {
    SLHDSA_SHA2_128fPrivateKey::from_bytes(&bouncycastle_core::hex::decode(SK).unwrap()).unwrap()
}

/// Its public key, decoded.
pub fn pk() -> SLHDSA_SHA2_128fPublicKey {
    let sk = bouncycastle_core::hex::decode(SK).unwrap();
    SLHDSA_SHA2_128fPublicKey::from_bytes(&sk[32..]).unwrap()
}

/// An RNG instantiated at 256 bits.
pub fn rng() -> FixedSeedRNG<[u8; 64]> {
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

/// The message of a panic `f` must raise.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let payload = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(_) => panic!("the call did not panic"),
        Err(payload) => payload,
    };
    match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => payload.downcast::<&'static str>().map(|m| m.to_string()).unwrap(),
    }
}

/// Every service of the module that returns a `Result`, asked for once, with its name. The
/// signatures handed to the verifying ones are not signatures: a gate that admitted would say so.
pub fn services() -> Vec<(&'static str, Result<(), SignatureError>)> {
    let (sk, pk) = (sk(), pk());
    let (hsk, hpk) = (sk.as_prehash::<H>(), pk.as_prehash::<H>());
    let mut out = Box::new([0u8; SIG_LEN]);
    let sig = Box::new([0u8; SIG_LEN]);
    // Not hashed here: SHA-256 has its own gate, which panics in the error state.
    let ph = [0x77u8; 32];
    let seed = [0x33u8; 16];
    let mut generated = SLHDSA_SHA2_128fPrivateKey::zeroized();
    vec![
        ("keygen", SLHDSA_SHA2_128f::keygen(&mut rng()).map(|_| ())),
        ("keygen, SHAKE", SLHDSA_SHAKE_128f::keygen(&mut rng()).map(|_| ())),
        ("generate", SLHDSA_SHA2_128fPrivateKey::generate(&mut rng()).map(|_| ())),
        ("generate_out", SLHDSA_SHA2_128fPrivateKey::generate_out(&mut rng(), &mut generated)),
        ("keypair_consistency_check", SLHDSA_SHA2_128f::keypair_consistency_check(&pk, &sk)),
        ("sign_out", sk.sign_out(b"message", &[], &mut rng(), &mut out).map(|_| ())),
        (
            "sign_deterministic_out",
            sk.sign_deterministic_out(b"message", &[], &mut out).map(|_| ()),
        ),
        ("verify", pk.verify(b"message", &[], &sig[..]).and(Err(not_a_signature()))),
        ("create_verifier_for", pk.create_verifier_for(&sig[..], &[]).map(|_| ())),
        ("hash create_signer", hsk.create_signer(&[], &mut rng()).map(|_| ())),
        ("hash create_signer_deterministic", hsk.create_signer_deterministic(&[]).map(|_| ())),
        ("hash sign_out", hsk.sign_out(b"message", &[], &mut rng(), &mut out).map(|_| ())),
        (
            "hash sign_deterministic_out",
            hsk.sign_deterministic_out(b"message", &[], &mut out).map(|_| ()),
        ),
        ("hash sign_ph_out", hsk.sign_ph_out(&ph, &[], &mut rng(), &mut out).map(|_| ())),
        (
            "hash sign_ph_deterministic_out",
            hsk.sign_ph_deterministic_out(&ph, &[], &mut out).map(|_| ()),
        ),
        ("hash create_verifier", hpk.create_verifier(&[]).map(|_| ())),
        ("hash verify", hpk.verify(b"message", &[], &sig[..]).and(Err(not_a_signature()))),
        ("hash verify_ph", hpk.verify_ph(&ph, &[], &sig[..]).and(Err(not_a_signature()))),
        ("sign_internal_out", sk.sign_internal_out(b"message", &seed, &mut out).map(|_| ())),
        (
            "sign_internal_deterministic_out",
            sk.sign_internal_deterministic_out(b"message", &mut out).map(|_| ()),
        ),
        ("verify_internal", pk.verify_internal(b"message", &sig).and(Err(not_a_signature()))),
    ]
}

/// What a verifying service that was not refused says of the all-zero signature; never `Ok`.
fn not_a_signature() -> SignatureError {
    SignatureError::SignatureVerificationFailed
}

/// Every service is refused with `status`, and the two that can only panic do.
pub fn assert_every_service_refused(status: SelfTestStatus) {
    for (name, result) in services() {
        assert_eq!(result, Err(SignatureError::SelfTestNotPassed(status)), "{name}");
    }
    let seed = [0x33u8; 16];
    let message =
        panic_message(|| SLHDSA_SHA2_128fPrivateKey::keygen_internal(&seed, &seed, &seed));
    assert!(message.starts_with("SLH-DSA cannot be used: "), "{message}");
}

/// A private key made before the failure is not written out, and `encode_out` leaves its buffer
/// zeroized.
pub fn assert_private_key_encoding_refused() {
    let sk = sk();
    let message = panic_message(|| sk.encode());
    assert!(message.starts_with("SLH-DSA cannot be used: "), "{message}");
    let mut out = [0xA5u8; 64];
    let message = panic_message(|| sk.encode_out(&mut out));
    assert!(message.starts_with("SLH-DSA cannot be used: "), "{message}");
    assert_eq!(out, [0u8; 64]);
}

/// The signer and verifiers of the three worker types, made while the module admits them.
pub struct Workers<'k> {
    pub signer: bouncycastle_pqc::slhdsa::HashSLHDSASigner<'k, SLHDSA_SHA2_128fParams, H>,
    pub hash_verifier:
        bouncycastle_pqc::slhdsa::HashSLHDSAVerifier<'k, SLHDSA_SHA2_128fParams, H, SIG_LEN>,
    pub verifier: bouncycastle_pqc::slhdsa::SLHDSAVerifier<'k, SLHDSA_SHA2_128fParams>,
}

/// One of each worker over `sk`, `pk` and `sig`.
pub fn workers<'k>(
    sk: &'k SLHDSA_SHA2_128fPrivateKey,
    pk: &'k SLHDSA_SHA2_128fPublicKey,
    sig: &'k Sig,
) -> Workers<'k> {
    Workers {
        signer: sk.as_prehash::<H>().create_signer_deterministic(&[]).unwrap(),
        hash_verifier: pk.as_prehash::<H>().create_verifier(&[]).unwrap(),
        verifier: pk.create_verifier_for(&sig[..], &[]).unwrap(),
    }
}

/// Every worker refuses data and refuses to finish, by panicking, and it is SLH-DSA's own check
/// that stops it, naming `cause`.
pub fn assert_workers_stopped(make: impl Fn() -> Workers<'static>, cause: &str) {
    let stopped = |message: String| {
        assert!(message.starts_with("SLH-DSA cannot be used"), "{message}");
        assert!(message.contains(cause), "{message}");
    };
    let mut w = make();
    stopped(panic_message(|| w.signer.do_update(b"after")));
    stopped(panic_message(|| w.hash_verifier.do_update(b"after")));
    stopped(panic_message(|| w.verifier.do_update(b"after")));
    let w = make();
    stopped(panic_message(|| w.signer.do_final()));
    stopped(panic_message(|| w.hash_verifier.do_verify_final(&[0u8; SIG_LEN])));
    stopped(panic_message(|| w.verifier.do_verify_final()));
}

/// Every service runs: keys are generated and checked, each way of signing gives a signature
/// its way of verifying accepts, and a private key encodes.
pub fn assert_every_service_admitted() {
    for (name, result) in services() {
        // The verifying services were handed the all-zero signature.
        let expected = if name.contains("verify") { Err(not_a_signature()) } else { Ok(()) };
        assert_eq!(result, expected, "{name}");
    }
    let (pk, sk) = SLHDSA_SHA2_128f::keygen(&mut rng()).unwrap();
    assert_eq!(SLHDSA_SHA2_128f::keypair_consistency_check(&pk, &sk), Ok(()));
    let (hsk, hpk) = (sk.as_prehash::<H>(), pk.as_prehash::<H>());
    let ph = H::hash(b"message");
    let mut sig = Box::new([0u8; SIG_LEN]);

    sk.sign_out(b"message", b"ctx", &mut rng(), &mut sig).unwrap();
    assert_eq!(pk.verify(b"message", b"ctx", &sig[..]), Ok(()));
    sk.sign_deterministic_out(b"message", b"ctx", &mut sig).unwrap();
    let mut verifier = pk.create_verifier_for(&sig[..], b"ctx").unwrap();
    verifier.do_update(b"mess");
    verifier.do_update(b"age");
    assert_eq!(verifier.do_verify_final(), Ok(()));

    hsk.sign_out(b"message", b"ctx", &mut rng(), &mut sig).unwrap();
    assert_eq!(hpk.verify(b"message", b"ctx", &sig[..]), Ok(()));
    hsk.sign_deterministic_out(b"message", b"ctx", &mut sig).unwrap();
    assert_eq!(hpk.verify_ph(&ph, b"ctx", &sig[..]), Ok(()));
    hsk.sign_ph_out(&ph, b"ctx", &mut rng(), &mut sig).unwrap();
    assert_eq!(hpk.verify(b"message", b"ctx", &sig[..]), Ok(()));
    hsk.sign_ph_deterministic_out(&ph, b"ctx", &mut sig).unwrap();
    assert_eq!(hpk.verify(b"message", b"ctx", &sig[..]), Ok(()));
    for hedged in [true, false] {
        let mut signer = if hedged {
            hsk.create_signer(b"ctx", &mut rng()).unwrap()
        } else {
            hsk.create_signer_deterministic(b"ctx").unwrap()
        };
        signer.do_update(b"mess");
        signer.do_update(b"age");
        *sig = signer.do_final().unwrap();
        let mut verifier = hpk.create_verifier(b"ctx").unwrap();
        verifier.do_update(b"message");
        assert_eq!(verifier.do_verify_final(&sig[..]), Ok(()));
    }

    sk.sign_internal_out(b"message", &[0x33; 16], &mut sig).unwrap();
    assert_eq!(pk.verify_internal(b"message", &sig), Ok(()));
    sk.sign_internal_deterministic_out(b"message", &mut sig).unwrap();
    assert_eq!(pk.verify_internal(b"message", &sig), Ok(()));
    let seed = [0x33u8; 16];
    let (pk, sk) = SLHDSA_SHA2_128fPrivateKey::keygen_internal(&seed, &seed, &seed);
    assert_eq!(SLHDSA_SHA2_128f::keypair_consistency_check(&pk, &sk), Ok(()));

    let encoded: [u8; 64] = sk.encode();
    assert!(SLHDSA_SHA2_128fPrivateKey::from_bytes(&encoded).unwrap() == sk);
}
