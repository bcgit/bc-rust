//! What the `module_gate_fips_*` and `integrity_fips_*` binaries share: every service of the
//! crate, run once end to end ([`make_every_service`]), and the assertions about them in the
//! FIPS 140-3 error state: none is made ([`assert_no_service_is_made`]), a worker or an HPKE
//! context made before it has stopped ([`assert_every_worker_stops`]), and so has a key
//! ([`assert_every_made_key_has_stopped`]).
//!
//! A refusal is asked for with arguments the function would refuse on their own account wherever
//! it has such an argument (an RNG of no strength, a key never filled, a context or a digest of
//! the wrong length, a ciphertext shorter than a tag), so that a gate that is not the first
//! thing the function does shows as the argument's error. A panic or a decoding's refusal is
//! matched by its message, which names the service that refused: a gate lower down (a hash's,
//! ML-KEM's) names another. The composite is over ML-DSA-44 with Ed25519 and HPKE over X25519:
//! the code is one generic body over the algorithms.
#![allow(dead_code)]

use bouncycastle_core::errors::{KEMError, KeyDecodingError, SignatureError, SymmetricCipherError};
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    OneShotSigningKey, OneShotVerifyingKey, SigningKey, VariableLengthOneShotSigningKey,
    VariableLengthSigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{
    KEMDecapsulator, KEMEncapsulator, KeyPairGenerator, PrivateKey, PublicKey, SignatureSigner,
    SignatureVerifier, VariableLengthSignatureSigner,
};
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::x25519::{X25519PrivateKey, X25519PublicKey};
use bouncycastle_hybrid::hpke::{
    ExportOnly, HPKEAuthRecipient, HPKEAuthSender, HPKEContext, HPKEError, HPKEParams,
    HPKERecipient, HPKESender, NT, Recipient, Sender,
};
use bouncycastle_hybrid::mldsa_composite::{
    CompositeMLDSA, CompositeMLDSAPreHasher, CompositeMLDSAPrivateKey, CompositeMLDSAPublicKey,
    MAX_CTX_LEN, MLDSA44_Ed25519_SHA512,
};
use bouncycastle_hybrid::x25519mlkem768::{
    CT_LEN, PK_LEN, SS_LEN, X25519MLKEM768PrivateKey, X25519MLKEM768PublicKey,
};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::GCM;
use std::panic::{AssertUnwindSafe, catch_unwind};

type A = MLDSA44_Ed25519_SHA512;
type CompositeSk = CompositeMLDSAPrivateKey<A>;
type CompositePk = CompositeMLDSAPublicKey<A>;
type PreHasher = CompositeMLDSAPreHasher<A>;
type Aead = AES128Key<GCM>;

/// The name each composite panic gives, the algorithm's.
pub const COMPOSITE: &str = "MLDSA44-Ed25519-SHA512";
const COMPOSITE_PK_LEN: usize = <A as CompositeMLDSA>::PK_LEN;
pub const COMPOSITE_SK_LEN: usize = <A as CompositeMLDSA>::SK_LEN;
const SIG_LEN: usize = <A as CompositeMLDSA>::SIG_MAX_LEN;
const PH_LEN: usize = <A as CompositeMLDSA>::PH_LEN;

const KEM: KEMError = KEMError::SelfTestNotPassed(SelfTestStatus::Failed);
const SIGNATURE: SignatureError = SignatureError::SelfTestNotPassed(SelfTestStatus::Failed);
const SETUP: HPKEError = HPKEError::KEMError(KEM);
const AEAD: HPKEError =
    HPKEError::AEADError(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed));

const MSG: &[u8] = b"the module-wide gate";
const CTX: &[u8] = b"a context";
/// Longer than a context may be.
const LONG_CTX: &[u8] = &[0; MAX_CTX_LEN + 1];
const CT: usize = MSG.len() + NT;

/// Runs `f`, which must panic, and returns its panic message.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let payload = catch_unwind(AssertUnwindSafe(f)).err().expect("the call must panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default()
}

/// The panic of `service` in the state the binary put the module in: the error state another
/// self-test's failure entered, or the failed software integrity test of the integrity
/// binaries.
pub fn stopped(service: &str) -> String {
    match error_state() {
        Some(SelfTestedAlgorithm::SoftwareIntegrity) => {
            format!("{service} cannot be used: {}", integrity::FAILURE_HELP)
        }
        failed => format!(
            "{service} cannot be used: the module is in the FIPS 140-3 error state since the {} \
             self-test failed",
            failed.expect("the module is in the error state").name()
        ),
    }
}

/// An RNG no algorithm accepts, and which would work whatever the module's state.
pub fn weak_rng() -> FixedSeedRNG<[u8; 256]> {
    let mut rng = FixedSeedRNG::new([0x5A; 256]);
    rng.set_security_strength(SecurityStrength::None);
    rng
}

fn assert_decoding_refused<K>(service: &str, decoded: Result<K, KeyDecodingError>) {
    let message = decoded.err().expect("the decoding is refused").0;
    let expected = format!("{service} cannot be used: the FIPS 140-3 module");
    assert!(message.starts_with(&expected), "{message}");
}

fn params() -> HPKEParams<'static, SHA256, Aead> {
    HPKEParams::new(b"info")
}

fn export_params() -> HPKEParams<'static, SHA256, ExportOnly> {
    HPKEParams::new(b"info")
}

fn filled<const LEN: usize>() -> KeyMaterial<LEN> {
    KeyMaterial::from_bytes(&[0xA5; LEN]).unwrap()
}

/// Keys, signatures and ciphertexts made before any failure.
pub struct Made {
    kem_pk: X25519MLKEM768PublicKey,
    kem_sk: X25519MLKEM768PrivateKey,
    kem_ct: [u8; CT_LEN],
    composite_pk: CompositePk,
    composite_sk: CompositeSk,
    sig: [u8; SIG_LEN],
    hpke_pk: X25519PublicKey,
    hpke_sk: X25519PrivateKey,
    enc: [u8; 32],
    debug: String,
}

impl Made {
    fn debug(&self) -> String {
        format!("{:?}{:?}{:?}{:?}", self.kem_pk, self.kem_sk, self.composite_pk, self.composite_sk)
    }
}

/// Every service, used: each must work, as this runs before any failure.
pub fn make_every_service() -> Made {
    let mut rng = DefaultRNG::default();

    // X25519MLKEM768: keys, the one-shots and the workers.
    let (kem_pk, kem_sk) = X25519MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let mut held = X25519MLKEM768PrivateKey::zeroized();
    X25519MLKEM768PrivateKey::generate_out(&mut rng, &mut held).unwrap();
    assert!(held != kem_sk);
    assert!(kem_sk.pub_key().unwrap() == kem_pk);
    assert!(X25519MLKEM768PublicKey::from_bytes(&kem_pk.encode()).unwrap() == kem_pk);
    let (kem_ct, ss) = kem_pk.encaps(&mut rng, RawSharedSecret).unwrap();
    assert_eq!(kem_sk.decaps(&kem_ct, RawSharedSecret).unwrap(), ss);
    let (mut ct, mut sent) = ([0u8; CT_LEN], KeyMaterial::<SS_LEN>::new());
    let mut received = KeyMaterial::<SS_LEN>::new();
    kem_pk.encaps_out(&mut rng, RawSharedSecret, &mut ct, &mut sent).unwrap();
    kem_sk.decaps_out(&ct, RawSharedSecret, &mut received).unwrap();
    assert_eq!(received, sent);
    let encapsulator = kem_pk.create_encapsulator(RawSharedSecret).unwrap();
    let decapsulator = kem_sk.create_decapsulator(RawSharedSecret).unwrap();
    let (ct, ss) = encapsulator.encaps(&mut rng).unwrap();
    assert_eq!(decapsulator.decaps(&ct).unwrap(), ss);
    encapsulator.encaps_out(&mut rng, &mut { ct }, &mut sent).unwrap();
    decapsulator.decaps_out(&ct, &mut received).unwrap();
    assert_eq!(received, ss);

    // Composite ML-DSA: keys, the one-shots, the workers and the forms over a digest.
    let (composite_pk, composite_sk) = CompositeSk::generate(&mut rng).unwrap();
    let mut held = CompositeSk::zeroized();
    CompositeSk::generate_out(&mut rng, &mut held).unwrap();
    assert!(held != composite_sk);
    assert!(composite_sk.pub_key().unwrap() == composite_pk);
    let bytes: [u8; COMPOSITE_SK_LEN] = composite_sk.encode();
    assert!(CompositeSk::from_bytes(&bytes).unwrap() == composite_sk);
    CompositeSk::from_bytes_out(&bytes, &mut held).unwrap();
    assert!(held == composite_sk);
    let bytes: [u8; COMPOSITE_PK_LEN] = composite_pk.encode();
    assert!(CompositePk::from_bytes(&bytes).unwrap() == composite_pk);
    let sig: [u8; SIG_LEN] = composite_sk.sign(MSG, CTX, &mut rng).unwrap();
    composite_pk.verify(MSG, CTX, &sig).unwrap();
    let mut out = [0u8; SIG_LEN];
    composite_sk.sign_variable_length_out(MSG, CTX, &mut rng, &mut out).unwrap();
    composite_pk.verify(MSG, CTX, &out).unwrap();
    let mut signer = SigningKey::<A, SIG_LEN>::create_signer(&composite_sk, CTX, &mut rng).unwrap();
    signer.do_update(MSG);
    signer.do_final_out(&mut out).unwrap();
    composite_pk.verify(MSG, CTX, &out).unwrap();
    let mut signer = composite_sk.create_variable_length_signer(CTX, &mut rng).unwrap();
    signer.do_update(MSG);
    signer.do_final_out(&mut out).unwrap();
    let mut verifier = composite_pk.create_verifier(CTX).unwrap();
    verifier.do_update(MSG);
    verifier.do_verify_final(&out).unwrap();
    let (mut ph, mut again) = ([0u8; PH_LEN], [0u8; PH_LEN]);
    let mut hasher = PreHasher::new();
    hasher.do_update(MSG);
    hasher.do_final_out(&mut ph).unwrap();
    PreHasher::hash_out(MSG, &mut again).unwrap();
    assert_eq!(ph, again);
    composite_sk.sign_ph_out(&ph, CTX, &mut rng, &mut out).unwrap();
    composite_pk.verify_ph(&ph, CTX, &out).unwrap();

    // HPKE: the four setups, the context's steps and the single-shot forms.
    let (hpke_pk, hpke_sk) = X25519PrivateKey::generate(&mut rng).unwrap();
    let (enc, mut sender) = hpke_pk.setup_sender(&mut rng, params()).unwrap();
    let mut recipient = hpke_sk.setup_recipient(&enc, params()).unwrap();
    hpke_exchange(&mut sender, &mut recipient);
    let (auth_enc, mut sender) = hpke_pk.setup_auth_sender(&mut rng, &hpke_sk, params()).unwrap();
    let mut recipient = hpke_sk.setup_auth_recipient(&auth_enc, &hpke_pk, params()).unwrap();
    hpke_exchange(&mut sender, &mut recipient);
    let (mut ct, mut pt) = ([0u8; CT], [0u8; MSG.len()]);
    let (single, _) = hpke_pk.seal_out(&mut rng, params(), b"", MSG, &mut ct).unwrap();
    hpke_sk.open_out(&single, params(), b"", &ct, &mut pt).unwrap();
    assert_eq!(pt, MSG);
    let mut sent = KeyMaterial::<32>::new();
    let mut received = KeyMaterial::<32>::new();
    let (single, _) = hpke_pk.send_export_out(&mut rng, export_params(), b"", &mut sent).unwrap();
    hpke_sk.receive_export_out(&single, export_params(), b"", &mut received).unwrap();
    assert_eq!(received, sent);

    let mut made = Made {
        kem_pk,
        kem_sk,
        kem_ct,
        composite_pk,
        composite_sk,
        sig,
        hpke_pk,
        hpke_sk,
        enc,
        debug: String::new(),
    };
    made.debug = made.debug();
    made
}

/// One message and one export from `sender` to `recipient`.
fn hpke_exchange(
    sender: &mut HPKEContext<Sender, SHA256, Aead>,
    recipient: &mut HPKEContext<Recipient, SHA256, Aead>,
) {
    let (mut ct, mut pt) = ([0u8; CT], [0u8; MSG.len()]);
    sender.seal_out(b"aad", MSG, &mut ct).unwrap();
    recipient.open_out(b"aad", &ct, &mut pt).unwrap();
    assert_eq!(pt, MSG);
    assert_eq!(sender.export::<32>(b""), recipient.export::<32>(b""));
}

/// No service is made or run: each refuses with `SelfTestNotPassed`, ahead of the error its
/// arguments would otherwise get, or panics naming the service.
pub fn assert_no_service_is_made() {
    // X25519MLKEM768: a key pair, the RNG being too weak for one, and what a key never filled
    // would be refused for.
    let rng = &mut weak_rng();
    let unfilled = X25519MLKEM768PrivateKey::zeroized();
    assert!(format!("{unfilled:?}").contains("no key"));
    assert_eq!(X25519MLKEM768PrivateKey::generate(rng).err(), Some(KEM));
    let mut held = X25519MLKEM768PrivateKey::zeroized();
    assert_eq!(X25519MLKEM768PrivateKey::generate_out(rng, &mut held), Err(KEM));
    assert!(held == unfilled);
    assert_decapsulation_refused(&unfilled, &[0; CT_LEN]);
    assert_eq!(unfilled.pub_key().err(), Some(KEM));
    for bytes in [&[0u8; PK_LEN][..], &[0; 5]] {
        assert_decoding_refused("X25519MLKEM768", X25519MLKEM768PublicKey::from_bytes(bytes));
    }

    // Composite ML-DSA, likewise.
    let unfilled = CompositeSk::zeroized();
    assert!(format!("{unfilled:?}").contains("no key"));
    assert_eq!(CompositeSk::generate(rng).err(), Some(SIGNATURE));
    let mut held = CompositeSk::zeroized();
    assert_eq!(CompositeSk::generate_out(rng, &mut held), Err(SIGNATURE));
    assert!(held == unfilled);
    for bytes in [&[0x11u8; COMPOSITE_SK_LEN][..], &[0x11; 5]] {
        assert_decoding_refused("Composite ML-DSA", CompositeSk::from_bytes(bytes));
        assert_decoding_refused("Composite ML-DSA", CompositeSk::from_bytes_out(bytes, &mut held));
        assert!(held == unfilled);
    }
    for bytes in [&[0x11u8; COMPOSITE_PK_LEN][..], &[0x11; 5]] {
        assert_decoding_refused("Composite ML-DSA", CompositePk::from_bytes(bytes));
    }
    assert_eq!(unfilled.pub_key().err(), Some(SIGNATURE));
    assert_encoding_refused(&unfilled);
    assert_signing_refused(&unfilled);
    assert_eq!(panic_message(PreHasher::new), stopped(COMPOSITE));
    assert_eq!(panic_message(PreHasher::default), stopped(COMPOSITE));
    // A buffer too short for the digest.
    let mut out = [0xA5u8; 5];
    assert_eq!(PreHasher::hash_out(MSG, &mut out), Err(SIGNATURE));
    assert_eq!(out, [0; 5]);

    // HPKE. Decoding an X25519 public key is no service.
    let pk = X25519PublicKey::from_bytes(&[9; 32]).unwrap();
    assert_hpke_refused(&pk, &X25519PrivateKey::zeroized(), &[9; 32]);
}

/// The writing out of a composite private key, each form panicking and leaving nothing.
pub fn assert_encoding_refused(sk: &CompositeSk) {
    let mut out = [0xA5u8; COMPOSITE_SK_LEN];
    assert_eq!(panic_message(|| sk.encode_out(&mut out)), stopped(COMPOSITE));
    assert_eq!(out, [0; COMPOSITE_SK_LEN]);
    assert_eq!(panic_message(|| PrivateKey::encode(sk)), stopped(COMPOSITE));
}

fn assert_decapsulation_refused(sk: &X25519MLKEM768PrivateKey, ct: &[u8; CT_LEN]) {
    assert_eq!(sk.create_decapsulator(RawSharedSecret).err(), Some(KEM));
    assert_eq!(sk.decaps(ct, RawSharedSecret).err(), Some(KEM));
    let mut ss = filled::<SS_LEN>();
    assert_eq!(sk.decaps_out(ct, RawSharedSecret, &mut ss), Err(KEM));
    assert_eq!(ss.key_len(), 0);
}

/// Every way to sign: the context is too long, and the digest of the wrong length.
fn assert_signing_refused(sk: &CompositeSk) {
    let rng = &mut weak_rng();
    assert_eq!(SigningKey::<A, SIG_LEN>::create_signer(sk, LONG_CTX, rng).err(), Some(SIGNATURE));
    assert_eq!(sk.create_variable_length_signer(LONG_CTX, rng).err(), Some(SIGNATURE));
    let mut out = [0xA5u8; SIG_LEN];
    assert_eq!(sk.sign_out(MSG, LONG_CTX, rng, &mut out), Err(SIGNATURE));
    assert_eq!(out, [0; SIG_LEN]);
    out.fill(0xA5);
    assert_eq!(sk.sign_variable_length_out(MSG, LONG_CTX, rng, &mut out), Err(SIGNATURE));
    assert_eq!(out, [0; SIG_LEN]);
    out.fill(0xA5);
    assert_eq!(sk.sign_ph_out(&[0; 5], LONG_CTX, rng, &mut out), Err(SIGNATURE));
    assert_eq!(out, [0; SIG_LEN]);
    #[cfg(feature = "alloc")]
    assert_eq!(sk.sign_ph(&[0; 5], LONG_CTX, rng).err(), Some(SIGNATURE));
}

/// Every setup and single-shot form of HPKE, whose refusal is the KEM step's.
fn assert_hpke_refused(pk: &X25519PublicKey, sk: &X25519PrivateKey, enc: &[u8; 32]) {
    let rng = &mut weak_rng();
    assert_eq!(pk.setup_sender(rng, params()).err(), Some(SETUP));
    assert_eq!(sk.setup_recipient(enc, params()).err(), Some(SETUP));
    assert_eq!(pk.setup_auth_sender(rng, sk, params()).err(), Some(SETUP));
    assert_eq!(sk.setup_auth_recipient(enc, pk, params()).err(), Some(SETUP));

    let mut out = [0xA5u8; CT];
    assert_eq!(pk.seal_out(rng, params(), b"", MSG, &mut out).err(), Some(SETUP));
    assert_eq!(out, [0; CT]);
    out.fill(0xA5);
    assert_eq!(pk.auth_seal_out(rng, sk, params(), b"", MSG, &mut out).err(), Some(SETUP));
    assert_eq!(out, [0; CT]);
    out.fill(0xA5);
    assert_eq!(sk.open_out(enc, params(), b"", &[0; CT], &mut out), Err(SETUP));
    assert_eq!(out, [0; CT]);
    out.fill(0xA5);
    assert_eq!(sk.auth_open_out(enc, pk, params(), b"", &[0; CT], &mut out), Err(SETUP));
    assert_eq!(out, [0; CT]);
    #[cfg(feature = "alloc")]
    {
        assert_eq!(pk.seal(rng, params(), b"", MSG).err(), Some(SETUP));
        assert_eq!(pk.auth_seal(rng, sk, params(), b"", MSG).err(), Some(SETUP));
        assert_eq!(sk.open(enc, params(), b"", &[0; CT]).err(), Some(SETUP));
        assert_eq!(sk.auth_open(enc, pk, params(), b"", &[0; CT]).err(), Some(SETUP));
    }

    let mut out = filled::<32>();
    assert_eq!(pk.send_export_out(rng, export_params(), b"", &mut out).err(), Some(SETUP));
    assert_eq!(out.key_len(), 0);
    let mut out = filled::<32>();
    assert_eq!(pk.auth_send_export_out(rng, sk, export_params(), b"", &mut out).err(), Some(SETUP));
    assert_eq!(out.key_len(), 0);
    let mut out = filled::<32>();
    assert_eq!(sk.receive_export_out(enc, export_params(), b"", &mut out), Err(SETUP));
    assert_eq!(out.key_len(), 0);
    let mut out = filled::<32>();
    assert_eq!(sk.auth_receive_export_out(enc, pk, export_params(), b"", &mut out), Err(SETUP));
    assert_eq!(out.key_len(), 0);
}

/// The keys made before the failure are used for nothing, while what is no service works.
pub fn assert_every_made_key_has_stopped(made: &Made) {
    // Printed, copied and compared as before, and the public ones encoded.
    assert_eq!(made.debug(), made.debug);
    assert!(made.kem_sk.clone() == made.kem_sk && made.kem_pk.clone() == made.kem_pk);
    assert!(made.composite_sk.clone() == made.composite_sk);
    assert!(made.composite_pk.clone() == made.composite_pk);
    let kem_pk = made.kem_pk.encode();
    let composite_pk: [u8; COMPOSITE_PK_LEN] = made.composite_pk.encode();
    assert_decoding_refused("X25519MLKEM768", X25519MLKEM768PublicKey::from_bytes(&kem_pk));
    assert_decoding_refused("Composite ML-DSA", CompositePk::from_bytes(&composite_pk));

    let rng = &mut weak_rng();
    assert_eq!(made.kem_sk.pub_key().err(), Some(KEM));
    assert_eq!(made.kem_pk.create_encapsulator(RawSharedSecret).err(), Some(KEM));
    assert_eq!(made.kem_pk.encaps(rng, RawSharedSecret).err(), Some(KEM));
    let (mut ct, mut ss) = ([0xA5; CT_LEN], filled::<SS_LEN>());
    assert_eq!(made.kem_pk.encaps_out(rng, RawSharedSecret, &mut ct, &mut ss), Err(KEM));
    assert_eq!((ct, ss.key_len()), ([0; CT_LEN], 0));
    assert_decapsulation_refused(&made.kem_sk, &made.kem_ct);

    assert_eq!(made.composite_sk.pub_key().err(), Some(SIGNATURE));
    assert_encoding_refused(&made.composite_sk);
    assert_signing_refused(&made.composite_sk);
    // A good signature, with a good context and one too long: the refusal is no verdict on it.
    for ctx in [CTX, LONG_CTX] {
        assert_eq!(made.composite_pk.create_verifier(ctx).err(), Some(SIGNATURE));
        assert_eq!(made.composite_pk.verify(MSG, ctx, &made.sig), Err(SIGNATURE));
        assert_eq!(made.composite_pk.verify_ph(&[0; 5], ctx, &made.sig), Err(SIGNATURE));
    }

    assert_hpke_refused(&made.hpke_pk, &made.hpke_sk, &made.enc);
}

/// Makes every worker and HPKE context, runs `fail`, which puts the module in the error state,
/// and asserts that each has stopped at every step it has.
pub fn assert_every_worker_stops(made: &Made, fail: impl FnOnce()) {
    let mut rng = DefaultRNG::default();
    let encapsulator = made.kem_pk.create_encapsulator(RawSharedSecret).unwrap();
    let decapsulator = made.kem_sk.create_decapsulator(RawSharedSecret).unwrap();
    let mut fixed =
        SigningKey::<A, SIG_LEN>::create_signer(&made.composite_sk, CTX, &mut rng).unwrap();
    let mut variable = made.composite_sk.create_variable_length_signer(CTX, &mut rng).unwrap();
    let mut verifier = made.composite_pk.create_verifier(CTX).unwrap();
    let mut hasher = PreHasher::new();
    fixed.do_update(MSG);
    variable.do_update(MSG);
    verifier.do_update(MSG);
    hasher.do_update(MSG);
    let (enc, mut sender) = made.hpke_pk.setup_sender(&mut rng, params()).unwrap();
    let mut recipient = made.hpke_sk.setup_recipient(&enc, params()).unwrap();
    let mut sealed = [0u8; CT];
    sender.seal_out(b"", MSG, &mut sealed).unwrap();
    let (_, exporter) = made.hpke_pk.setup_sender(&mut rng, export_params()).unwrap();

    fail();

    // The RNG is too weak, which is the error an encapsulation would get.
    let rng = &mut weak_rng();
    let (mut ct, mut ss) = ([0xA5; CT_LEN], filled::<SS_LEN>());
    assert_eq!(encapsulator.encaps_out(rng, &mut ct, &mut ss), Err(KEM));
    assert_eq!((ct, ss.key_len()), ([0; CT_LEN], 0));
    assert_eq!(encapsulator.encaps(rng).err(), Some(KEM));
    let mut ss = filled::<SS_LEN>();
    assert_eq!(decapsulator.decaps_out(&made.kem_ct, &mut ss), Err(KEM));
    assert_eq!(ss.key_len(), 0);
    assert_eq!(decapsulator.decaps(&made.kem_ct).err(), Some(KEM));

    assert_eq!(panic_message(|| fixed.do_update(MSG)), stopped(COMPOSITE));
    assert_eq!(panic_message(|| variable.do_update(MSG)), stopped(COMPOSITE));
    assert_eq!(panic_message(|| verifier.do_update(MSG)), stopped(COMPOSITE));
    assert_eq!(panic_message(|| hasher.do_update(MSG)), stopped(COMPOSITE));
    // The finals return the refusal: the hash underneath, which can only panic, is not reached.
    let mut out = [0xA5u8; SIG_LEN];
    assert_eq!(fixed.do_final_out(&mut out), Err(SIGNATURE));
    assert_eq!(out, [0; SIG_LEN]);
    out.fill(0xA5);
    assert_eq!(variable.do_final_out(&mut out), Err(SIGNATURE));
    assert_eq!(out, [0; SIG_LEN]);
    assert_eq!(verifier.do_verify_final(&made.sig), Err(SIGNATURE));
    let mut out = [0xA5u8; 5];
    assert_eq!(hasher.do_final_out(&mut out), Err(SIGNATURE));
    assert_eq!(out, [0; 5]);

    // Good input, and input the AEAD would refuse.
    let mut out = [0xA5u8; CT];
    assert_eq!(sender.seal_out(b"", MSG, &mut out), Err(AEAD));
    assert_eq!(out, [0; CT]);
    for ct in [&sealed[..], &[0; 5]] {
        let mut out = [0xA5u8; MSG.len()];
        assert_eq!(recipient.open_out(b"", ct, &mut out), Err(AEAD));
        assert_eq!(out, [0; MSG.len()]);
    }
    #[cfg(feature = "alloc")]
    {
        assert_eq!(sender.seal(b"", MSG).err(), Some(AEAD));
        assert_eq!(recipient.open(b"", &sealed).err(), Some(AEAD));
    }
    let mut out = filled::<32>();
    assert_eq!(panic_message(|| sender.export_out(b"", &mut out)), stopped("HPKE"));
    assert_eq!(out.key_len(), 0);
    assert_eq!(panic_message(|| recipient.export::<32>(b"")), stopped("HPKE"));
    assert_eq!(panic_message(|| exporter.export::<32>(b"")), stopped("HPKE"));
}
