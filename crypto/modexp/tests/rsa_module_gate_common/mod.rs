//! What the `rsa_module_gate_fips_*`, `rsa_signature_fips_*`, `rsa_keygen_fips_*`,
//! `rsa_oaep_fips_*`, `rsa_rsasve_fips_*` and `rsa_integrity_fips_*` binaries share: every RSA
//! service, run once end to end ([`generate_keys`], [`make_every_service`]), and the assertions
//! about them in the FIPS 140-3 error state: none is made ([`assert_no_service_is_made`]), a worker
//! made before it has stopped ([`assert_every_worker_stops`]), and so has a key
//! ([`assert_every_made_key_has_stopped`]).
//!
//! A refusal is asked for with arguments the function would refuse on their own account wherever
//! it has such an argument (an RNG below the size's strength, a key never filled, an even prime,
//! a hash of the wrong length), so that a gate that is not the first thing the function does
//! shows as the argument's error. A panic is matched by its whole message, which names the
//! service that refused: a gate lower down (a hash's) names another. Everything is at RSA-2048:
//! the code is one generic body over the sizes.
#![allow(dead_code)]

use bouncycastle_core::errors::{
    KEMError, KeyDecodingError, KeyMaterialError, KeyTransportError, SignatureError,
};
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kdf_params::{KDFParams, KeyLen, RawSharedSecret};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::key_transport_key::{KeyTransportDecryptingKey, KeyTransportEncryptingKey};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotSigningKey,
    OneShotVerifyingKey, SigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{
    Algorithm, KEMDecapsulator, KEMEncapsulator, KeyPairGenerator, PrivateKey, PublicKey,
    SignatureSigner, SignatureVerifier,
};
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::rsa::keygen::{is_probable_prime, keygen_from_rng};
use bouncycastle_modexp::rsa::modexp::{MontgomeryContext, mod_pow, mod_pow_public_exponent};
use bouncycastle_modexp::rsa::rsa_2048::{
    PK_LEN, RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256, RSA2048KEMPrivateKey,
    RSA2048KEMPublicKey, SIG_LEN, SK_LEN,
};
use bouncycastle_modexp::rsa::{
    NoSalt, OAEPParams, RSA2048, RSADeterministicSignatureAlgorithm, RSAPrivateComponents,
    RSAPrivateKey, RSAPublicComponents, RSAPublicKey, RSARandomizedSignatureAlgorithm, RSASSA_PSS,
    RSASignatureAlgorithm, RSASigningSize, RSASize, ValidatedRSAKEMPublicKey,
    ValidatedRSAPublicKey, sign_from_hash, sign_from_hash_deterministic, sign_from_hash_with_salt,
    verify_from_hash,
};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_utils::secret::Secret;
use std::panic::{AssertUnwindSafe, catch_unwind};

type Pss = RSA2048_PSS_SHA256;
type Pkcs1 = RSA2048_PKCS1_v1_5_SHA256;
/// RSASSA-PSS with no salt, whose encoding is the deterministic trait's.
type PssNoSalt = RSASSA_PSS<RSA2048, SHA256, NoSalt<SHA256>>;
type Components = RSAPrivateComponents<RSA2048>;

const SIGNATURE: SignatureError = SignatureError::SelfTestNotPassed(SelfTestStatus::Failed);
const KEM: KEMError = KEMError::SelfTestNotPassed(SelfTestStatus::Failed);
const TRANSPORT: KeyTransportError = KeyTransportError::SelfTestNotPassed(SelfTestStatus::Failed);

const MSG: &[u8] = b"the module-wide gate";
const LABEL: &[u8] = b"a label";
const INFO: &[u8] = b"rsa module gate tests";
const SALT: [u8; 32] = [0x5A; 32];
pub const E: u64 = 65_537;

// The key of the `rsa` module docs' example (Wycheproof's rsa_pkcs1_2048_sig_gen_test.json).
pub const P: [u64; 16] = [
    0x0ea36cfb3a5b18f1, 0x48a6e65332119129, 0x110ad9e7b48a1c93, 0x569156b90113e2e9,
    0xe79813a575cfad9c, 0x69d659d143ec6f17, 0xe81e6bab5ddaa783, 0xbff1c5b80a69f788,
    0x978f6c35814f50ee, 0xe6a289ad4cfbf78f, 0x34d5681e5809d415, 0xbb028bda42eeb5d2,
    0x41c56e4de086b0d5, 0x58b8d1e24f3b55d0, 0xfb5248247d98cb7d, 0xdc431050f782e894,
];
pub const Q: [u64; 16] = [
    0x669f140cfbc20f25, 0xb97bb03677207d95, 0xfd4e06f3ed7299d4, 0x160f90536abc9492,
    0xf5b131f39098f7bc, 0xae8d72c57088d7ab, 0x89b94fbde542aba9, 0x3d3f9880ec47d5e0,
    0x1378a6868af3b7a0, 0x5544070beb057c94, 0x16611debc472fac4, 0xe500ffb79f5b8868,
    0x308a5e32196603b2, 0xea5fb19eb4eabc38, 0x122273ae3222b598, 0xbd1a81e7977f9898,
];
/// Even, so no prime of a key.
const EVEN: [u64; 16] = [2; 16];

/// The encoding of a public key of either kind, whoever has its factors: `E` under the largest
/// 2048-bit modulus that the decoder takes, which is the largest that no prime below 1024 divides.
pub fn kem_public_key_bytes() -> [u8; PK_LEN] {
    let mut bytes = [0xFFu8; PK_LEN];
    bytes[SIG_LEN..].copy_from_slice(&E.to_be_bytes());
    for low in (1..=u16::MAX).rev().step_by(2) {
        bytes[SIG_LEN - 2..SIG_LEN].copy_from_slice(&low.to_be_bytes());
        if RSA2048KEMPublicKey::from_bytes(&bytes).is_ok() {
            return bytes;
        }
    }
    panic!("no modulus without a small factor in 2^15 odd numbers")
}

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

/// An RNG no size accepts, and which would work whatever the module's state.
pub fn weak_rng() -> FixedSeedRNG<[u8; 256]> {
    let mut rng = strong_rng();
    rng.set_security_strength(SecurityStrength::None);
    rng
}

/// A deterministic RNG at 256 bits, which works whatever the module's state (a Hash_DRBG stops
/// in the error state when its own `fips` feature is on).
fn strong_rng() -> FixedSeedRNG<[u8; 256]> {
    let mut rng =
        FixedSeedRNG::new(core::array::from_fn::<u8, 256, _>(|i| (i as u8).wrapping_mul(7) | 1));
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

/// The refusal of a decoding, which has no `SelfTestNotPassed` to carry.
pub fn assert_decoding_refused(e: Option<KeyDecodingError>) {
    let message = e.expect("the decoding is refused").0;
    assert!(message.starts_with("RSA cannot be used: the FIPS 140-3 module"), "{message}");
}

fn be(limbs: &[u64; 16]) -> [u8; 128] {
    let mut out = [0u8; 128];
    for (bytes, limb) in out.chunks_exact_mut(8).zip(limbs.iter().rev()) {
        bytes.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn oaep() -> OAEPParams<'static, SHA256> {
    OAEPParams::new(LABEL)
}

fn secret<const LEN: usize>() -> KeyMaterial<LEN> {
    KeyMaterial::from_bytes(&[0xA5; LEN]).unwrap()
}

/// Keys, signatures and ciphertexts made before any failure.
pub struct Made {
    pss: RSAPrivateKey<Pss>,
    pkcs1: RSAPrivateKey<Pkcs1>,
    kem: RSA2048KEMPrivateKey,
    pss_sig: [u8; SIG_LEN],
    pkcs1_sig: [u8; SIG_LEN],
    sve_ct: [u8; SIG_LEN],
    hkdf_ct: [u8; SIG_LEN],
    oaep_ct: [u8; SIG_LEN],
    debug: String,
}

/// Key generation, by value and into a held key. Apart from [`make_every_service`], since it is
/// most of the time either takes in an unoptimized build and what it leaves is no worker.
pub fn generate_keys() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = RSAPrivateKey::<Pss>::generate(&mut rng).unwrap();
    assert_eq!(sk.pub_key().unwrap(), pk);
    let mut held = RSA2048KEMPrivateKey::zeroized();
    RSA2048KEMPrivateKey::generate_out(&mut rng, &mut held).unwrap();
    assert!(held != RSA2048KEMPrivateKey::zeroized());
}

/// Every service but key generation, used: each must work, as this runs before any failure.
pub fn make_every_service() -> Made {
    let mut rng = DefaultRNG::default();
    // Every way a key is made from its numbers, and what computes over one.
    let pss = RSAPrivateKey::<Pss>::from_primes(&P, &Q, E).unwrap();
    let pkcs1 = RSAPrivateKey::<Pkcs1>::from_be_primes(&be(&P), &be(&Q), &[1, 0, 1]).unwrap();
    let kem = RSA2048KEMPrivateKey::from_primes(&P, &Q, E).unwrap();
    let mut d = [0u8; SIG_LEN];
    pss.components().private_exponent_be_out(&mut d).unwrap();
    pss.components().check_private_exponent_be(&d).unwrap();
    // The size of a key's own encoding, in and out.
    let bytes: [u8; SK_LEN] = PrivateKey::encode(&pss);
    assert!(RSAPrivateKey::<Pss>::from_bytes(&bytes).unwrap() == pss);
    assert!(RSA2048KEMPrivateKey::from_bytes(&bytes).unwrap() == kem);
    let mut out = [0u8; SK_LEN];
    assert_eq!(PrivateKey::encode_out(&kem, &mut out), SK_LEN);
    assert_eq!(out, bytes);
    let half = |i: usize| &bytes[i * 128..(i + 1) * 128];
    let e = &bytes[5 * 128..];
    assert!(
        Components::from_be_crt(half(0), half(1), half(2), half(3), half(4), e).unwrap()
            == *pss.components()
    );

    // Signatures: the one-shots, the workers and the functions of a hash.
    let (pss_pk, pkcs1_pk) = (pss.pub_key().unwrap(), pkcs1.pub_key().unwrap());
    let pss_sig: [u8; SIG_LEN] = pss.sign(MSG, (), &mut rng).unwrap();
    pss_pk.verify(MSG, (), &pss_sig).unwrap();
    let pkcs1_sig: [u8; SIG_LEN] = pkcs1.sign_deterministic(MSG, ()).unwrap();
    pkcs1_pk.verify(MSG, (), &pkcs1_sig).unwrap();
    let m_hash = [0x11u8; 32];
    let sig = sign_from_hash(&pss, &m_hash, &mut rng).unwrap();
    verify_from_hash(&pss_pk, &m_hash, &sig).unwrap();
    let sig = sign_from_hash_with_salt(&pss, &m_hash, &SALT).unwrap();
    verify_from_hash(&pss_pk, &m_hash, &sig).unwrap();
    let sig = sign_from_hash_deterministic(&pkcs1, &m_hash).unwrap();
    verify_from_hash(&pkcs1_pk, &m_hash, &sig).unwrap();

    // Key establishment.
    let kem_pk = kem.pub_key().unwrap();
    let (sve_ct, ss) = kem_pk.encaps(&mut rng, RawSharedSecret).unwrap();
    assert_eq!(kem.decaps(&sve_ct, RawSharedSecret).unwrap().ref_to_bytes(), ss.ref_to_bytes());
    let hkdf = HKDFDescription::<SHA256>::new();
    let params = KDFParams::new(&hkdf, INFO, KeyLen::<32>);
    let (hkdf_ct, ss) = kem_pk.encaps(&mut rng, params).unwrap();
    assert_eq!(kem.decaps(&hkdf_ct, params).unwrap().ref_to_bytes(), ss.ref_to_bytes());
    let (oaep_ct, ss) = kem_pk.encaps(&mut rng, oaep()).unwrap();
    assert_eq!(kem.decaps(&oaep_ct, oaep()).unwrap().ref_to_bytes(), ss.ref_to_bytes());
    let ct = kem_pk.transport(&mut rng, oaep(), &secret::<32>()).unwrap();
    assert_eq!(*kem.recover::<32>(&ct, oaep()).unwrap(), [0xA5; 32]);

    // The arithmetic that is a service.
    let ctx = MontgomeryContext::<2>::for_public_modulus(&[7, 0]).unwrap();
    assert_eq!(mod_pow::<2, 4, 5>(&[3, 0], &[5, 0], &ctx), [5, 0]);
    assert_eq!(mod_pow_public_exponent::<2, 4, 5>(&[3, 0], 5, &ctx), [5, 0]);
    let rounds = RSA2048::MR_ROUNDS;
    assert_eq!(
        is_probable_prime::<2, 4, 5>(&[0xffff_ffff_ffff_ffc5, 0], rounds, &mut rng),
        Ok(true)
    );

    let debug = format!("{pss:?}{kem:?}");
    Made { pss, pkcs1, kem, pss_sig, pkcs1_sig, sve_ct, hkdf_ct, oaep_ct, debug }
}

/// No service is made or run: each refuses with `SelfTestNotPassed`, ahead of the error its
/// arguments would otherwise get, or panics naming the service.
pub fn assert_no_service_is_made() {
    // Public keys are decoded and encoded, and `Debug` works.
    let pk_bytes = kem_public_key_bytes();
    let pss_pk = RSAPublicKey::<Pss>::from_bytes(&pk_bytes).unwrap();
    assert_eq!(PublicKey::encode(&pss_pk), pk_bytes);
    let kem_pk = RSA2048KEMPublicKey::from_bytes(&kem_public_key_bytes()).unwrap();
    let pss = RSAPrivateKey::<Pss>::zeroized();
    let kem = RSA2048KEMPrivateKey::zeroized();
    assert!(format!("{pss:?}{kem:?}").contains("no key"));
    assert_eq!(
        pss.pub_key().err(),
        Some(SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    );

    // Even numbers, which trial division refuses without a draw.
    assert_eq!(
        is_probable_prime::<2, 4, 5>(&[4, 0], RSA2048::MR_ROUNDS, &mut weak_rng()),
        Err(SIGNATURE)
    );

    // A private key from its numbers: even primes, and an exponent too long.
    let x = &EVEN;
    assert_eq!(Components::from_primes(x, x, E).err(), Some(SIGNATURE));
    assert_eq!(Components::from_crt_components(x, x, x, x, x, E).err(), Some(SIGNATURE));
    assert_eq!(Components::from_be_primes(&[2], &[2], &[1; 9]).err(), Some(SIGNATURE));
    let two: &[u8] = &[2];
    assert_eq!(Components::from_be_crt(two, two, two, two, two, &[1; 9]).err(), Some(SIGNATURE));
    assert_eq!(RSAPrivateKey::<Pss>::from_primes(x, x, E).err(), Some(SIGNATURE));
    assert_eq!(RSAPrivateKey::<Pss>::from_crt_components(x, x, x, x, x, E).err(), Some(SIGNATURE));
    assert_eq!(RSAPrivateKey::<Pss>::from_be_primes(two, two, &[1; 9]).err(), Some(SIGNATURE));
    assert_eq!(
        RSAPrivateKey::<Pss>::from_be_crt(two, two, two, two, two, &[1; 9]).err(),
        Some(SIGNATURE)
    );
    assert_eq!(RSA2048KEMPrivateKey::from_primes(x, x, E).err(), Some(KEM));
    assert_eq!(RSA2048KEMPrivateKey::from_crt_components(x, x, x, x, x, E).err(), Some(KEM));
    assert_eq!(RSA2048KEMPrivateKey::from_be_primes(two, two, &[1; 9]).err(), Some(KEM));
    assert_eq!(
        RSA2048KEMPrivateKey::from_be_crt(two, two, two, two, two, &[1; 9]).err(),
        Some(KEM)
    );
    // Decoding, at the right length and another.
    assert_decoding_refused(RSAPrivateKey::<Pss>::from_bytes(&[2; SK_LEN]).err());
    assert_decoding_refused(RSAPrivateKey::<Pss>::from_bytes(&[2; 5]).err());
    assert_decoding_refused(RSA2048KEMPrivateKey::from_bytes(&[2; SK_LEN]).err());
    assert_decoding_refused(RSA2048KEMPrivateKey::from_bytes(&[2; 5]).err());

    // What computes over a private key, or writes it out; the key was never filled.
    let mut d = [0xA5u8; SIG_LEN];
    assert_eq!(pss.components().private_exponent_be_out(&mut d), Err(SIGNATURE));
    assert_eq!(d, [0; SIG_LEN]);
    assert_eq!(pss.components().check_private_exponent_be(&d), Err(SIGNATURE));
    assert_encoding_refused(&pss);
    assert_encoding_refused(&kem);

    assert_no_signature_service_is_made();

    assert_encapsulation_refused(&kem_pk);
    assert_decapsulation_refused(&kem, &[0; SIG_LEN], &[0; SIG_LEN], &[0; SIG_LEN]);

    // The exponentiations; a context is not one.
    let ctx = MontgomeryContext::<2>::for_public_modulus(&[7, 0]).unwrap();
    let service = "RSA modular exponentiation";
    assert_eq!(panic_message(|| mod_pow::<2, 4, 5>(&[3, 0], &[5, 0], &ctx)), stopped(service));
    assert_eq!(
        panic_message(|| mod_pow_public_exponent::<2, 4, 5>(&[3, 0], 5, &ctx)),
        stopped(service)
    );
}

/// No RSA signature is made or verified, nor encoded, and no key pair is generated or validated:
/// the services behind the RSA self-test.
pub fn assert_no_signature_service_is_made() {
    let pss_pk = RSAPublicKey::<Pss>::from_bytes(&kem_public_key_bytes()).unwrap();
    let pkcs1_pk = pss_pk.components().key::<Pkcs1>();
    let (pss, pkcs1) = (RSAPrivateKey::<Pss>::zeroized(), RSAPrivateKey::<Pkcs1>::zeroized());
    assert_signing_refused(&pss, &pkcs1);
    assert_verifying_refused(&pss_pk, &pkcs1_pk);

    // The encodings that hash. The hash is of the wrong length.
    assert_eq!(
        <Pss as RSARandomizedSignatureAlgorithm>::emsa_encode::<SIG_LEN>(&[0; 5], &SALT),
        Err(SIGNATURE)
    );
    assert_eq!(
        <PssNoSalt as RSADeterministicSignatureAlgorithm>::emsa_encode::<SIG_LEN>(&[0; 5]),
        Err(SIGNATURE)
    );
    assert_eq!(
        panic_message(|| Pss::emsa_verify::<SIG_LEN>(&[0; 5], &[0; SIG_LEN])),
        stopped("RSASSA-PSS-SHA256")
    );

    assert_no_key_is_generated();

    // Key validation; the private key was never filled, the public key is of nobody's making,
    // and no size accepts the RNG.
    let kem_pk = RSA2048KEMPublicKey::from_bytes(&kem_public_key_bytes()).unwrap();
    assert_eq!(kem_pk.validate(&mut weak_rng()), Err(KEM));
    // The validating constructors, on a key the plain ones make: malformed, it is refused by
    // the decoding, which is not gated.
    type ValidatedKEM = ValidatedRSAKEMPublicKey<RSA2048>;
    let made = ValidatedKEM::new(kem_pk.n(), kem_pk.e(), &mut weak_rng());
    assert_eq!(made, Err(KEM));
    let n_be = &kem_public_key_bytes()[..SIG_LEN];
    let made = ValidatedKEM::from_be(n_be, &E.to_be_bytes(), &mut weak_rng());
    assert_eq!(made, Err(KEM));
    assert_eq!(ValidatedKEM::from_public_key(kem_pk.clone(), &mut weak_rng()), Err(KEM));
    assert_eq!(pss.components().validate(&mut weak_rng()), Err(SIGNATURE));
    assert_eq!(RSA2048KEMPrivateKey::zeroized().validate(&mut weak_rng()), Err(KEM));
    // The same of a signature public key, by the components, the key over them and the type.
    type Validated = ValidatedRSAPublicKey<Pss>;
    assert_eq!(pss_pk.validate(&mut weak_rng()), Err(SIGNATURE));
    assert_eq!(pss_pk.components().validate(&mut weak_rng()), Err(SIGNATURE));
    assert_eq!(Validated::new(pss_pk.n(), E, &mut weak_rng()), Err(SIGNATURE));
    assert_eq!(Validated::from_be(n_be, &E.to_be_bytes(), &mut weak_rng()), Err(SIGNATURE));
    assert_eq!(Validated::from_public_key(pss_pk.clone(), &mut weak_rng()), Err(SIGNATURE));
}

/// No route generates a key pair, and a held key is left zeroized.
fn assert_no_key_is_generated() {
    // Key generation, the RNG being too weak for it.
    assert_eq!(RSAPrivateKey::<Pss>::generate(&mut weak_rng()).err(), Some(SIGNATURE));
    assert_eq!(ValidatedRSAPublicKey::<Pss>::generate(&mut weak_rng()).err(), Some(SIGNATURE));
    assert_eq!(RSA2048KEMPrivateKey::generate(&mut weak_rng()).err(), Some(KEM));
    assert_eq!(RSA2048KEMPrivateKey::generate_validated(&mut weak_rng()).err(), Some(KEM));
    assert_eq!(RSA2048::keygen(&mut weak_rng()).err(), Some(SIGNATURE));
    assert_eq!(
        keygen_from_rng::<RSA2048, 16, 32, 33>(
            &mut weak_rng(),
            RSA2048::MR_ROUNDS,
            RSA2048::STRENGTH
        )
        .err(),
        Some(SIGNATURE)
    );
    let mut held = RSAPrivateKey::<Pss>::zeroized();
    assert_eq!(RSAPrivateKey::<Pss>::generate_out(&mut weak_rng(), &mut held), Err(SIGNATURE));
    assert!(held == RSAPrivateKey::<Pss>::zeroized());
    let mut held = RSA2048KEMPrivateKey::zeroized();
    assert_eq!(RSA2048KEMPrivateKey::generate_out(&mut weak_rng(), &mut held), Err(KEM));
    assert!(held == RSA2048KEMPrivateKey::zeroized());
}

/// Neither form of a private key's encoding writes anything.
pub fn assert_encoding_refused<K: PrivateKey<SK_LEN>>(sk: &K) {
    assert_eq!(panic_message(|| sk.encode()), stopped("RSA"));
    let mut out = [0xA5u8; SK_LEN];
    assert_eq!(panic_message(|| sk.encode_out(&mut out)), stopped("RSA"));
    assert_eq!(out, [0u8; SK_LEN]);
}

/// No signer is made and nothing is signed, whatever is asked, and a signature's buffer is zeroized.
pub fn assert_signing_refused(pss: &RSAPrivateKey<Pss>, pkcs1: &RSAPrivateKey<Pkcs1>) {
    let mut rng = strong_rng();
    assert_eq!(pss.create_signer((), &mut rng).err(), Some(SIGNATURE));
    assert_eq!(pkcs1.create_signer_with_algorithm::<Pss>(&mut rng).err(), Some(SIGNATURE));
    assert_eq!(pkcs1.create_signer_deterministic(()).err(), Some(SIGNATURE));
    assert_eq!(pss.create_signer_deterministic_with_algorithm::<Pkcs1>().err(), Some(SIGNATURE));
    let mut sig = [0xA5u8; SIG_LEN];
    assert_eq!(pss.sign_out(MSG, (), &mut rng, &mut sig), Err(SIGNATURE));
    assert_eq!(sig, [0; SIG_LEN]);
    let mut sig = [0xA5u8; SIG_LEN];
    assert_eq!(pkcs1.sign_deterministic_out(MSG, (), &mut sig), Err(SIGNATURE));
    assert_eq!(sig, [0; SIG_LEN]);
    // Hashes and a salt of the wrong length.
    assert_eq!(sign_from_hash(pss, &[0; 5], &mut rng), Err(SIGNATURE));
    assert_eq!(sign_from_hash_with_salt(pss, &[0; 5], &[0; 5]), Err(SIGNATURE));
    assert_eq!(sign_from_hash_deterministic(pkcs1, &[0; 5]), Err(SIGNATURE));
}

/// No verifier is made and nothing is verified: a signature of the wrong length, and a hash of the
/// wrong length.
pub fn assert_verifying_refused(pss: &RSAPublicKey<Pss>, pkcs1: &RSAPublicKey<Pkcs1>) {
    assert_eq!(pss.create_verifier(()).err(), Some(SIGNATURE));
    assert_eq!(pkcs1.create_verifier(()).err(), Some(SIGNATURE));
    assert_eq!(pss.verify(MSG, (), &[0; 5]), Err(SIGNATURE));
    assert_eq!(pkcs1.verify(MSG, (), &[0; 5]), Err(SIGNATURE));
    assert_eq!(verify_from_hash(pss, &[0; 5], &[0; SIG_LEN]), Err(SIGNATURE));
    assert_eq!(verify_from_hash(pkcs1, &[0; 5], &[0; SIG_LEN]), Err(SIGNATURE));
}

/// No RSAES-OAEP worker is made, and nothing is encrypted or decrypted, with a public key that was
/// only decoded and a private key that was never filled.
pub fn assert_no_oaep_service_is_made() {
    let pk = kem_public_key_bytes();
    assert_oaep_encryption_refused(&RSA2048KEMPublicKey::from_bytes(&pk).unwrap());
    assert_oaep_decryption_refused(&RSA2048KEMPrivateKey::zeroized(), &[0; SIG_LEN]);
}

/// No RSASVE worker is made, raw or with HKDF, and no secret is encapsulated or recovered, with a
/// public key that was only decoded and a private key that was never filled.
pub fn assert_no_rsasve_service_is_made() {
    let pk = kem_public_key_bytes();
    assert_sve_encapsulation_refused(&RSA2048KEMPublicKey::from_bytes(&pk).unwrap());
    let zeros = [0; SIG_LEN];
    assert_sve_decapsulation_refused(&RSA2048KEMPrivateKey::zeroized(), &zeros, &zeros);
}

fn assert_encapsulation_refused(pk: &RSA2048KEMPublicKey) {
    assert_sve_encapsulation_refused(pk);
    assert_oaep_encryption_refused(pk);
}

fn assert_sve_encapsulation_refused(pk: &RSA2048KEMPublicKey) {
    let hkdf = HKDFDescription::<SHA256>::new();
    let params = KDFParams::new(&hkdf, INFO, KeyLen::<32>);
    assert_eq!(pk.create_encapsulator(RawSharedSecret).err(), Some(KEM));
    assert_eq!(pk.create_encapsulator(params).err(), Some(KEM));
    assert_eq!(pk.encaps(&mut weak_rng(), RawSharedSecret).err(), Some(KEM));
    assert_eq!(pk.encaps(&mut weak_rng(), params).err(), Some(KEM));
    let (mut ct, mut ss) = ([0xA5u8; SIG_LEN], secret::<SIG_LEN>());
    assert_eq!(pk.encaps_out(&mut weak_rng(), RawSharedSecret, &mut ct, &mut ss), Err(KEM));
    assert_eq!((ct, ss.key_len()), ([0; SIG_LEN], 0));
    let (mut ct, mut ss) = ([0xA5u8; SIG_LEN], secret::<32>());
    assert_eq!(pk.encaps_out(&mut weak_rng(), params, &mut ct, &mut ss), Err(KEM));
    assert_eq!((ct, ss.key_len()), ([0; SIG_LEN], 0));
}

fn assert_oaep_encryption_refused(pk: &RSA2048KEMPublicKey) {
    assert_eq!(pk.create_encapsulator(oaep()).err(), Some(KEM));
    assert_eq!(pk.encaps(&mut weak_rng(), oaep()).err(), Some(KEM));
    let (mut ct, mut ss) = ([0xA5u8; SIG_LEN], secret::<32>());
    assert_eq!(pk.encaps_out(&mut weak_rng(), oaep(), &mut ct, &mut ss), Err(KEM));
    assert_eq!((ct, ss.key_len()), ([0; SIG_LEN], 0));
    // A key that was never filled.
    assert_eq!(
        pk.transport(&mut weak_rng(), oaep(), &KeyMaterial::<32>::new()).err(),
        Some(TRANSPORT)
    );
    let mut ct = [0xA5u8; SIG_LEN];
    assert_eq!(
        pk.transport_out(&mut weak_rng(), oaep(), &KeyMaterial::<32>::new(), &mut ct),
        Err(TRANSPORT)
    );
    assert_eq!(ct, [0; SIG_LEN]);
}

fn assert_decapsulation_refused(
    sk: &RSA2048KEMPrivateKey,
    sve_ct: &[u8; SIG_LEN],
    hkdf_ct: &[u8; SIG_LEN],
    oaep_ct: &[u8; SIG_LEN],
) {
    assert_sve_decapsulation_refused(sk, sve_ct, hkdf_ct);
    assert_oaep_decryption_refused(sk, oaep_ct);
}

fn assert_sve_decapsulation_refused(
    sk: &RSA2048KEMPrivateKey,
    sve_ct: &[u8; SIG_LEN],
    hkdf_ct: &[u8; SIG_LEN],
) {
    let hkdf = HKDFDescription::<SHA256>::new();
    let params = KDFParams::new(&hkdf, INFO, KeyLen::<32>);
    assert_eq!(sk.create_decapsulator(RawSharedSecret).err(), Some(KEM));
    assert_eq!(sk.create_decapsulator(params).err(), Some(KEM));
    assert_eq!(sk.decaps(sve_ct, RawSharedSecret).err(), Some(KEM));
    assert_eq!(sk.decaps(hkdf_ct, params).err(), Some(KEM));
    let mut ss = secret::<SIG_LEN>();
    assert_eq!(sk.decaps_out(sve_ct, RawSharedSecret, &mut ss), Err(KEM));
    assert_eq!(ss.key_len(), 0);
    let mut ss = secret::<32>();
    assert_eq!(sk.decaps_out(hkdf_ct, params, &mut ss), Err(KEM));
    assert_eq!(ss.key_len(), 0);
}

fn assert_oaep_decryption_refused(sk: &RSA2048KEMPrivateKey, oaep_ct: &[u8; SIG_LEN]) {
    assert_eq!(sk.create_decapsulator(oaep()).err(), Some(KEM));
    assert_eq!(sk.decaps(oaep_ct, oaep()).err(), Some(KEM));
    let mut ss = secret::<32>();
    assert_eq!(sk.decaps_out(oaep_ct, oaep(), &mut ss), Err(KEM));
    assert_eq!(ss.key_len(), 0);
    let mut key = Secret::<[u8; 32]>::new();
    *key = [0xA5; 32];
    assert_eq!(sk.recover_out(oaep_ct, oaep(), &mut key), Err(TRANSPORT));
    assert_eq!(*key, [0; 32]);
    assert_eq!(sk.recover::<32>(oaep_ct, oaep()).err(), Some(TRANSPORT));
}

/// Workers are made, and given data, before `fail` puts the module in the error state; each has
/// stopped after it, at every step, and leaves nothing in its output.
pub fn assert_every_worker_stops(made: &Made, fail: impl FnOnce()) {
    let mut rng = DefaultRNG::default();
    let (pss_pk, pkcs1_pk) = (made.pss.pub_key().unwrap(), made.pkcs1.pub_key().unwrap());
    let kem_pk = made.kem.pub_key().unwrap();
    let hkdf = HKDFDescription::<SHA256>::new();
    let params = KDFParams::new(&hkdf, INFO, KeyLen::<32>);

    let mut pss_signer = made.pss.create_signer((), &mut rng).unwrap();
    pss_signer.do_update(MSG);
    let mut pkcs1_signer = made.pkcs1.create_signer_deterministic(()).unwrap();
    pkcs1_signer.do_update(MSG);
    // Both would verify: the message they have is the signatures'.
    let mut pss_verifier = pss_pk.create_verifier(()).unwrap();
    pss_verifier.do_update(MSG);
    let mut pkcs1_verifier = pkcs1_pk.create_verifier(()).unwrap();
    pkcs1_verifier.do_update(MSG);
    let short_verifier = pss_pk.create_verifier(()).unwrap();
    let sve_enc = kem_pk.create_encapsulator(RawSharedSecret).unwrap();
    let hkdf_enc = kem_pk.create_encapsulator(params).unwrap();
    let oaep_enc = kem_pk.create_encapsulator(oaep()).unwrap();
    let sve_dec = made.kem.create_decapsulator(RawSharedSecret).unwrap();
    let hkdf_dec = made.kem.create_decapsulator(params).unwrap();
    let oaep_dec = made.kem.create_decapsulator(oaep()).unwrap();

    fail();

    let pss_name = <Pss as Algorithm>::ALG_NAME;
    let pkcs1_name = <Pkcs1 as Algorithm>::ALG_NAME;
    assert_eq!(panic_message(|| pss_signer.do_update(MSG)), stopped(pss_name));
    assert_eq!(panic_message(|| pss_signer.set_salt(SALT)), stopped(pss_name));
    assert_eq!(panic_message(|| pkcs1_signer.do_update(MSG)), stopped(pkcs1_name));
    assert_eq!(panic_message(|| pss_verifier.do_update(MSG)), stopped(pss_name));
    assert_eq!(panic_message(|| pkcs1_verifier.do_update(MSG)), stopped(pkcs1_name));

    let mut sig = [0xA5u8; SIG_LEN];
    assert_eq!(pss_signer.do_final_out(&mut sig), Err(SIGNATURE));
    assert_eq!(sig, [0; SIG_LEN]);
    let mut sig = [0xA5u8; SIG_LEN];
    assert_eq!(pkcs1_signer.do_final_out(&mut sig), Err(SIGNATURE));
    assert_eq!(sig, [0; SIG_LEN]);
    // A refusal, not an invalid signature, nor one of the wrong length.
    assert_eq!(pss_verifier.do_verify_final(&made.pss_sig), Err(SIGNATURE));
    assert_eq!(pkcs1_verifier.do_verify_final(&made.pkcs1_sig), Err(SIGNATURE));
    assert_eq!(short_verifier.do_verify_final(&[0; 5]), Err(SIGNATURE));

    let mut weak = weak_rng();
    let (mut ct, mut ss) = ([0xA5u8; SIG_LEN], secret::<SIG_LEN>());
    assert_eq!(sve_enc.encaps_out(&mut weak, &mut ct, &mut ss), Err(KEM));
    assert_eq!((ct, ss.key_len()), ([0; SIG_LEN], 0));
    let (mut ct, mut ss) = ([0xA5u8; SIG_LEN], secret::<32>());
    assert_eq!(hkdf_enc.encaps_out(&mut weak, &mut ct, &mut ss), Err(KEM));
    assert_eq!((ct, ss.key_len()), ([0; SIG_LEN], 0));
    let (mut ct, mut ss) = ([0xA5u8; SIG_LEN], secret::<32>());
    assert_eq!(oaep_enc.encaps_out(&mut weak, &mut ct, &mut ss), Err(KEM));
    assert_eq!((ct, ss.key_len()), ([0; SIG_LEN], 0));
    // Ciphertexts that would decapsulate, and one that is out of range.
    let mut ss = secret::<SIG_LEN>();
    assert_eq!(sve_dec.decaps_out(&made.sve_ct, &mut ss), Err(KEM));
    assert_eq!(ss.key_len(), 0);
    assert_eq!(sve_dec.decaps_out(&[0; SIG_LEN], &mut ss), Err(KEM));
    let mut ss = secret::<32>();
    assert_eq!(hkdf_dec.decaps_out(&made.hkdf_ct, &mut ss), Err(KEM));
    assert_eq!(ss.key_len(), 0);
    let mut ss = secret::<32>();
    assert_eq!(oaep_dec.decaps_out(&made.oaep_ct, &mut ss), Err(KEM));
    assert_eq!(ss.key_len(), 0);
}

/// The keys made before the failure make no worker, sign, verify, decapsulate and encode
/// nothing; what gives no cryptographic output still works.
pub fn assert_every_made_key_has_stopped(made: &Made) {
    let (pss_pk, pkcs1_pk) = (made.pss.pub_key().unwrap(), made.pkcs1.pub_key().unwrap());
    let kem_pk = made.kem.pub_key().unwrap();
    assert_signing_refused(&made.pss, &made.pkcs1);
    assert_verifying_refused(&pss_pk, &pkcs1_pk);
    assert_eq!(pss_pk.verify(MSG, (), &made.pss_sig), Err(SIGNATURE));
    assert_eq!(pkcs1_pk.verify(MSG, (), &made.pkcs1_sig), Err(SIGNATURE));
    assert_encapsulation_refused(&kem_pk);
    assert_decapsulation_refused(&made.kem, &made.sve_ct, &made.hkdf_ct, &made.oaep_ct);
    assert_encoding_refused(&made.pss);
    assert_encoding_refused(&made.kem);
    let components = made.pss.components();
    assert_eq!(components.validate(&mut strong_rng()), Err(SIGNATURE));
    let mut d = [0xA5u8; SIG_LEN];
    assert_eq!(components.private_exponent_be_out(&mut d), Err(SIGNATURE));
    assert_eq!(d, [0; SIG_LEN]);
    assert_eq!(components.check_private_exponent_be(&d), Err(SIGNATURE));

    assert_eq!(format!("{:?}{:?}", made.pss, made.kem), made.debug);
    assert!(made.pss.clone() == made.pss);
    assert!(components.key::<Pss>() == made.pss);
    let bytes: [u8; PK_LEN] = PublicKey::encode(&pss_pk);
    assert_eq!(RSAPublicKey::<Pss>::from_bytes(&bytes).unwrap(), pss_pk);
    assert_eq!(RSAPublicComponents::<RSA2048>::new(pss_pk.n(), E).unwrap(), *pss_pk.components());
}
