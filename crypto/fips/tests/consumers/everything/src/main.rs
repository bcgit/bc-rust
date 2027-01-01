//! One of the two programs of `two_consumers_tests.rs`: powers on, prints the module info, and
//! uses a service of each family crate of the module: SHA-2, SHA-3 and HMAC from
//! `bouncycastle-digest`, AES from `bouncycastle-symmetric`, a Hash_DRBG from
//! `bouncycastle-rng`, an ECDSA and an ECC CDH key from `bouncycastle-ec`, an RSA verifier from
//! `bouncycastle-modexp`, and ML-KEM encapsulators from `bouncycastle-pqc`. Exits 0 only if all of that succeeds.
//!
//! With the argument `rerun` it then runs the software integrity test again and again while
//! other threads ask for services, and with `corrupt` it changes a byte of its own read-only
//! memory and runs the test once more; see [`rerun`] and [`corrupt`].

use std::io::{Seek, SeekFrom, Write};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm};
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::EncapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial128, KeyMaterial256, KeyType};
use bouncycastle_core::signature_key::{
    DeterministicSigningKey, OneShotVerifyingKey, VerifyingKey,
};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, FromKeyMaterial};
use bouncycastle_core::traits::{
    HashOneShot, KDF, KeyAgreement, PrivateKey, PublicKey, SignatureSigner,
};
use bouncycastle_digest::concatkdf::ConcatKDF_SHA256;
use bouncycastle_digest::hkdf::HKDF_SHA256;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::integrity::{self, FAILURE_HELP};
use bouncycastle_digest::pbkdf2::PBKDF2_HMAC_SHA256;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_digest::sm3::SM3;
use bouncycastle_digest::x963kdf::X963KDF_SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_fips::{SelfTestError, module_info, power_on_self_tests};
use bouncycastle_modexp::rsa::RSAPublicKey;
use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
use bouncycastle_pqc::frodokem::{
    FRODOKEM976_CT_LEN, FRODOKEM976_PK_LEN, FRODOKEM976_SS_LEN, FrodoKEM976SHAKEPublicKey,
};
use bouncycastle_pqc::lms::HSSPublicKey;
use bouncycastle_pqc::mldsa::MLDSA44PublicKey;
use bouncycastle_pqc::mldsa_lowmemory::MLDSA44PublicKey as LowMemoryMLDSA44PublicKey;
use bouncycastle_pqc::mlkem::MLKEM512PublicKey;
use bouncycastle_pqc::mlkem_lowmemory::MLKEM512PublicKey as LowMemoryMLKEM512PublicKey;
use bouncycastle_pqc::slhdsa::SLHDSA_SHA2_128fPublicKey;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{CTRDRBG_AES256, HMACDRBG_SHA512, HashDRBG_SHA512};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::ascon::AsconHash256;
use bouncycastle_symmetric::kbkdf::KDF_Counter_HMAC_SHA256;
use bouncycastle_symmetric::modes::{CBC, GCM};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::TDES3Key;

/// Printed after power-on passes. The test flips one of its bytes in the file: it is data the
/// program reads only after the integrity test has run.
const PASSED: &str = "everything consumer: power-on passed";

fn main() -> ExitCode {
    if let Err(e) = power_on_self_tests() {
        eprintln!("everything consumer: power-on failed: {e:?}");
        if e == SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::SoftwareIntegrity) {
            eprintln!("{FAILURE_HELP}");
        }
        return ExitCode::FAILURE;
    }
    println!("{PASSED}");
    print!("{}", module_info().expect("HMAC-SHA-512 has passed"));

    // Fixed keys: a test program, never a pattern to copy.
    let _ = SHA256::hash(b"abc");
    let _ = SHA3_256::hash(b"abc");
    let mac = KeyMaterial256::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).expect("32 bytes");
    HMACKey::<SHA256>::from_key_material_allow_weak(&mac).expect("HMAC has passed");
    let aes = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
        .expect("16 bytes");
    AES128Key::<GCM>::from_key_material(&aes).expect("AES has passed");
    let _ = HashDRBG_SHA512::new_from_os();
    let held = held();
    held.ecdsa.create_signer_deterministic(()).expect("ECDSA has passed");
    AgreementKey::<RawSharedSecret, 32>::create_agreement(&held.eccdh, RawSharedSecret)
        .expect("ECC CDH has passed");
    held.rsa.create_verifier(()).expect("RSA has passed");
    EncapsulatingKey::<(), 768, 32>::create_encapsulator(&held.mlkem, ())
        .expect("ML-KEM has passed");
    EncapsulatingKey::<(), 768, 32>::create_encapsulator(&held.mlkem_lowmemory, ())
        .expect("the low-memory ML-KEM has passed");
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("rerun") => rerun(),
        Some("corrupt") => corrupt(),
        Some(other) => panic!("unknown argument {other}"),
    }
    println!("every family crate used ok");
    ExitCode::SUCCESS
}

/// The threads that ask for services in [`rerun`] and [`corrupt`].
const SERVICE_THREADS: usize = 4;

/// The keys [`service`] signs, verifies and agrees with, made before any re-run: making one is a service
/// of its own, and passes the module-wide gate before the algorithm's gate is asked.
struct Held {
    ecdsa: ECDSAPrivateKey<P256, SHA256>,
    eccdh: ECCDHPrivateKey<P256>,
    eccdh_peer: ECCDHPublicKey<P256>,
    rsa: RSAPublicKey<RSA2048_PKCS1_v1_5_SHA256>,
    slhdsa: SLHDSA_SHA2_128fPublicKey,
    hss: HSSPublicKey,
    mlkem: MLKEM512PublicKey,
    mlkem_lowmemory: LowMemoryMLKEM512PublicKey,
    mldsa: MLDSA44PublicKey,
    mldsa_lowmemory: LowMemoryMLDSA44PublicKey,
    frodokem: FrodoKEM976SHAKEPublicKey,
}

fn held() -> &'static Held {
    static HELD: OnceLock<Held> = OnceLock::new();
    HELD.get_or_init(|| {
        let eccdh = ECCDHPrivateKey::<P256>::from_bytes(&[0x11; 32]).expect("a P-256 scalar");
        let peer = ECCDHPrivateKey::<P256>::from_bytes(&[0x22; 32]).expect("a P-256 scalar");
        // The largest modulus the decoder takes, the largest that no prime below 1024 divides,
        // whoever has its factors, and e = 65537.
        let mut rsa = [0xFFu8; 256 + 8];
        rsa[256..].copy_from_slice(&65_537u64.to_be_bytes());
        let rsa = (1..=u16::MAX).rev().step_by(2).find_map(|low| {
            rsa[254..256].copy_from_slice(&low.to_be_bytes());
            RSAPublicKey::from_bytes(&rsa).ok()
        });
        // One level of LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8, of no private key.
        let mut hss = [0x11; 60];
        hss[..12].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 4]);
        Held {
            slhdsa: SLHDSA_SHA2_128fPublicKey::from_bytes(&[0x11; 32]).expect("a public key"),
            hss: HSSPublicKey::from_bytes(&hss).expect("a public key"),
            mlkem: MLKEM512PublicKey::from_bytes(&[0; 800]).expect("a public key"),
            mlkem_lowmemory: LowMemoryMLKEM512PublicKey::from_bytes(&[0; 800])
                .expect("a public key"),
            mldsa: MLDSA44PublicKey::from_bytes(&[0x11; 1312]).expect("a public key"),
            mldsa_lowmemory: LowMemoryMLDSA44PublicKey::from_bytes(&[0x11; 1312])
                .expect("a public key"),
            frodokem: FrodoKEM976SHAKEPublicKey::from_bytes(&[0x11; FRODOKEM976_PK_LEN])
                .expect("a public key"),
            rsa: rsa.expect("a public key"),
            ecdsa: ECDSAPrivateKey::from_bytes(&[0x11; 32]).expect("a P-256 scalar"),
            eccdh_peer: peer.pub_key().expect("ECC CDH has passed"),
            eccdh,
        }
    })
}

/// 32 bytes through `kdf`'s `KDF` derivation.
fn derives(kdf: &dyn KDF) -> bool {
    let ikm = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SharedSecret);
    kdf.derive_key_out(&ikm.expect("32 bytes"), b"info", 32, &mut KeyMaterial::<32>::new()).is_ok()
}

/// Whether the gate let a call through that is then refused for a length, before it hashes: a
/// hash's own gate would hold the call too, and hide that the algorithm's had not.
fn past_the_gate<T>(result: Result<T, SignatureError>) -> bool {
    matches!(result, Err(SignatureError::LengthError(_)))
}

/// The services [`service`] asks for.
const SERVICES: usize = 28;

/// The `n`th service asked for, each through its gate. `true` if it was provided: a gate
/// returns the refusal or panics on it, and a service already past its gate when the module
/// fails panics at its next step. One for each self-tested algorithm of the module that has a
/// gate of its own, but for SHA-1, Ed25519 and Ed448, and SM3 and FrodoKEM, which have no
/// self-test and pass the module-wide gate.
fn service(n: usize) -> bool {
    std::panic::catch_unwind(|| match n % SERVICES {
        0 => {
            let mac = KeyMaterial256::from_bytes_as_type(&[0x42; 32], KeyType::MACKey);
            HMACKey::<SHA256>::from_key_material_allow_weak(&mac.expect("32 bytes")).is_ok()
        }
        1 => {
            let aes = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey);
            AES128Key::<GCM>::from_key_material(&aes.expect("16 bytes")).is_ok()
        }
        2 => SHA256::hash(b"abc").len() == 32,
        3 => SHA3_256::hash(b"abc").len() == 32,
        4 => AsconHash256::hash(b"abc").len() == 32,
        // Unseeded, the Hash_DRBG gate alone: seeding one makes a hash, which asks too.
        5 => {
            let _ = HashDRBG_SHA512::new_uninitialized();
            true
        }
        6 => SM3::hash(b"abc").len() == 32,
        7 => {
            // Three distinct DEA keys, none of them weak.
            let bytes: [u8; 24] = core::array::from_fn(|i| (i as u8).wrapping_mul(7) + 1);
            let tdes = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey);
            TDES3Key::<CBC<PKCS7>>::from_key_material(&tdes.expect("24 bytes")).is_ok()
        }
        8 => derives(&HKDF_SHA256::new()),
        9 => derives(&ConcatKDF_SHA256::new()),
        10 => derives(&X963KDF_SHA256::new()),
        11 => held().ecdsa.create_signer_deterministic(()).is_ok_and(|mut signer| {
            signer.do_update(b"abc");
            signer.do_final().is_ok()
        }),
        12 => AgreementKey::<RawSharedSecret, 32>::create_agreement(&held().eccdh, RawSharedSecret)
            .is_ok_and(|agreement| agreement.agree(&held().eccdh_peer).is_ok()),
        // The public key, which makes no hash: the ECDSA gate alone.
        13 => held().ecdsa.pub_key().is_ok(),
        // The worker alone, the ECC CDH gate alone: an agreement's multiplication passes the
        // module-wide gate too.
        14 => AgreementKey::<RawSharedSecret, 32>::create_agreement(&held().eccdh, RawSharedSecret)
            .is_ok(),
        15 => {
            let password = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::Unknown);
            let one = core::num::NonZeroU32::MIN;
            let mut key = KeyMaterial256::new();
            PBKDF2_HMAC_SHA256::derive_key_out(
                &password.expect("16 bytes"),
                &[0x5a; 16],
                one,
                32,
                &mut key,
            )
            .is_ok()
        }
        16 => derives(&KDF_Counter_HMAC_SHA256::new()),
        17 => held().rsa.create_verifier(()).is_ok(),
        // Unseeded, as the Hash_DRBG: the HMAC_DRBG gate alone.
        18 => {
            let _ = HMACDRBG_SHA512::new_uninitialized();
            true
        }
        // And the CTR_DRBG gate alone.
        19 => {
            let _ = CTRDRBG_AES256::new_uninitialized();
            true
        }
        // The gates of `bouncycastle-pqc`, each alone: a signature or a context of a length the
        // call refuses, and the making of an encapsulator, compute no hash.
        20 => past_the_gate(held().slhdsa.verify(b"abc", &[], b"")),
        21 => past_the_gate(held().hss.verify(b"abc", (), b"")),
        22 => EncapsulatingKey::<(), 768, 32>::create_encapsulator(&held().mlkem, ()).is_ok(),
        23 => EncapsulatingKey::<(), 768, 32>::create_encapsulator(&held().mlkem_lowmemory, ())
            .is_ok(),
        24 => past_the_gate(held().mldsa.create_verifier(&[0; 256])),
        25 => past_the_gate(held().mldsa_lowmemory.create_verifier(&[0; 256])),
        26 => EncapsulatingKey::<(), FRODOKEM976_CT_LEN, FRODOKEM976_SS_LEN>::create_encapsulator(
            &held().frodokem,
            (),
        )
        .is_ok(),
        // A key schedule on its own: the AES gate alone, where a key of a mode passes the
        // module-wide gate first.
        _ => AES128Internal::new_from_raw_key(&[0x42; 16]).is_ok(),
    })
    .unwrap_or(false)
}

/// Runs the integrity test again and again while [`SERVICE_THREADS`] threads ask for services,
/// [`RERUNS`] times at least and until every thread has asked for each service, and prints what
/// they saw. Each call is begun while the status reads `Running`, and "returned during the run
/// it began in" if it read so afterwards too with no new run begun between: the gate did not
/// hold it.
fn rerun() {
    const RERUNS: usize = 200;
    // A thread makes at most one call per run: more runs than this without a round of the
    // services is a fault.
    const MOST_RERUNS: usize = 100_000;
    static CALLS: [AtomicUsize; SERVICE_THREADS] = [const { AtomicUsize::new(0) }; SERVICE_THREADS];
    // The number of the run in progress or last finished; this thread alone starts them.
    static RUN: AtomicUsize = AtomicUsize::new(0);
    static DONE: AtomicBool = AtomicBool::new(false);

    let threads: Vec<_> = (0..SERVICE_THREADS)
        .map(|thread| {
            std::thread::spawn(move || {
                let (mut calls, mut not_held, mut refused) = (0, 0, 0);
                while !DONE.load(Ordering::SeqCst) {
                    let run = RUN.load(Ordering::SeqCst);
                    // A call is asked for while a run is in progress: one let go by the end
                    // of a run would otherwise begin before the next, where nothing holds it.
                    if integrity::self_test_status() != SelfTestStatus::Running {
                        std::thread::yield_now();
                        continue;
                    }
                    // Each thread starts its round at a different service.
                    let provided = service(calls + thread * SERVICES / SERVICE_THREADS);
                    let still_running = integrity::self_test_status() == SelfTestStatus::Running;
                    let same_run = RUN.load(Ordering::SeqCst) == run;
                    calls += 1;
                    CALLS[thread].store(calls, Ordering::SeqCst);
                    not_held += usize::from(still_running && same_run);
                    refused += usize::from(!provided);
                }
                (calls, not_held, refused)
            })
        })
        .collect();
    let mut reruns = 0;
    while reruns < RERUNS || CALLS.iter().any(|calls| calls.load(Ordering::SeqCst) < SERVICES) {
        assert!(reruns < MOST_RERUNS, "a thread has not asked for every service");
        RUN.fetch_add(1, Ordering::SeqCst);
        integrity::self_test().expect("the integrity test passes again");
        reruns += 1;
    }
    DONE.store(true, Ordering::SeqCst);
    let (mut calls, mut not_held, mut refused) = (0, 0, 0);
    for thread in threads {
        let seen = thread.join().expect("a service thread");
        calls += seen.0;
        not_held += seen.1;
        refused += seen.2;
    }
    println!(
        "{reruns} re-runs: {calls} calls begun during a re-run, \
         {not_held} returned during the run they began in, {refused} refused"
    );
}

/// Changes a byte of this program's read-only memory, runs the integrity test again while
/// [`SERVICE_THREADS`] threads ask for services, and prints what they saw. The re-run must fail,
/// and no call begun after it returned may be provided.
fn corrupt() {
    static FAILED: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);

    // A byte of `PASSED`, in `.rodata`, through `/proc/self/mem`, which writes a page the
    // program itself cannot. The file is unchanged, so the test's comparison of the mapped
    // read-only segments with it is what fails.
    let mut memory = std::fs::OpenOptions::new()
        .write(true)
        .open("/proc/self/mem")
        .expect("/proc/self/mem opens for writing");
    memory.seek(SeekFrom::Start(PASSED.as_ptr().addr() as u64)).expect("a seek to the address");
    memory.write_all(b"E").expect("a write to a read-only page");
    drop(memory);

    // The services that panic on a refusal do so many times over; the default hook is back
    // before this function's own assertions.
    std::panic::set_hook(Box::new(|_| {}));
    let threads: Vec<_> = (0..SERVICE_THREADS)
        .map(|_| {
            std::thread::spawn(|| {
                let (mut calls, mut provided_after, mut refused_after) = (0, 0, 0);
                while !DONE.load(Ordering::SeqCst) {
                    let failed = FAILED.load(Ordering::SeqCst);
                    let provided = service(calls);
                    calls += 1;
                    provided_after += usize::from(failed && provided);
                    refused_after += usize::from(failed && !provided);
                }
                (provided_after, refused_after)
            })
        })
        .collect();
    let result = integrity::self_test();
    FAILED.store(true, Ordering::SeqCst);
    assert_eq!(
        result,
        Err(SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::SoftwareIntegrity))
    );
    // Every thread makes some calls after the failure.
    std::thread::sleep(std::time::Duration::from_millis(100));
    DONE.store(true, Ordering::SeqCst);
    let (mut provided_after, mut refused_after) = (0, 0);
    for thread in threads {
        let seen = thread.join().expect("a service thread");
        provided_after += seen.0;
        refused_after += seen.1;
    }
    drop(std::panic::take_hook());
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        power_on_self_tests(),
        Err(SelfTestError::NotPassed(
            SelfTestedAlgorithm::SoftwareIntegrity,
            SelfTestStatus::Failed
        ))
    );
    println!("after the failed re-run: {provided_after} calls provided, {refused_after} refused");
}
