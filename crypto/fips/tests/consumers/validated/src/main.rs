//! The program of `validated_build_tests.rs`, built with `--cfg bouncycastle_fips_integrity` and
//! `--cfg bouncycastle_fips_validated`: every gate of the module refuses until the application has
//! made a start-up call. Its argument names what it does first; it exits 0 only if the module
//! behaves as the scenario says.
//!
//! * `first-use`: asks for every service, which must be refused without entering the error
//!   state, then makes the start-up call `pre_operational_self_tests()`, and asks again.
//! * `power-on`, `on-demand`: the same services after `power_on_self_tests()` or
//!   `run_self_tests()` as the first call of the process.
//! * `threads`: start-up calls and services on several threads at once.
//! * `wrong-hmac`, `empty-table`: runs the module integrity check itself, over the module's table
//!   with a bit changed or over no rows: neither gives the published value, so the module is in
//!   the error state, and neither a start-up call nor a service gets it out.
//! * `own-table`: runs the check itself over a copy of the module's table, which is the start-up
//!   call's comparison.
//! * `start`, `check`: the start-up call alone, or the check alone over the module's table,
//!   whose error it prints: for a program file the test changed or did not install.

use std::panic::catch_unwind;
use std::process::ExitCode;

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{
    KDFError, KEMError, KeyAgreementError, KeyDecodingError, MACError, RNGError, SignatureError,
    SuspendableError, SymmetricCipherError,
};
use bouncycastle_core::fips::error_state;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{DeterministicSigningKey, OneShotVerifyingKey};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, FromKeyMaterial};
use bouncycastle_core::traits::{
    HashOneShot, KDF, KeyPairGenerator, PrivateKey, PublicKey, RNG, Suspendable,
};
use bouncycastle_digest::concatkdf::ConcatKDF_SHA256;
use bouncycastle_digest::hkdf::HKDF_SHA256;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::integrity::{image_hmac, module_integrity_self_test};
use bouncycastle_digest::pbkdf2::PBKDF2_HMAC_SHA256;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_digest::sm3::SM3;
use bouncycastle_digest::x963kdf::X963KDF_SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::dhkem::DHKEMParams;
use bouncycastle_ec::eccdh::{ECCDH, ECCDHPrivateKey};
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::x25519::X25519PrivateKey;
use bouncycastle_fips::{
    ModuleTableEntry, SELF_TESTED, SelfTestError, SelfTestStatus, SelfTestedAlgorithm, module_hmac,
    module_info, module_table, power_on_self_tests, pre_operational_self_tests, run_self_tests,
    self_test_status,
};
use bouncycastle_hybrid::hpke::{ExportOnly, HPKEError, HPKEParams, HPKERecipient};
use bouncycastle_hybrid::mldsa_composite::{
    CompositeMLDSAPreHasher, CompositeMLDSAPrivateKey, MLDSA44_Ed25519_SHA512,
};
use bouncycastle_hybrid::x25519mlkem768::{X25519MLKEM768PrivateKey, X25519MLKEM768PublicKey};
use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PSS_SHA256;
use bouncycastle_modexp::rsa::{RSAPrivateKey, RSAPublicKey};
use bouncycastle_pqc::lms::HSSPublicKey;
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA44PublicKeyExpanded,
};
use bouncycastle_pqc::mldsa_lowmemory::{
    MLDSA44 as LowMemoryMLDSA44, MLDSA44PublicKey as LowMemoryMLDSA44PublicKey,
    MLDSA44SeedPrivateKey, MLDSAPrivateKeyTrait as _,
};
use bouncycastle_pqc::mlkem::{
    MLKEM512PrivateKey, MLKEM512PublicKey, MLKEM512PublicKeyExpanded, MLKEMPublicKeyTrait as _,
};
use bouncycastle_pqc::mlkem_lowmemory::{
    MLKEM512PublicKey as LowMemoryMLKEM512PublicKey, MLKEM512SeedPrivateKey,
    MLKEMPrivateKeyTrait as _, MLKEMPublicKeyTrait as _,
};
use bouncycastle_pqc::slhdsa::hazmat::InternalSigningKey;
use bouncycastle_pqc::slhdsa::{
    SLHDSA_SHA2_128f_SIG_LEN, SLHDSA_SHA2_128fPrivateKey, SLHDSA_SHA2_128fPublicKey,
};
use bouncycastle_rng::{CTRDRBG_AES256, HMACDRBG_SHA512, HashDRBG_SHA512};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::ascon::{AsconAEAD128Key, AsconHash256};
use bouncycastle_symmetric::kbkdf::KDF_Counter_HMAC_SHA256;
use bouncycastle_symmetric::modes::{CBC, GCM};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::TDES3Key;

use SelfTestStatus::{Failed, NotRun, Passed};

/// How a service answered.
#[derive(Debug, PartialEq)]
enum Answer {
    Provided,
    /// An error of its own that carries this status.
    Refused(SelfTestStatus),
    /// A panic, with this message.
    Panicked(String),
}

/// `call`'s answer: `Err` with the status its error carries.
fn answer(call: fn() -> Result<(), SelfTestStatus>) -> Answer {
    match catch_unwind(call) {
        Ok(Ok(())) => Answer::Provided,
        Ok(Err(status)) => Answer::Refused(status),
        Err(panic) => Answer::Panicked(match panic.downcast::<String>() {
            Ok(message) => *message,
            Err(panic) => panic.downcast_ref::<&str>().unwrap_or(&"not a string").to_string(),
        }),
    }
}

/// `bytes` as a key of `key_type`.
fn material<const N: usize>(key_type: KeyType) -> KeyMaterial<N> {
    // Distinct bytes, which make no weak Triple-DES key. A test program, never a pattern to copy.
    let bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    KeyMaterial::from_bytes_as_type(&bytes, key_type).expect("the bytes fit")
}

/// The status in a cipher key's refusal.
fn cipher<K>(key: Result<K, SymmetricCipherError>) -> Result<(), SelfTestStatus> {
    match key {
        Ok(_) => Ok(()),
        Err(SymmetricCipherError::SelfTestNotPassed(status)) => Err(status),
        Err(e) => panic!("{e:?}"),
    }
}

/// A decoded ML-KEM public key, or the status in the refusal to decode it.
fn kem_key<K>(key: Result<K, KEMError>) -> Result<K, SelfTestStatus> {
    match key {
        Ok(key) => Ok(key),
        Err(KEMError::SelfTestNotPassed(status)) => Err(status),
        Err(e) => panic!("{e:?}"),
    }
}

/// 32 bytes through `kdf`.
fn derive(kdf: &dyn KDF) -> Result<(), SelfTestStatus> {
    let ikm = material::<32>(KeyType::SharedSecret);
    match kdf.derive_key_out(&ikm, b"info", 32, &mut KeyMaterial::<32>::new()) {
        Ok(_) => Ok(()),
        Err(KDFError::SelfTestNotPassed(status)) => Err(status),
        Err(e) => panic!("{e:?}"),
    }
}

/// A hash of `H` resumed from a suspended state. The gate answers before the state is read, and
/// there is no hash to suspend until it admits.
fn resume<H: Suspendable<N> + Default, const N: usize>() -> Result<(), SelfTestStatus> {
    match H::from_suspended([0; N]) {
        Err(SuspendableError::SelfTestNotPassed(status)) => Err(status),
        _ => match H::from_suspended(H::default().suspend()) {
            Ok(_) => Ok(()),
            Err(e) => panic!("{e:?}"),
        },
    }
}

type Service = (&'static str, fn() -> Result<(), SelfTestStatus>);

/// One service behind each gate of the module that returns its refusal: every self-tested
/// algorithm with such a gate, and the module HMAC.
const RETURNING: &[Service] = &[
    ("SHA-1", resume::<SHA1, 96>),
    ("SHA-2", resume::<SHA256, 108>),
    ("HMAC-SHA-1", || {
        let key = HMACKey::<SHA1>::from_key_material_allow_weak(&material::<32>(KeyType::MACKey));
        match key {
            Ok(_) => Ok(()),
            Err(MACError::SelfTestNotPassed(status)) => Err(status),
            Err(e) => panic!("{e:?}"),
        }
    }),
    ("HMAC", || {
        let key = HMACKey::<SHA256>::from_key_material_allow_weak(&material::<32>(KeyType::MACKey));
        match key {
            Ok(_) => Ok(()),
            Err(MACError::SelfTestNotPassed(status)) => Err(status),
            Err(e) => panic!("{e:?}"),
        }
    }),
    ("AES", || cipher(AES128Key::<GCM>::from_key_material(&material(KeyType::SymmetricCipherKey)))),
    // A key schedule on its own, from raw bytes.
    ("AES", || cipher(AES128Internal::new_from_raw_key(&[0x42; 16]))),
    ("Triple-DES", || {
        cipher(TDES3Key::<CBC<PKCS7>>::from_key_material(&material(KeyType::SymmetricCipherKey)))
    }),
    ("Ascon-AEAD128", || {
        cipher(AsconAEAD128Key::from_key_material(&material(KeyType::SymmetricCipherKey)))
    }),
    ("HKDF", || derive(&HKDF_SHA256::new())),
    ("one-step KDF", || derive(&ConcatKDF_SHA256::new())),
    ("X9.63 KDF", || derive(&X963KDF_SHA256::new())),
    ("PBKDF2", || {
        let password = material::<32>(KeyType::Unknown);
        let one = core::num::NonZeroU32::MIN;
        let mut key = KeyMaterial::<32>::new();
        match PBKDF2_HMAC_SHA256::derive_key_out(&password, &[0x5a; 16], one, 32, &mut key) {
            Ok(_) => Ok(()),
            Err(KDFError::SelfTestNotPassed(status)) => Err(status),
            Err(e) => panic!("{e:?}"),
        }
    }),
    ("KBKDF", || derive(&KDF_Counter_HMAC_SHA256::new())),
    ("ECDSA", || {
        let key = ECDSAPrivateKey::<P256, SHA256>::from_bytes(&[0x11; 32]).expect("a scalar");
        // The public key's gate, then the signer's.
        match key.pub_key().and_then(|_| key.create_signer_deterministic(()).map(|_| ())) {
            Ok(()) => Ok(()),
            Err(SignatureError::SelfTestNotPassed(status)) => Err(status),
            Err(e) => panic!("{e:?}"),
        }
    }),
    ("ECC CDH", || {
        let key = ECCDHPrivateKey::<P256>::from_bytes(&[0x11; 32]).expect("a scalar");
        match AgreementKey::<RawSharedSecret, 32>::create_agreement(&key, RawSharedSecret) {
            Ok(_) => Ok(()),
            Err(KeyAgreementError::SelfTestNotPassed(status)) => Err(status),
            Err(e) => panic!("{e:?}"),
        }
    }),
    ("SLH-DSA", || {
        let key = SLHDSA_SHA2_128fPublicKey::from_bytes(&[0x11; 32]).expect("a public key");
        // Not a signature of the key's, which a verification that was not refused says.
        match key.verify(b"abc", &[], &[0u8; SLHDSA_SHA2_128f_SIG_LEN]) {
            Err(SignatureError::SignatureVerificationFailed) => Ok(()),
            Err(SignatureError::SelfTestNotPassed(status)) => Err(status),
            other => panic!("{other:?}"),
        }
    }),
    ("LMS", || {
        // One level of LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8.
        let mut pk = [0x11; 60];
        pk[..12].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 4]);
        let key = HSSPublicKey::from_bytes(&pk).expect("a public key");
        // No signature at all, which a verification that was not refused says.
        match key.verify(b"abc", (), b"") {
            Err(SignatureError::LengthError(_)) => Ok(()),
            Err(SignatureError::SelfTestNotPassed(status)) => Err(status),
            other => panic!("{other:?}"),
        }
    }),
    // An encapsulation to the key the all-zero encoding decodes to, in each implementation. The
    // decoding is the first to refuse.
    ("ML-KEM", || {
        let key = kem_key(MLKEM512PublicKey::pk_decode(&[0u8; 800]))?;
        match EncapsulatingKey::<(), 768, 32>::create_encapsulator(&key, ()) {
            Ok(_) => Ok(()),
            Err(KEMError::SelfTestNotPassed(status)) => Err(status),
            Err(e) => panic!("{e:?}"),
        }
    }),
    ("ML-KEM (low-memory)", || {
        let key = kem_key(LowMemoryMLKEM512PublicKey::pk_decode(&[0u8; 800]))?;
        match EncapsulatingKey::<(), 768, 32>::create_encapsulator(&key, ()) {
            Ok(_) => Ok(()),
            Err(KEMError::SelfTestNotPassed(status)) => Err(status),
            Err(e) => panic!("{e:?}"),
        }
    }),
    // The verifier's gate, RSA's own.
    ("RSA", || {
        // The largest modulus the decoder takes: the largest that no prime below 1024 divides.
        let mut n = [0xFFu8; 256 + 8];
        n[256..].copy_from_slice(&65_537u64.to_be_bytes());
        let key = (1..=u16::MAX).rev().step_by(2).find_map(|low| {
            n[254..256].copy_from_slice(&low.to_be_bytes());
            RSAPublicKey::<RSA2048_PSS_SHA256>::from_bytes(&n).ok()
        });
        let key = key.expect("a public key");
        // Not a signature of the key's, which a verification that was not refused says.
        match key.verify(b"abc", (), &[0u8; 256]) {
            Err(SignatureError::SignatureVerificationFailed) => Ok(()),
            Err(SignatureError::SelfTestNotPassed(status)) => Err(status),
            other => panic!("{other:?}"),
        }
    }),
    // The gates of bouncycastle-hybrid, X25519MLKEM768's on ML-KEM's self-test and the others' the
    // module-wide one. A decapsulator is made of a key never filled, whose components are not asked
    // for anything.
    ("X25519MLKEM768", || {
        match X25519MLKEM768PrivateKey::zeroized().create_decapsulator(RawSharedSecret) {
            Ok(_) => Ok(()),
            Err(KEMError::SelfTestNotPassed(status)) => Err(status),
            Err(e) => panic!("{e:?}"),
        }
    }),
    // A setup that was not refused gets as far as the key, which was never filled.
    ("HPKE", || {
        let params = HPKEParams::<SHA256, ExportOnly>::new(b"info");
        match X25519PrivateKey::zeroized().setup_recipient(&[9; 32], params) {
            Err(HPKEError::KEMError(KEMError::SelfTestNotPassed(status))) => Err(status),
            Err(HPKEError::KEMError(_)) => Ok(()),
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("a context from a key never filled"),
        }
    }),
    ("module HMAC", || match module_hmac() {
        Ok(_) => Ok(()),
        Err(e) => Err(e.status()),
    }),
];

/// One service behind each gate that can only panic, the module-wide one of SM3 and of a private RSA key's encoding
/// included.
const PANICKING: &[Service] = &[
    ("SHA-1", || Ok(drop(SHA1::hash(b"abc")))),
    ("SHA-2", || Ok(drop(SHA256::hash(b"abc")))),
    ("SHA-2", || Ok(drop(SHA512::hash(b"abc")))),
    ("SHA-3", || Ok(drop(SHA3_256::hash(b"abc")))),
    ("Ascon-Hash256", || Ok(drop(AsconHash256::hash(b"abc")))),
    ("Hash_DRBG", || Ok(drop(HashDRBG_SHA512::new_from_os()))),
    ("HMAC_DRBG", || Ok(drop(HMACDRBG_SHA512::new_from_os()))),
    ("CTR_DRBG", || Ok(drop(CTRDRBG_AES256::new_from_os()))),
    // The DHKEM group's `pk`, which returns no `Result`.
    ("ECC CDH", || {
        let key = <ECCDH<P256> as DHKEMParams<65, 32, 32>>::private_key_from_bytes(&[0x11; 32])
            .expect("a scalar");
        Ok(drop(<ECCDH<P256> as DHKEMParams<65, 32, 32>>::pk(&key)))
    }),
    // Key generation from seeds, which returns no `Result`, and a private key written out.
    ("SLH-DSA", || {
        let seed = [0x11; 16];
        Ok(drop(SLHDSA_SHA2_128fPrivateKey::keygen_internal(&seed, &seed, &seed)))
    }),
    ("SLH-DSA", || {
        let key = SLHDSA_SHA2_128fPrivateKey::from_bytes(&[0x11; 64]).expect("a private key");
        Ok(drop(key.encode()))
    }),
    // A private key that was never filled written out, and a seed decoded into a key, neither
    // of which returns a `Result`.
    ("ML-KEM", || Ok(drop(PrivateKey::<1632>::encode(&MLKEM512PrivateKey::zeroized())))),
    ("ML-KEM (low-memory)", || Ok(drop(MLKEM512SeedPrivateKey::sk_decode(&[0x11; 64])))),
    ("ML-KEM (low-memory)", || {
        Ok(drop(PrivateKey::<64>::encode(&MLKEM512SeedPrivateKey::zeroized())))
    }),
    // Private keys that were never filled written out, the low-memory one in the encoding of
    // FIPS 204 as well as its own.
    ("ML-DSA", || Ok(drop(PrivateKey::<2560>::encode(&MLDSA44PrivateKey::zeroized())))),
    ("ML-DSA (low-memory)", || {
        Ok(drop(MLDSA44SeedPrivateKey::zeroized().encode_full_sk::<2560>()))
    }),
    ("ML-DSA (low-memory)", || {
        Ok(drop(PrivateKey::<32>::encode(&MLDSA44SeedPrivateKey::zeroized())))
    }),
    ("RSA", || {
        Ok(drop(PrivateKey::<648>::encode(&RSAPrivateKey::<RSA2048_PSS_SHA256>::zeroized())))
    }),
    // A composite private key written out and a pre-hasher made.
    ("MLDSA44-Ed25519-SHA512", || {
        let key = CompositeMLDSAPrivateKey::<MLDSA44_Ed25519_SHA512>::zeroized();
        Ok(drop(PrivateKey::<64>::encode(&key)))
    }),
    ("MLDSA44-Ed25519-SHA512", || {
        Ok(drop(CompositeMLDSAPreHasher::<MLDSA44_Ed25519_SHA512>::new()))
    }),
    ("SM3", || Ok(drop(SM3::hash(b"abc")))),
    ("The binary HMAC", || {
        let program = std::fs::read(std::env::current_exe().expect("a path")).expect("a file");
        Ok(drop(image_hmac(&program).expect("an ELF file with one slot")))
    }),
];

type Decoding = (&'static str, fn() -> Result<(), KeyDecodingError>);

/// What starts from a public key decoded from a slice, whose error carries no status: the
/// decoding refuses, and nothing that follows it can when it did not.
const DECODING: &[Decoding] = &[
    // A public key decoded and expanded.
    ("ML-KEM", || {
        let key = MLKEM512PublicKey::from_bytes(&[0u8; 800])?;
        Ok(drop(MLKEM512PublicKeyExpanded::from(&key)))
    }),
    ("ML-KEM (low-memory)", || LowMemoryMLKEM512PublicKey::from_bytes(&[0u8; 800]).map(drop)),
    ("X25519MLKEM768", || X25519MLKEM768PublicKey::from_bytes(&[0x11; 1216]).map(drop)),
    ("Composite ML-DSA", || {
        CompositeMLDSAPrivateKey::<MLDSA44_Ed25519_SHA512>::from_bytes(&[0x11; 64]).map(drop)
    }),
    ("ML-DSA", || {
        let key = MLDSA44PublicKey::from_bytes(&[0x11; 1312])?;
        Ok(drop(MLDSA44PublicKeyExpanded::from(&key)))
    }),
    // A verification of what is not a signature, in each implementation.
    ("ML-DSA", || {
        let key = MLDSA44PublicKey::from_bytes(&[0x11; 1312])?;
        let sig = [0u8; MLDSA44_SIG_LEN];
        match OneShotVerifyingKey::<MLDSA44, MLDSA44_SIG_LEN>::verify(&key, b"abc", &[], &sig) {
            Err(SignatureError::SelfTestNotPassed(status)) => panic!("refused: {status:?}"),
            Err(_) => Ok(()),
            Ok(()) => panic!("verified"),
        }
    }),
    ("ML-DSA (low-memory)", || {
        let key = LowMemoryMLDSA44PublicKey::from_bytes(&[0x11; 1312])?;
        let sig = [0u8; MLDSA44_SIG_LEN];
        match OneShotVerifyingKey::<LowMemoryMLDSA44, MLDSA44_SIG_LEN>::verify(
            &key,
            b"abc",
            &[],
            &sig,
        ) {
            Err(SignatureError::SelfTestNotPassed(status)) => panic!("refused: {status:?}"),
            Err(_) => Ok(()),
            Ok(()) => panic!("verified"),
        }
    }),
];

/// Whether `call` was refused by the decoding of its public key, with the refusal of `name`.
/// The message is one text for every status, so `NotRun` and `Failed` are not told apart here.
fn decoding_refused(name: &str, call: fn() -> Result<(), KeyDecodingError>) -> bool {
    match catch_unwind(call) {
        Ok(Ok(())) => false,
        Ok(Err(KeyDecodingError(m))) => {
            assert!(m.starts_with(&format!("{name} cannot be used")), "{name}: {m}");
            true
        }
        Err(_) => panic!("{name}: panicked"),
    }
}

/// Every service is refused: with `status`, by a panic that holds `message`, or by the decoding
/// of the public key it starts from.
fn all_refuse(status: SelfTestStatus, message: &str) {
    for (name, call) in RETURNING {
        assert_eq!(answer(*call), Answer::Refused(status), "{name}");
    }
    for (name, call) in PANICKING {
        match answer(*call) {
            Answer::Panicked(m) => {
                assert!(m.starts_with(&format!("{name} cannot be used")), "{name}: {m}");
                assert!(m.contains(message), "{name}: {m}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    for (name, call) in DECODING {
        assert!(decoding_refused(name, *call), "{name}");
    }
}

fn all_provide() {
    for (name, call) in RETURNING.iter().chain(PANICKING) {
        assert_eq!(answer(*call), Answer::Provided, "{name}");
    }
    for (name, call) in DECODING {
        assert!(!decoding_refused(name, *call), "{name}");
    }
}

/// An RNG that fails, and counts what it was asked for.
struct FailingRNG {
    calls: usize,
}

impl RNG for FailingRNG {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.calls += 1;
        Err(RNGError::Uninitialized)
    }

    fn next_bytes_out(&mut self, _out: &mut [u8]) -> Result<usize, RNGError> {
        self.calls += 1;
        Err(RNGError::Uninitialized)
    }

    fn fill_keymaterial_out(&mut self, _out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.calls += 1;
        Err(RNGError::Uninitialized)
    }

    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// How a key generated from an RNG that fails is refused, and how often the RNG was asked.
fn generate_from_a_failing_rng() -> (SymmetricCipherError, usize) {
    let mut rng = FailingRNG { calls: 0 };
    let error = AES128Key::<GCM>::generate(&mut rng).err().expect("the RNG fails");
    (error, rng.calls)
}

/// The self-tests a refused service may have run: those the integrity tests are built on, and
/// SHA-1's and SHA-256's, which need neither.
const AHEAD_OF_START_UP: [SelfTestedAlgorithm; 4] = [
    SelfTestedAlgorithm::SHA1,
    SelfTestedAlgorithm::SHA256,
    SelfTestedAlgorithm::SHA512,
    SelfTestedAlgorithm::HMAC,
];

fn first_use() {
    assert!(SELF_TESTED.iter().all(|a| self_test_status(*a) == NotRun));
    // Twice: a refusal changes nothing.
    for _ in 0..2 {
        all_refuse(NotRun, "needs a start-up call");
        // A key is refused before its RNG is asked for anything.
        let refused = SymmetricCipherError::SelfTestNotPassed(NotRun);
        assert_eq!(generate_from_a_failing_rng(), (refused, 0));
        // An algorithm's own self-test is no way round it.
        assert_eq!(
            bouncycastle_symmetric::aes::self_test(),
            Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ModuleIntegrity, NotRun))
        );
        // Nor is the software integrity test on its own.
        assert_eq!(bouncycastle_digest::integrity::self_test(), Ok(()));
    }
    assert_eq!(error_state(), None, "a refusal is not a failure");
    for algorithm in SELF_TESTED {
        if !AHEAD_OF_START_UP.contains(algorithm)
            && *algorithm != SelfTestedAlgorithm::SoftwareIntegrity
        {
            assert_eq!(self_test_status(*algorithm), NotRun, "{algorithm:?}");
        }
    }

    assert_eq!(pre_operational_self_tests(), Ok(()));
    assert_eq!(self_test_status(SelfTestedAlgorithm::ModuleIntegrity), Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::AES), NotRun, "left to its first use");
    all_provide();
    assert_eq!(self_test_status(SelfTestedAlgorithm::AES), Passed);
    // Now the RNG is asked, and its failure is the error.
    let (error, calls) = generate_from_a_failing_rng();
    assert!(matches!(error, SymmetricCipherError::KeyMaterialError(_)), "{error:?}");
    assert_eq!(calls, 1);
}

/// Start-up by `call`, which runs every self-test, then every service.
fn started_by(call: fn() -> Result<(), SelfTestError>) {
    assert_eq!(call(), Ok(()));
    for algorithm in SELF_TESTED {
        assert_eq!(self_test_status(*algorithm), Passed, "{algorithm:?}");
    }
    all_provide();
    assert_eq!(call(), Ok(()), "again");

    // What the program reports of itself: both `cfg`s, and the published module HMAC.
    let info = module_info().expect("the module has started").to_string();
    for line in [
        "toolchain.cfg.bouncycastle_fips_integrity on".to_string(),
        "toolchain.cfg.bouncycastle_fips_validated on".to_string(),
        format!("module-hmac {}", std::env::args().nth(2).expect("the published module HMAC")),
    ] {
        assert!(info.lines().any(|l| l == line), "{line}:\n{info}");
    }
}

/// Each thread makes a start-up call and then uses the module, while others ask for a service
/// without one: those are refused or served, and refused only with `NotRun`.
fn threads() {
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                assert_eq!(pre_operational_self_tests(), Ok(()));
                all_provide();
            });
            scope.spawn(|| {
                for (name, call) in RETURNING {
                    let answer = answer(*call);
                    assert!(
                        matches!(answer, Answer::Provided | Answer::Refused(NotRun)),
                        "{name}: {answer:?}"
                    );
                }
                for (name, call) in DECODING {
                    decoding_refused(name, *call);
                }
            });
        }
    });
    assert_eq!(error_state(), None);
    all_provide();
}

/// The module integrity check over `table`.
fn check(table: &[ModuleTableEntry]) -> Result<(), SelfTestError> {
    module_integrity_self_test(table.iter().map(|e| (e.package, &e.hmac)))
}

/// The check run by the program itself over `table`, which does not give the published value:
/// a failure for good.
fn another_table_fails(table: &[ModuleTableEntry]) {
    assert_eq!(
        check(table),
        Err(SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::ModuleIntegrity))
    );
    assert_eq!(self_test_status(SelfTestedAlgorithm::ModuleIntegrity), Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::ModuleIntegrity));
    let failed = Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ModuleIntegrity, Failed));
    for call in [power_on_self_tests, pre_operational_self_tests, run_self_tests] {
        assert_eq!(call(), failed);
    }
    assert_eq!(check(module_table()), failed, "nor does the module's table, afterwards");
    all_refuse(Failed, "");
}

fn wrong_hmac() {
    let mut table = module_table().to_vec();
    table[0].hmac[0] ^= 1;
    another_table_fails(&table);
}

/// The check run by the program itself over a copy of the module's rows: they give the published
/// value, so it passes and opens the gates, and the start-up call, which runs it over the
/// program's own table whatever has passed, passes too.
fn own_table() {
    all_refuse(NotRun, "needs a start-up call");
    assert_eq!(check(&module_table().to_vec()), Ok(()));
    assert_eq!(self_test_status(SelfTestedAlgorithm::ModuleIntegrity), Passed);
    all_provide();
    assert_eq!(pre_operational_self_tests(), Ok(()));
}

/// In a program whose table was changed in its first byte before the value was installed: the
/// check run over the rows as they were built, with `first` that byte, passes and opens the
/// gates, and the start-up call still compares the program's own table.
fn rows_as_built_then_start(first: u8) -> ExitCode {
    let mut table = module_table().to_vec();
    table[0].hmac[0] = first;
    assert_eq!(check(&table), Ok(()));
    all_provide();
    failing(pre_operational_self_tests())
}

/// Prints the error of `call` and checks that every service is refused after it.
fn failing(call: Result<(), SelfTestError>) -> ExitCode {
    match call {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("{e:?}");
            all_refuse(Failed, "");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let scenario = std::env::args().nth(1).expect("a scenario");
    match scenario.as_str() {
        "start" => return failing(pre_operational_self_tests()),
        "check" => return failing(check(module_table())),
        "rows-as-built-then-start" => {
            let first = std::env::args().nth(2).expect("a byte").parse().expect("a byte");
            return rows_as_built_then_start(first);
        }
        "first-use" => first_use(),
        "power-on" => started_by(power_on_self_tests),
        "on-demand" => started_by(run_self_tests),
        "threads" => threads(),
        "wrong-hmac" => wrong_hmac(),
        "empty-table" => another_table_fails(&[]),
        "own-table" => own_table(),
        other => panic!("no scenario named {other}"),
    }
    println!("{scenario} ok");
    ExitCode::SUCCESS
}
