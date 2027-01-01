//! Through this crate, SHA-1, SHA-2 and SHA-3 hashes, HMAC keys, AES and three-key Triple-DES keys,
//! Ascon hashes and keys, KDF derivations, DRBGs, and ECDSA and ECC CDH key pairs can be made,
//! and RSA signatures verified, without calling
//! `power_on_self_tests` first: the first use of each algorithm runs that
//! algorithm's self-test, and only that one. `power_on_self_tests` then runs only what has not passed, and keys stay
//! available through an on-demand re-run; two-key Triple-DES, outside the self-tests, waits for
//! none of them. One test, since the statuses are process-global.

use bouncycastle_core::errors::{KDFError, MACError, SignatureError, SymmetricCipherError};
use bouncycastle_core::fips::error_state;
use bouncycastle_core::key_material::{
    KeyMaterial, KeyMaterial0, KeyMaterial128, KeyMaterial256, KeyType,
};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::OneShotVerifyingKey;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, FromKeyMaterial};
use bouncycastle_core::traits::{KDF, KeyPairGenerator, PublicKey};
use bouncycastle_digest::concatkdf::ConcatKDF_SHA256;
use bouncycastle_digest::hkdf::HKDF_SHA256;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::pbkdf2::PBKDF2_HMAC_SHA256;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_digest::x963kdf::X963KDF_SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_fips::{
    SELF_TESTED, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests, run_self_tests,
    self_test_status,
};
use bouncycastle_modexp::rsa::RSAPublicKey;
use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{CTRDRBG_AES256, HMACDRBG_SHA256, HashDRBG_SHA256, SP800_90A_DRBG};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::ascon::{AsconAEAD128Key, AsconHash256};
use bouncycastle_symmetric::kbkdf::KDF_Counter_HMAC_SHA256;
use bouncycastle_symmetric::modes::{CBC, GCM};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::{KEY_LEN, TDES2Key, TDES3Key};

fn aes_key() -> Result<AES128Key<GCM>, SymmetricCipherError> {
    let material = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
        .expect("a 16-byte symmetric cipher key");
    AES128Key::<GCM>::from_key_material(&material)
}

/// A three-key bundle: three distinct, non-weak DEA keys.
fn tdes3_key() -> Result<TDES3Key<CBC<PKCS7>>, SymmetricCipherError> {
    let bytes: [u8; KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let material = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a 24-byte symmetric cipher key");
    TDES3Key::<CBC<PKCS7>>::from_key_material(&material)
}

/// An RSA-2048 public key, whoever has its factors: the largest modulus that no prime below 1024
/// divides, which is the largest the decoder takes.
fn rsa_public_key() -> RSAPublicKey<RSA2048_PKCS1_v1_5_SHA256> {
    let mut bytes = [0xFFu8; 256 + 8];
    bytes[256..].copy_from_slice(&65_537u64.to_be_bytes());
    (1..=u16::MAX)
        .rev()
        .step_by(2)
        .find_map(|low| {
            bytes[254..256].copy_from_slice(&low.to_be_bytes());
            RSAPublicKey::from_bytes(&bytes).ok()
        })
        .expect("a public key")
}

/// An HMAC-SHA-256 key.
fn hmac_sha256_key() -> Result<HMACKey<SHA256>, MACError> {
    let material = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::MACKey)
        .expect("a 32-byte MAC key");
    HMACKey::<SHA256>::from_key_material(&material)
}

/// An Ascon-AEAD128 key.
fn ascon_key() -> Result<AsconAEAD128Key, SymmetricCipherError> {
    let material = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
        .expect("a 16-byte symmetric cipher key");
    AsconAEAD128Key::from_key_material(&material)
}

/// 32 bytes through `kdf`'s `KDF` derivation.
fn derive(kdf: &dyn KDF) -> Result<usize, KDFError> {
    let ikm = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SharedSecret)
        .expect("a 32-byte shared secret");
    kdf.derive_key_out(&ikm, b"info", 32, &mut KeyMaterial::<32>::new())
}

/// A two-key bundle, decryption only.
fn tdes2_key() -> Result<TDES2Key<CBC<PKCS7>>, SymmetricCipherError> {
    let bytes: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3));
    let material = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a 16-byte symmetric cipher key");
    TDES2Key::<CBC<PKCS7>>::from_key_material(&material)
}

#[test]
fn this_build_self_tests_the_hashes_then_hmac_then_the_ciphers() {
    assert_eq!(
        SELF_TESTED,
        &[
            SelfTestedAlgorithm::SHA1,
            SelfTestedAlgorithm::SHA256,
            SelfTestedAlgorithm::SHA512,
            SelfTestedAlgorithm::HMAC,
            // The pre-operational tests of a build with their `cfg`, after the HMAC they use.
            #[cfg(bouncycastle_fips_integrity)]
            SelfTestedAlgorithm::SoftwareIntegrity,
            #[cfg(bouncycastle_fips_validated)]
            SelfTestedAlgorithm::ModuleIntegrity,
            SelfTestedAlgorithm::SHA3,
            SelfTestedAlgorithm::AES,
            SelfTestedAlgorithm::TDES,
            SelfTestedAlgorithm::AsconHash,
            SelfTestedAlgorithm::AsconAEAD,
            SelfTestedAlgorithm::HKDF,
            SelfTestedAlgorithm::ConcatKDF,
            SelfTestedAlgorithm::X963KDF,
            SelfTestedAlgorithm::PBKDF2,
            SelfTestedAlgorithm::KBKDF,
            SelfTestedAlgorithm::Hash_DRBG,
            SelfTestedAlgorithm::HMAC_DRBG,
            SelfTestedAlgorithm::CTR_DRBG,
            SelfTestedAlgorithm::ECDSA,
            SelfTestedAlgorithm::Ed25519,
            SelfTestedAlgorithm::Ed448,
            SelfTestedAlgorithm::ECC_CDH,
            SelfTestedAlgorithm::RSA,
            SelfTestedAlgorithm::SLHDSA,
            SelfTestedAlgorithm::LMS,
            SelfTestedAlgorithm::MLKEM,
            SelfTestedAlgorithm::MLKEMLowMemory,
            SelfTestedAlgorithm::MLDSA,
            SelfTestedAlgorithm::MLDSALowMemory,
        ]
    );
}

#[test]
fn keys_on_first_use_then_power_on_runs_the_rest() {
    for algorithm in SELF_TESTED {
        assert_eq!(self_test_status(*algorithm), SelfTestStatus::NotRun, "{algorithm:?}");
    }
    assert!(tdes2_key().is_ok(), "two-key TDEA is outside the self-tests");
    assert_eq!(self_test_status(SelfTestedAlgorithm::TDES), SelfTestStatus::NotRun);

    // The first AES key runs the AES self-test, and no other.
    assert!(aes_key().is_ok());
    for algorithm in SELF_TESTED {
        let expected = match algorithm {
            SelfTestedAlgorithm::AES => SelfTestStatus::Passed,
            _ => SelfTestStatus::NotRun,
        };
        assert_eq!(self_test_status(*algorithm), expected, "{algorithm:?}");
    }

    // The first SHA-256 hash runs the SHA-256 self-test, and the first HMAC-SHA-256 key the HMAC
    // one; SHA-512's waits for power-on.
    let _ = SHA256::new();
    assert_eq!(self_test_status(SelfTestedAlgorithm::SHA256), SelfTestStatus::Passed);
    assert!(hmac_sha256_key().is_ok());
    assert_eq!(self_test_status(SelfTestedAlgorithm::HMAC), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::SHA512), SelfTestStatus::NotRun);
    // The first SHA-1 hash runs the SHA-1 self-test, which neither of those ran.
    assert_eq!(self_test_status(SelfTestedAlgorithm::SHA1), SelfTestStatus::NotRun);
    let _ = SHA1::new();
    assert_eq!(self_test_status(SelfTestedAlgorithm::SHA1), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::TDES), SelfTestStatus::NotRun);

    // Likewise the first SHA-3 hash, and the first Ascon hash; Ascon-AEAD128's waits for its
    // first key or power-on.
    let _ = SHA3_256::new();
    assert_eq!(self_test_status(SelfTestedAlgorithm::SHA3), SelfTestStatus::Passed);
    let _ = AsconHash256::new();
    assert_eq!(self_test_status(SelfTestedAlgorithm::AsconHash), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::AsconAEAD), SelfTestStatus::NotRun);
    assert_eq!(self_test_status(SelfTestedAlgorithm::SHA512), SelfTestStatus::NotRun);

    // The first derivation of each KDF runs its self-test, and the first DRBG of each kind its
    // own; none of them runs another's.
    assert_eq!(derive(&HKDF_SHA256::new()), Ok(32));
    assert_eq!(self_test_status(SelfTestedAlgorithm::HKDF), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::ConcatKDF), SelfTestStatus::NotRun);
    assert_eq!(derive(&ConcatKDF_SHA256::new()), Ok(32));
    assert_eq!(self_test_status(SelfTestedAlgorithm::ConcatKDF), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::X963KDF), SelfTestStatus::NotRun);
    assert_eq!(derive(&X963KDF_SHA256::new()), Ok(32));
    assert_eq!(self_test_status(SelfTestedAlgorithm::X963KDF), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::PBKDF2), SelfTestStatus::NotRun);
    let password =
        KeyMaterial::<14>::from_bytes_as_type(b"a password: 14", KeyType::Unknown).unwrap();
    let mut key = KeyMaterial::<32>::new();
    let one = core::num::NonZeroU32::MIN;
    assert_eq!(
        PBKDF2_HMAC_SHA256::derive_key_out(&password, &[0x5a; 16], one, 32, &mut key),
        Ok(32)
    );
    assert_eq!(self_test_status(SelfTestedAlgorithm::PBKDF2), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::KBKDF), SelfTestStatus::NotRun);
    assert_eq!(derive(&KDF_Counter_HMAC_SHA256::new()), Ok(32));
    assert_eq!(self_test_status(SelfTestedAlgorithm::KBKDF), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::Hash_DRBG), SelfTestStatus::NotRun);
    // Seeded here rather than by `new_from_os`, so that this test also runs without `std`, as
    // CI's `cargo test -p bouncycastle-fips --no-default-features` does.
    let mut rng = HashDRBG_SHA256::new_uninitialized();
    let seed = KeyMaterial256::from_bytes_as_type(&[7u8; 32], KeyType::Seed).unwrap();
    rng.instantiate(
        false,
        seed,
        &KeyMaterial0::new(),
        b"key_gate_tests",
        SecurityStrength::_128bit,
    )
    .unwrap();
    assert_eq!(self_test_status(SelfTestedAlgorithm::Hash_DRBG), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::HMAC_DRBG), SelfTestStatus::NotRun);
    let _ = HMACDRBG_SHA256::new_uninitialized();
    assert_eq!(self_test_status(SelfTestedAlgorithm::HMAC_DRBG), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::CTR_DRBG), SelfTestStatus::NotRun);
    let _ = CTRDRBG_AES256::new_uninitialized();
    assert_eq!(self_test_status(SelfTestedAlgorithm::CTR_DRBG), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::SHA512), SelfTestStatus::NotRun);

    // The first ECDSA key pair runs the ECDSA self-test (over the SHA-256 and HMAC ones, which
    // have passed), and the first ECC CDH key pair the ECC CDH one.
    assert_eq!(self_test_status(SelfTestedAlgorithm::ECDSA), SelfTestStatus::NotRun);
    assert!(ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).is_ok());
    assert_eq!(self_test_status(SelfTestedAlgorithm::ECDSA), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::ECC_CDH), SelfTestStatus::NotRun);
    assert!(ECCDHPrivateKey::<P256>::generate(&mut rng).is_ok());
    assert_eq!(self_test_status(SelfTestedAlgorithm::ECC_CDH), SelfTestStatus::Passed);
    // The first RSA signature verified runs the RSA one; decoding the public key does not.
    let rsa = rsa_public_key();
    assert_eq!(self_test_status(SelfTestedAlgorithm::RSA), SelfTestStatus::NotRun);
    assert_eq!(rsa.verify(b"abc", (), &[0; 256]), Err(SignatureError::SignatureVerificationFailed));
    assert_eq!(self_test_status(SelfTestedAlgorithm::RSA), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::SHA512), SelfTestStatus::NotRun);

    // Power-on runs what has not passed yet.
    assert_eq!(power_on_self_tests(), Ok(()));
    assert_eq!(error_state(), None);
    for algorithm in SELF_TESTED {
        assert_eq!(self_test_status(*algorithm), SelfTestStatus::Passed, "{algorithm:?}");
    }
    assert!(aes_key().is_ok());
    assert!(tdes3_key().is_ok());
    assert!(ascon_key().is_ok());
    let _ = SHA512::new();

    assert_eq!(run_self_tests(), Ok(()));
    assert!(aes_key().is_ok());
    assert!(tdes3_key().is_ok());
    assert!(ascon_key().is_ok());
    assert!(tdes2_key().is_ok());
}
