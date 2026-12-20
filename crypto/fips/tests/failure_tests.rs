//! After a self-test failure: neither entry point runs anything or clears it, every call names
//! the algorithm whose failure entered the error state, every self-tested algorithm reports
//! `Failed`, and no SHA-1, SHA-2, SHA-3 or Ascon hash, no HMAC, KMAC, AES, three-key Triple-DES or
//! Ascon-AEAD128 key, no KDF output, no Hash_DRBG and no ECDSA or ECC CDH key pair is made. A
//! failing
//! known-answer test enters the error state through `bouncycastle_core::fips`, as this test does
//! directly, naming its algorithm.

use bouncycastle_core::errors::{
    KDFError, KeyAgreementError, MACError, SignatureError, SymmetricCipherError,
};
use bouncycastle_core::fips::{enter_error_state, error_state};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, FromKeyMaterial};
use bouncycastle_core::traits::{KDF, KeyPairGenerator};
use bouncycastle_digest::concatkdf::ConcatKDF_SHA256;
use bouncycastle_digest::hkdf::HKDF_SHA256;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::{KMAC128Key, SHA3_256, SHAKE128};
use bouncycastle_digest::x963kdf::X963KDF_SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_fips::{
    SELF_TESTED, SelfTestError, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests,
    run_self_tests, self_test_status,
};
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::ascon::{AsconAEAD128Key, AsconHash256, AsconXOF128};
use bouncycastle_symmetric::modes::{CBC, GCM};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::{KEY_LEN, TDES3Key};

#[test]
fn one_failure_stops_the_module_until_restart() {
    assert_eq!(power_on_self_tests(), Ok(()));

    // AES's failure stops Triple-DES too: the error state is module-wide.
    let failed = SelfTestedAlgorithm::AES;
    enter_error_state(failed);
    assert_eq!(error_state(), Some(failed));

    let expected = Err(SelfTestError::NotPassed(failed, SelfTestStatus::Failed));
    assert_eq!(run_self_tests(), expected);
    assert_eq!(power_on_self_tests(), expected);
    assert_eq!(run_self_tests(), expected);
    assert!(SELF_TESTED.iter().all(|a| self_test_status(*a) == SelfTestStatus::Failed));

    let refused = Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed));
    let aes = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
        .expect("a 16-byte symmetric cipher key");
    assert_eq!(AES128Key::<GCM>::from_key_material(&aes).err(), refused);
    let bytes: [u8; KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let tdes = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a 24-byte symmetric cipher key");
    assert_eq!(TDES3Key::<CBC<PKCS7>>::from_key_material(&tdes).err(), refused);
    assert_eq!(AsconAEAD128Key::from_key_material(&aes).err(), refused);

    let mac = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::MACKey)
        .expect("a 32-byte MAC key");
    assert_eq!(
        HMACKey::<SHA256>::from_key_material(&mac).err(),
        Some(MACError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        KMAC128Key::<32>::from_key_material(&mac).err(),
        Some(MACError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert!(std::panic::catch_unwind(SHA1::new).is_err());
    assert!(std::panic::catch_unwind(SHA256::new).is_err());
    assert!(std::panic::catch_unwind(SHA512::new).is_err());
    assert!(std::panic::catch_unwind(SHA3_256::new).is_err());
    assert!(std::panic::catch_unwind(SHAKE128::new).is_err());
    assert!(std::panic::catch_unwind(AsconHash256::new).is_err());
    assert!(std::panic::catch_unwind(AsconXOF128::new).is_err());

    let kdf_refused = Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed));
    let z = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SharedSecret)
        .expect("a 32-byte shared secret");
    let mut out = KeyMaterial::<32>::new();
    assert_eq!(HKDF_SHA256::new().derive_key_out(&z, b"", 32, &mut out), kdf_refused);
    assert_eq!(ConcatKDF_SHA256::new().derive_key_out(&z, b"", 32, &mut out), kdf_refused);
    assert_eq!(X963KDF_SHA256::new().derive_key_out(&z, b"", 32, &mut out), kdf_refused);
    // Every Hash_DRBG constructor comes through `new_uninitialized`; `new_from_os` exists only
    // with `std`.
    assert!(std::panic::catch_unwind(HashDRBG_SHA512::new_uninitialized).is_err());
    #[cfg(feature = "std")]
    assert!(std::panic::catch_unwind(HashDRBG_SHA512::new_from_os).is_err());

    // A Hash_DRBG would panic first, so the key pairs are drawn from a fixed seed.
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    assert_eq!(
        ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).err(),
        Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        ECCDHPrivateKey::<P256>::generate(&mut rng).err(),
        Some(KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
}
