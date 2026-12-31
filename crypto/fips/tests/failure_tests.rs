//! After a self-test failure: neither entry point runs anything or clears it, every call names
//! the algorithm whose failure entered the error state, every self-tested algorithm reports
//! `Failed`, and no SHA-1, SHA-2, SHA-3 or Ascon hash, no HMAC, KMAC, AES, three-key Triple-DES or
//! Ascon-AEAD128 key, no KDF output, no DRBG and no ECDSA, Ed25519, Ed448 or ECC CDH key pair is
//! made, and no RSA signature verified nor key encapsulated under RSAES-OAEP
//! or RSASVE. Nor is a service with no self-test, behind the module-wide gate: one of each crate's
//! kinds is tried here, and each crate's `module_gate_fips_failure_tests` tries them all. A failing
//! known-answer test enters the error state through `bouncycastle_core::fips`, as this test does
//! directly, naming its algorithm.

use bouncycastle_core::errors::{
    KDFError, KEMError, KeyAgreementError, MACError, PublicKeyEncryptionError, SignatureError,
    SymmetricCipherError,
};
use bouncycastle_core::fips::{enter_error_state, error_state};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::EncapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::OneShotVerifyingKey;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, FromKeyMaterial};
use bouncycastle_core::traits::{KDF, KeyPairGenerator, PublicKey};
use bouncycastle_digest::blake3::BLAKE3;
use bouncycastle_digest::concatkdf::ConcatKDF_SHA256;
use bouncycastle_digest::hkdf::HKDF_SHA256;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::pbkdf2::PBKDF2_HMAC_SHA256;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::{KMAC128Key, SHA3_256, SHAKE128};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_digest::x963kdf::X963KDF_SHA256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::ed448::Ed448PrivateKey;
use bouncycastle_ec::ed25519::Ed25519PrivateKey;
use bouncycastle_ec::hazmat::p256_comb::comb_multiply_base_point;
use bouncycastle_ec::hazmat::p256_keygen::public_point;
use bouncycastle_ec::hazmat::p256_scalar::P256Scalar;
use bouncycastle_ec::sm2::SM2PrivateKey;
use bouncycastle_ec::sm2::encryption::SM2EncryptionPrivateKey;
use bouncycastle_ec::x448::X448PrivateKey;
use bouncycastle_ec::x25519::X25519PrivateKey;
use bouncycastle_ec::{P256, Secp256K1};
use bouncycastle_fips::{
    SELF_TESTED, SelfTestError, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests,
    pre_operational_self_tests, run_self_tests, self_test_status,
};
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PSS_SHA256, RSA2048KEMPublicKey};
use bouncycastle_modexp::rsa::{OAEPParams, RSA2048, RSAPrivateKey, RSAPublicKey};
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{CTRDRBG_AES256, HMACDRBG_SHA512, HashDRBG_SHA512};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::ascon::{AsconAEAD128Key, AsconHash256, AsconXOF128};
use bouncycastle_symmetric::chacha20::ChaCha20Key;
use bouncycastle_symmetric::kbkdf::KDF_Counter_HMAC_SHA256;
use bouncycastle_symmetric::modes::CTR;
use bouncycastle_symmetric::modes::{CBC, GCM};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::sm4::SM4Key;
use bouncycastle_symmetric::tdes::{KEY_LEN, TDES3Key};

#[test]
fn one_failure_stops_the_module_until_restart() {
    assert_eq!(power_on_self_tests(), Ok(()));

    // An approved DRBG made while the module still works: none is made afterwards.
    #[cfg(feature = "approved-only")]
    let mut drbg = {
        use bouncycastle_rng::SP800_90A_DRBG;
        let mut drbg = HashDRBG_SHA512::new_uninitialized();
        let seed = KeyMaterial::<64>::from_bytes_as_type(&[0x5a; 64], KeyType::Seed).unwrap();
        drbg.instantiate(false, seed, &KeyMaterial::<0>::new(), b"", SecurityStrength::_256bit)
            .unwrap();
        drbg
    };

    // AES's failure stops Triple-DES too: the error state is module-wide.
    let failed = SelfTestedAlgorithm::AES;
    enter_error_state(failed);
    assert_eq!(error_state(), Some(failed));

    let expected = Err(SelfTestError::NotPassed(failed, SelfTestStatus::Failed));
    assert_eq!(run_self_tests(), expected);
    assert_eq!(power_on_self_tests(), expected);
    assert_eq!(pre_operational_self_tests(), expected);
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
    let one = core::num::NonZeroU32::MIN;
    assert_eq!(PBKDF2_HMAC_SHA256::derive_key_out(&z, &[0x5a; 16], one, 32, &mut out), kdf_refused);
    assert_eq!(KDF_Counter_HMAC_SHA256::new().derive_key_out(&z, b"", 32, &mut out), kdf_refused);
    // Every DRBG constructor comes through `new_uninitialized`; `new_from_os` exists only
    // with `std`.
    assert!(std::panic::catch_unwind(HashDRBG_SHA512::new_uninitialized).is_err());
    assert!(std::panic::catch_unwind(HMACDRBG_SHA512::new_uninitialized).is_err());
    assert!(std::panic::catch_unwind(CTRDRBG_AES256::new_uninitialized).is_err());
    #[cfg(feature = "std")]
    assert!(std::panic::catch_unwind(HashDRBG_SHA512::new_from_os).is_err());
    #[cfg(feature = "std")]
    assert!(std::panic::catch_unwind(HMACDRBG_SHA512::new_from_os).is_err());
    #[cfg(feature = "std")]
    assert!(std::panic::catch_unwind(CTRDRBG_AES256::new_from_os).is_err());

    // A DRBG would panic first, so the key pairs are drawn from a fixed seed.
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    assert_eq!(
        ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).err(),
        Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        Ed25519PrivateKey::generate(&mut rng).err(),
        Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        Ed448PrivateKey::generate(&mut rng).err(),
        Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        ECCDHPrivateKey::<P256>::generate(&mut rng).err(),
        Some(KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        RSAPrivateKey::<RSA2048_PSS_SHA256>::generate(&mut rng).err(),
        Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    // The largest 2048-bit modulus the decoder takes: the largest that no prime below 1024 divides.
    let mut rsa = [0xFFu8; 256 + 8];
    rsa[256..].copy_from_slice(&65_537u64.to_be_bytes());
    let kem = (1..=u16::MAX)
        .rev()
        .step_by(2)
        .find_map(|low| {
            rsa[254..256].copy_from_slice(&low.to_be_bytes());
            RSA2048KEMPublicKey::from_bytes(&rsa).ok()
        })
        .expect("a public key");
    assert_eq!(
        kem.create_encapsulator(OAEPParams::<SHA256>::new(b"")).err(),
        Some(KEMError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        kem.create_encapsulator(RawSharedSecret).err(),
        Some(KEMError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    // The validation of a received public key: the key is well formed, so that the decoding,
    // which is not gated, does not refuse it first.
    let kem_refused = Some(KEMError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(kem.validate(&mut rng).err(), kem_refused);
    type ValidatedKEM = bouncycastle_modexp::rsa::ValidatedRSAKEMPublicKey<RSA2048>;
    assert_eq!(ValidatedKEM::new(kem.n(), kem.e(), &mut rng).err(), kem_refused);
    let made = ValidatedKEM::from_be(&rsa[..256], &rsa[256..], &mut rng);
    assert_eq!(made.err(), kem_refused);
    assert_eq!(ValidatedKEM::from_public_key(kem.clone(), &mut rng).err(), kem_refused);
    #[cfg(feature = "approved-only")]
    {
        use bouncycastle_fips::approved::ApprovedRSAKEMPublicKey;
        type Validated = ApprovedRSAKEMPublicKey<RSA2048>;
        assert_eq!(Validated::new(kem.n(), kem.e(), &mut drbg).err(), kem_refused);
        let made = Validated::from_be(&rsa[..256], &rsa[256..], &mut drbg);
        assert_eq!(made.err(), kem_refused);
        assert_eq!(Validated::from_public_key(kem.clone(), &mut drbg).err(), kem_refused);
    }
    let encoded = rsa;
    let rsa = RSAPublicKey::<RSA2048_PSS_SHA256>::from_bytes(&encoded).expect("a public key");
    assert_eq!(
        rsa.verify(b"abc", (), &[0; 256]),
        Err(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    // The validation of a received signature public key, the same way.
    let rsa_refused = Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed));
    type ValidatedRSA = bouncycastle_modexp::rsa::ValidatedRSAPublicKey<RSA2048_PSS_SHA256>;
    assert_eq!(rsa.validate(&mut rng).err(), rsa_refused);
    assert_eq!(ValidatedRSA::new(rsa.n(), rsa.e(), &mut rng).err(), rsa_refused);
    let made = ValidatedRSA::from_be(&encoded[..256], &encoded[256..], &mut rng);
    assert_eq!(made.err(), rsa_refused);
    assert_eq!(ValidatedRSA::from_public_key(rsa.clone(), &mut rng).err(), rsa_refused);
    assert_eq!(ValidatedRSA::generate(&mut rng).err(), rsa_refused);
    #[cfg(feature = "approved-only")]
    {
        use bouncycastle_fips::approved::ApprovedRSAPublicKey;
        type Approved = ApprovedRSAPublicKey<RSA2048_PSS_SHA256>;
        assert_eq!(Approved::new(rsa.n(), rsa.e(), &mut drbg).err(), rsa_refused);
        let made = Approved::from_be(&encoded[..256], &encoded[256..], &mut drbg);
        assert_eq!(made.err(), rsa_refused);
        assert_eq!(Approved::from_public_key(rsa.clone(), &mut drbg).err(), rsa_refused);
    }

    // The services with no self-test, behind the module-wide gate.
    assert!(std::panic::catch_unwind(SM3::new).is_err());
    assert!(std::panic::catch_unwind(BLAKE3::new).is_err());
    assert_eq!(SM4Key::<CTR>::from_key_material(&aes).err(), refused);
    let chacha = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)
        .expect("a 32-byte symmetric cipher key");
    assert_eq!(ChaCha20Key::from_key_material(&chacha).err(), refused);

    let sig_refused = Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed));
    let dh_refused = Some(KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(SM2PrivateKey::generate(&mut rng).err(), sig_refused);
    assert_eq!(ECDSAPrivateKey::<P256, SM3>::generate(&mut rng).err(), sig_refused);
    assert_eq!(X25519PrivateKey::generate(&mut rng).err(), dh_refused);
    assert_eq!(X448PrivateKey::generate(&mut rng).err(), dh_refused);
    assert_eq!(ECCDHPrivateKey::<Secp256K1>::generate(&mut rng).err(), dh_refused);
    assert_eq!(
        SM2EncryptionPrivateKey::generate(&mut rng).err(),
        Some(PublicKeyEncryptionError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    let one = P256Scalar::from_limbs([1, 0, 0, 0]);
    assert!(std::panic::catch_unwind(|| comb_multiply_base_point(&one)).is_err());
    assert!(std::panic::catch_unwind(|| public_point(&one)).is_err());
}
