//! With the `fips` feature: `Debug` and `Display` of the ML-KEM, ML-DSA and FrodoKEM public keys
//! print in the error state what they printed before it, the identifier of their private keys:
//! they show a fold of the hash the key has held since it was made, and run none. Decoding a
//! public key takes that hash, and is refused there with the error a private key's decoding
//! gives, as the hash computed again (`compute_hash`, `compute_tr`, FrodoKEM's 𝑝𝑘ℎ) is SHA-3's to
//! refuse. The LMS and HSS public keys show a fold of their root and are decoded with no hash;
//! a verification under one stops at its first hash. Its own test binary, as the error state
//! is process-global and permanent.

use bouncycastle_core::errors::{KEMError, SignatureError};
use bouncycastle_core::fips::{
    SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::OneShotVerifyingKey;
use bouncycastle_core::traits::{KeyPairFromSeed, PublicKey, XOFOneShot};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pqc::mlkem::MLKEMPublicKeyTrait as _;
use bouncycastle_pqc::mlkem_lowmemory::MLKEMPublicKeyTrait as _;
use bouncycastle_pqc::{
    frodokem, frodokem_lowmemory, lms, mldsa, mldsa_lowmemory, mlkem, mlkem_lowmemory,
};
use std::fmt::{Debug, Display};

fn seed<const N: usize>() -> KeyMaterial<N> {
    let mut seed = KeyMaterial::<N>::from_bytes_as_type(&[0xa5; N], KeyType::Seed).unwrap();
    seed.set_security_strength(SecurityStrength::_256bit).unwrap();
    seed
}

fn shown(key: &(impl Debug + Display)) -> String {
    format!("{key:?} {key}")
}

#[test]
fn public_keys_print_in_the_error_state() {
    let (pk, kem_sk) = mlkem::MLKEM512PrivateKey::from_seed(&seed()).unwrap();
    let expanded = mlkem::MLKEM512PublicKeyExpanded::from(&pk);
    let (low, low_sk) = mlkem_lowmemory::MLKEM512SeedPrivateKey::from_seed(&seed()).unwrap();
    let kem_encoded: [u8; mlkem::MLKEM512_PK_LEN] = pk.encode();
    let decoded = mlkem::MLKEM512PublicKey::from_bytes(&kem_encoded).unwrap();
    let low_decoded = mlkem_lowmemory::MLKEM512PublicKey::from_bytes(&kem_encoded).unwrap();
    let (dsa, dsa_sk) = mldsa::MLDSA44PrivateKey::from_seed(&seed()).unwrap();
    let dsa_expanded = mldsa::MLDSA44PublicKeyExpanded::from(&dsa);
    let (dsa_low, dsa_low_sk) = mldsa_lowmemory::MLDSA44SeedPrivateKey::from_seed(&seed()).unwrap();
    let dsa_encoded: [u8; mldsa::MLDSA44_PK_LEN] = dsa.encode();
    let dsa_decoded = mldsa::MLDSA44PublicKey::from_bytes(&dsa_encoded).unwrap();
    let dsa_low_decoded = mldsa_lowmemory::MLDSA44PublicKey::from_bytes(&dsa_encoded).unwrap();
    let (frodo, frodo_sk) = frodokem::FrodoKEM976SHAKEPrivateKey::from_seed(&seed()).unwrap();
    let (frodo_low, frodo_low_sk) =
        frodokem_lowmemory::FrodoKEM976SHAKESeedPrivateKey::from_seed(&seed()).unwrap();
    let (frodo_aes, _) = frodokem::FrodoKEM1344AESPrivateKey::from_seed(&seed()).unwrap();
    let frodo_encoded: [u8; frodokem::FRODOKEM976_PK_LEN] = PublicKey::encode(&frodo);
    let frodo_decoded = frodokem::FrodoKEM976SHAKEPublicKey::from_bytes(&frodo_encoded).unwrap();
    let frodo_low_decoded =
        frodokem_lowmemory::FrodoKEM976SHAKEPublicKey::from_bytes(&frodo_encoded).unwrap();
    let frodo_expanded = (
        frodokem::FrodoKEM976SHAKEPublicKeyExpanded::from(&frodo),
        frodokem::FrodoKEM976SHAKEPrivateKeyExpanded::from(&frodo_sk),
    );
    // The public key of RFC 8554, Appendix F, Test Case 1.
    let hss_encoded = bouncycastle_core::hex::decode(
        "000000020000000500000004\
         61a5d57d37f5e46bfb7520806b07a1b8\
         50650e3b31fe4a773ea29a07f09cf2ea30e579f0df58ef8e298da0434cb2b878",
    )
    .unwrap();
    let hss = lms::HSSPublicKey::from_bytes(&hss_encoded).unwrap();
    let lms_key = hss.lms_public_key().clone();
    let keys: &[(&str, &dyn Fn() -> String)] = &[
        ("HSSPublicKey<L=2, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8>(", &|| shown(&hss)),
        ("LMSPublicKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8>(", &|| shown(&lms_key)),
        ("MLKEMPublicKey<ML-KEM-512>(", &|| shown(&pk)),
        ("MLKEMPublicKeyExpanded<ML-KEM-512>(", &|| shown(&expanded)),
        ("MLKEMPublicKey<ML-KEM-512>(", &|| shown(&low)),
        ("MLKEMPublicKey<ML-KEM-512>(", &|| shown(&decoded)),
        ("MLKEMPublicKey<ML-KEM-512>(", &|| shown(&low_decoded)),
        ("MLDSAPublicKey<ML-DSA-44>(", &|| shown(&dsa)),
        ("MLDSAPublicKeyExpanded<ML-DSA-44>(", &|| shown(&dsa_expanded)),
        ("MLDSAPublicKey<ML-DSA-44>(", &|| shown(&dsa_low)),
        ("MLDSAPublicKey<ML-DSA-44>(", &|| shown(&dsa_decoded)),
        ("MLDSAPublicKey<ML-DSA-44>(", &|| shown(&dsa_low_decoded)),
        ("FrodoKEMPublicKey<FrodoKEM-976-SHAKE>(", &|| shown(&frodo)),
        ("FrodoKEMPublicKey<FrodoKEM-976-SHAKE>(", &|| shown(&frodo_low)),
        ("FrodoKEMPublicKey<FrodoKEM-976-SHAKE>(", &|| shown(&frodo_decoded)),
        ("FrodoKEMPublicKey<FrodoKEM-976-SHAKE>(", &|| shown(&frodo_low_decoded)),
        ("FrodoKEMPublicKey<FrodoKEM-1344-AES>(", &|| shown(&frodo_aes)),
        ("FrodoKEMPrivateKey<FrodoKEM-976-SHAKE>(", &|| shown(&frodo_sk)),
        ("FrodoKEMSeedPrivateKey<FrodoKEM-976-SHAKE>(", &|| shown(&frodo_low_sk)),
        ("FrodoKEMPublicKeyExpanded<FrodoKEM-976-SHAKE>(", &|| shown(&frodo_expanded.0)),
        ("FrodoKEMPrivateKeyExpanded<FrodoKEM-976-SHAKE>(", &|| shown(&frodo_expanded.1)),
    ];
    let before: Vec<String> = keys.iter().map(|(_, show)| show()).collect();
    for ((name, _), text) in keys.iter().zip(&before) {
        assert!(text.starts_with(name), "{text}");
        assert!(!text.contains("(no key)"), "{text}");
    }
    // Each public key shows the identifier of its private key.
    let id = |text: &str| text[text.rfind('(').unwrap()..].to_string();
    for (public, private) in [
        (shown(&pk), shown(&kem_sk)),
        (shown(&low), shown(&low_sk)),
        (shown(&decoded), shown(&kem_sk)),
        (shown(&dsa), shown(&dsa_sk)),
        (shown(&dsa_low), shown(&dsa_low_sk)),
        (shown(&dsa_decoded), shown(&dsa_sk)),
        (shown(&frodo), shown(&frodo_sk)),
        (shown(&frodo_low), shown(&frodo_low_sk)),
        (shown(&frodo_low_decoded), shown(&frodo_sk)),
    ] {
        assert_eq!(id(&public), id(&private));
    }

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    let after: Vec<String> = keys.iter().map(|(_, show)| show()).collect();
    assert_eq!(after, before);

    // A public key is not decoded: its hash is not taken, and the refusal is an error.
    let refused = |e: bouncycastle_core::errors::KeyDecodingError, service: &str| {
        assert!(e.0.starts_with(service) && e.0.contains("error state"), "{e:?}");
    };
    refused(mlkem::MLKEM512PublicKey::from_bytes(&kem_encoded).err().unwrap(), "ML-KEM cannot");
    refused(
        mlkem_lowmemory::MLKEM512PublicKey::from_bytes(&kem_encoded).err().unwrap(),
        "ML-KEM (low-memory) cannot",
    );
    refused(mldsa::MLDSA44PublicKey::from_bytes(&dsa_encoded).err().unwrap(), "ML-DSA cannot");
    refused(
        mldsa_lowmemory::MLDSA44PublicKey::from_bytes(&dsa_encoded).err().unwrap(),
        "ML-DSA (low-memory) cannot",
    );
    let frodo_refused = "FrodoKEM cannot";
    refused(
        frodokem::FrodoKEM976SHAKEPublicKey::from_bytes(&frodo_encoded).err().unwrap(),
        frodo_refused,
    );
    refused(
        frodokem_lowmemory::FrodoKEM976SHAKEPublicKey::from_bytes(&frodo_encoded).err().unwrap(),
        frodo_refused,
    );
    // Into a key the caller holds, nothing is written: the key is left all zero.
    let mut into = frodo.clone();
    let e = frodokem::FrodoKEM976SHAKEPublicKey::from_bytes_out(&frodo_encoded, &mut into);
    refused(e.err().unwrap(), frodo_refused);
    assert!(into == frodokem::FrodoKEM976SHAKEPublicKey::zeroized());
    assert!(shown(&into).ends_with("(no key)"));
    let mut into = frodo_low.clone();
    let e =
        frodokem_lowmemory::FrodoKEM976SHAKEPublicKey::from_bytes_out(&frodo_encoded, &mut into);
    refused(e.err().unwrap(), frodo_refused);
    assert!(into == frodokem_lowmemory::FrodoKEM976SHAKEPublicKey::zeroized());
    let failed = Err(KEMError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(mlkem::MLKEM512PublicKey::pk_decode(&kem_encoded).map(|_| ()), failed);
    assert_eq!(mlkem_lowmemory::MLKEM512PublicKey::pk_decode(&kem_encoded).map(|_| ()), failed);

    // The hash of a public key, computed again, is a hash service, and is refused.
    let hashed = std::panic::catch_unwind(|| mlkem::MLKEMPublicKeyTrait::compute_hash(&pk));
    assert!(hashed.is_err(), "ML-KEM's H(ek) runs SHA3-256");
    let hashed =
        std::panic::catch_unwind(|| mlkem_lowmemory::MLKEMPublicKeyTrait::compute_hash(&low));
    assert!(hashed.is_err(), "and in the low-memory module");
    let hashed = std::panic::catch_unwind(|| mldsa::MLDSAPublicKeyTrait::compute_tr(&dsa));
    assert!(hashed.is_err(), "ML-DSA's tr runs SHAKE256");
    let hashed =
        std::panic::catch_unwind(|| mldsa_lowmemory::MLDSAPublicKeyTrait::compute_tr(&dsa_low));
    assert!(hashed.is_err(), "and in the low-memory module");
    // FrodoKEM's 𝑝𝑘ℎ is SHAKE256 of the public key's encoding, and has no public function.
    let encoded: [u8; frodokem::FRODOKEM976_PK_LEN] = PublicKey::encode(&frodo);
    let hashed = std::panic::catch_unwind(|| {
        let mut pkh = [0u8; 24];
        SHAKE256::xof_out(&encoded, &mut pkh);
    });
    assert!(hashed.is_err(), "FrodoKEM's pkh runs SHAKE256");

    // An LMS or HSS public key is decoded, there being no hash in it, and a verification under
    // it stops at its first hash: a signature of the key's typecodes and length. One refused
    // for its length, and one for its typecode, are refused before any hash.
    assert!(lms::HSSPublicKey::from_bytes(&hss_encoded).unwrap() == hss);
    let mut sig = vec![0u8; lms_key.sig_len()];
    sig[4..8].copy_from_slice(&lms_key.lmots_parameters().typecode().to_be_bytes());
    let lms_type_at = sig.len() - 4 - 32 * 5;
    sig[lms_type_at..lms_type_at + 4]
        .copy_from_slice(&lms_key.lms_parameters().typecode().to_be_bytes());
    let verified = std::panic::catch_unwind(|| lms_key.verify(b"", (), &sig));
    assert!(verified.is_err(), "LMS verification runs SHA-256");
    let mut longer = sig.clone();
    longer.push(0);
    assert!(matches!(lms_key.verify(b"", (), &longer), Err(SignatureError::LengthError(_))));
    assert!(matches!(lms_key.verify(b"", (), &sig[1..]), Err(SignatureError::DecodingError(_))));
}
