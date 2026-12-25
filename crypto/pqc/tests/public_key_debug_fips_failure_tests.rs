//! With the `fips` feature: `Debug` and `Display` of the ML-KEM and ML-DSA public keys print in the
//! error state what they printed before it, since they run no hash, while the hash of a public key
//! (`compute_hash`, `compute_tr`) is SHA-3's to refuse there. Its own test binary, as the error
//! state is process-global and permanent.

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_pqc::{mldsa, mldsa_lowmemory, mlkem, mlkem_lowmemory};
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
    let (pk, _) = mlkem::MLKEM512PrivateKey::from_seed(&seed()).unwrap();
    let expanded = mlkem::MLKEM512PublicKeyExpanded::from(&pk);
    let (low, _) = mlkem_lowmemory::MLKEM512SeedPrivateKey::from_seed(&seed()).unwrap();
    let (dsa, _) = mldsa::MLDSA44PrivateKey::from_seed(&seed()).unwrap();
    let dsa_expanded = mldsa::MLDSA44PublicKeyExpanded::from(&dsa);
    let (dsa_low, _) = mldsa_lowmemory::MLDSA44SeedPrivateKey::from_seed(&seed()).unwrap();
    let keys: [(&str, &dyn Fn() -> String); 6] = [
        ("MLKEMPublicKey<ML-KEM-512>(", &|| shown(&pk)),
        ("MLKEMPublicKeyExpanded<ML-KEM-512>(", &|| shown(&expanded)),
        ("MLKEMPublicKey<ML-KEM-512>(", &|| shown(&low)),
        ("MLDSAPublicKey<ML-DSA-44>(", &|| shown(&dsa)),
        ("MLDSAPublicKeyExpanded<ML-DSA-44>(", &|| shown(&dsa_expanded)),
        ("MLDSAPublicKey<ML-DSA-44>(", &|| shown(&dsa_low)),
    ];
    let before: Vec<String> = keys.iter().map(|(_, show)| show()).collect();
    for ((name, _), text) in keys.iter().zip(&before) {
        assert!(text.starts_with(name), "{text}");
    }

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    let after: Vec<String> = keys.iter().map(|(_, show)| show()).collect();
    assert_eq!(after, before);

    // The hash of a public key is a hash service, and is refused.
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
}
