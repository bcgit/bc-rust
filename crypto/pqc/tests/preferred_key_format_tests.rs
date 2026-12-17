//! The form an ML-DSA or ML-KEM private key prefers to be written in.

use bouncycastle_core::errors::{KEMError, SignatureError};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_pqc::PreferredKeyFormat;
use bouncycastle_pqc::mldsa::{MLDSA65, MLDSA65PrivateKey, MLDSATrait};
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
use bouncycastle_rng::DefaultRNG;

const FORMS: [PreferredKeyFormat; 3] =
    [PreferredKeyFormat::SeedOnly, PreferredKeyFormat::ExpandedKey, PreferredKeyFormat::Both];

#[test]
fn the_default_is_both() {
    assert_eq!(PreferredKeyFormat::default(), PreferredKeyFormat::Both);
}

#[test]
fn an_mldsa_key_prefers_both_until_told_and_the_expanded_key_without_a_seed() {
    let mut rng = DefaultRNG::default();
    let seed = KeyMaterial::<32>::from_rng_as_type(&mut rng, 32, KeyType::Seed).unwrap();
    let (_, generated) = MLDSA65::keygen_from_seed(&seed).unwrap();
    assert_eq!(generated.preferred_format(), PreferredKeyFormat::Both);
    assert_eq!(MLDSA65PrivateKey::zeroized().preferred_format(), PreferredKeyFormat::ExpandedKey);

    for form in FORMS {
        let key = generated.with_preferred_format(form).unwrap();
        assert_eq!(key.preferred_format(), form);
        // The key it was made from is as it was.
        assert_eq!(generated.preferred_format(), PreferredKeyFormat::Both);
        // A copy keeps it, and it is no part of the key or of its encoding.
        assert_eq!(key.clone().preferred_format(), form);
        assert_eq!(key, generated);
        assert_eq!(key.encode(), generated.encode());
    }

    let decoded = MLDSA65PrivateKey::from_bytes(&generated.encode()).unwrap();
    assert_eq!(decoded.preferred_format(), PreferredKeyFormat::ExpandedKey);
    for form in [PreferredKeyFormat::SeedOnly, PreferredKeyFormat::Both] {
        let refused = SignatureError::EncodingError("the key holds no seed");
        assert_eq!(decoded.with_preferred_format(form).map(|_| ()), Err(refused));
    }
    let same = decoded.with_preferred_format(PreferredKeyFormat::ExpandedKey).unwrap();
    assert_eq!(same.preferred_format(), PreferredKeyFormat::ExpandedKey);
    assert_eq!(same, decoded);

    // A key generated into one that preferred the seed prefers both again.
    let mut reused = generated.with_preferred_format(PreferredKeyFormat::SeedOnly).unwrap();
    let mut pk = bouncycastle_pqc::mldsa::MLDSA65PublicKey::zeroized();
    MLDSA65::keygen_from_seed_out(&seed, &mut pk, &mut reused).unwrap();
    assert_eq!(reused.preferred_format(), PreferredKeyFormat::Both);
}

#[test]
fn an_mlkem_key_prefers_both_until_told_and_the_expanded_key_without_a_seed() {
    let mut rng = DefaultRNG::default();
    let seed = KeyMaterial::<64>::from_rng_as_type(&mut rng, 64, KeyType::Seed).unwrap();
    let (_, generated) = MLKEM768PrivateKey::from_seed(&seed).unwrap();
    assert_eq!(generated.preferred_format(), PreferredKeyFormat::Both);
    assert_eq!(MLKEM768PrivateKey::zeroized().preferred_format(), PreferredKeyFormat::ExpandedKey);

    for form in FORMS {
        let key = generated.with_preferred_format(form).unwrap();
        assert_eq!(key.preferred_format(), form);
        // The key it was made from is as it was.
        assert_eq!(generated.preferred_format(), PreferredKeyFormat::Both);
        assert_eq!(key.clone().preferred_format(), form);
        assert_eq!(key, generated);
        assert_eq!(key.encode(), generated.encode());
    }

    let decoded = MLKEM768PrivateKey::from_bytes(&generated.encode()).unwrap();
    assert_eq!(decoded.preferred_format(), PreferredKeyFormat::ExpandedKey);
    for form in [PreferredKeyFormat::SeedOnly, PreferredKeyFormat::Both] {
        let refused = KEMError::EncodingError("the key holds no seed");
        assert_eq!(decoded.with_preferred_format(form).map(|_| ()), Err(refused));
    }
    let same = decoded.with_preferred_format(PreferredKeyFormat::ExpandedKey).unwrap();
    assert_eq!(same.preferred_format(), PreferredKeyFormat::ExpandedKey);
    assert_eq!(same, decoded);

    let mut reused = generated.with_preferred_format(PreferredKeyFormat::SeedOnly).unwrap();
    MLKEM768PrivateKey::from_seed_out(&seed, &mut reused).unwrap();
    assert_eq!(reused.preferred_format(), PreferredKeyFormat::Both);
}
