//! The low-memory module's key generation: `generate` / `generate_out` and `from_seed` /
//! `from_seed_out`, the all-zero seed key they write into, the consistency checks, and the
//! refusals, each of which leaves the key holding none.
//!
//! These run on all eight parameter sets, in every build.

use bouncycastle_core::errors::{KEMError, KeyMaterialError};
use bouncycastle_core::hazmat::{FixedSeedRNG, do_hazardous_operations};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey, RNGExt};
use bouncycastle_core_test_framework::{FailingRNG, ShortRNG};
use bouncycastle_pqc::frodokem_lowmemory::{
    FrodoKEM, FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams,
    FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMSeedPrivateKey, FrodoKEMTrait,
    KeyGenRandomnessLen, PrivateKeyLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};

const ZEROIZED: KEMError = KEMError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey);

fn rng() -> FixedSeedRNG<[u8; 256]> {
    FixedSeedRNG::new(core::array::from_fn(|i| (i as u8).wrapping_mul(167).wrapping_add(13)))
}

fn seed<const N: usize>(first: u8) -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| first.wrapping_add(i as u8));
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap()
}

fn key_generation<P, const KG_LEN: usize, const FULL_SK_LEN: usize>()
where
    P: FrodoKEMParams + KeyGenRandomnessLen<KG_LEN> + PrivateKeyLen<FULL_SK_LEN>,
{
    let name = P::ALG_NAME;

    // From a seed, by value and into a caller's key, give the same key, holding that seed.
    let (pk, sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    let mut sk_out = FrodoKEMSeedPrivateKey::<P>::zeroized();
    FrodoKEMSeedPrivateKey::<P>::from_seed_out(&seed::<KG_LEN>(1), &mut sk_out).unwrap();
    assert!(sk_out == sk && sk_out.pk().unwrap() == pk, "{name}: from_seed_out");
    assert!(sk.seed::<KG_LEN>() == seed::<KG_LEN>(1), "{name}: seed()");
    assert_eq!(sk.seed::<KG_LEN>().key_type(), KeyType::Seed);
    assert_eq!(sk.seed::<KG_LEN>().security_strength(), P::MAX_SECURITY_STRENGTH);
    let (pk2, sk2) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    assert!(sk2 == sk && pk2 == pk, "{name}: KeyPairFromSeed");
    FrodoKEM::<P>::keypair_consistency_check(&pk, &sk).unwrap();

    // From an RNG: one request, the same key by value and into a caller's key.
    let (pk_rng, sk_rng) = FrodoKEMSeedPrivateKey::<P>::generate(&mut rng()).unwrap();
    let mut sk_rng_out = FrodoKEMSeedPrivateKey::<P>::zeroized();
    FrodoKEMSeedPrivateKey::<P>::generate_out(&mut rng(), &mut sk_rng_out).unwrap();
    assert!(sk_rng_out == sk_rng && sk_rng_out.pk().unwrap() == pk_rng, "{name}: keygen_out");
    let mut drawn = [0u8; KG_LEN];
    rng().next_bytes_exact_out(&mut drawn).unwrap();
    assert_eq!(PrivateKey::<KG_LEN>::encode(&sk_rng), drawn, "{name}: one request");

    // Refilling a key replaces every field.
    let mut refilled = sk_rng.clone();
    FrodoKEMSeedPrivateKey::<P>::from_seed_out(&seed::<KG_LEN>(1), &mut refilled).unwrap();
    assert!(refilled == sk, "{name}: refilled");

    // The consistency check refuses another key's public key and a key never filled.
    assert!(matches!(
        FrodoKEM::<P>::keypair_consistency_check(&pk_rng, &sk),
        Err(KEMError::ConsistencyCheckFailed(_))
    ));
    assert_eq!(
        FrodoKEM::<P>::keypair_consistency_check(&pk, &FrodoKEMSeedPrivateKey::<P>::zeroized()),
        Err(ZEROIZED)
    );

    // A seed and the full encoding of the same key are accepted together; of another, refused.
    let full: [u8; FULL_SK_LEN] = sk.encode_full_sk();
    let mut full_out = [0xAAu8; FULL_SK_LEN];
    assert_eq!(sk.encode_full_sk_out(&mut full_out), FULL_SK_LEN);
    assert!(full_out == full, "encode_full_sk_out");
    let (pk3, sk3) =
        FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed::<KG_LEN>(1), &full).unwrap();
    assert!(sk3 == sk && pk3 == pk);
    // Each refusal returns the error alone (the form is by value, so nothing of the generated
    // key reaches the caller): another seed; the right seed with a full encoding that differs in
    // one byte of 𝑠, one coefficient of S^T, or the last byte, of 𝑝𝑘ℎ. Only the comparison, over
    // the whole encoding, can refuse the last three.
    let refused = |seed_index: u8, encoded: &[u8; FULL_SK_LEN], what: &str| {
        assert!(
            matches!(
                FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed::<KG_LEN>(seed_index), encoded),
                Err(KEMError::KeyGenError(_))
            ),
            "{name}: {what}"
        );
    };
    refused(2, &full, "another seed");
    let mut other_s = full;
    other_s[0] ^= 1;
    refused(1, &other_s, "s differs");
    let mut other_s_t = full;
    other_s_t[P::SEC_LEN + P::PK_LEN] ^= 1;
    refused(1, &other_s_t, "S^T differs");
    let mut other_pkh = full;
    other_pkh[FULL_SK_LEN - 1] ^= 1;
    refused(1, &other_pkh, "pkh differs");

    // A key never filled: no public key, and an all-zero full encoding rather than the key of
    // the all-zero seed.
    let unfilled = FrodoKEMSeedPrivateKey::<P>::zeroized();
    assert_eq!(unfilled.pk().unwrap_err(), ZEROIZED);
    assert_eq!(unfilled.encode_full_sk::<FULL_SK_LEN>(), [0u8; FULL_SK_LEN]);
    let mut full_out = [0xAAu8; FULL_SK_LEN];
    assert_eq!(unfilled.encode_full_sk_out(&mut full_out), FULL_SK_LEN);
    assert!(full_out == [0u8; FULL_SK_LEN], "encode_full_sk_out of an unfilled key");

    // Each refusal leaves a key that held one with none.
    let refuse = |result: Result<(), KEMError>, key: &FrodoKEMSeedPrivateKey<P>, what: &str| {
        assert!(result.is_err(), "{name}: {what} accepted");
        assert_eq!(key.pk().unwrap_err(), ZEROIZED, "{name}: {what} left a key");
        assert_eq!(PrivateKey::<KG_LEN>::encode(key), [0u8; KG_LEN], "{name}: {what} left bytes");
    };
    let wrong_type = KeyMaterial::<KG_LEN>::from_bytes_as_type(
        seed::<KG_LEN>(1).ref_to_bytes(),
        KeyType::MACKey,
    )
    .unwrap();
    let mut key = sk.clone();
    refuse(
        FrodoKEMSeedPrivateKey::<P>::from_seed_out(&wrong_type, &mut key),
        &key,
        "a MAC key as seed",
    );
    let mut weak = seed::<KG_LEN>(1);
    do_hazardous_operations(&mut weak, |s| s.set_security_strength(SecurityStrength::_112bit))
        .unwrap();
    let mut key = sk.clone();
    refuse(FrodoKEMSeedPrivateKey::<P>::from_seed_out(&weak, &mut key), &key, "a 112-bit seed");
    let mut weak_rng = rng();
    weak_rng.set_security_strength(SecurityStrength::_128bit);
    let mut key = sk.clone();
    refuse(
        FrodoKEMSeedPrivateKey::<P>::generate_out(&mut weak_rng, &mut key),
        &key,
        "a 128-bit RNG",
    );
    let mut key = sk.clone();
    refuse(
        FrodoKEMSeedPrivateKey::<P>::generate_out(&mut FailingRNG, &mut key),
        &key,
        "a failing RNG",
    );
    let mut key = sk.clone();
    refuse(FrodoKEMSeedPrivateKey::<P>::generate_out(&mut ShortRNG, &mut key), &key, "a short RNG");
}

macro_rules! keygen_for {
    ($p:ty) => {
        key_generation::<
            $p,
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
        >()
    };
}

#[test]
fn keygen_and_keygen_out() {
    keygen_for!(FrodoKEM976SHAKEParams);
    keygen_for!(eFrodoKEM1344SHAKEParams);
    keygen_for!(FrodoKEM976AESParams);
    keygen_for!(eFrodoKEM1344AESParams);
    keygen_for!(FrodoKEM1344SHAKEParams);
    keygen_for!(eFrodoKEM976SHAKEParams);
    keygen_for!(FrodoKEM1344AESParams);
    keygen_for!(eFrodoKEM976AESParams);
}
