//! The low-memory FrodoKEM module through its public API: the core framework's KEM suite, the
//! algorithm metadata and OIDs, encapsulation with drawn and supplied randomness, decoding into a
//! caller's key, the refusals of a key that was never filled, and `Debug`. Key generation paths
//! are in `frodokem_lowmemory_keygen_out_tests.rs`.
//!
//! Every check runs on all eight parameter sets, in every build, but the round trip with
//! operating-system-seeded RNGs, which runs on two.

use bouncycastle_core::errors::{KEMError, KeyMaterialError};
use bouncycastle_core::hazmat::{FixedSeedRNG, do_hazardous_operations};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, KEMDecapsulator, KEMEncapsulator, KeyPairFromSeed, KeyPairGenerator,
    PrivateKey, PublicKey, RNG, RNGExt,
};
use bouncycastle_core_test_framework::kem::TestFrameworkKEM;
use bouncycastle_core_test_framework::{FailingRNG, ShortRNG};
use bouncycastle_pqc::frodokem_lowmemory::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem_lowmemory::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPublicKey,
    FrodoKEMSeedPrivateKey, KeyGenRandomnessLen, PublicKeyLen, SharedSecretLen,
    eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};

/// A fixed-seed RNG of 4096 bytes that do not repeat within a draw, so that runs reproduce and
/// two consecutive generations still differ.
fn fixed_rng() -> FixedSeedRNG<[u8; 4096]> {
    FixedSeedRNG::new(core::array::from_fn(|i| {
        ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
    }))
}
/// The identifier a private key shows, computed here: 𝑝𝑘ℎ = SHAKE256(𝑝𝑘, 𝑙𝑒𝑛𝑠𝑒𝑐) folded to
/// 20 bytes, the XOR of its bytes `0..=i` XORed into byte `i mod 20`, as 40 lowercase hex digits.
fn expected_id(pk_encoding: &[u8], sec_len: usize) -> String {
    use bouncycastle_core::traits::XOFOneShot;
    use bouncycastle_digest::sha3::SHAKE256;
    let mut pkh = vec![0u8; sec_len];
    SHAKE256::xof_out(pk_encoding, &mut pkh);
    let mut id = [0u8; 20];
    let mut running = 0u8;
    for (i, byte) in pkh.iter().enumerate() {
        running ^= byte;
        id[i % 20] ^= running;
    }
    id.iter().map(|b| format!("{b:02x}")).collect()
}
const ZEROIZED: KEMError = KEMError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey);

fn rng() -> FixedSeedRNG<[u8; 256]> {
    FixedSeedRNG::new(core::array::from_fn(|i| (i as u8).wrapping_mul(167).wrapping_add(13)))
}

fn seed<const N: usize>(first: u8) -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| first.wrapping_add(i as u8));
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap()
}

fn framework<P, const CT_LEN: usize, const SS_LEN: usize>()
where
    P: FrodoKEMParams + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    TestFrameworkKEM::new(false, true)
        .test_kem::<(), FrodoKEMPublicKey<P>, FrodoKEMSeedPrivateKey<P>, CT_LEN, SS_LEN>(
            || FrodoKEMSeedPrivateKey::<P>::generate(&mut fixed_rng()),
            (),
            false,
        );
}

/// The standard module's names, strengths and OIDs: { 1 0 18033 2 2 7 k }.
fn metadata<P: FrodoKEMParams>() {
    use bouncycastle_pqc::frodokem;
    assert_eq!(FrodoKEM::<P>::ALG_NAME, frodokem::FrodoKEM::<P>::ALG_NAME);
    assert_eq!(
        FrodoKEM::<P>::MAX_SECURITY_STRENGTH,
        frodokem::FrodoKEM::<P>::MAX_SECURITY_STRENGTH
    );
    assert_eq!(FrodoKEM::<P>::OID, frodokem::FrodoKEM::<P>::OID);
    assert_eq!(FrodoKEM::<P>::OID_DER, frodokem::FrodoKEM::<P>::OID_DER);
    assert_eq!(FrodoKEM::<P>::OID[..6], [1, 0, 18033, 2, 2, 7]);
}

fn encapsulation<
    P,
    const KG_LEN: usize,
    const ENC_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
>()
where
    P: FrodoKEMParams
        + KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    let name = P::ALG_NAME;
    let (pk, sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();

    // The drawn randomness is 𝑢 ‖ 𝑠𝑎𝑙𝑡 in one request: the same as supplying that request.
    let (ct, ss) = EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&pk, &mut rng(), ()).unwrap();
    let mut drawn = [0u8; ENC_LEN];
    rng().next_bytes_exact_out(&mut drawn).unwrap();
    let drawn = KeyMaterial::<ENC_LEN>::from_bytes_as_type(&drawn, KeyType::Seed).unwrap();
    let (ct_supplied, ss_supplied): ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        pk.encaps_with_randomness(&drawn).unwrap();
    assert_eq!(ct, ct_supplied, "{name}: drawn and supplied randomness");
    assert_eq!(ss.ref_to_bytes(), ss_supplied.ref_to_bytes(), "{name}: drawn and supplied");
    // Supplied, the secret is typed as the drawn one is.
    assert_eq!(ss_supplied.key_len(), SS_LEN);
    assert_eq!(ss_supplied.key_type(), KeyType::CryptographicRandom);
    assert_eq!(ss_supplied.security_strength(), P::MAX_SECURITY_STRENGTH);
    // Typed `CryptographicRandom`, the randomness gives the same pair.
    let random = KeyMaterial::<ENC_LEN>::from_bytes_as_type(
        drawn.ref_to_bytes(),
        KeyType::CryptographicRandom,
    )
    .unwrap();
    let (ct_random, ss_random): ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        pk.encaps_with_randomness(&random).unwrap();
    assert_eq!((ct_random, ss_random.ref_to_bytes()), (ct, ss.ref_to_bytes()), "{name}");

    // Supplied randomness of another type, never filled, short, or below the parameter set's
    // strength is refused, each with its own error.
    let refused = |randomness: &KeyMaterial<ENC_LEN>| -> KeyMaterialError {
        let result: Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> =
            pk.encaps_with_randomness(randomness);
        match result {
            Err(KEMError::KeyMaterialError(e)) => e,
            other => panic!("{name}: {:?}", other.map(|(_, ss)| ss)),
        }
    };
    let wrong_type =
        KeyMaterial::<ENC_LEN>::from_bytes_as_type(drawn.ref_to_bytes(), KeyType::MACKey).unwrap();
    assert!(matches!(refused(&wrong_type), KeyMaterialError::InvalidKeyType(_)), "{name}: type");
    let unfilled = KeyMaterial::<ENC_LEN>::new();
    assert!(matches!(refused(&unfilled), KeyMaterialError::InvalidKeyType(_)), "{name}: unfilled");
    let short = KeyMaterial::<ENC_LEN>::from_bytes_as_type(
        &drawn.ref_to_bytes()[..ENC_LEN - 1],
        KeyType::Seed,
    )
    .unwrap();
    assert_eq!(refused(&short), KeyMaterialError::InvalidLength, "{name}: short");
    let mut weak = drawn.clone();
    do_hazardous_operations(&mut weak, |s| s.set_security_strength(SecurityStrength::_112bit))
        .unwrap();
    assert!(matches!(refused(&weak), KeyMaterialError::SecurityStrength(_)), "{name}: weak");

    // The shared secret: its length, type and strength, and the same from decapsulation.
    assert_eq!(ss.key_len(), SS_LEN);
    assert_eq!(ss.key_type(), KeyType::CryptographicRandom);
    assert_eq!(ss.security_strength(), P::MAX_SECURITY_STRENGTH);
    assert!(DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).unwrap() == ss);

    // An RNG that is too weak, fails or comes up short is refused and leaves the buffers cleared,
    // including the ciphertext buffer this module accumulates B′ in.
    let worker = EncapsulatingKey::<(), CT_LEN, SS_LEN>::create_encapsulator(&pk, ()).unwrap();
    let mut weak_rng = rng();
    weak_rng.set_security_strength(SecurityStrength::_128bit);
    for (what, rng) in [
        ("a 128-bit RNG", &mut weak_rng as &mut dyn RNG),
        ("a failing RNG", &mut FailingRNG),
        ("a short RNG", &mut ShortRNG),
    ] {
        let mut ct_out = [0xAAu8; CT_LEN];
        let mut ss_out = ss.clone();
        assert!(worker.encaps_out(rng, &mut ct_out, &mut ss_out).is_err(), "{name}: {what}");
        assert_eq!(ct_out, [0u8; CT_LEN], "{name}: {what} left a ciphertext");
        // The secret buffer is zeroized: no bytes, no type, no strength.
        assert_eq!(ss_out.key_len(), 0, "{name}: {what} left a secret");
        assert_eq!(ss_out.key_type(), KeyType::Zeroized, "{name}: {what} left a secret");
        assert_eq!(ss_out.security_strength(), SecurityStrength::None, "{name}: {what}");
    }

    // A key never filled: no public key, and it does not decapsulate, though it hands out a
    // decapsulator.
    let unfilled = FrodoKEMSeedPrivateKey::<P>::zeroized();
    assert_eq!(unfilled.pk().unwrap_err(), ZEROIZED);
    assert_eq!(unfilled.pub_key().unwrap_err(), ZEROIZED);
    let decapsulator =
        DecapsulatingKey::<(), CT_LEN, SS_LEN>::create_decapsulator(&unfilled, ()).unwrap();
    assert_eq!(decapsulator.decaps(&ct).unwrap_err(), ZEROIZED);
    // `decaps_out` with a key never filled clears the secret buffer it was handed.
    let mut ss_out = ss.clone();
    assert_eq!(
        DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps_out(&unfilled, &ct, (), &mut ss_out)
            .unwrap_err(),
        ZEROIZED
    );
    assert_eq!(ss_out.key_len(), 0, "{name}: an unfilled key left a secret");
    assert_eq!(ss_out.key_type(), KeyType::Zeroized, "{name}: an unfilled key left a secret");
}

fn decoding<P, const KG_LEN: usize>()
where
    P: FrodoKEMParams + KeyGenRandomnessLen<KG_LEN>,
{
    let name = P::ALG_NAME;
    let (_, sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    let (_, other) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed::<KG_LEN>(2)).unwrap();
    let encoded: [u8; KG_LEN] = sk.encode();

    // Into a key the caller holds, empty or holding another key.
    let mut into = FrodoKEMSeedPrivateKey::<P>::zeroized();
    FrodoKEMSeedPrivateKey::from_bytes_out(&encoded, &mut into).unwrap();
    assert!(into == sk, "{name}: into an empty key");
    let mut into = other.clone();
    FrodoKEMSeedPrivateKey::from_bytes_out(&encoded, &mut into).unwrap();
    assert!(into == sk, "{name}: into a filled key");

    // Every seed of the right length is a key; a wrong length is refused and leaves no key.
    let mut into = other.clone();
    assert!(FrodoKEMSeedPrivateKey::from_bytes_out(&encoded[..KG_LEN - 1], &mut into).is_err());
    assert_eq!(into.pk().unwrap_err(), ZEROIZED, "{name}: short input left a key");
    assert_eq!(PrivateKey::<KG_LEN>::encode(&into), [0u8; KG_LEN], "{name}: left seed bytes");
}

/// The seed key shows the identifier the standard key of the pair shows, the fold of 𝑝𝑘ℎ, and
/// so does the public key, however it was made.
fn debug<P, const KG_LEN: usize, const PK_LEN: usize>()
where
    P: FrodoKEMParams + KeyGenRandomnessLen<KG_LEN> + PublicKeyLen<PK_LEN>,
{
    let (pk, sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    let (_, standard) =
        bouncycastle_pqc::frodokem::FrodoKEMPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    let pk_shown = format!("{pk:?}");
    let id = expected_id(&pk.encode(), P::SEC_LEN);
    assert_eq!(id.len(), 40);
    assert_eq!(pk_shown, format!("FrodoKEMPublicKey<{}>({id})", P::ALG_NAME));
    // Copied, derived from the seed key, and decoded by value and into a key.
    let mut decoded = FrodoKEMPublicKey::<P>::zeroized();
    FrodoKEMPublicKey::<P>::from_bytes_out(&pk.encode(), &mut decoded).unwrap();
    for (i, key) in [
        pk.clone(),
        sk.pk().unwrap(),
        sk.pub_key().unwrap(),
        FrodoKEMPublicKey::<P>::from_bytes(&pk.encode()).unwrap(),
        decoded,
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(format!("{key:?}"), pk_shown, "{}: {i}", P::ALG_NAME);
        assert!(*key == pk, "{}: {i}", P::ALG_NAME);
    }
    // Generated from an RNG: another key, with its own identifier.
    let (generated, generated_sk) = FrodoKEMSeedPrivateKey::<P>::generate(&mut rng()).unwrap();
    assert_eq!(
        format!("{generated:?}").strip_prefix("FrodoKEMPublicKey"),
        format!("{generated_sk:?}").strip_prefix("FrodoKEMSeedPrivateKey")
    );
    assert_ne!(format!("{generated:?}"), pk_shown);
    // A decoding that is refused leaves the all-zero key, which shows none.
    let mut refused = pk.clone();
    assert!(FrodoKEMPublicKey::<P>::from_bytes_out(&pk.encode()[1..], &mut refused).is_err());
    assert_eq!(format!("{refused:?}"), format!("FrodoKEMPublicKey<{}>(no key)", P::ALG_NAME));
    assert_eq!(
        format!("{:?}", FrodoKEMPublicKey::<P>::zeroized()),
        format!("FrodoKEMPublicKey<{}>(no key)", P::ALG_NAME)
    );
    // Display is the same text, for the public key as for the private key.
    assert_eq!(format!("{pk}"), pk_shown);
    assert_eq!(format!("{sk:?}"), format!("FrodoKEMSeedPrivateKey<{}>({id})", P::ALG_NAME));
    assert_eq!(format!("{standard:?}"), format!("FrodoKEMPrivateKey<{}>({id})", P::ALG_NAME));
    assert_eq!(format!("{sk}"), format!("{sk:?}"));
    assert_eq!(
        format!("{:?}", FrodoKEMSeedPrivateKey::<P>::zeroized()),
        format!("FrodoKEMSeedPrivateKey<{}>(no key)", P::ALG_NAME)
    );
}

macro_rules! lengths {
    ($p:ty, $f:ident, $($c:ident),*) => {
        $f::<$p, $({ <$p as FrodoKEMParams>::$c }),*>()
    };
}

/// Runs `$f` on all eight parameter sets.
macro_rules! on_sets {
    ($f:ident, $($c:ident),*) => {
        lengths!(FrodoKEM976SHAKEParams, $f, $($c),*);
        lengths!(FrodoKEM1344SHAKEParams, $f, $($c),*);
        lengths!(eFrodoKEM976SHAKEParams, $f, $($c),*);
        lengths!(eFrodoKEM1344SHAKEParams, $f, $($c),*);
        lengths!(FrodoKEM976AESParams, $f, $($c),*);
        lengths!(FrodoKEM1344AESParams, $f, $($c),*);
        lengths!(eFrodoKEM976AESParams, $f, $($c),*);
        lengths!(eFrodoKEM1344AESParams, $f, $($c),*);
    };
}

#[test]
fn core_framework_tests() {
    on_sets!(framework, CT_LEN, SS_LEN);
}

#[test]
fn algorithm_names_strengths_and_oids() {
    metadata::<FrodoKEM976SHAKEParams>();
    metadata::<FrodoKEM1344SHAKEParams>();
    metadata::<eFrodoKEM976SHAKEParams>();
    metadata::<eFrodoKEM1344SHAKEParams>();
    metadata::<FrodoKEM976AESParams>();
    metadata::<FrodoKEM1344AESParams>();
    metadata::<eFrodoKEM976AESParams>();
    metadata::<eFrodoKEM1344AESParams>();
}

#[test]
fn encapsulation_paths_and_refusals() {
    on_sets!(encapsulation, KEYGEN_RND_LEN, ENCAPS_RND_LEN, CT_LEN, SS_LEN);
}

#[test]
fn decoding_into_a_callers_key() {
    on_sets!(decoding, KEYGEN_RND_LEN);
}

#[test]
fn debug_pairs_the_keys_of_both_modules() {
    on_sets!(debug, KEYGEN_RND_LEN, PK_LEN);
}

/// Generation, encapsulation and decapsulation drawing from `rng`, a DRBG seeded by the
/// operating system: the round trip agrees, and a second key pair differs from the first.
fn os_rng_round_trip<P, const CT_LEN: usize, const SS_LEN: usize>(
    rng: &mut dyn bouncycastle_core::traits::RNG,
) where
    P: FrodoKEMParams + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    let name = P::ALG_NAME;
    let (pk, sk) = FrodoKEMSeedPrivateKey::<P>::generate(rng).unwrap();
    let (ct, ss) = EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&pk, rng, ()).unwrap();
    let decapsulated = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).unwrap();
    assert!(decapsulated == ss, "{name}: the round trip");
    let (pk2, _) = FrodoKEMSeedPrivateKey::<P>::generate(rng).unwrap();
    assert!(pk != pk2, "{name}: two generations gave one key");
}

/// The fixed-seed RNGs above are not the RNGs a caller uses: one 976 and one 1344 set, between
/// them both matrix generators, run once against each of the operating-system-seeded DRBGs.
#[test]
fn round_trip_with_operating_system_seeded_rngs() {
    use bouncycastle_rng::{DefaultRNG, HashDRBG_SHA512};
    for rng in [
        &mut DefaultRNG::default() as &mut dyn bouncycastle_core::traits::RNG,
        &mut HashDRBG_SHA512::new_from_os(),
    ] {
        os_rng_round_trip::<
            FrodoKEM976SHAKEParams,
            { FrodoKEM976SHAKEParams::CT_LEN },
            { FrodoKEM976SHAKEParams::SS_LEN },
        >(rng);
        os_rng_round_trip::<
            FrodoKEM1344AESParams,
            { FrodoKEM1344AESParams::CT_LEN },
            { FrodoKEM1344AESParams::SS_LEN },
        >(rng);
    }
}
