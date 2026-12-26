//! FrodoKEM through its public API: the core framework's KEM suite, the algorithm metadata and
//! OIDs, key generation from an RNG and from a seed (and the `_out` forms into a key the caller
//! holds), encapsulation with drawn and supplied randomness, decoding into a caller's key, and the
//! refusals of a key that was never filled.
//!
//! Every check runs on all eight parameter sets, in every build, but the round trip with
//! operating-system-seeded RNGs, which runs on two.

use bouncycastle_core::errors::{KEMError, KeyMaterialError};
use bouncycastle_core::hazmat::{FixedSeedRNG, do_hazardous_operations};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey,
};
use bouncycastle_core_test_framework::kem::TestFrameworkKEM;
use bouncycastle_core_test_framework::{FailingRNG, ShortRNG};
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPrivateKey,
    FrodoKEMPublicKey, FrodoKEMTrait, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen,
    SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};

/// A fixed-seed RNG of 4096 bytes that do not repeat within a draw, so that runs reproduce and
/// two consecutive generations still differ.
fn fixed_rng() -> FixedSeedRNG<[u8; 4096]> {
    FixedSeedRNG::new(core::array::from_fn(|i| {
        ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
    }))
}
/// The identifier a key of either kind shows, computed here: 𝑝𝑘ℎ = SHAKE256(𝑝𝑘, 𝑙𝑒𝑛𝑠𝑒𝑐) folded to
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

/// The FixedSeedRNG every check draws from: 256 distinct bytes, so consecutive draws differ.
fn rng() -> FixedSeedRNG<[u8; 256]> {
    FixedSeedRNG::new(core::array::from_fn(|i| (i as u8).wrapping_mul(167).wrapping_add(13)))
}

/// A seed of `N` bytes starting at `first`, typed `Seed` (strength from its length, 256 bits).
fn seed<const N: usize>(first: u8) -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| first.wrapping_add(i as u8));
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap()
}

/// The DER encoding of an OID, computed here from its arcs rather than read from the library.
fn der(oid: &[u32]) -> Vec<u8> {
    let mut content = vec![(40 * oid[0] + oid[1]) as u8];
    for &arc in &oid[2..] {
        let mut groups = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            groups.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        content.extend(groups.iter().rev());
    }
    let mut out = vec![0x06, content.len() as u8];
    out.extend(content);
    out
}

fn framework<P, const CT_LEN: usize, const SS_LEN: usize>()
where
    P: FrodoKEMParams + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    TestFrameworkKEM::new(false, true)
        .test_kem::<(), FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>, CT_LEN, SS_LEN>(
            || FrodoKEMPrivateKey::<P>::generate(&mut fixed_rng()),
            (),
            false,
        );
}

/// Name, strength and OID: { 1 0 18033 2 2 7 k } (bc-java's `ISOIECObjectIdentifiers`
/// id-kem-frodokem), with the DER checked against the arcs.
fn metadata<P: FrodoKEMParams>(name: &str, strength: SecurityStrength, k: u32) {
    assert_eq!(FrodoKEM::<P>::ALG_NAME, name);
    assert_eq!(FrodoKEM::<P>::MAX_SECURITY_STRENGTH, strength, "{name}");
    assert_eq!(FrodoKEM::<P>::OID, &[1, 0, 18033, 2, 2, 7, k], "{name}");
    assert_eq!(FrodoKEM::<P>::OID_DER, der(FrodoKEM::<P>::OID).as_slice(), "{name}");
}

fn key_generation<
    P,
    const KG_LEN: usize,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
>()
where
    P: FrodoKEMParams
        + KeyGenRandomnessLen<KG_LEN>
        + PrivateKeyLen<SK_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    let name = P::ALG_NAME;

    // From a seed, by value and into a caller's key, give the same key.
    let (pk, sk) = FrodoKEMPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    let mut sk_out = FrodoKEMPrivateKey::<P>::zeroized();
    FrodoKEMPrivateKey::<P>::from_seed_out(&seed::<KG_LEN>(1), &mut sk_out).unwrap();
    assert!(sk_out == sk && *sk_out.pk().unwrap() == pk, "{name}: from_seed_out");
    let (pk2, sk2) = FrodoKEMPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    assert!(sk2 == sk && pk2 == pk, "{name}: KeyPairFromSeed");
    FrodoKEM::<P>::keypair_consistency_check(&pk, &sk).unwrap();

    // From an RNG: the same draw gives the same key, by value and into a caller's key, and it is
    // the key the seed of that draw gives.
    let (pk_rng, sk_rng) = FrodoKEMPrivateKey::<P>::generate(&mut rng()).unwrap();
    let mut sk_rng_out = FrodoKEMPrivateKey::<P>::zeroized();
    FrodoKEMPrivateKey::<P>::generate_out(&mut rng(), &mut sk_rng_out).unwrap();
    assert!(sk_rng_out == sk_rng, "{name}: keygen_out");
    let mut drawn = [0u8; KG_LEN];
    bouncycastle_core::traits::RNGExt::next_bytes_exact_out(&mut rng(), &mut drawn).unwrap();
    let drawn = KeyMaterial::<KG_LEN>::from_bytes_as_type(&drawn, KeyType::Seed).unwrap();
    assert!(FrodoKEMPrivateKey::<P>::from_seed(&drawn).unwrap().1 == sk_rng, "{name}: one request");
    assert!(pk_rng != pk, "{name}: another seed, another key");

    // Refilling a key replaces every field.
    let mut refilled = sk_rng.clone();
    FrodoKEMPrivateKey::<P>::from_seed_out(&seed::<KG_LEN>(1), &mut refilled).unwrap();
    assert!(refilled == sk, "{name}: refilled");

    // The consistency check refuses another key's public key and a key never filled.
    assert!(matches!(
        FrodoKEM::<P>::keypair_consistency_check(&pk_rng, &sk),
        Err(KEMError::ConsistencyCheckFailed(_))
    ));
    assert_eq!(
        FrodoKEM::<P>::keypair_consistency_check(&pk, &FrodoKEMPrivateKey::<P>::zeroized()),
        Err(ZEROIZED)
    );

    // A seed and an encoding of the same key are accepted together; of different keys, refused.
    let encoded: [u8; SK_LEN] = sk.encode();
    let (pk3, sk3) =
        FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed::<KG_LEN>(1), &encoded).unwrap();
    assert!(sk3 == sk && pk3 == pk);
    assert!(FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed::<KG_LEN>(2), &encoded).is_err());
    // The right seed with an encoding that differs in one byte of 𝑠, or in one coefficient of
    // S^T: 𝑝𝑘ℎ stays valid, so the encoding loads, and only the comparison can refuse.
    let mut other_s = encoded;
    other_s[0] ^= 1;
    assert!(FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed::<KG_LEN>(1), &other_s).is_err());
    let mut other_s_t = encoded;
    other_s_t[P::SEC_LEN + P::PK_LEN] ^= 1;
    assert!(FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed::<KG_LEN>(1), &other_s_t).is_err());

    // Each refusal leaves a key that held one with none.
    let refuse = |result: Result<(), KEMError>, key: &FrodoKEMPrivateKey<P>, what: &str| {
        assert!(result.is_err(), "{name}: {what} accepted");
        assert_eq!(key.pk().unwrap_err(), ZEROIZED, "{name}: {what} left a key");
    };
    // A seed of the wrong type.
    let wrong_type = KeyMaterial::<KG_LEN>::from_bytes_as_type(
        seed::<KG_LEN>(1).ref_to_bytes(),
        KeyType::MACKey,
    )
    .unwrap();
    let mut key = sk.clone();
    refuse(
        FrodoKEMPrivateKey::<P>::from_seed_out(&wrong_type, &mut key),
        &key,
        "a MAC key as seed",
    );
    // A seed below the parameter set's strength.
    let mut weak = seed::<KG_LEN>(1);
    do_hazardous_operations(&mut weak, |s| s.set_security_strength(SecurityStrength::_112bit))
        .unwrap();
    let mut key = sk.clone();
    refuse(FrodoKEMPrivateKey::<P>::from_seed_out(&weak, &mut key), &key, "a 112-bit seed");
    // An RNG below the parameter set's strength, one that fails, and one that comes up short.
    let mut weak_rng = rng();
    weak_rng.set_security_strength(SecurityStrength::_128bit);
    let mut key = sk.clone();
    refuse(FrodoKEMPrivateKey::<P>::generate_out(&mut weak_rng, &mut key), &key, "a 128-bit RNG");
    let mut key = sk.clone();
    refuse(FrodoKEMPrivateKey::<P>::generate_out(&mut FailingRNG, &mut key), &key, "a failing RNG");
    let mut key = sk.clone();
    refuse(FrodoKEMPrivateKey::<P>::generate_out(&mut ShortRNG, &mut key), &key, "a short RNG");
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
    let (pk, sk) = FrodoKEMPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();

    // The drawn randomness is 𝑢 ‖ 𝑠𝑎𝑙𝑡 in one request: the same as supplying that request.
    let (ct, ss) = EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&pk, &mut rng(), ()).unwrap();
    let mut drawn = [0u8; ENC_LEN];
    bouncycastle_core::traits::RNGExt::next_bytes_exact_out(&mut rng(), &mut drawn).unwrap();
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

    // An RNG that is too weak or fails is refused, and leaves the buffers cleared.
    let worker = EncapsulatingKey::<(), CT_LEN, SS_LEN>::create_encapsulator(&pk, ()).unwrap();
    let mut weak_rng = rng();
    weak_rng.set_security_strength(SecurityStrength::_128bit);
    for (what, rng) in [
        ("a 128-bit RNG", &mut weak_rng as &mut dyn bouncycastle_core::traits::RNG),
        ("a failing RNG", &mut FailingRNG),
        ("a short RNG", &mut ShortRNG),
    ] {
        let mut ct_out = [0xAAu8; CT_LEN];
        let mut ss_out = ss.clone();
        assert!(
            bouncycastle_core::traits::KEMEncapsulator::encaps_out(
                &worker, rng, &mut ct_out, &mut ss_out
            )
            .is_err(),
            "{name}: {what}"
        );
        assert_eq!(ct_out, [0u8; CT_LEN], "{name}: {what} left a ciphertext");
        // The secret buffer is zeroized: no bytes, no type, no strength.
        assert_eq!(ss_out.key_len(), 0, "{name}: {what} left a secret");
        assert_eq!(ss_out.key_type(), KeyType::Zeroized, "{name}: {what} left a secret");
        assert_eq!(ss_out.security_strength(), SecurityStrength::None, "{name}: {what}");
    }

    // A key never filled: no public key, its encoding is all zero, and it does not decapsulate,
    // though it hands out a decapsulator.
    let unfilled = FrodoKEMPrivateKey::<P>::zeroized();
    assert_eq!(unfilled.pk().unwrap_err(), ZEROIZED);
    assert_eq!(unfilled.pub_key().unwrap_err(), ZEROIZED);
    let decapsulator =
        DecapsulatingKey::<(), CT_LEN, SS_LEN>::create_decapsulator(&unfilled, ()).unwrap();
    assert_eq!(
        bouncycastle_core::traits::KEMDecapsulator::decaps(&decapsulator, &ct).unwrap_err(),
        ZEROIZED
    );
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

fn decoding<P, const KG_LEN: usize, const SK_LEN: usize>()
where
    P: FrodoKEMParams + KeyGenRandomnessLen<KG_LEN> + PrivateKeyLen<SK_LEN>,
{
    let name = P::ALG_NAME;
    let (_, sk) = FrodoKEMPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    let (_, other) = FrodoKEMPrivateKey::<P>::from_seed(&seed::<KG_LEN>(2)).unwrap();
    let encoded: [u8; SK_LEN] = sk.encode();

    // Into a key the caller holds, empty or holding another key.
    let mut into = FrodoKEMPrivateKey::<P>::zeroized();
    FrodoKEMPrivateKey::from_bytes_out(&encoded, &mut into).unwrap();
    assert!(into == sk, "{name}: into an empty key");
    let mut into = other.clone();
    FrodoKEMPrivateKey::from_bytes_out(&encoded, &mut into).unwrap();
    assert!(into == sk, "{name}: into a filled key");

    // A refusal leaves the key holding none.
    let mut bad_pkh = encoded;
    bad_pkh[SK_LEN - 1] ^= 1;
    let mut into = other.clone();
    assert!(FrodoKEMPrivateKey::from_bytes_out(&bad_pkh, &mut into).is_err());
    assert_eq!(into.pk().unwrap_err(), ZEROIZED, "{name}: bad pkh left a key");
    assert_eq!(into.encode(), [0u8; SK_LEN], "{name}: bad pkh left key bytes");
    let mut into = other.clone();
    assert!(FrodoKEMPrivateKey::from_bytes_out(&encoded[..SK_LEN - 1], &mut into).is_err());
    assert_eq!(into.pk().unwrap_err(), ZEROIZED, "{name}: short input left a key");

    // The zeroized key's encoding is the all-zero string.
    assert_eq!(FrodoKEMPrivateKey::<P>::zeroized().encode(), [0u8; SK_LEN]);
}

/// Each key type's `Debug` is its type, its parameter set and an identifier, the fold of 𝑝𝑘ℎ:
/// the same for a private key and its public key, however the public key was made.
fn debug<P, const KG_LEN: usize, const PK_LEN: usize>()
where
    P: FrodoKEMParams + KeyGenRandomnessLen<KG_LEN> + PublicKeyLen<PK_LEN>,
{
    let (pk, sk) = FrodoKEMPrivateKey::<P>::from_seed(&seed::<KG_LEN>(1)).unwrap();
    let pk_shown = format!("{pk:?}");
    let sk_shown = format!("{sk:?}");
    let id = expected_id(&pk.encode(), P::SEC_LEN);
    assert_eq!(id.len(), 40);
    assert_eq!(pk_shown, format!("FrodoKEMPublicKey<{}>({id})", P::ALG_NAME));
    assert_eq!(sk_shown, format!("FrodoKEMPrivateKey<{}>({id})", P::ALG_NAME));
    assert_eq!(format!("{pk}"), pk_shown);
    assert_eq!(format!("{sk}"), sk_shown);
    // Copied, read from the private key, and decoded by value and into a key.
    let mut decoded = FrodoKEMPublicKey::<P>::zeroized();
    FrodoKEMPublicKey::<P>::from_bytes_out(&pk.encode(), &mut decoded).unwrap();
    for (i, key) in [
        pk.clone(),
        sk.pk().unwrap().clone(),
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
    let (generated, generated_sk) = FrodoKEMPrivateKey::<P>::generate(&mut fixed_rng()).unwrap();
    assert_eq!(
        format!("{generated:?}").strip_prefix("FrodoKEMPublicKey"),
        format!("{generated_sk:?}").strip_prefix("FrodoKEMPrivateKey")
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
    assert_eq!(
        format!("{:?}", FrodoKEMPrivateKey::<P>::zeroized()),
        format!("FrodoKEMPrivateKey<{}>(no key)", P::ALG_NAME)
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

/// Runs `f` on a thread of 16 MiB: `key_generation` holds every form's key pairs at once, under
/// the by-value wipes, which an unoptimised build lays out in more than a test thread's default
/// stack.
fn on_large_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(16 << 20).spawn(f).unwrap().join().unwrap();
}

#[test]
fn core_framework_tests() {
    on_sets!(framework, CT_LEN, SS_LEN);
}

#[test]
fn algorithm_names_strengths_and_oids() {
    use SecurityStrength::{_192bit, _256bit};
    metadata::<FrodoKEM976SHAKEParams>("FrodoKEM-976-SHAKE", _192bit, 1);
    metadata::<FrodoKEM1344SHAKEParams>("FrodoKEM-1344-SHAKE", _256bit, 2);
    metadata::<eFrodoKEM976SHAKEParams>("eFrodoKEM-976-SHAKE", _192bit, 3);
    metadata::<eFrodoKEM1344SHAKEParams>("eFrodoKEM-1344-SHAKE", _256bit, 4);
    metadata::<FrodoKEM976AESParams>("FrodoKEM-976-AES", _192bit, 5);
    metadata::<FrodoKEM1344AESParams>("FrodoKEM-1344-AES", _256bit, 6);
    metadata::<eFrodoKEM976AESParams>("eFrodoKEM-976-AES", _192bit, 7);
    metadata::<eFrodoKEM1344AESParams>("eFrodoKEM-1344-AES", _256bit, 8);
    // One literal encoding, so a wrong DER encoder in this file cannot hide a wrong constant.
    assert_eq!(
        FrodoKEM::<FrodoKEM976SHAKEParams>::OID_DER,
        &[0x06, 0x08, 0x28, 0x81, 0x8C, 0x71, 0x02, 0x02, 0x07, 0x01]
    );
}

#[test]
fn key_generation_paths_and_refusals() {
    on_large_stack(|| {
        on_sets!(key_generation, KEYGEN_RND_LEN, SK_LEN, CT_LEN, SS_LEN);
    });
}

#[test]
fn encapsulation_paths_and_refusals() {
    on_sets!(encapsulation, KEYGEN_RND_LEN, ENCAPS_RND_LEN, CT_LEN, SS_LEN);
}

#[test]
fn decoding_into_a_callers_key() {
    on_sets!(decoding, KEYGEN_RND_LEN, SK_LEN);
}

#[test]
fn debug_shows_each_key_by_its_identifier() {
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
    let (pk, sk) = FrodoKEMPrivateKey::<P>::generate(rng).unwrap();
    let (ct, ss) = EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&pk, rng, ()).unwrap();
    let decapsulated = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).unwrap();
    assert!(decapsulated == ss, "{name}: the round trip");
    let (pk2, _) = FrodoKEMPrivateKey::<P>::generate(rng).unwrap();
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
