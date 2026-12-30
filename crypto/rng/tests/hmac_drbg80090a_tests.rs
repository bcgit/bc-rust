//! HMAC_DRBG's checks on what it is seeded with, its reseed, and its other output methods. The
//! output itself is checked in `cavp_hmac_drbg.rs`, and the contract of `generate_out` in
//! `generate_out_tests.rs`. The tests that seed from the operating system need the `std`
//! feature; the rest seed from fixed bytes and run in every configuration.

use bouncycastle_core::errors::{KeyMaterialError, RNGError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_core_test_framework::DUMMY_SEED;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{HMACDRBG_SHA256, HMACDRBG_SHA512, MIN_NONCE_LEN, SP800_90A_DRBG};

/// `len` bytes as a seed. `DUMMY_SEED`'s leading zero byte is skipped: on its own it would be an
/// all-zero key, refused for its type rather than its length.
fn seed(len: usize) -> KeyMaterial<64> {
    KeyMaterial::from_bytes_as_type(&DUMMY_SEED[1..=len], KeyType::Seed).unwrap()
}

fn instantiate<D: SP800_90A_DRBG + NewUninitialized>(
    seed_len: usize,
    nonce_len: usize,
    strength: SecurityStrength,
) -> Result<D, RNGError> {
    let mut drbg = D::new_uninitialized();
    drbg.instantiate(false, seed(seed_len), &seed(nonce_len), &[], strength)?;
    Ok(drbg)
}

fn too_weak<T>(r: Result<T, RNGError>) -> bool {
    matches!(r, Err(RNGError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))))
}

fn draw(drbg: &mut impl SP800_90A_DRBG) -> [u8; 32] {
    let mut out = [0u8; 32];
    assert_eq!(drbg.generate_out(&[], &mut out), Ok(32));
    out
}

/// Section 8.6.3: the entropy input is at least the strength long. Section 8.6.1 requires a
/// nonce; Section 9.1 lets its entropy come with the entropy input instead, which then carries
/// 3/2 of the strength.
#[test]
fn the_seed_and_the_nonce_have_minimum_lengths() {
    fn check<D: SP800_90A_DRBG + NewUninitialized + RNG>(strength: SecurityStrength) {
        let len = strength.as_int() as usize / 8;
        let drbg = instantiate::<D>(len, MIN_NONCE_LEN, strength).unwrap();
        assert_eq!(drbg.security_strength(), strength);
        assert!(too_weak(instantiate::<D>(len - 1, MIN_NONCE_LEN, strength)));
        assert!(too_weak(instantiate::<D>(len, MIN_NONCE_LEN - 1, strength)));
        assert!(too_weak(instantiate::<D>(len, 1, strength)));
        instantiate::<D>(len * 3 / 2, 0, strength).unwrap();
        assert!(too_weak(instantiate::<D>(len * 3 / 2 - 1, 0, strength)));
    }
    check::<HMACDRBG_SHA256>(SecurityStrength::_112bit);
    check::<HMACDRBG_SHA256>(SecurityStrength::_128bit);
    check::<HMACDRBG_SHA512>(SecurityStrength::_192bit);
    check::<HMACDRBG_SHA512>(SecurityStrength::_256bit);
}

#[test]
fn a_strength_above_the_drbgs_is_refused() {
    assert!(too_weak(instantiate::<HMACDRBG_SHA256>(48, 16, SecurityStrength::_192bit)));
    assert!(too_weak(instantiate::<HMACDRBG_SHA256>(48, 16, SecurityStrength::_256bit)));
}

/// Section 9.1, Instantiate Process step 4: a requested strength below 112 bits is raised to 112.
#[test]
fn a_strength_below_112_bits_is_instantiated_at_112() {
    let none = SecurityStrength::None;
    assert!(too_weak(instantiate::<HMACDRBG_SHA256>(13, MIN_NONCE_LEN, none)));
    assert!(too_weak(instantiate::<HMACDRBG_SHA256>(20, 0, none)));
    let drbg = instantiate::<HMACDRBG_SHA256>(14, MIN_NONCE_LEN, none).unwrap();
    assert_eq!(drbg.security_strength(), SecurityStrength::_112bit);
}

/// Each refusal uses no state: the instance can still be instantiated, once.
#[test]
fn a_refused_instantiation_leaves_the_drbg_uninstantiated() {
    let strength = SecurityStrength::_128bit;
    let mut drbg = HMACDRBG_SHA256::new_uninitialized();
    let not_a_seed =
        KeyMaterial::<32>::from_bytes_as_type(&DUMMY_SEED[..32], KeyType::MACKey).unwrap();
    assert!(matches!(
        drbg.instantiate(false, not_a_seed, &seed(16), &[], strength),
        Err(RNGError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));
    // Section 9.1, Instantiate Process step 2: prediction resistance is not supported.
    assert!(matches!(
        drbg.instantiate(true, seed(32), &seed(16), &[], strength),
        Err(RNGError::GenericError(_))
    ));
    assert_eq!(drbg.generate_out(&[], &mut [0u8; 32]), Err(RNGError::Uninitialized));
    assert_eq!(drbg.reseed(&seed(32), &[]), Err(RNGError::Uninitialized));

    drbg.instantiate(false, seed(32), &seed(16), &[], strength).unwrap();
    // The refused second instantiation changes nothing: the stream is that of a fresh instance.
    assert!(matches!(
        drbg.instantiate(false, seed(48), &seed(16), &[], strength),
        Err(RNGError::GenericError(_))
    ));
    let mut fresh = instantiate::<HMACDRBG_SHA256>(32, 16, strength).unwrap();
    assert_eq!(draw(&mut drbg), draw(&mut fresh));
}

/// Two instances from one seed agree until one is reseeded, and disagree from then on; a refused
/// reseed changes nothing.
#[test]
fn reseeding_changes_the_stream() {
    let new = || instantiate::<HMACDRBG_SHA256>(32, 16, SecurityStrength::_128bit).unwrap();
    let (mut a, mut b) = (new(), new());
    assert_eq!(draw(&mut a), draw(&mut b));

    assert!(too_weak(b.reseed(&seed(15), &[])));
    let not_a_seed =
        KeyMaterial::<32>::from_bytes_as_type(&DUMMY_SEED[..32], KeyType::MACKey).unwrap();
    assert!(matches!(
        b.reseed(&not_a_seed, &[]),
        Err(RNGError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));
    assert_eq!(draw(&mut a), draw(&mut b));

    b.reseed(&seed(16), &[]).unwrap();
    assert_ne!(draw(&mut a), draw(&mut b));
}

/// Section 8.4: the output's strength is the lesser of its length and the instance's strength.
#[test]
fn generated_key_material_has_the_lesser_strength() {
    let mut drbg = instantiate::<HMACDRBG_SHA512>(32, 16, SecurityStrength::_256bit).unwrap();
    let mut long = KeyMaterial::<64>::new();
    assert_eq!(drbg.generate_keymaterial_out(&[], &mut long), Ok(64));
    assert_eq!((long.key_len(), long.key_type()), (64, KeyType::CryptographicRandom));
    assert_eq!(long.security_strength(), SecurityStrength::_256bit);

    let mut short = KeyMaterial::<16>::new();
    assert_eq!(drbg.fill_keymaterial_out(&mut short), Ok(16));
    assert_eq!(short.security_strength(), SecurityStrength::_128bit);

    let mut uninstantiated = HMACDRBG_SHA512::new_uninitialized();
    assert_eq!(
        uninstantiated.generate_keymaterial_out(&[], &mut long),
        Err(RNGError::Uninitialized)
    );
}

/// The `RNG` methods are `generate_out` under additional inputs of their own, as Hash_DRBG's are.
#[test]
fn the_rng_methods_are_generate_out() {
    let new = || instantiate::<HMACDRBG_SHA256>(32, 16, SecurityStrength::_128bit).unwrap();
    let (mut a, mut b) = (new(), new());
    let (mut got, mut expected) = ([0u8; 40], [0u8; 40]);

    assert_eq!(a.next_bytes_out(&mut got), Ok(40));
    b.generate_out(b"next_bytes_out", &mut expected).unwrap();
    assert_eq!(got, expected);

    let mut int = [0u8; 4];
    b.generate_out(b"next_int", &mut int).unwrap();
    assert_eq!(a.next_int(), Ok(u32::from_le_bytes(int)));
}

/// The OS-seeded constructors give instances at the full strength, each with a stream of its own.
#[cfg(feature = "std")]
#[test]
fn seeded_from_the_os() {
    fn check<D: SP800_90A_DRBG + RNG + Default>(
        new_from_os: fn() -> D,
        strength: SecurityStrength,
    ) {
        let (mut a, mut b) = (new_from_os(), D::default());
        assert_eq!(a.security_strength(), strength);
        assert_eq!(b.security_strength(), strength);
        assert_ne!(draw(&mut a), draw(&mut b));
    }
    check(HMACDRBG_SHA256::new_from_os, SecurityStrength::_128bit);
    check(HMACDRBG_SHA512::new_from_os, SecurityStrength::_256bit);
}
