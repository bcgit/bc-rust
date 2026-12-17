//! `KeyMaterialVec`, the heap-backed `KeyMaterial`: its own constructors, capacity and copies,
//! and the rules of `KeyMaterialTrait`, checked by running each operation on it and on a
//! `KeyMaterial` holding the same key and comparing what the two report.

use bouncycastle_core::errors::{KeyMaterialError, RNGError};
use bouncycastle_core::hazmat::{FixedSeedRNG, do_hazardous_operations};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyMaterialVec, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;

const CAP: usize = 40;

const TYPES: [KeyType; 7] = [
    KeyType::Zeroized,
    KeyType::Unknown,
    KeyType::CryptographicRandom,
    KeyType::Seed,
    KeyType::MACKey,
    KeyType::SymmetricCipherKey,
    KeyType::SharedSecret,
];

const STRENGTHS: [SecurityStrength; 5] = [
    SecurityStrength::None,
    SecurityStrength::_112bit,
    SecurityStrength::_128bit,
    SecurityStrength::_192bit,
    SecurityStrength::_256bit,
];

const LENS: [usize; 10] = [0, 1, 13, 14, 15, 16, 24, 31, 32, CAP];

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| i as u8 + 1).collect()
}

/// Everything a key reports about itself.
fn state(key: &dyn KeyMaterialTrait) -> (Vec<u8>, usize, usize, KeyType, SecurityStrength, bool) {
    (
        key.ref_to_bytes().to_vec(),
        key.key_len(),
        key.capacity(),
        key.key_type(),
        key.security_strength(),
        key.is_full_entropy(),
    )
}

/// A `KeyMaterial` and a `KeyMaterialVec` of the same capacity, loaded alike.
fn pair(len: usize, key_type: KeyType) -> (KeyMaterial<CAP>, KeyMaterialVec) {
    let mut fixed = KeyMaterial::<CAP>::new();
    let mut heap = KeyMaterialVec::new(CAP);
    let a = fixed.set_bytes_as_type(&bytes(len), key_type);
    let b = heap.set_bytes_as_type(&bytes(len), key_type);
    assert_eq!(a, b, "set_bytes_as_type({len}, {key_type:?})");
    assert_eq!(state(&fixed), state(&heap), "after set_bytes_as_type({len}, {key_type:?})");
    (fixed, heap)
}

/// Runs `op` on both keys, outside and inside a hazardous-operations window, and requires the
/// same result and the same state after it.
fn same<R: PartialEq + core::fmt::Debug>(
    what: &str,
    op: impl Fn(&mut dyn KeyMaterialTrait) -> Result<R, KeyMaterialError>,
) {
    for len in LENS {
        for key_type in TYPES {
            for hazardous in [false, true] {
                let (mut fixed, mut heap) = pair(len, key_type);
                let (a, b) = if hazardous {
                    let (mut a, mut b) = (None, None);
                    let _ = do_hazardous_operations(&mut fixed, |k| {
                        a = Some(op(k));
                        Ok(())
                    });
                    let _ = do_hazardous_operations(&mut heap, |k| {
                        b = Some(op(k));
                        Ok(())
                    });
                    (a.unwrap(), b.unwrap())
                } else {
                    (op(&mut fixed), op(&mut heap))
                };
                let case = format!("{what}: {len} bytes, {key_type:?}, hazardous {hazardous}");
                assert_eq!(a, b, "{case}");
                assert_eq!(state(&fixed), state(&heap), "{case}");
            }
        }
    }
}

#[test]
fn new_is_empty_with_the_capacity_asked_for() {
    for capacity in [0, 1, 5000] {
        let key = KeyMaterialVec::new(capacity);
        assert_eq!(key.capacity(), capacity);
        assert_eq!(key.key_len(), 0);
        assert_eq!(key.key_type(), KeyType::Zeroized);
        assert_eq!(key.security_strength(), SecurityStrength::None);
        assert!(key.ref_to_bytes().is_empty());
    }
}

#[test]
fn set_bytes_as_type_follows_key_material() {
    // `pair` compares the result and the state for every length and type; here also inside the
    // window, where an all-zero key keeps the type asked for, and past the capacity.
    for len in LENS {
        for key_type in TYPES {
            pair(len, key_type);
            let mut fixed = KeyMaterial::<CAP>::new();
            let mut heap = KeyMaterialVec::new(CAP);
            let zeros = vec![0u8; len];
            let a = do_hazardous_operations(&mut fixed, |k| k.set_bytes_as_type(&zeros, key_type));
            let b = do_hazardous_operations(&mut heap, |k| k.set_bytes_as_type(&zeros, key_type));
            assert_eq!(a, b, "{len} zero bytes as {key_type:?}");
            assert_eq!(state(&fixed), state(&heap), "{len} zero bytes as {key_type:?}");
        }
    }
    let mut heap = KeyMaterialVec::new(CAP);
    assert_eq!(heap.set_bytes_as_type(&bytes(CAP), KeyType::MACKey), Ok(()));
    assert_eq!(
        heap.set_bytes_as_type(&bytes(CAP + 1), KeyType::MACKey),
        Err(KeyMaterialError::InputDataLongerThanKeyCapacity)
    );
    // A shorter key over a longer one shows only its own bytes.
    heap.set_bytes_as_type(&[9, 9], KeyType::Unknown).unwrap();
    assert_eq!(heap.ref_to_bytes(), [9, 9]);
}

#[test]
fn the_setters_follow_key_material() {
    for new_len in [0, 1, 13, 14, 16, 24, 32, CAP, CAP + 1] {
        same(&format!("set_key_len({new_len})"), |k| k.set_key_len(new_len));
    }
    for new_type in TYPES {
        same(&format!("set_key_type({new_type:?})"), |k| k.set_key_type(new_type));
    }
    for strength in STRENGTHS {
        same(&format!("set_security_strength({strength:?})"), |k| {
            k.set_security_strength(strength)
        });
        // From a key that already carries a strength, so that lowering and raising both occur.
        same(&format!("to 128 bits, then {strength:?}"), |k| {
            let first = k.set_security_strength(SecurityStrength::_128bit);
            Ok((first, k.set_security_strength(strength)))
        });
    }
    same("zeroize", |k| {
        k.zeroize();
        Ok(())
    });
    same("ref_to_bytes_mut", |k| {
        let buf = k.ref_to_bytes_mut()?;
        buf[0] ^= 0xFF;
        Ok(buf.len())
    });
}

#[test]
fn the_hazardous_window_closes_and_is_not_cloned() {
    let mut key = KeyMaterialVec::from_bytes(&bytes(16));
    assert_eq!(
        key.ref_to_bytes_mut().unwrap_err(),
        KeyMaterialError::HazardousOperationNotPermitted
    );
    let mut copy = None;
    do_hazardous_operations(&mut key, |key| {
        assert_eq!(key.ref_to_bytes_mut()?.len(), 16);
        copy = Some(key.clone());
        Ok(())
    })
    .unwrap();
    let mut copy = copy.unwrap();
    assert_eq!(
        copy.ref_to_bytes_mut().unwrap_err(),
        KeyMaterialError::HazardousOperationNotPermitted
    );
    assert_eq!(
        key.ref_to_bytes_mut().unwrap_err(),
        KeyMaterialError::HazardousOperationNotPermitted
    );
}

#[test]
fn zeroize_wipes_the_whole_buffer() {
    let mut key = KeyMaterialVec::from_bytes_as_type(&bytes(32), KeyType::MACKey);
    key.set_key_len(8).unwrap();
    key.zeroize();
    assert_eq!(key.key_len(), 0);
    assert_eq!(key.capacity(), 32);
    // The bytes past the old length are gone too.
    do_hazardous_operations(&mut key, |key| {
        assert_eq!(key.ref_to_bytes_mut()?, [0u8; 32]);
        Ok(())
    })
    .unwrap();
}

#[test]
fn from_bytes_types_and_sizes_the_key() {
    let key = KeyMaterialVec::from_bytes(&bytes(20));
    assert_eq!(state(&key), (bytes(20), 20, 20, KeyType::Unknown, SecurityStrength::None, false));

    let key = KeyMaterialVec::from_bytes_as_type(&bytes(20), KeyType::Seed);
    assert_eq!(state(&key), (bytes(20), 20, 20, KeyType::Seed, SecurityStrength::_128bit, true));

    // All-zero bytes, and none, load as a zeroized key and not as an error.
    let key = KeyMaterialVec::from_bytes_as_type(&[0u8; 16], KeyType::Seed);
    assert_eq!(key.key_type(), KeyType::Zeroized);
    assert_eq!(key.key_len(), 16);
    let key = KeyMaterialVec::from_bytes(&[]);
    assert_eq!((key.key_type(), key.capacity()), (KeyType::Zeroized, 0));
}

/// An RNG that claims 128 bits and fails every draw.
struct Failing;
impl RNG for Failing {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("no"))
    }
    fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("no"))
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("no"))
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_128bit
    }
}

#[test]
fn from_rng_draws_the_length_asked_for() {
    let seed: [u8; 64] = core::array::from_fn(|i| i as u8 + 1);
    for (len, strength) in [
        (13, SecurityStrength::None),
        (14, SecurityStrength::_112bit),
        (16, SecurityStrength::_128bit),
        (24, SecurityStrength::_192bit),
        (48, SecurityStrength::_256bit),
    ] {
        let key = KeyMaterialVec::from_rng(&mut FixedSeedRNG::new(seed), len).unwrap();
        let like = KeyMaterial::<48>::from_rng_as_type(
            &mut FixedSeedRNG::new(seed),
            len,
            KeyType::CryptographicRandom,
        )
        .unwrap();
        assert_eq!(key.ref_to_bytes(), like.ref_to_bytes(), "{len}");
        assert_eq!(key.capacity(), len);
        assert_eq!(key.key_type(), KeyType::CryptographicRandom);
        assert_eq!(key.security_strength(), strength, "{len}");
        assert_eq!(key.security_strength(), like.security_strength(), "{len}");
    }

    // The RNG's strength caps the key's.
    let mut weak = FixedSeedRNG::new(seed);
    weak.set_security_strength(SecurityStrength::_128bit);
    let key = KeyMaterialVec::from_rng(&mut weak, 32).unwrap();
    assert_eq!(key.security_strength(), SecurityStrength::_128bit);

    // No bytes asked for: no draw, so no error from an RNG that would give one.
    let key = KeyMaterialVec::from_rng(&mut Failing, 0).unwrap();
    assert_eq!((key.key_type(), key.capacity()), (KeyType::Zeroized, 0));
    assert_eq!(
        KeyMaterialVec::from_rng(&mut Failing, 16).unwrap_err(),
        KeyMaterialError::GenericError("RNG failed.")
    );
}

#[test]
fn from_key_and_clone_copy_the_key_and_its_label() {
    for len in LENS {
        for key_type in TYPES {
            let (fixed, heap) = pair(len, key_type);
            let copy = KeyMaterialVec::from_key(&fixed);
            let want = state(&fixed);
            assert_eq!(
                state(&copy),
                (want.0.clone(), want.1, len, want.3, want.4, want.5),
                "from_key: {len} bytes, {key_type:?}"
            );
            assert_eq!(
                state(&KeyMaterialVec::from_key(&heap as &dyn KeyMaterialTrait)),
                state(&copy)
            );
            assert_eq!(state(&heap.clone()), state(&heap), "clone: {len} bytes, {key_type:?}");
        }
    }
    // A clone is its own buffer.
    let mut key = KeyMaterialVec::from_bytes(&bytes(16));
    let copy = key.clone();
    key.zeroize();
    assert_eq!(copy.ref_to_bytes(), bytes(16));
}

#[test]
fn equality_is_over_the_key_bytes_alone() {
    let key = KeyMaterialVec::from_bytes_as_type(&bytes(16), KeyType::MACKey);
    let (fixed, mut roomy) = pair(16, KeyType::Unknown);
    assert!(key == roomy && key.equals(&fixed) && fixed.equals(&key));

    do_hazardous_operations(&mut roomy, |k| {
        k.ref_to_bytes_mut()?[15] ^= 1;
        Ok(())
    })
    .unwrap();
    assert!(key != roomy && !key.equals(&roomy));

    // A prefix is not the key.
    let shorter = KeyMaterialVec::from_bytes(&bytes(15));
    assert!(key != shorter && !key.equals(&shorter) && !shorter.equals(&key));
}

#[test]
fn truncate_follows_key_material() {
    for len in LENS {
        for key_type in TYPES {
            for into_capacity in [0, 13, 16, 32, CAP, CAP + 8] {
                let (fixed, heap) = pair(len, key_type);
                // Destinations that already hold a key, which truncation replaces.
                let old = vec![0xAA; into_capacity];
                let mut from_fixed = KeyMaterialVec::from_bytes(&old);
                let mut from_heap = KeyMaterialVec::from_bytes(&old);
                fixed.truncate(&mut from_fixed);
                heap.truncate(&mut from_heap);
                assert_eq!(
                    state(&from_fixed),
                    state(&from_heap),
                    "{len} bytes of {key_type:?} into {into_capacity}"
                );
                assert_eq!(from_heap.key_len(), len.min(into_capacity));
            }
        }
    }
    // Into a `KeyMaterial`, over what it held.
    let heap = KeyMaterialVec::from_bytes_as_type(&bytes(32), KeyType::Seed);
    let mut into = KeyMaterial::<16>::from_bytes(&[0xAA; 16]).unwrap();
    heap.truncate(&mut into);
    assert_eq!(into.ref_to_bytes(), &bytes(32)[..16]);
    assert_eq!(
        (into.key_type(), into.security_strength()),
        (KeyType::Seed, SecurityStrength::_128bit)
    );
}

#[test]
fn debug_and_display_show_the_label_and_not_the_key() {
    let key = KeyMaterialVec::from_bytes_as_type(&[0xAB; 16], KeyType::MACKey);
    let want = "KeyMaterialVec<16>{ len: 16, key_type: MACKey, security_strength: _128bit }";
    assert_eq!(format!("{key:?}"), want);
    assert_eq!(format!("{key}"), want);
}

#[test]
fn from_bytes_as_type_labels_as_key_material_does() {
    for len in LENS {
        for key_type in TYPES {
            for source in [bytes(len), vec![0u8; len]] {
                let heap = KeyMaterialVec::from_bytes_as_type(&source, key_type);
                let fixed = KeyMaterial::<CAP>::from_bytes_as_type(&source, key_type).unwrap();
                let want = state(&fixed);
                assert_eq!(
                    state(&heap),
                    (want.0.clone(), want.1, len, want.3, want.4, want.5),
                    "{len} bytes as {key_type:?}"
                );
            }
        }
    }
}

#[test]
fn from_rng_as_type_types_the_key() {
    let seed = [3u8; 64];
    let key = KeyMaterialVec::from_rng_as_type(&mut FixedSeedRNG::new(seed), 20, KeyType::MACKey)
        .unwrap();
    assert_eq!((key.key_len(), key.key_type()), (20, KeyType::MACKey));
    assert_eq!(key.security_strength(), SecurityStrength::_128bit);
    assert_eq!(
        key.ref_to_bytes(),
        KeyMaterialVec::from_rng(&mut FixedSeedRNG::new(seed), 20).unwrap().ref_to_bytes()
    );
}

#[test]
fn a_nested_window_leaves_the_outer_one_open() {
    let mut key = KeyMaterialVec::new(16);
    do_hazardous_operations(&mut key, |key| {
        // `set_bytes_as_type` opens and closes a window of its own.
        key.set_bytes_as_type(&bytes(16), KeyType::Seed)?;
        key.ref_to_bytes_mut().map(|_| ())
    })
    .unwrap();
}

#[test]
fn truncate_wipes_what_the_destination_held() {
    let key = KeyMaterialVec::from_bytes_as_type(&bytes(4), KeyType::Seed);
    let mut into = KeyMaterialVec::from_bytes(&[0xAA; 16]);
    key.truncate(&mut into);
    do_hazardous_operations(&mut into, |into| {
        assert_eq!(into.ref_to_bytes_mut()?, [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        Ok(())
    })
    .unwrap();
}
