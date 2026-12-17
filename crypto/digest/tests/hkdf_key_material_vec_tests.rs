//! HKDF with keys whose lengths are chosen at run time, held in `KeyMaterialVec`: the output and
//! its label are what a `KeyMaterial` of the same length gets, and so is what a heap-held input
//! key derives.

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyMaterialVec, KeyType};
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::hkdf::HKDF_SHA256;

fn label(
    key: &dyn KeyMaterialTrait,
) -> (usize, KeyType, bouncycastle_core::security_strength::SecurityStrength) {
    (key.key_len(), key.key_type(), key.security_strength())
}

#[test]
fn output_of_a_run_time_length() {
    let ikm =
        KeyMaterial::<32>::from_bytes_as_type(&[7u8; 32], KeyType::CryptographicRandom).unwrap();
    let hkdf = HKDF_SHA256::new();

    // Up to the most HKDF-SHA256 gives, 255 * 32 bytes.
    for len in [1usize, 13, 32, 1000, 8160] {
        let mut heap = KeyMaterialVec::new(len);
        assert_eq!(hkdf.derive_key_out(&ikm, b"info", len, &mut heap), Ok(len));

        let mut fixed = KeyMaterial::<8160>::new();
        hkdf.derive_key_out(&ikm, b"info", len, &mut fixed).unwrap();
        assert_eq!(heap.ref_to_bytes(), fixed.ref_to_bytes(), "{len}");
        assert_eq!(label(&heap), label(&fixed), "{len}");

        // HKDF-Expand alone, from a pseudorandom key.
        let mut expanded = KeyMaterialVec::new(len);
        assert_eq!(HKDF_SHA256::expand_out(&ikm, b"info", len, &mut expanded), Ok(len));
        hkdf_expand_fixed(&ikm, len, &expanded);
    }

    // More than the buffer holds is refused, and the buffer left zeroized.
    let mut heap = KeyMaterialVec::from_bytes(&[0xAA; 16]);
    assert!(hkdf.derive_key_out(&ikm, b"info", 17, &mut heap).is_err());
    assert_eq!(label(&heap).0, 0);
    assert_eq!(heap.key_type(), KeyType::Zeroized);
}

#[test]
fn input_key_of_a_run_time_length() {
    let bytes: Vec<u8> = (0..300u32).map(|i| (i * 7 + 1) as u8).collect();
    let hkdf = HKDF_SHA256::new();
    for len in [16usize, 32, 300] {
        let heap = KeyMaterialVec::from_bytes_as_type(&bytes[..len], KeyType::Seed);
        let fixed = KeyMaterial::<300>::from_bytes_as_type(&bytes[..len], KeyType::Seed).unwrap();

        let from_heap: KeyMaterial<48> = hkdf.derive_key(&heap, b"info").unwrap();
        let from_fixed: KeyMaterial<48> = hkdf.derive_key(&fixed, b"info").unwrap();
        assert_eq!(from_heap.ref_to_bytes(), from_fixed.ref_to_bytes(), "{len}");
        assert_eq!(label(&from_heap), label(&from_fixed), "{len}");
    }
}

fn hkdf_expand_fixed(prk: &KeyMaterial<32>, len: usize, heap: &KeyMaterialVec) {
    let mut fixed = KeyMaterial::<8160>::new();
    HKDF_SHA256::expand_out(prk, b"info", len, &mut fixed).unwrap();
    assert_eq!(heap.ref_to_bytes(), fixed.ref_to_bytes(), "{len}");
    assert_eq!(label(heap), label(&fixed), "{len}");
}
