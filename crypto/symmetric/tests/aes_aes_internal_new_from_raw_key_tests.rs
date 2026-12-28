//! `AES128Internal::new_from_raw_key`: the schedule it builds from raw bytes is the one
//! `KeyExpansion::new` builds from the same bytes as a `KeyMaterial`, and it accepts what `new`
//! refuses.

use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion, do_hazardous_operations};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_symmetric::aes::hazmat::AES128Internal;

/// FIPS 197 (2001, updated 2023), Appendix B: the cipher key, the input and the output, the last
/// read column by column from the final state array.
const KEY: [u8; 16] = [
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
];
const INPUT: [u8; 16] = [
    0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34,
];
const OUTPUT: [u8; 16] = [
    0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32,
];

/// The schedule `new` builds from `bytes`, typed inside the hazardous window so that an all-zero
/// key is not re-typed `Zeroized`.
fn through_key_material(bytes: &[u8; 16]) -> AES128Internal {
    let mut key = KeyMaterial::<16>::new();
    do_hazardous_operations(&mut key, |key| {
        key.set_bytes_as_type(bytes, KeyType::SymmetricCipherKey)?;
        key.set_security_strength(SecurityStrength::_128bit)
    })
    .unwrap();
    <AES128Internal as KeyExpansion<16>>::new(&key).unwrap()
}

#[test]
fn new_from_raw_key_encrypts_the_fips197_appendix_b_example() {
    let aes = AES128Internal::new_from_raw_key(&KEY).unwrap();
    let mut block = INPUT;
    aes.encrypt_block(&mut block);
    assert_eq!(block, OUTPUT);
    aes.decrypt_block(&mut block);
    assert_eq!(block, INPUT);
}

#[test]
fn new_from_raw_key_builds_the_schedule_new_builds() {
    for bytes in [KEY, [0u8; 16], [0xffu8; 16], core::array::from_fn(|i| i as u8)] {
        let from_raw = AES128Internal::new_from_raw_key(&bytes).unwrap();
        let checked = through_key_material(&bytes);
        assert!(from_raw == checked, "{bytes:02x?}: schedules differ");

        let mut a = [INPUT, OUTPUT, [0u8; 16], bytes];
        let mut b = a;
        from_raw.encrypt_4blocks(&mut a);
        checked.encrypt_4blocks(&mut b);
        assert_eq!(a, b, "{bytes:02x?}: encryptions differ");
    }
}

#[test]
fn new_from_raw_key_accepts_what_new_refuses() {
    // A key that is not typed as a cipher key is refused by `new`...
    let seed = KeyMaterial::<16>::from_bytes_as_type(&KEY, KeyType::Seed).unwrap();
    assert!(<AES128Internal as KeyExpansion<16>>::new(&seed).is_err());
    // ...and so is the all-zero key, which `KeyMaterial` types `Zeroized`.
    let zero =
        KeyMaterial::<16>::from_bytes_as_type(&[0u8; 16], KeyType::SymmetricCipherKey).unwrap();
    assert!(<AES128Internal as KeyExpansion<16>>::new(&zero).is_err());
    // The raw-byte constructor takes both, and they key the same permutation as the checked
    // route would have.
    assert!(AES128Internal::new_from_raw_key(&KEY).unwrap() == through_key_material(&KEY));
    assert!(
        AES128Internal::new_from_raw_key(&[0u8; 16]).unwrap() == through_key_material(&[0u8; 16])
    );
}
