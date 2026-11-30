//! `core::key_id`: the identifier a private key's `Debug` shows, and the `Debug` itself.

use bouncycastle_core::key_id::{
    KEY_ID_LEN, fmt_private_key, fmt_private_key_with_id, public_key_id,
};
use core::fmt;

/// Formats as a private key of type `name` over `public` would.
struct Shown<'a>(&'a str, Option<&'a [u8]>);

impl fmt::Debug for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_private_key(f, self.0, self.1)
    }
}

#[test]
fn the_id_is_the_encoding_folded_by_xor_into_20_bytes() {
    assert_eq!(KEY_ID_LEN, 20);
    // Shorter than the identifier: the bytes as they are, then zeros.
    assert_eq!(public_key_id(&[]), [0u8; 20]);
    assert_eq!(
        public_key_id(&[0xAB, 0xCD]),
        [0xAB, 0xCD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    // Exactly 20 bytes is itself.
    let block: [u8; 20] = core::array::from_fn(|i| i as u8 + 1);
    assert_eq!(public_key_id(&block), block);
    // Byte i goes to byte i mod 20: a second block is XORed over the first, and a partial third
    // over the start.
    let mut two = [0u8; 43];
    two[..20].copy_from_slice(&block);
    two[20..40].fill(0xF0);
    two[40..].copy_from_slice(&[0x0F, 0x0F, 0x0F]);
    let mut expected = block.map(|b| b ^ 0xF0);
    expected[0] ^= 0x0F;
    expected[1] ^= 0x0F;
    expected[2] ^= 0x0F;
    assert_eq!(public_key_id(&two), expected);
    // Order matters within a block, and not which block a byte is in.
    assert_ne!(public_key_id(&[1, 2]), public_key_id(&[2, 1]));
    let mut moved = [0u8; 40];
    moved[20] = 1;
    moved[21] = 2;
    assert_eq!(public_key_id(&moved), public_key_id(&[1, 2]));
}

#[test]
fn a_private_key_shows_its_type_and_the_id_in_lower_case_hex() {
    let public: [u8; 20] = [
        0x00, 0x01, 0x0A, 0x10, 0x7F, 0x80, 0xAB, 0xCD, 0xEF, 0xFF, 0x12, 0x34, 0x56, 0x78, 0x9A,
        0xBC, 0xDE, 0xF0, 0x09, 0x90,
    ];
    assert_eq!(
        format!("{:?}", Shown("SomePrivateKey", Some(&public))),
        "SomePrivateKey(00010a107f80abcdefff123456789abcdef00990)"
    );
    // The type may carry its algorithm, given as anything that displays.
    assert_eq!(
        format!("{:?}", Shown("Key<P-256>", Some(&[0xFF; 40]))),
        "Key<P-256>(0000000000000000000000000000000000000000)"
    );
}

#[test]
fn a_key_that_holds_none_says_so() {
    assert_eq!(format!("{:?}", Shown("SomePrivateKey", None)), "SomePrivateKey(no key)");
}

/// An identifier the key type derived itself is shown as given.
#[test]
fn an_id_passed_in_is_shown_as_it_is() {
    struct WithId(Option<[u8; KEY_ID_LEN]>);
    impl fmt::Debug for WithId {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt_private_key_with_id(f, "SomePrivateKey", self.0.as_ref())
        }
    }
    let id: [u8; KEY_ID_LEN] = core::array::from_fn(|i| 0xF0u8.wrapping_add(i as u8));
    assert_eq!(
        format!("{:?}", WithId(Some(id))),
        "SomePrivateKey(f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00010203)"
    );
    assert_eq!(format!("{:?}", WithId(None)), "SomePrivateKey(no key)");
}
