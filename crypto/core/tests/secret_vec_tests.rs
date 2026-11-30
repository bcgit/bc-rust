//! `SecretVec`, the run-time-length counterpart of `Secret`: what it shows, hides and compares.

use bouncycastle_core::key_material::SecretVec;

fn filled(bytes: &[u8]) -> SecretVec {
    let mut secret = SecretVec::new(bytes.len());
    secret.copy_from_slice(bytes);
    secret
}

#[test]
fn new_is_zero_filled_and_written_in_place() {
    let mut secret = SecretVec::new(4);
    assert_eq!(&*secret, [0u8; 4]);
    secret[1] = 7;
    assert_eq!(&*secret, [0, 7, 0, 0]);
    assert!(SecretVec::new(0).is_empty());
}

#[test]
fn truncate_shortens_and_never_lengthens() {
    let mut secret = filled(&[1, 2, 3, 4]);
    secret.truncate(9);
    assert_eq!(&*secret, [1, 2, 3, 4]);
    secret.truncate(4);
    assert_eq!(secret.len(), 4);
    secret.truncate(2);
    assert_eq!(&*secret, [1, 2]);
    // What was cut off does not come back.
    secret.truncate(4);
    assert_eq!(&*secret, [1, 2]);
    assert_eq!(&mut *secret, [1, 2]);
}

#[test]
fn zeroize_clears_the_bytes_and_keeps_the_length() {
    let mut secret = filled(&[1, 2, 3]);
    secret.zeroize();
    assert_eq!(&*secret, [0u8; 3]);
}

#[test]
fn equality_is_over_the_visible_bytes() {
    assert_eq!(filled(&[1, 2, 3]), filled(&[1, 2, 3]));
    assert_ne!(filled(&[1, 2, 3]), filled(&[1, 2, 4]));
    assert_ne!(filled(&[1, 2, 3]), filled(&[1, 2]));
    let mut cut = filled(&[1, 2, 9]);
    cut.truncate(2);
    assert_eq!(cut, filled(&[1, 2]));

    assert_eq!(filled(&[1, 2, 3]), [1u8, 2, 3][..]);
    assert_ne!(filled(&[1, 2, 3]), [1u8, 2, 4][..]);
    assert_ne!(filled(&[1, 2, 3]), [1u8, 2][..]);
    assert_ne!(filled(&[1, 2, 3]), [1u8, 2, 3, 0][..]);
}

#[test]
fn debug_and_display_redact_the_bytes() {
    let secret = filled(&[0xAB, 0xCD]);
    assert_eq!(format!("{secret:?}"), "SecretVec(<2 bytes redacted>)");
    assert_eq!(format!("{secret}"), "<redacted>");
}
