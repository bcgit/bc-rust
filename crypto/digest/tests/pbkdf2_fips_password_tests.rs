//! With the `fips` feature: `PBKDF2::derive_key_out` and `hazmat::pbkdf2_into` refuse a password
//! under 14 bytes, over any hash, and `hazmat::derive_key_allow_weak_out` takes one of any
//! length, and `admit_password` gives the rule's answer for a length, with the derivation's own
//! error. Without the feature no length is refused (`pbkdf2_pbkdf2_tests`).

use bouncycastle_core::errors::{KDFError, KeyMaterialError};
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_digest::hmac::HMACParams;
use bouncycastle_digest::pbkdf2::hazmat::{derive_key_allow_weak_out, pbkdf2_into};
use bouncycastle_digest::pbkdf2::{PBKDF2, admit_password, self_test};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_digest::sm3::SM3;
use core::num::NonZeroU32;

const TWO: NonZeroU32 = NonZeroU32::new(2).unwrap();

/// A password of `len` bytes.
fn password(len: usize) -> KeyMaterial<64> {
    KeyMaterial::<64>::from_bytes_as_type(&[b'p'; 64][..len], KeyType::Unknown).unwrap()
}

/// An output buffer holding stale bytes, so that a test can see it zeroized.
fn stale() -> KeyMaterial<32> {
    KeyMaterial::<32>::from_bytes_as_type(&[0xA5; 32], KeyType::CryptographicRandom).unwrap()
}

fn is_the_password_refusal(result: &Result<usize, KDFError>) -> bool {
    matches!(result, &Err(KDFError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))))
}

fn the_ordinary_derivation_takes_14_bytes_and_no_fewer<H: HMACParams>() {
    for len in [0, 1, 13] {
        let mut dk = stale();
        let refused = PBKDF2::<H>::derive_key_out(&password(len), b"salt", TWO, 32, &mut dk);
        assert!(is_the_password_refusal(&refused), "{len} bytes: {refused:?}");
        assert_eq!((dk.key_type(), dk.key_len()), (KeyType::Zeroized, 0), "{len} bytes");
    }
    for len in [14, 15, 64] {
        let mut dk = stale();
        assert_eq!(PBKDF2::<H>::derive_key_out(&password(len), b"salt", TWO, 32, &mut dk), Ok(32));
        // The form that takes any length derives the same key.
        let mut weak = stale();
        assert_eq!(
            derive_key_allow_weak_out::<H>(&password(len), b"salt", TWO, 32, &mut weak),
            Ok(32)
        );
        assert_eq!(dk.ref_to_bytes(), weak.ref_to_bytes(), "{len} bytes");
    }
}

#[test]
fn the_ordinary_derivation_refuses_a_password_under_14_bytes() {
    the_ordinary_derivation_takes_14_bytes_and_no_fewer::<SHA256>();
    the_ordinary_derivation_takes_14_bytes_and_no_fewer::<SHA512>();
    the_ordinary_derivation_takes_14_bytes_and_no_fewer::<SHA3_256>();
    // Not an approved PBKDF2, and held to the same rule.
    the_ordinary_derivation_takes_14_bytes_and_no_fewer::<SM3>();

    // The length is the last thing checked: a bad request is refused as one.
    let mut dk = stale();
    assert_eq!(
        PBKDF2::<SHA256>::derive_key_out(&password(13), b"salt", TWO, 0, &mut dk),
        Err(KDFError::InvalidLength("a zero-length derivation is refused"))
    );
    // Nothing else has a minimum: a salt, a count and a key as short as can be.
    let mut dk = stale();
    assert_eq!(
        PBKDF2::<SHA256>::derive_key_out(&password(14), b"", NonZeroU32::MIN, 1, &mut dk),
        Ok(1)
    );
}

/// The hazmat form's password is the concatenation of its keys, and that is what is measured.
#[test]
fn pbkdf2_into_refuses_keys_of_under_14_bytes_together() {
    let (six, seven) = (password(6), password(7));
    let mut out = [0xA5u8; 32];
    let refused = pbkdf2_into::<SHA256>(&[&six, &seven], b"salt", TWO, &mut out);
    assert!(is_the_password_refusal(&refused), "{refused:?}");
    assert_eq!(out, [0u8; 32]);
    let refused = pbkdf2_into::<SHA256>(&[&password(13)], b"salt", TWO, &mut out);
    assert!(is_the_password_refusal(&refused), "{refused:?}");

    assert_eq!(pbkdf2_into::<SHA256>(&[&seven, &seven], b"salt", TWO, &mut out), Ok(32));
    let mut dk = stale();
    assert_eq!(PBKDF2::<SHA256>::derive_key_out(&password(14), b"salt", TWO, 32, &mut dk), Ok(32));
    assert_eq!(&out[..], dk.ref_to_bytes());
    // No keys at all is still the request's fault, not the password's.
    assert_eq!(
        pbkdf2_into::<SHA256>(&[], b"salt", TWO, &mut out),
        Err(KDFError::InvalidLength("a derivation from no keys is refused"))
    );
}

/// RFC 7914 Section 11's first PBKDF2-HMAC-SHA-256 vector, whose password is six bytes, and the
/// empty password.
#[test]
fn the_allow_weak_form_takes_a_password_of_any_length() {
    let expected = hex_decode(
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
         49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
    )
    .unwrap();
    let passwd = KeyMaterial::<6>::from_bytes_as_type(b"passwd", KeyType::Unknown).unwrap();
    let mut out = KeyMaterial::<64>::new();
    assert_eq!(
        derive_key_allow_weak_out::<SHA256>(&passwd, b"salt", NonZeroU32::MIN, 64, &mut out),
        Ok(64)
    );
    assert_eq!(out.ref_to_bytes(), &expected[..]);
    let refused = PBKDF2::<SHA256>::derive_key_out(&passwd, b"salt", NonZeroU32::MIN, 64, &mut out);
    assert!(is_the_password_refusal(&refused), "{refused:?}");

    for len in [0, 1, 13] {
        let mut dk = stale();
        assert_eq!(
            derive_key_allow_weak_out::<SHA256>(&password(len), b"salt", TWO, 32, &mut dk),
            Ok(32),
            "{len} bytes"
        );
    }
    // The self-test, whose password is 68 bytes, passes.
    assert_eq!(self_test(), Ok(()));
}

/// What a caller with another derivation asks: the rule alone, with the error the ordinary
/// derivation gives, and no derivation, so no wait for a self-test.
#[test]
fn admit_password_is_the_ordinary_derivations_rule() {
    for len in [0, 1, 13] {
        let refused = admit_password(len);
        assert!(
            matches!(
                refused,
                Err(KDFError::KeyMaterialError(KeyMaterialError::SecurityStrength(_)))
            ),
            "{len} bytes: {refused:?}"
        );
        let mut dk = stale();
        let derived = PBKDF2::<SHA256>::derive_key_out(&password(len), b"salt", TWO, 32, &mut dk);
        assert_eq!(derived.map(|_| ()), refused, "{len} bytes");
    }
    for len in [14, 15, 64, usize::MAX] {
        assert_eq!(admit_password(len), Ok(()), "{len} bytes");
    }
}
