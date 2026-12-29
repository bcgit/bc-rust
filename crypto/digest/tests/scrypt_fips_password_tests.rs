//! With the `fips` feature: scrypt's derivations refuse a password under 14 bytes, before any of
//! their work, and the `hazmat` forms take one of any length, its two PBKDF2 steps included.
//! Without the feature no length is refused (`scrypt_scrypt_tests`).

use bouncycastle_core::errors::{KDFError, KeyMaterialError};
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_digest::scrypt::hazmat::{
    derive_key_allow_weak_out, derive_key_allow_weak_with_memory_out,
};
use bouncycastle_digest::scrypt::{Scrypt, ScryptParams};

#[path = "scrypt_common/mod.rs"]
mod common;
use common::RFC_7914;

/// A password of `len` bytes.
fn password(len: usize) -> KeyMaterial<64> {
    KeyMaterial::<64>::from_bytes_as_type(&[b'p'; 64][..len], KeyType::Unknown).unwrap()
}

/// An output buffer holding stale bytes, so that a test can see it zeroized.
fn stale() -> KeyMaterial<64> {
    KeyMaterial::<64>::from_bytes_as_type(&[0xA5; 64], KeyType::CryptographicRandom).unwrap()
}

fn is_the_password_refusal(result: &Result<usize, KDFError>) -> bool {
    matches!(result, &Err(KDFError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))))
}

#[test]
fn a_derivation_refuses_a_password_under_14_bytes() {
    let params = ScryptParams::new(4, 1, 1).unwrap();
    let scrypt = Scrypt::new(params);
    let mut work = vec![0u8; params.work_len()];
    for len in [0, 1, 13] {
        let mut dk = stale();
        let refused =
            scrypt.derive_key_with_memory_out(&password(len), b"salt", 32, &mut work, &mut dk);
        assert!(is_the_password_refusal(&refused), "{len} bytes: {refused:?}");
        assert_eq!((dk.key_type(), dk.key_len()), (KeyType::Zeroized, 0), "{len} bytes");
        let mut dk = stale();
        let refused = scrypt.derive_key_out(&password(len), b"salt", 32, &mut dk);
        assert!(is_the_password_refusal(&refused), "{len} bytes, allocating: {refused:?}");
        assert_eq!((dk.key_type(), dk.key_len()), (KeyType::Zeroized, 0), "{len} bytes");
    }
    for len in [14, 15, 64] {
        let (mut with_memory, mut allocated, mut weak) = (stale(), stale(), stale());
        let p = password(len);
        assert_eq!(
            scrypt.derive_key_with_memory_out(&p, b"salt", 32, &mut work, &mut with_memory),
            Ok(32)
        );
        assert_eq!(scrypt.derive_key_out(&p, b"salt", 32, &mut allocated), Ok(32));
        assert_eq!(derive_key_allow_weak_out(&scrypt, &p, b"salt", 32, &mut weak), Ok(32));
        assert_eq!(with_memory.ref_to_bytes(), allocated.ref_to_bytes(), "{len} bytes");
        assert_eq!(with_memory.ref_to_bytes(), weak.ref_to_bytes(), "{len} bytes");
    }

    // A bad request is refused as one, whatever the password.
    let mut dk = stale();
    assert_eq!(
        scrypt.derive_key_out(&password(13), b"salt", 0, &mut dk),
        Err(KDFError::InvalidLength("a zero-length derivation is refused"))
    );
}

/// Parameters that need a terabyte of working memory: the refusal is the password's, so it
/// came before the allocation, which would have failed or, on a machine that overcommits,
/// succeeded and been filled.
#[test]
fn the_refusal_comes_before_the_memory_is_allocated() {
    let params = ScryptParams::new(30, 8, 1).unwrap();
    let scrypt = Scrypt::new(params).with_max_work_len(params.work_len());
    let mut dk = stale();
    let refused = scrypt.derive_key_out(&password(13), b"salt", 32, &mut dk);
    assert!(is_the_password_refusal(&refused), "{refused:?}");
}

/// RFC 7914 Section 12's first three vectors, each under a password of fewer than 14 bytes:
/// the form that takes one runs both PBKDF2 steps under it.
#[test]
fn the_allow_weak_forms_take_a_password_of_any_length() {
    for (index, (p, s, log2_n, r, par, dk)) in RFC_7914.iter().take(3).enumerate() {
        assert!(p.len() < 14);
        let expected = hex_decode(dk).unwrap();
        let params = ScryptParams::new(*log2_n, *r, *par).unwrap();
        let scrypt = Scrypt::new(params);
        let p = common::password(p);
        let mut work = vec![0u8; params.work_len()];
        let mut out = KeyMaterial::<64>::new();
        assert_eq!(
            derive_key_allow_weak_with_memory_out(&scrypt, &p, s, 64, &mut work, &mut out),
            Ok(64),
            "vector {index}"
        );
        assert_eq!(out.ref_to_bytes(), &expected[..], "vector {index}");
        let mut out = KeyMaterial::<64>::new();
        assert_eq!(derive_key_allow_weak_out(&scrypt, &p, s, 64, &mut out), Ok(64));
        assert_eq!(out.ref_to_bytes(), &expected[..], "vector {index}");
        assert!(is_the_password_refusal(&scrypt.derive_key_out(&p, s, 64, &mut out)));
    }
}
