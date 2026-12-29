//! PBKDF2 against RFC 7914 Section 11's PBKDF2-HMAC-SHA-256 vectors and RFC 8018 Section 5.2's
//! steps by hand, with the limits, and the typing of the output.
//!
//! With the `fips` feature the ordinary derivation refuses a password under 14 bytes
//! (`pbkdf2_fips_password_tests`), so the passwords here are that long or longer, and the cases
//! that need a shorter one, RFC 7914's and the empty password, go through
//! `hazmat::derive_key_allow_weak_out`, which is the same function without the feature.

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{Algorithm, HashOneShot};
use bouncycastle_digest::hmac::{HMACKey, HMACParams};
use bouncycastle_digest::pbkdf2::hazmat::{derive_key_allow_weak_out, pbkdf2_into};
use bouncycastle_digest::pbkdf2::{
    PBKDF2, PBKDF2_HMAC_SHA3_256, PBKDF2_HMAC_SHA224, PBKDF2_HMAC_SHA256, PBKDF2_HMAC_SHA384,
    PBKDF2_HMAC_SHA512,
};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use core::num::NonZeroU32;

/// RFC 7914 Section 11: (P, S, c, DK), with dkLen = 64.
const RFC_7914: [(&[u8], &[u8], u32, &str); 2] = [
    (
        b"passwd",
        b"salt",
        1,
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
    ),
    (
        b"Password",
        b"NaCl",
        80000,
        "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
    ),
];

fn c(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

/// A password: bytes of unknown entropy.
fn password(bytes: &[u8]) -> KeyMaterial<256> {
    KeyMaterial::<256>::from_bytes_as_type(bytes, KeyType::Unknown).unwrap()
}

/// `len` bytes from `password` under `salt` and `count` iterations.
fn derive<H: HMACParams>(
    password: &dyn KeyMaterialTrait,
    salt: &[u8],
    count: u32,
    len: usize,
) -> KeyMaterial<64> {
    let mut out = KeyMaterial::<64>::new();
    assert_eq!(PBKDF2::<H>::derive_key_out(password, salt, c(count), len, &mut out), Ok(len));
    out
}

/// HMAC-SHA256 under `key` over `parts`, through the key object.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = KeyMaterial::<144>::from_bytes_as_type(key, KeyType::MACKey).unwrap();
    HMACKey::<SHA256>::from_key_material_allow_weak(&key).unwrap().mac(&parts.concat())
}

#[test]
fn rfc_7914_section_11() {
    for (p, s, count, dk) in RFC_7914 {
        let expected = hex_decode(dk).unwrap();
        let mut out = KeyMaterial::<64>::new();
        let written =
            derive_key_allow_weak_out::<SHA256>(&password(p), s, c(count), 64, &mut out).unwrap();
        assert_eq!(written, 64);
        assert_eq!(out.ref_to_bytes(), &expected[..], "c = {count}");
    }
}

/// Section 5.2 steps 3 and 4 by hand: T_i = U_1 xor ... xor U_c with U_1 = PRF(P, S || INT(i))
/// and U_j = PRF(P, U_{j-1}), the PRF being HMAC keyed with the password.
#[test]
fn matches_the_xor_of_the_prf_iterates() {
    let (p, s) = (b"a password of some length".as_slice(), b"a salt of some length".as_slice());
    for count in [1u32, 2, 3, 7] {
        let mut expected = Vec::new();
        for i in 1..=3u32 {
            let mut u = hmac_sha256(p, &[s, &i.to_be_bytes()]);
            let mut t = u;
            for _ in 1..count {
                u = hmac_sha256(p, &[&u]);
                t.iter_mut().zip(u.iter()).for_each(|(t, u)| *t ^= u);
            }
            expected.extend_from_slice(&t);
        }
        // 80 bytes: two whole blocks and half of a third.
        let mut out = KeyMaterial::<128>::new();
        assert_eq!(
            PBKDF2_HMAC_SHA256::derive_key_out(&password(p), s, c(count), 80, &mut out),
            Ok(80)
        );
        assert_eq!(out.ref_to_bytes(), &expected[..80], "c = {count}");
        // Nothing of the last block is left past dkLen.
        let mut capacity = Vec::new();
        do_hazardous_operations(&mut out, |k| {
            capacity = k.ref_to_bytes_mut()?.to_vec();
            Ok(())
        })
        .unwrap();
        assert_eq!(&capacity[80..], &[0u8; 48]);
        // A buffer of exactly dkLen bytes.
        let mut exact = KeyMaterial::<80>::new();
        assert_eq!(
            PBKDF2_HMAC_SHA256::derive_key_out(&password(p), s, c(count), 80, &mut exact),
            Ok(80)
        );
        assert_eq!(exact.ref_to_bytes(), &expected[..80]);
    }
    // An empty salt and an empty password are both octet strings like any other.
    let u = hmac_sha256(b"", &[&1u32.to_be_bytes()]);
    let mut out = KeyMaterial::<32>::new();
    assert_eq!(
        derive_key_allow_weak_out::<SHA256>(&KeyMaterial::<32>::new(), b"", c(1), 32, &mut out),
        Ok(32)
    );
    assert_eq!(out.ref_to_bytes(), &u[..]);
}

/// RFC 8018 Appendix B.1.1 through the function: a password longer than the hash's block keys
/// HMAC as its hash does, whether it arrives as one key or, through the hazmat form, several;
/// one of exactly a block does not.
#[test]
fn a_long_password_is_hashed_as_hmac_does() {
    let kdf = |p: &[u8]| derive::<SHA256>(&password(p), b"salt", 3, 48);
    let split = |a: &[u8], b: &[u8]| {
        let mut out = [0u8; 48];
        let keys: [&dyn KeyMaterialTrait; 2] = [&password(a), &password(b)];
        assert_eq!(pbkdf2_into::<SHA256>(&keys, b"salt", c(3), &mut out), Ok(48));
        out
    };
    let long = [0x42u8; 65];
    let expected = kdf(&SHA256::hash(&long));
    assert_eq!(kdf(&long).ref_to_bytes(), expected.ref_to_bytes());
    assert_eq!(&split(&long[..40], &long[40..])[..], expected.ref_to_bytes());

    let block = [0x42u8; 64];
    let whole = kdf(&block);
    assert_ne!(whole.ref_to_bytes(), kdf(&SHA256::hash(&block)).ref_to_bytes());
    assert_eq!(&split(&block[..1], &block[1..])[..], whole.ref_to_bytes());
}

#[test]
fn bad_requests_are_refused_with_the_buffer_zeroized() {
    let p = password(b"a password of some length");
    let stale = || {
        let mut out = KeyMaterial::<32>::new();
        out.set_bytes_as_type(&[0xAA; 32], KeyType::CryptographicRandom).unwrap();
        out
    };
    let refused = |r: Result<usize, KDFError>, out: &KeyMaterial<32>, what: &str| {
        assert!(matches!(r, Err(KDFError::InvalidLength(_))), "{what}");
        assert_eq!((out.key_type(), out.key_len()), (KeyType::Zeroized, 0), "{what}");
    };
    let derive_out = |len: usize, out: &mut KeyMaterial<32>| {
        PBKDF2_HMAC_SHA256::derive_key_out(&p, b"salt", c(2), len, out)
    };

    let mut out = stale();
    refused(derive_out(0, &mut out), &out, "a zero length");
    let mut out = stale();
    refused(derive_out(33, &mut out), &out, "more than the buffer holds");

    // The buffer's whole capacity is fine.
    let mut out = stale();
    assert_eq!(derive_out(32, &mut out), Ok(32));
    assert_eq!(out.ref_to_bytes(), &derive::<SHA256>(&p, b"salt", 2, 64).ref_to_bytes()[..32]);

    // Step 1's bound: (2^32 - 1) * hLen.
    assert_eq!(PBKDF2_HMAC_SHA256::MAX_LEN as u128, 32 * 0xFFFF_FFFFu128);
    assert_eq!(PBKDF2_HMAC_SHA512::MAX_LEN as u128, 64 * 0xFFFF_FFFFu128);
    // One byte past it is "derived key too long"; the bound itself is only more than this
    // buffer holds.
    let mut out = stale();
    assert_eq!(
        derive_out(PBKDF2_HMAC_SHA256::MAX_LEN + 1, &mut out),
        Err(KDFError::InvalidLength("derived key too long"))
    );
    assert_eq!(
        derive_out(PBKDF2_HMAC_SHA256::MAX_LEN, &mut out),
        Err(KDFError::InvalidLength("the output buffer cannot hold dkLen bytes"))
    );
}

/// The key is `Unknown`, with no strength, whatever the password is typed as: a typed key of
/// any length and strength credits no more than a password does.
#[test]
fn the_output_claims_nothing_whatever_the_input() {
    let typed = |len: usize, strength: SecurityStrength| {
        let mut k =
            KeyMaterial::<64>::from_bytes_as_type(&[0x33; 64][..len], KeyType::SharedSecret)
                .unwrap();
        do_hazardous_operations(&mut k, |k| k.set_security_strength(strength)).unwrap();
        k
    };
    fn label<H: HMACParams>(key: &dyn KeyMaterialTrait, len: usize) -> (KeyType, SecurityStrength) {
        let out = derive::<H>(key, b"salt", 2, len);
        assert_eq!(out.key_len(), len);
        (out.key_type(), out.security_strength())
    }
    let unknown = (KeyType::Unknown, SecurityStrength::None);

    assert_eq!(label::<SHA256>(&password(b"correct horse battery staple"), 32), unknown);
    let mut out = KeyMaterial::<64>::new();
    derive_key_allow_weak_out::<SHA256>(&KeyMaterial::<32>::new(), b"salt", c(2), 32, &mut out)
        .unwrap();
    assert_eq!((out.key_type(), out.security_strength()), unknown);
    let strong = typed(64, SecurityStrength::_256bit);
    assert_eq!(label::<SHA256>(&strong, 64), unknown);
    assert_eq!(label::<SHA512>(&strong, 64), unknown);
    assert_eq!(label::<SHA512>(&typed(16, SecurityStrength::_128bit), 16), unknown);
    let mac_key = KeyMaterial::<64>::from_bytes_as_type(&[0x33; 64], KeyType::MACKey).unwrap();
    assert_eq!(label::<SHA512>(&mac_key, 64), unknown);
}

/// SP 800-132's figures for the key, the salt and the iteration count are the caller's to meet
/// (the module's Security Considerations): no minimum is enforced, and this pins that so a
/// change is noticed.
#[test]
fn no_minimum_is_enforced_for_the_key_the_salt_or_the_count() {
    assert_eq!(derive::<SHA256>(&password(&[b'p'; 14]), b"", 1, 1).key_len(), 1);
}

/// Without the `fips` feature a password of any length is taken, by each form.
#[cfg(not(feature = "fips"))]
#[test]
fn no_minimum_is_enforced_for_the_password_without_fips() {
    for p in [b"".as_slice(), b"p", &[b'p'; 13]] {
        let strict = derive::<SHA256>(&password(p), b"salt", 1, 32);
        let mut weak = KeyMaterial::<64>::new();
        assert_eq!(
            derive_key_allow_weak_out::<SHA256>(&password(p), b"salt", c(1), 32, &mut weak),
            Ok(32)
        );
        assert_eq!(strict.ref_to_bytes(), weak.ref_to_bytes());
        let mut out = [0u8; 32];
        assert_eq!(pbkdf2_into::<SHA256>(&[&password(p)], b"salt", c(1), &mut out), Ok(32));
        assert_eq!(&out[..], strict.ref_to_bytes());
    }
    // Nor does the rule, asked alone.
    for len in [0, 1, 13, 14] {
        assert_eq!(bouncycastle_digest::pbkdf2::admit_password(len), Ok(()));
    }
}

#[test]
fn names_and_parameters() {
    assert_eq!(PBKDF2_HMAC_SHA224::ALG_NAME, "PBKDF2-HMAC-SHA224");
    assert_eq!(PBKDF2_HMAC_SHA256::ALG_NAME, "PBKDF2-HMAC-SHA256");
    assert_eq!(PBKDF2_HMAC_SHA3_256::ALG_NAME, "PBKDF2-HMAC-SHA3-256");
    assert_eq!(PBKDF2_HMAC_SHA256::MAX_SECURITY_STRENGTH, SecurityStrength::_128bit);
    assert_eq!(PBKDF2_HMAC_SHA384::MAX_SECURITY_STRENGTH, SecurityStrength::_192bit);
    assert_eq!(PBKDF2_HMAC_SHA512::MAX_SECURITY_STRENGTH, SecurityStrength::_256bit);

    // The salt and the count each change the output.
    let p = password(b"a password of some length");
    let base = derive::<SHA256>(&p, b"the salt", 5, 32);
    assert_ne!(derive::<SHA256>(&p, b"the salt", 6, 32).ref_to_bytes(), base.ref_to_bytes());
    assert_ne!(derive::<SHA256>(&p, b"the salT", 5, 32).ref_to_bytes(), base.ref_to_bytes());
}
